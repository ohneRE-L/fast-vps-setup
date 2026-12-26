//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const ufwFixture = `Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp on eth0             DENY IN     192.0.2.9
[ 2] 443/tcp                    ALLOW IN    Anywhere
[ 3] 22/tcp on eth0             ALLOW IN    192.0.2.0/24
[ 4] 22/tcp                     ALLOW IN    2001:db8::/32              # ipv6-fixture
`

func TestUFWSSHSourceFamily(t *testing.T) {
	for _, line := range []string{
		"22/tcp (v6) on lo          LIMIT IN    Anywhere (v6)              # limit",
		"22/tcp on lo (v6)          ALLOW IN    Anywhere (v6)",
		"22/tcp on lo               ALLOW IN    2001:db8::9",
		"22/tcp on lo               DENY IN     2001:db8::/32              # deny-fixture",
	} {
		rules, err := parseUFWSSHStatus("Status: active\n[ 1] " + line)
		if err != nil || len(rules) != 1 || !rules[0].V6 || rules[0].Iface != "lo" {
			t.Fatalf("parse %q: %+v, %v", line, rules, err)
		}
		if args := strings.Join(ufwRuleArgs(rules[0]), " "); !strings.Contains(args, " to ::/0 port 22 proto tcp") {
			t.Fatalf("wrong address family: %s", args)
		}
	}
	if _, err := parseUFWSSHStatus("Status: active\n[ 1] 22/tcp (v6) ALLOW IN 192.0.2.1"); err == nil {
		t.Fatal("accepted an IPv4 source marked as IPv6")
	}
}

func TestPlanUFWSSHRules(t *testing.T) {
	rules, err := parseUFWSSHStatus(ufwFixture)
	if err != nil {
		t.Fatal(err)
	}
	planned, err := planUFWSSHRules(rules, "22", "2222")
	if err != nil {
		t.Fatal(err)
	}
	if len(planned) != 3 || planned[0].Action != "DENY" || planned[1].Source != "192.0.2.0/24" || planned[1].Iface != "eth0" || !planned[2].V6 || planned[2].Source != "2001:db8::/32" {
		t.Fatalf("unexpected plan: %+v", planned)
	}
	for _, r := range planned {
		if r.Port != "2222" || r.Proto != "tcp" {
			t.Fatalf("wrong destination: %+v", r)
		}
	}
	for _, addition := range []string{
		"[ 5] Anywhere                   DENY IN     192.0.2.1\n",
		"[ 5] 2200:2300/tcp             ALLOW IN    Anywhere\n",
		"[ 5] OpenSSH                    ALLOW IN    Anywhere\n",
		"[ 5] 2222/tcp                   ALLOW IN    Anywhere\n",
		"[ 5] 22/tcp                     ALLOW OUT   Anywhere\n",
	} {
		rules, err := parseUFWSSHStatus(ufwFixture + addition)
		if err == nil {
			_, err = planUFWSSHRules(rules, "22", "2222")
		}
		if err == nil {
			t.Errorf("unsafe rule accepted: %q", addition)
		}
	}
}

func TestUFWSSHTransactionRollback(t *testing.T) {
	for _, failure := range []int{0, 1, 2, 3} {
		t.Run(fmt.Sprint(failure), func(t *testing.T) {
			baseline, err := parseUFWSSHStatus(ufwFixture)
			if err != nil {
				t.Fatal(err)
			}
			current := append([]ufwSSHRule{}, baseline...)
			calls := 0
			var tx *ufwSSHTransaction
			backend := ufwSSHBackend{
				status: func() ([]ufwSSHRule, error) { return append([]ufwSSHRule{}, current...), nil },
				run: func(args ...string) error {
					if args[0] == "--force" {
						r := tx.planned[len(current)-len(baseline)-1]
						for i, old := range current {
							if old == r {
								current = append(current[:i], current[i+1:]...)
								return nil
							}
						}
						return errors.New("missing rule")
					}
					calls++
					if calls == failure {
						return errors.New("injected add failure")
					}
					r := tx.planned[calls-1]
					r.Comment = tx.Marker
					current = insertUFWFamilyRule(current, r)
					return nil
				},
			}
			tx, err = beginUFWSSHTransaction(backend, "22", "2222")
			if err != nil {
				t.Fatal(err)
			}
			err = tx.apply()
			if (err != nil) != (failure != 0) {
				t.Fatalf("apply: %v", err)
			}
			if err := tx.rollback(); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(current, baseline) {
				t.Fatalf("UFW changed: %+v", current)
			}
		})
	}
}

func TestUFWSSHRecoveryAfterUnreadableStatus(t *testing.T) {
	for _, mode := range []string{"transient", "persistent", "changed marker", "old SSH unavailable", "interrupted delete", "editing SSH"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "journal")
			baseline, err := parseUFWSSHStatus("Status: active\n[ 1] 22/tcp LIMIT IN 192.0.2.0/24")
			if err != nil {
				t.Fatal(err)
			}
			current := baseline
			var tx *ufwSSHTransaction
			failed := false
			deletes := 0
			backend := ufwSSHBackend{
				status: func() ([]ufwSSHRule, error) {
					if failed {
						return nil, errors.New("unavailable status")
					}
					return current, nil
				},
				run: func(args ...string) error {
					if args[0] == "--force" {
						want := "--force delete limit in from 192.0.2.0/24 to 0.0.0.0/0 port 2222 proto tcp comment " + tx.Marker
						if strings.Join(args, " ") != want {
							t.Fatalf("unexpected delete: %v", args)
						}
						deletes++
						current = baseline
						failed = mode == "interrupted delete"
						return nil
					}
					current = insertUFWFamilyRule(baseline, tx.planned[0])
					failed = true
					return nil
				},
			}
			tx, err = beginUFWSSHTransaction(backend, "22", "2222")
			if err != nil {
				t.Fatal(err)
			}
			if err := tx.save(dir); err != nil {
				t.Fatal(err)
			}
			if err := tx.apply(); err == nil || !failed {
				t.Fatal("status failure after addition was ignored")
			}
			failed = mode == "persistent"
			if mode == "changed marker" {
				current[1].Comment = "administrator"
			}
			if mode == "editing SSH" {
				if err := tx.markEditingSSH(dir, true); err != nil {
					t.Fatal(err)
				}
			}
			verify := func(port string) error {
				if port != "22" {
					t.Fatal("verified wrong port")
				}
				return nil
			}
			if mode == "transient" {
				if err := tx.rollback(); err != nil || deletes != 1 {
					t.Fatalf("immediate rollback: %v, deletes=%d", err, deletes)
				}
			} else {
				probe := verify
				if mode == "old SSH unavailable" {
					probe = func(string) error { return errors.New("SSH unreachable") }
				}
				if ok, err := recoverUFWSSHJournal(dir, backend, probe); err == nil || ok {
					t.Fatalf("unsafe recovery: %v %v", ok, err)
				}
				if mode != "interrupted delete" && deletes != 0 {
					t.Fatal("deleted an unverified rule")
				}
			}
			failed = false
			if mode == "changed marker" {
				current[1].Comment = tx.Marker
			}
			if mode == "editing SSH" {
				if err := tx.markEditingSSH(dir, false); err != nil {
					t.Fatal(err)
				}
			}
			if ok, err := recoverUFWSSHJournal(dir, backend, verify); err != nil || !ok || deletes != 1 {
				t.Fatalf("recovery: %v, %v, deletes=%d", ok, err, deletes)
			}
			if ok, err := recoverUFWSSHJournal(dir, backend, verify); err != nil || ok || deletes != 1 {
				t.Fatalf("duplicate recovery: %v %v", ok, err)
			}
		})
	}
}

func TestUFWSSHFrameworkRejectsCustomHooks(t *testing.T) {
	config, defaults := t.TempDir(), t.TempDir()
	for _, dir := range []string{config, defaults} {
		for _, file := range []string{"before.rules", "after.rules", "before6.rules", "after6.rules"} {
			if err := os.WriteFile(filepath.Join(dir, file), []byte("stock"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := checkUFWFramework(config, defaults); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(config, "before6.rules"), []byte("custom"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkUFWFramework(config, defaults); err == nil {
		t.Fatal("custom before6.rules accepted")
	}
}

func TestUFWSSHTransactionRefusesConcurrentChanges(t *testing.T) {
	baseline, err := parseUFWSSHStatus(ufwFixture)
	if err != nil {
		t.Fatal(err)
	}
	current := append([]ufwSSHRule{}, baseline...)
	var tx *ufwSSHTransaction
	backend := ufwSSHBackend{status: func() ([]ufwSSHRule, error) { return append([]ufwSSHRule{}, current...), nil }, run: func(args ...string) error {
		if args[0] == "--force" {
			t.Fatal("deleted a rule after concurrent change")
		}
		r := tx.planned[len(current)-len(baseline)]
		r.Comment = tx.Marker
		current = insertUFWFamilyRule(current, r)
		return nil
	}}
	tx, err = beginUFWSSHTransaction(backend, "22", "2222")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.apply(); err != nil {
		t.Fatal(err)
	}
	current = append(current, ufwSSHRule{Port: "8080", Action: "ALLOW", Direction: "IN", Source: "192.0.2.7"})
	if err := tx.rollback(); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("unexpected rollback: %v", err)
	}
}

// Only run inside a disposable network and mount namespace.
func TestUFWSSHIntegration(t *testing.T) {
	if os.Getenv("FAST_VPS_UFW_ISOLATED_TEST") != "1" {
		t.Skip("requires isolated UFW test namespace")
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("ufw", args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("ufw %v: %s: %v", args, out, err)
		}
	}
	run("--force", "reset")
	run("default", "deny", "incoming")
	run("deny", "in", "on", "lo", "from", "192.0.2.9", "to", "0.0.0.0/0", "port", "22", "proto", "tcp", "comment", "deny-fixture")
	run("allow", "in", "on", "lo", "from", "192.0.2.0/24", "to", "0.0.0.0/0", "port", "22", "proto", "tcp", "comment", "allow-fixture")
	run("allow", "in", "from", "2001:db8::/32", "to", "::/0", "port", "22", "proto", "tcp", "comment", "ipv6-fixture")
	run("limit", "in", "on", "lo", "from", "::/0", "to", "::/0", "port", "22", "proto", "tcp", "comment", "ipv6-limit")
	run("--force", "enable")
	t.Cleanup(func() { _ = exec.Command("ufw", "--force", "disable").Run() })
	if err := checkUFWFramework("/etc/ufw", "/usr/share/ufw"); err != nil {
		t.Fatal(err)
	}
	backend := systemUFWSSHBackend()
	baseline, err := backend.status()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := beginUFWSSHTransaction(backend, "22", "2222")
	if err != nil {
		t.Fatal(err)
	}
	if len(tx.planned) != 4 {
		t.Fatalf("unexpected migration plan: %+v", tx.planned)
	}
	if err := tx.apply(); err != nil {
		t.Fatal(err)
	}
	if err := tx.rollback(); err != nil {
		t.Fatal(err)
	}
	after, err := backend.status()
	if err != nil || !reflect.DeepEqual(after, baseline) {
		t.Fatalf("UFW rules changed: before=%+v after=%+v err=%v", baseline, after, err)
	}
	// Simulate a command that changes UFW and then reports an error.
	actualRun := backend.run
	calls := 0
	backend.run = func(args ...string) error {
		err := actualRun(args...)
		if len(args) > 0 && args[0] != "--force" {
			calls++
			if calls == 2 && err == nil {
				return errors.New("injected post-update failure")
			}
		}
		return err
	}
	tx, err = beginUFWSSHTransaction(backend, "22", "2222")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.apply(); err == nil {
		t.Fatal("post-update error ignored")
	}
	if err := tx.rollback(); err != nil {
		t.Fatal(err)
	}
	after, err = backend.status()
	if err != nil || !reflect.DeepEqual(after, baseline) {
		t.Fatalf("partial rollback changed UFW: before=%+v after=%+v err=%v", baseline, after, err)
	}
	// A generic UFW rule creates two numbered entries. Each clone and
	// deletion must operate on its own family, including wildcard sources.
	run("allow", "2200/tcp", "comment", "SSH")
	tx, err = beginUFWSSHTransaction(systemUFWSSHBackend(), "2200", "2222")
	if err != nil {
		t.Fatal(err)
	}
	if len(tx.planned) != 2 || tx.planned[0].V6 || !tx.planned[1].V6 {
		t.Fatalf("wrong families: %+v", tx.planned)
	}
	if err := tx.apply(); err != nil {
		t.Fatal(err)
	}
	if err := tx.rollback(); err != nil {
		t.Fatal(err)
	}
}
