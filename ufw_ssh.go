//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// UFW status is a presentation format, not an exhaustive firewall model. Only
// migrate a narrowly understood set of rules; reject profiles, ranges, source
// ports, global rules and other ambiguous settings.
type ufwSSHRule struct {
	Port      string
	Proto     string
	Iface     string
	Source    string
	V6        bool
	Action    string
	Direction string
	Comment   string
}

var ufwNumberedLine = regexp.MustCompile(`^\[\s*([0-9]+)\]\s+(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT|FWD)\s+(.+)$`)
var ufwSimpleDestination = regexp.MustCompile(`^([0-9]+)(?:/(tcp|udp))?( \(v6\))?(?: on ([A-Za-z0-9_.:-]+))?( \(v6\))?$`)

func parseUFWSSHStatus(status string) ([]ufwSSHRule, error) {
	var rules []ufwSSHRule
	active := false
	for _, raw := range strings.Split(status, "\n") {
		line := strings.TrimSpace(raw)
		if line == "Status: active" {
			active = true
			continue
		}
		if line == "" || strings.HasPrefix(line, "To ") || strings.HasPrefix(line, "-- ") {
			continue
		}
		m := ufwNumberedLine.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("unsupported UFW status line %q", line)
		}
		n, _ := strconv.Atoi(m[1])
		if n != len(rules)+1 {
			return nil, fmt.Errorf("unexpected UFW rule numbering")
		}
		d := ufwSimpleDestination.FindStringSubmatch(strings.TrimSpace(m[2]))
		if d == nil || !isValidPort(d[1]) || d[1][0] == '0' || (d[3] != "" && d[5] != "") {
			return nil, fmt.Errorf("unsupported UFW destination %q", m[2])
		}
		from, comment, _ := strings.Cut(strings.TrimSpace(m[5]), " # ")
		from = strings.TrimSpace(from)
		markedV6 := d[3] != "" || d[5] != "" || strings.HasSuffix(from, " (v6)")
		from = strings.TrimSuffix(from, " (v6)")
		if from == "Anywhere" {
			if markedV6 {
				from = "::/0"
			} else {
				from = "0.0.0.0/0"
			}
		}
		// UFW may omit both (v6) labels for a concrete address or prefix.
		addr, err := netip.ParseAddr(from)
		if err == nil {
			from = addr.String()
		} else if p, err := netip.ParsePrefix(from); err == nil {
			addr = p.Addr()
			from = p.Masked().String()
		} else {
			return nil, fmt.Errorf("unsupported UFW source %q", from)
		}
		if (markedV6 && !addr.Is6()) || addr.Zone() != "" || addr.Is4In6() {
			return nil, fmt.Errorf("inconsistent UFW source family")
		}
		rules = append(rules, ufwSSHRule{Port: d[1], Proto: d[2], Iface: d[4], Source: from, V6: addr.Is6(), Action: m[3], Direction: m[4], Comment: comment})
	}
	if !active {
		return nil, fmt.Errorf("UFW status is not active")
	}
	return rules, nil
}

func planUFWSSHRules(rules []ufwSSHRule, oldPort, newPort string) ([]ufwSSHRule, error) {
	if !isValidPort(oldPort) || !isValidPort(newPort) || oldPort == newPort || oldPort[0] == '0' || newPort[0] == '0' {
		return nil, fmt.Errorf("invalid UFW SSH port change")
	}
	var planned []ufwSSHRule
	allowed := false
	for _, r := range rules {
		if r.Direction != "IN" {
			return nil, fmt.Errorf("unsupported UFW direction %s", r.Direction)
		}
		if r.Port == newPort && r.Proto != "udp" {
			return nil, fmt.Errorf("UFW already has a rule for new SSH port %s", newPort)
		}
		if r.Port != oldPort || r.Proto == "udp" {
			continue
		}
		if r.Action == "ALLOW" || r.Action == "LIMIT" {
			allowed = true
		}
		r.Port, r.Proto, r.Comment = newPort, "tcp", ""
		for _, existing := range planned {
			if existing == r {
				return nil, fmt.Errorf("duplicate UFW SSH rules cannot be migrated safely")
			}
		}
		planned = append(planned, r)
	}
	if !allowed {
		return nil, fmt.Errorf("no supported UFW allow or limit rule for current SSH port %s", oldPort)
	}
	return planned, nil
}

type ufwSSHBackend struct {
	status func() ([]ufwSSHRule, error)
	run    func(...string) error
}

func systemUFWSSHBackend() ufwSSHBackend {
	return ufwSSHBackend{status: readUFWSSHStatus, run: func(args ...string) error {
		cmd := exec.Command("ufw", args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("ufw %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}}
}

const ufwSSHJournalName = "pending-ufw-ssh.json"

type ufwSSHJournal struct {
	Version                  int
	OldPort, NewPort, Marker string
	Baseline                 []ufwSSHRule
	EditingSSH               bool
}

type ufwSSHTransaction struct {
	backend ufwSSHBackend
	ufwSSHJournal
	planned []ufwSSHRule
}

func (j ufwSSHJournal) transaction(backend ufwSSHBackend) (*ufwSSHTransaction, error) {
	if j.Version != 1 || !regexp.MustCompile(`^fast-vps-ssh-[a-zA-Z0-9]{16}$`).MatchString(j.Marker) {
		return nil, fmt.Errorf("invalid UFW SSH recovery journal")
	}
	for _, r := range j.Baseline {
		if r.Comment == j.Marker {
			return nil, fmt.Errorf("UFW marker already in use")
		}
	}
	planned, err := planUFWSSHRules(j.Baseline, j.OldPort, j.NewPort)
	if err != nil {
		return nil, err
	}
	for i := range planned {
		planned[i].Comment = j.Marker
	}
	return &ufwSSHTransaction{backend: backend, ufwSSHJournal: j, planned: planned}, nil
}

func (tx *ufwSSHTransaction) save(dir string) error {
	if err := prepareSSHJournal(dir, ufwSSHJournalName); err != nil {
		return err
	}
	return saveSSHJournal(dir, ufwSSHJournalName, tx.ufwSSHJournal)
}

// A live socket can still report the old port after the on-disk SSH
// configuration has changed. Only resume automatic rule removal when
// the original configuration is known to be intact.
func (tx *ufwSSHTransaction) markEditingSSH(dir string, editing bool) error {
	tx.EditingSSH = editing
	return saveSSHJournal(dir, ufwSSHJournalName, tx.ufwSSHJournal)
}

func recoverUFWSSHJournal(dir string, backend ufwSSHBackend, verifyOld func(string) error) (bool, error) {
	data, err := readSSHJournal(dir, ufwSSHJournalName)
	if err != nil || data == nil {
		return false, err
	}
	var j ufwSSHJournal
	if err := json.Unmarshal(data, &j); err != nil {
		return false, err
	}
	tx, err := j.transaction(backend)
	if err != nil {
		return false, err
	}
	if tx.EditingSSH {
		return false, fmt.Errorf("SSH configuration changes may be incomplete, check ports %s and %s before removing the UFW journal", tx.OldPort, tx.NewPort)
	}
	if err := verifyOld(tx.OldPort); err != nil {
		return false, fmt.Errorf("cannot verify original SSH port, retaining UFW rules: %w", err)
	}
	if err := tx.rollback(); err != nil {
		return false, err
	}
	return true, removeSSHJournal(dir, ufwSSHJournalName)
}

func beginUFWSSHTransaction(backend ufwSSHBackend, oldPort, newPort string) (*ufwSSHTransaction, error) {
	baseline, err := backend.status()
	if err != nil {
		return nil, err
	}
	id, err := generateRandomString(16)
	if err != nil {
		return nil, err
	}
	j := ufwSSHJournal{Version: 1, OldPort: oldPort, NewPort: newPort, Marker: "fast-vps-ssh-" + id, Baseline: baseline}
	return j.transaction(backend)
}

func insertUFWFamilyRule(rules []ufwSSHRule, r ufwSSHRule) []ufwSSHRule {
	index := len(rules)
	if !r.V6 {
		for i, old := range rules {
			if old.V6 {
				index = i
				break
			}
		}
	}
	result := make([]ufwSSHRule, 0, len(rules)+1)
	result = append(result, rules[:index]...)
	result = append(result, r)
	return append(result, rules[index:]...)
}

// UFW groups v4 rules before v6. A partial application or rollback must
// match a prefix of our plan, including the marker and all original rules.
func (tx *ufwSSHTransaction) check(count int) error {
	actual, err := tx.backend.status()
	if err != nil {
		return err
	}
	if !tx.matches(actual, count) {
		return fmt.Errorf("UFW rules changed or did not match the migration plan")
	}
	return nil
}

func (tx *ufwSSHTransaction) matches(actual []ufwSSHRule, count int) bool {
	if count < 0 || count > len(tx.planned) || len(actual) != len(tx.Baseline)+count {
		return false
	}
	expected := tx.Baseline
	for _, r := range tx.planned[:count] {
		expected = insertUFWFamilyRule(expected, r)
	}
	return slices.Equal(actual, expected)
}

func (tx *ufwSSHTransaction) apply() error {
	if err := tx.check(0); err != nil {
		return err
	}
	for i, r := range tx.planned {
		args := append(ufwRuleArgs(r), "comment", tx.Marker)
		if err := tx.backend.run(args...); err != nil {
			return err
		}
		if err := tx.check(i + 1); err != nil {
			return err
		}
	}
	return nil
}

func (tx *ufwSSHTransaction) rollback() error {
	// Even a failed command or status read may have changed the firewall.
	// Reconcile from UFW itself before deleting anything.
	actual, err := tx.backend.status()
	if err != nil {
		return err
	}
	count := len(actual) - len(tx.Baseline)
	if !tx.matches(actual, count) {
		return fmt.Errorf("UFW rules changed; refusing to delete rules automatically")
	}
	for i := count - 1; i >= 0; i-- {
		args := append([]string{"--force", "delete"}, ufwRuleArgs(tx.planned[i])...)
		args = append(args, "comment", tx.Marker)
		if err := tx.backend.run(args...); err != nil {
			return err
		}
		if err := tx.check(i); err != nil {
			return err
		}
	}
	return nil
}

// These UFW hooks are not included in 'ufw status numbered'. Never
// extrapolate a policy when local hooks differ from the package defaults.
func checkUFWFramework(configDir, defaultsDir string) error {
	for _, name := range []string{"before.rules", "after.rules", "before6.rules", "after6.rules", "before.init", "after.init"} {
		local, err := os.ReadFile(filepath.Join(configDir, name))
		if errors.Is(err, os.ErrNotExist) && strings.HasSuffix(name, ".init") {
			continue
		}
		if err != nil {
			return err
		}
		stock, err := os.ReadFile(filepath.Join(defaultsDir, name))
		if err != nil {
			return err
		}
		if !bytes.Equal(local, stock) {
			return fmt.Errorf("custom UFW %s cannot be migrated safely", name)
		}
	}
	return nil
}

func ufwRuleArgs(rule ufwSSHRule) []string {
	args := []string{strings.ToLower(rule.Action), "in"}
	if rule.Iface != "" {
		args = append(args, "on", rule.Iface)
	}
	destination := "0.0.0.0/0"
	if rule.V6 {
		destination = "::/0"
	}
	return append(args, "from", rule.Source, "to", destination, "port", rule.Port, "proto", "tcp")
}

func readUFWSSHStatus() ([]ufwSSHRule, error) {
	cmd := exec.Command("ufw", "status", "numbered")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("read UFW rules: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return parseUFWSSHStatus(string(out))
}

func isUFWActive() (bool, error) {
	cmd := exec.Command("ufw", "status")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if errors.Is(err, exec.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("cannot check UFW status: %w", err)
	}
	if strings.Contains(string(out), "Status: active") {
		return true, nil
	}
	if strings.Contains(string(out), "Status: inactive") {
		return false, nil
	}
	return false, fmt.Errorf("cannot determine UFW status")
}
