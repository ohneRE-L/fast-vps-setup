//go:build linux

package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func journalTestKey(seed byte) string {
	key := make([]byte, 32)
	key[0] = seed
	return makeWireSSHKey("ssh-ed25519", "ssh-ed25519", "fixture", encodeSSHWireFields(key))
}

func makeJournalTestHome(t *testing.T, base, name string) (string, string, string) {
	t.Helper()
	home := filepath.Join(base, name)
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".ssh", "authorized_keys")
	original := journalTestKey(1) + "\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	return home, path, original
}

func TestSSHKeyJournalSIGKILLRecovery(t *testing.T) {
	if os.Getenv("SSH_JOURNAL_CHILD") == "1" {
		journal, err := createSSHKeyJournal(os.Getenv("SSH_JOURNAL_DIR"))
		if err != nil {
			os.Exit(3)
		}
		_, _, _, err = stageAndConfirmSSHKey(bufio.NewReader(os.Stdin), func(edits *[]func(bool) error) error {
			for _, home := range []string{os.Getenv("SSH_HOME_ONE"), os.Getenv("SSH_HOME_TWO")} {
				if err := appendAuthorizedKey(home, os.Getuid(), os.Getgid(), journalTestKey(2), edits, journal); err != nil {
					return err
				}
			}
			return nil
		}, "READY\n", journal)
		if err != nil {
			os.Exit(4)
		}
		os.Exit(0)
	}
	base := t.TempDir()
	home1, path1, original := makeJournalTestHome(t, base, "one")
	home2, path2, _ := makeJournalTestHome(t, base, "two")
	journalDir := filepath.Join(base, "journal")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSSHKeyJournalSIGKILLRecovery$")
	cmd.Env = append(os.Environ(), "SSH_JOURNAL_CHILD=1", "SSH_JOURNAL_DIR="+journalDir, "SSH_HOME_ONE="+home1, "SSH_HOME_TWO="+home2)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "READY\n" {
		_ = cmd.Process.Kill()
		t.Fatalf("child not ready: %q, %v", line, err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("SIGKILL unexpectedly succeeded")
	}
	for _, path := range []string{path1, path2} {
		data, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(data), journalTestKey(2)) {
			t.Fatalf("staged key missing: %q %v", data, err)
		}
	}
	recovered, err := recoverSSHKeyJournal(journalDir)
	if err != nil || !recovered {
		t.Fatalf("recovery = %v, %v", recovered, err)
	}
	for _, path := range []string{path1, path2} {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != original {
			t.Fatalf("wrong restored file %s: %q %v", path, data, err)
		}
	}
	if recovered, err := recoverSSHKeyJournal(journalDir); err != nil || recovered {
		t.Fatalf("recovery not idempotent: %v %v", recovered, err)
	}
}

func TestSSHKeyJournalRejectsConcurrentChanges(t *testing.T) {
	for _, tc := range []string{"extra entry", "replaced inode", "symlink"} {
		t.Run(tc, func(t *testing.T) {
			base := t.TempDir()
			home, path, original := makeJournalTestHome(t, base, "home")
			journalDir := filepath.Join(base, "journal")
			journal, err := createSSHKeyJournal(journalDir)
			if err != nil {
				t.Fatal(err)
			}
			var edits []func(bool) error
			if err := appendAuthorizedKey(home, os.Getuid(), os.Getgid(), journalTestKey(2), &edits, journal); err != nil {
				t.Fatal(err)
			}
			if err := finishSSHKeyEdits(&edits, true); err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "extra entry":
				f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, err = f.WriteString(journalTestKey(3) + "\n")
				_ = f.Close()
				if err != nil {
					t.Fatal(err)
				}
			case "replaced inode":
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(original+journalTestKey(2)+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path+".old", path); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if recovered, err := recoverSSHKeyJournal(journalDir); err == nil || recovered {
				t.Fatalf("unsafe recovery succeeded: %v %v", recovered, err)
			}
			after, err := os.ReadFile(path)
			if err != nil || string(before) != string(after) {
				t.Fatalf("modified conflicting file: %q %v", after, err)
			}
			if _, err := os.Stat(filepath.Join(journalDir, sshKeyJournalName)); err != nil {
				t.Fatal("journal not retained", err)
			}
		})
	}
}

func TestSSHKeyJournalConflictDoesNotBlockOtherUsers(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "journal")
	j, err := createSSHKeyJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	root, rootPath, original := makeJournalTestHome(t, base, "root")
	admin, adminPath, _ := makeJournalTestHome(t, base, "admin")
	var edits []func(bool) error
	for _, home := range []string{root, admin} {
		if err := appendAuthorizedKey(home, os.Getuid(), os.Getgid(), journalTestKey(2), &edits, j); err != nil {
			t.Fatal(err)
		}
	}
	if err := finishSSHKeyEdits(&edits, true); err != nil {
		t.Fatal(err)
	}
	changed := original + journalTestKey(3) + "\n"
	if err := os.WriteFile(adminPath, []byte(changed), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := recoverSSHKeyJournal(dir); err == nil || !strings.Contains(err.Error(), adminPath) {
		t.Fatalf("missing conflict: %v", err)
	}
	for path, want := range map[string]string{rootPath: original, adminPath: changed} {
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			t.Fatalf("unexpected %s after partial recovery: %q, %v", path, data, err)
		}
	}
	if err := os.WriteFile(adminPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if recovered, err := recoverSSHKeyJournal(dir); err != nil || !recovered {
		t.Fatalf("retry after conflict: %v %v", recovered, err)
	}
}

func TestSSHKeyJournalPartialWriteAndConfirmation(t *testing.T) {
	base := t.TempDir()
	home, path, original := makeJournalTestHome(t, base, "home")
	journalDir := filepath.Join(base, "journal")
	journal, err := createSSHKeyJournal(journalDir)
	if err != nil {
		t.Fatal(err)
	}
	var edits []func(bool) error
	if err := appendAuthorizedKey(home, os.Getuid(), os.Getgid(), journalTestKey(2), &edits, journal); err != nil {
		t.Fatal(err)
	}
	if err := finishSSHKeyEdits(&edits, true); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, int64(len(original)+5)); err != nil {
		t.Fatal(err)
	}
	if recovered, err := recoverSSHKeyJournal(journalDir); err != nil || !recovered {
		t.Fatalf("partial recovery: %v %v", recovered, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != original {
		t.Fatalf("partial recovery: %q %v", data, err)
	}
	journal, err = createSSHKeyJournal(journalDir)
	if err != nil {
		t.Fatal(err)
	}
	edits, confirmed, _, err := stageAndConfirmSSHKey(bufio.NewReader(strings.NewReader("yes\n")), func(edits *[]func(bool) error) error {
		return appendAuthorizedKey(home, os.Getuid(), os.Getgid(), journalTestKey(2), edits, journal)
	}, "", journal)
	if err != nil || !confirmed {
		t.Fatalf("confirmation: %v %v", confirmed, err)
	}
	if err := finishSSHKeyEdits(&edits, true); err != nil {
		t.Fatal(err)
	}
	if recovered, err := recoverSSHKeyJournal(journalDir); err != nil || recovered {
		t.Fatalf("confirmed key still journaled: %v %v", recovered, err)
	}
	data, err = os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), journalTestKey(2)) {
		t.Fatalf("confirmed key missing: %q %v", data, err)
	}
}

func TestSSHKeyJournalPreservesExistingKeyAndRejection(t *testing.T) {
	base := t.TempDir()
	home, path, original := makeJournalTestHome(t, base, "home")
	dir := filepath.Join(base, "journal")
	journal, err := createSSHKeyJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	var edits []func(bool) error
	if err := appendAuthorizedKey(home, os.Getuid(), os.Getgid(), journalTestKey(1), &edits, journal); err != nil {
		t.Fatal(err)
	}
	if len(edits) != 0 {
		t.Fatal("existing key was recorded as new")
	}
	if recovered, err := recoverSSHKeyJournal(dir); err != nil || !recovered {
		t.Fatalf("recovery: %v %v", recovered, err)
	}
	journal, err = createSSHKeyJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, confirmed, interrupted, err := stageAndConfirmSSHKey(bufio.NewReader(strings.NewReader("no\n")), func(edits *[]func(bool) error) error {
		return appendAuthorizedKey(home, os.Getuid(), os.Getgid(), journalTestKey(2), edits, journal)
	}, "", journal)
	if err != nil || confirmed || interrupted != nil {
		t.Fatalf("rejection: %v %v %v", confirmed, interrupted, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != original {
		t.Fatalf("existing key changed: %q %v", data, err)
	}
	if recovered, err := recoverSSHKeyJournal(dir); err != nil || recovered {
		t.Fatalf("journal left after rejection: %v %v", recovered, err)
	}
}

func TestSSHKeyJournalRejectsUnsafeLocation(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "journal")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := createSSHKeyJournal(dir); err == nil {
		t.Fatal("world-accessible directory accepted")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "other"), filepath.Join(dir, sshKeyJournalName)); err != nil {
		t.Fatal(err)
	}
	if _, err := recoverSSHKeyJournal(dir); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("symlink journal accepted: %v", err)
	}
}
