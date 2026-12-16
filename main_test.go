//go:build linux

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestLinuxSSHConfigHelpersEndToEnd(t *testing.T) {
	cfg := "Port 22\nPasswordAuthentication yes\nInclude /etc/ssh/sshd_config.d/*.conf\n"
	if !hasActiveSSHDInclude(cfg) {
		t.Fatal("expected active Include to be detected")
	}
	if !hasPasswordAuthBeforeInclude(cfg) {
		t.Fatal("expected PasswordAuthentication yes before Include to be detected")
	}

	commented, changed := commentActivePorts(cfg)
	if !changed {
		t.Fatal("expected Port 22 to be commented")
	}
	if parseSSHPortFromConfig(commented) != "" {
		t.Fatalf("expected no active Port after commenting, got %q", parseSSHPortFromConfig(commented))
	}

	secured := updateLegacySSHDPasswordAuth(commented, true)
	if hasPasswordAuthBeforeInclude(secured) {
		t.Fatalf("PasswordAuthentication yes still active before Include:\n%s", secured)
	}

	dropIn := "PasswordAuthentication yes\nKbdInteractiveAuthentication yes\n"
	neutralized, dropChanged := commentWeakSSHDAuthDirectives(dropIn)
	if !dropChanged || hasPasswordAuthBeforeInclude(neutralized+"Include /etc/ssh/sshd_config.d/*.conf\n") {
		t.Fatalf("drop-in weak auth not neutralized:\n%s", neutralized)
	}
}

func TestLinuxWaitForFile(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "ready.flag")

	if waitForFile(target, 50*time.Millisecond) {
		t.Fatal("expected waitForFile to return false for missing file")
	}

	if err := os.WriteFile(target, []byte("ok"), 0644); err != nil {
		t.Fatalf("failed to create file: %v", err)
	}
	if !waitForFile(target, 500*time.Millisecond) {
		t.Fatal("expected waitForFile to return true for existing file")
	}
	if waitForFile(tmpDir, 50*time.Millisecond) {
		t.Fatal("expected waitForFile to return false for directory")
	}
}

func TestLinuxParseSSHPortFromConfig(t *testing.T) {
	tests := []struct {
		name string
		cfg  string
		want string
	}{
		{"sshd -T lowercase", "port 2222\naddressfamily any\n", "2222"},
		{"indented Port", "  Port 9049\n", "9049"},
		{"commented Port ignored", "#Port 2222\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseSSHPortFromConfig(tt.cfg); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLinuxWriteAuthorizedKeyToHome(t *testing.T) {
	home := t.TempDir()
	uid := os.Getuid()
	gid := os.Getgid()
	key := makeWireSSHKey("ssh-ed25519", "ssh-ed25519", "admin@vps", encodeSSHWireFields(make([]byte, 32)))

	if err := writeAuthorizedKeyToHome(home, uid, gid, key); err != nil {
		t.Fatalf("writeAuthorizedKeyToHome failed: %v", err)
	}
	if err := writeAuthorizedKeyToHome(home, uid, gid, key); err != nil {
		t.Fatalf("second writeAuthorizedKeyToHome failed: %v", err)
	}

	authPath := filepath.Join(home, ".ssh", "authorized_keys")
	data, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatalf("failed reading authorized_keys: %v", err)
	}
	if !hasAuthorizedKey(string(data), key) {
		t.Fatalf("authorized_keys missing written key: %q", string(data))
	}

	// Symlink attack check: symlinked authorized_keys must be rejected
	badHome := t.TempDir()
	badSSH := filepath.Join(badHome, ".ssh")
	if err := os.Mkdir(badSSH, 0700); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	victim := filepath.Join(badHome, "victim")
	_ = os.WriteFile(victim, []byte("secret"), 0600)
	if err := os.Symlink(victim, filepath.Join(badSSH, "authorized_keys")); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}
	if err := writeAuthorizedKeyToHome(badHome, uid, gid, key); err == nil {
		t.Fatal("expected error when authorized_keys is a symlink")
	}

	// Symlinked .ssh directory check: must be rejected before touching target dir
	symDirHome := t.TempDir()
	victimDir := t.TempDir()
	if err := os.Symlink(victimDir, filepath.Join(symDirHome, ".ssh")); err != nil {
		t.Fatalf("symlink .ssh failed: %v", err)
	}
	if err := writeAuthorizedKeyToHome(symDirHome, uid, gid, key); err == nil {
		t.Fatal("expected error when .ssh is a symlink")
	}

	// FIFO DoS check: named pipe authorized_keys must be rejected immediately without blocking
	fifoHome := t.TempDir()
	fifoSSH := filepath.Join(fifoHome, ".ssh")
	if err := os.Mkdir(fifoSSH, 0700); err != nil {
		t.Fatalf("mkdir fifo .ssh failed: %v", err)
	}
	fifoPath := filepath.Join(fifoSSH, "authorized_keys")
	if err := syscall.Mkfifo(fifoPath, 0600); err != nil {
		t.Fatalf("mkfifo failed: %v", err)
	}
	if err := writeAuthorizedKeyToHome(fifoHome, uid, gid, key); err == nil {
		t.Fatal("expected error when authorized_keys is a FIFO named pipe")
	}
}
