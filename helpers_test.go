package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func encodeSSHWireFields(fields ...[]byte) []byte {
	var out []byte
	lenBuf := make([]byte, 4)
	for _, f := range fields {
		binary.BigEndian.PutUint32(lenBuf, uint32(len(f)))
		out = append(out, lenBuf...)
		out = append(out, f...)
	}
	return out
}

func makeWireSSHKey(wireAlgo, textType, comment string, payload []byte) string {
	var raw []byte
	lenBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(lenBuf, uint32(len(wireAlgo)))
	raw = append(raw, lenBuf...)
	raw = append(raw, []byte(wireAlgo)...)
	raw = append(raw, payload...)
	b64 := base64.StdEncoding.EncodeToString(raw)
	if comment != "" {
		return textType + " " + b64 + " " + comment
	}
	return textType + " " + b64
}

func TestFileRollback(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "sshd_config")
	created := filepath.Join(dir, "00-port.conf")
	deleted := filepath.Join(dir, "99-port.conf")
	missing := filepath.Join(dir, "never-existed.conf")

	if err := os.WriteFile(existing, []byte("Port 22\n"), 0600); err != nil {
		t.Fatalf("setup existing failed: %v", err)
	}
	if err := os.WriteFile(deleted, []byte("Port 222\n"), 0644); err != nil {
		t.Fatalf("setup deleted failed: %v", err)
	}

	var rb fileRollback
	if err := rb.WriteFile(created, []byte("Port 2222\n"), 0644); err != nil {
		t.Fatalf("WriteFile created failed: %v", err)
	}
	if err := rb.WriteFile(existing, []byte("#Port 22\n"), 0644); err != nil {
		t.Fatalf("first WriteFile existing failed: %v", err)
	}
	// Second mutation of the same file must NOT overwrite the initial snapshot
	if err := rb.WriteFile(existing, []byte("Port 9999\n"), 0644); err != nil {
		t.Fatalf("second WriteFile existing failed: %v", err)
	}
	if err := rb.Remove(deleted); err != nil {
		t.Fatalf("Remove deleted failed: %v", err)
	}
	if err := rb.Remove(missing); err != nil {
		t.Fatalf("Remove missing failed: %v", err)
	}

	// Directory must be rejected as non-regular
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	if err := rb.WriteFile(subDir, []byte("bad"), 0644); err == nil {
		t.Fatal("expected error when calling fileRollback.WriteFile on a directory")
	}

	if err := rb.Rollback(); err != nil {
		t.Fatal(err)
	}

	gotExisting, err := os.ReadFile(existing)
	if err != nil || string(gotExisting) != "Port 22\n" {
		t.Fatalf("existing restored = (%q, %v), want %q", string(gotExisting), err, "Port 22\n")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Lstat(existing)
		if err != nil || fi.Mode().Perm() != 0600 {
			t.Fatalf("existing perm = %v (err=%v), want 0600", fi.Mode().Perm(), err)
		}
	}
	if _, err := os.Lstat(created); !os.IsNotExist(err) {
		t.Fatalf("expected created file to be removed on rollback, got err=%v", err)
	}
	gotDeleted, err := os.ReadFile(deleted)
	if err != nil || string(gotDeleted) != "Port 222\n" {
		t.Fatalf("deleted restored = (%q, %v), want %q", string(gotDeleted), err, "Port 222\n")
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatalf("expected missing file to remain absent, got err=%v", err)
	}
}

func TestIsSSHSocketActive(t *testing.T) {
	tests := []struct {
		name       string
		activeOut  string
		enabledOut string
		want       bool
	}{
		{"inactive and disabled", "inactive\n", "disabled\n", false},
		{"inactive and static", "inactive\n", "static\n", false},
		{"activating only", "activating\n", "disabled\n", false},
		{"active", "active\n", "disabled\n", true},
		{"enabled", "inactive\n", "enabled\n", true},
		{"enabled-runtime", "inactive\n", "enabled-runtime\n", true},
		{"both active and enabled", "active\n", "enabled\n", true},
		{"empty outputs", "", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isSSHSocketActive(tt.activeOut, tt.enabledOut); got != tt.want {
				t.Fatalf("isSSHSocketActive(%q, %q) = %v, want %v", tt.activeOut, tt.enabledOut, got, tt.want)
			}
		})
	}
}

func TestHasActiveSSHDInclude(t *testing.T) {
	tests := []struct {
		name string
		cfg  string
		want bool
	}{
		{"active include", "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n", true},
		{"equals syntax include", "Include=/etc/ssh/sshd_config.d/*.conf\nPort 22\n", true},
		{"quoted include", "Include \"/etc/ssh/sshd_config.d/*.conf\"\n", true},
		{"00-wildcard include", "Include /etc/ssh/sshd_config.d/00-*.conf\n", true},
		{"indented lowercase include", "  include /etc/ssh/sshd_config.d/*.conf\n", true},
		{"commented include", "#Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n", false},
		{"spaced commented include", "  # Include /etc/ssh/sshd_config.d/*.conf\n", false},
		{"no include", "Port 22\nPasswordAuthentication yes\n", false},
		{"include inside Match block", "Port 22\nPasswordAuthentication yes\nMatch User sftp\n\tInclude /etc/ssh/sshd_config.d/*.conf\n", false},
		{"include before Match block", "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\nMatch User sftp\n\tX11Forwarding no\n", true},
		{"narrow single-file include ignored", "Include /etc/ssh/sshd_config.d/custom.conf\nPort 22\n", false},
		{"narrow 00-custom.conf single-file include ignored", "Include /etc/ssh/sshd_config.d/00-custom.conf\nPort 22\n", false},
		{"trailing comment mentioning wildcard ignored", "Include /etc/ssh/other.conf # /etc/ssh/sshd_config.d/*.conf\n", false},
		{"wildcard star include accepted", "Include /etc/ssh/sshd_config.d/*\nPort 22\n", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasActiveSSHDInclude(tt.cfg); got != tt.want {
				t.Fatalf("hasActiveSSHDInclude() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCommentActivePorts(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		want        string
		wantChanged bool
	}{
		{
			name:        "standard Port 22",
			input:       "Port 22\nPasswordAuthentication yes\n",
			want:        "#Port 22\nPasswordAuthentication yes\n",
			wantChanged: true,
		},
		{
			name:        "Port=22 syntax",
			input:       "Port=22\n",
			want:        "#Port=22\n",
			wantChanged: true,
		},
		{
			name:        "Port with tabs and spaces and lowercase",
			input:       "\tport  22\n#Port 2222\n",
			want:        "#\tport  22\n#Port 2222\n",
			wantChanged: true,
		},
		{
			name:        "already commented Port only",
			input:       "#Port 22\n# Port 22\n",
			want:        "#Port 22\n# Port 22\n",
			wantChanged: false,
		},
		{
			name:        "PortForwarding untouched",
			input:       "PortForwarding yes\n",
			want:        "PortForwarding yes\n",
			wantChanged: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, changed := commentActivePorts(tt.input)
			if changed != tt.wantChanged {
				t.Fatalf("changed = %v, want %v", changed, tt.wantChanged)
			}
			if got != tt.want {
				t.Fatalf("got:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}

func TestCommentWeakSSHDAuthDirectives(t *testing.T) {
	in := "PasswordAuthentication yes\nKbdInteractiveAuthentication=yes\nChallengeResponseAuthentication yes\nPubkeyAuthentication no\nPasswordAuthentication no\nMatch User sftp\n\tPasswordAuthentication yes\n"
	got, changed := commentWeakSSHDAuthDirectives(in)
	if !changed {
		t.Fatal("expected weak directives to be commented")
	}
	want := "#PasswordAuthentication yes\n#KbdInteractiveAuthentication=yes\n#ChallengeResponseAuthentication yes\n#PubkeyAuthentication no\nPasswordAuthentication no\nMatch User sftp\n\tPasswordAuthentication yes\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if _, changedAgain := commentWeakSSHDAuthDirectives(got); changedAgain {
		t.Fatal("expected idempotent no-op on second call")
	}
}

func TestUpdateSSHDConfigPort(t *testing.T) {
	tests := []struct {
		name  string
		input string
		port  string
		want  string
	}{
		{
			name:  "commented Port replaced",
			input: "#Port 22\nSubsystem sftp /usr/lib/openssh/sftp-server\n",
			port:  "2222",
			want:  "Port 2222\nSubsystem sftp /usr/lib/openssh/sftp-server\n",
		},
		{
			name:  "Port 222 replaced with 2222 without substring bug",
			input: "Port 222\nSubsystem sftp /usr/lib/openssh/sftp-server\n",
			port:  "2222",
			want:  "Port 2222\nSubsystem sftp /usr/lib/openssh/sftp-server\n",
		},
		{
			name:  "Port=22 syntax replaced cleanly",
			input: "Port=22\n",
			port:  "9049",
			want:  "Port 9049\n",
		},
		{
			name:  "multiple active ports replaces first and comments second",
			input: "Port 22\nPort 222\n",
			port:  "9049",
			want:  "Port 9049\n#Port 222\n",
		},
		{
			name:  "missing Port inserted before Match block",
			input: "PermitRootLogin yes\nMatch User deploy\n\tX11Forwarding no\n",
			port:  "2222",
			want:  "PermitRootLogin yes\nPort 2222\nMatch User deploy\n\tX11Forwarding no\n",
		},
		{
			name:  "missing Port appended when no Match block",
			input: "PermitRootLogin yes\n",
			port:  "2222",
			want:  "PermitRootLogin yes\nPort 2222\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := updateSSHDConfigPort(tt.input, tt.port)
			if got != tt.want {
				t.Fatalf("got:\n%q\nwant:\n%q", got, tt.want)
			}
		})
	}
}

func TestSingleLineHorizontalWhitespaceDirectives(t *testing.T) {
	// Ensure trailing space + newline does NOT swallow the next line as the Port value
	multiline := "Port \n2222\n"
	if got := parseSSHPortFromConfig(multiline); got != "" {
		t.Fatalf("expected empty port for broken multiline directive, got %q", got)
	}
	if got := parseSSHPortFromConfig("Port=2222\n"); got != "2222" {
		t.Fatalf("expected Port=2222 to parse as 2222, got %q", got)
	}
}

func TestUpdateLegacySSHDPasswordAuth(t *testing.T) {
	tests := []struct {
		name              string
		input             string
		useKbdInteractive bool
		wantContains      []string
		wantNotContains   []string
		checkBeforeMatch  bool
	}{
		{
			name:              "commented and active directives before Match",
			input:             "# PasswordAuthentication yes\nPubkeyAuthentication no\nChallengeResponseAuthentication yes\nMatch User deploy\n\tPasswordAuthentication yes\n",
			useKbdInteractive: true,
			wantContains:      []string{"PubkeyAuthentication yes", "PasswordAuthentication no", "KbdInteractiveAuthentication no", "ChallengeResponseAuthentication no"},
			wantNotContains:   []string{"PubkeyAuthentication no"},
			checkBeforeMatch:  true,
		},
		{
			name:              "Debian 11 ChallengeResponseAuthentication fallback",
			input:             "PasswordAuthentication yes\nKbdInteractiveAuthentication no\n",
			useKbdInteractive: false,
			wantContains:      []string{"PasswordAuthentication no", "ChallengeResponseAuthentication no", "#KbdInteractiveAuthentication no"},
		},
		{
			name:              "appends before Match when missing",
			input:             "Port 2222\nMatch Address 10.0.0.0/8\n\tPasswordAuthentication yes\n",
			useKbdInteractive: true,
			wantContains:      []string{"PasswordAuthentication no", "KbdInteractiveAuthentication no"},
			checkBeforeMatch:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := updateLegacySSHDPasswordAuth(tt.input, tt.useKbdInteractive)
			for _, sub := range tt.wantContains {
				if !strings.Contains(got, sub) {
					t.Fatalf("expected %q in:\n%s", sub, got)
				}
			}
			for _, sub := range tt.wantNotContains {
				if strings.Contains(got, sub) {
					t.Fatalf("unexpected %q in:\n%s", sub, got)
				}
			}
			if tt.checkBeforeMatch {
				globalPart, _, hasMatch := splitAtFirstMatch(got)
				if !hasMatch {
					t.Fatalf("expected Match block in:\n%s", got)
				}
				if !strings.Contains(globalPart, "PasswordAuthentication no") {
					t.Fatalf("PasswordAuthentication no was not placed before Match:\n%s", got)
				}
			}
		})
	}
}

func TestHasPasswordAuthBeforeInclude(t *testing.T) {
	if !hasPasswordAuthBeforeInclude("PasswordAuthentication yes\nInclude /etc/ssh/sshd_config.d/*.conf\n") {
		t.Fatal("expected true when PasswordAuthentication yes precedes Include")
	}
	if !hasPasswordAuthBeforeInclude("PasswordAuthentication=yes\nInclude /etc/ssh/sshd_config.d/*.conf\n") {
		t.Fatal("expected true when PasswordAuthentication=yes precedes Include")
	}
	if !hasPasswordAuthBeforeInclude("PubkeyAuthentication no\nInclude /etc/ssh/sshd_config.d/*.conf\n") {
		t.Fatal("expected true when PubkeyAuthentication no precedes Include")
	}
	if hasPasswordAuthBeforeInclude("Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n") {
		t.Fatal("expected false when Include precedes PasswordAuthentication yes")
	}
	if hasPasswordAuthBeforeInclude("#PasswordAuthentication yes\nInclude /etc/ssh/sshd_config.d/*.conf\n") {
		t.Fatal("expected false for commented PasswordAuthentication yes")
	}
}

func TestParseAllSSHPortsFromConfig(t *testing.T) {
	got := parseAllSSHPortsFromConfig("port 2222\nport 22\nport 02222\n")
	if len(got) != 2 || got[0] != "2222" || got[1] != "22" {
		t.Fatalf("unexpected ports slice: %v", got)
	}
}

func TestValidateEffectiveSSHDKeyAuth(t *testing.T) {
	validDump := "pubkeyauthentication yes\npasswordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin prohibit-password\n"
	if err := validateEffectiveSSHDKeyAuth(validDump+"authenticationmethods publickey,publickey\n", false); err == nil {
		t.Fatal("two distinct keys cannot be satisfied by one new key")
	}
	if err := validateEffectiveSSHDKeyAuth(validDump+"authenticationmethods publickey\n", false); err != nil {
		t.Fatalf("expected valid root prohibit-password config, got %v", err)
	}
	if err := validateEffectiveSSHDKeyAuth("", false); err == nil {
		t.Fatal("expected error on empty sshd -T output")
	}
	if err := validateEffectiveSSHDKeyAuth("passwordauthentication no\npermitrootlogin yes\n", false); err == nil {
		t.Fatal("expected error when pubkeyauthentication is missing")
	}
	if err := validateEffectiveSSHDKeyAuth("pubkeyauthentication no\npasswordauthentication no\npermitrootlogin yes\n", true); err == nil {
		t.Fatal("expected error when pubkeyauthentication is no")
	}
	if err := validateEffectiveSSHDKeyAuth("pubkeyauthentication yes\npasswordauthentication yes\npermitrootlogin yes\n", false); err == nil {
		t.Fatal("expected error when passwordauthentication is still yes")
	}
	if err := validateEffectiveSSHDKeyAuth("pubkeyauthentication yes\npasswordauthentication no\nkbdinteractiveauthentication yes\n", false); err == nil {
		t.Fatal("expected error when kbdinteractiveauthentication is yes")
	}
	if err := validateEffectiveSSHDKeyAuth("pubkeyauthentication yes\npasswordauthentication no\nchallengeresponseauthentication yes\n", false); err == nil {
		t.Fatal("expected error when challengeresponseauthentication is yes")
	}
	if err := validateEffectiveSSHDKeyAuth("pubkeyauthentication yes\npasswordauthentication no\npermitrootlogin no\n", false); err == nil {
		t.Fatal("expected error when permitrootlogin is no without SUDO_USER")
	}
	if err := validateEffectiveSSHDKeyAuth("pubkeyauthentication yes\npasswordauthentication no\npermitrootlogin no\n", true); err != nil {
		t.Fatalf("expected valid config when permitrootlogin is no with non-root SUDO_USER, got %v", err)
	}
}

func TestValidateEffectiveSSHDKeyFile(t *testing.T) {
	tests := []struct {
		name     string
		dump     string
		homeDir  string
		user     string
		uid      string
		wantPass bool
	}{
		{
			name:     "default relative authorized_keys",
			dump:     "authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n",
			homeDir:  "/home/admin",
			user:     "admin",
			uid:      "1000",
			wantPass: true,
		},
		{
			name:     "percent-h home token",
			dump:     "authorizedkeysfile %h/.ssh/authorized_keys\n",
			homeDir:  "/home/admin",
			user:     "admin",
			uid:      "1000",
			wantPass: true,
		},
		{
			name:     "percent-u user token matching home",
			dump:     "authorizedkeysfile /home/%u/.ssh/authorized_keys\n",
			homeDir:  "/home/admin",
			user:     "admin",
			uid:      "1000",
			wantPass: true,
		},
		{
			name:     "percent-u token mismatch rejected (regression for empty %u)",
			dump:     "authorizedkeysfile /root/%u/.ssh/authorized_keys\n",
			homeDir:  "/root",
			user:     "root",
			uid:      "0",
			wantPass: false,
		},
		{
			name:     "percent-U uid token mismatch",
			dump:     "authorizedkeysfile /var/ssh/%U/authorized_keys\n",
			homeDir:  "/home/admin",
			user:     "admin",
			uid:      "1000",
			wantPass: false,
		},
		{
			name:     "percent-U uid suffix mismatch",
			dump:     "authorizedkeysfile /home/admin/.ssh/authorized_keys_%U\n",
			homeDir:  "/home/admin",
			user:     "admin",
			uid:      "1000",
			wantPass: false,
		},
		{
			name:     "none followed by default pattern",
			dump:     "authorizedkeysfile none .ssh/authorized_keys\n",
			homeDir:  "/home/admin",
			user:     "admin",
			uid:      "1000",
			wantPass: true,
		},
		{
			name:     "none only rejected",
			dump:     "authorizedkeysfile none\n",
			homeDir:  "/root",
			user:     "root",
			uid:      "0",
			wantPass: false,
		},
		{
			name:     "custom path rejected",
			dump:     "authorizedkeysfile /etc/ssh/keys/%u\n",
			homeDir:  "/home/admin",
			user:     "admin",
			uid:      "1000",
			wantPass: false,
		},
		{
			name:     "missing AuthorizedKeysFile rejected",
			dump:     "passwordauthentication no\n",
			homeDir:  "/home/admin",
			user:     "admin",
			uid:      "1000",
			wantPass: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateEffectiveSSHDKeyFile(tt.dump, tt.homeDir, tt.user, tt.uid)
			if (err == nil) != tt.wantPass {
				t.Fatalf("validateEffectiveSSHDKeyFile() err = %v, wantPass = %v", err, tt.wantPass)
			}
		})
	}
}

func TestSSHPortAuthentication(t *testing.T) {
	old := "pubkeyauthentication yes\npasswordauthentication yes\npermitrootlogin yes\n"
	if err := validateSSHPortAuthentication(old+"port 22\n", old+"port 2222\n", true); err != nil {
		t.Fatal(err)
	}
	for _, changed := range []string{
		"pubkeyauthentication no\npasswordauthentication no\npermitrootlogin yes\n",
		old + "authenticationmethods publickey,password\n",
		old + "denyusers root\n",
	} {
		if err := validateSSHPortAuthentication(old, changed, true); err == nil {
			t.Errorf("accepted altered policy %q", changed)
		}
	}
	disabled := "pubkeyauthentication no\npasswordauthentication no\n"
	if err := validateSSHPortAuthentication(disabled, disabled, true); err == nil {
		t.Fatal("accepted a port with no login methods")
	}
}

func TestSSHSessionPolicyRejectsBlockedSessions(t *testing.T) {
	baseline := "pubkeyauthentication yes\npasswordauthentication no\n"
	for _, test := range []struct {
		name, directive string
	}{
		{"RefuseConnection", "refuseconnection yes\n"},
		{"MaxSessions", "maxsessions 0\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			blocked := baseline + test.directive
			for _, before := range []string{baseline, blocked} {
				if err := validateSSHPortAuthentication(before, blocked, false); err == nil || !strings.Contains(err.Error(), test.name) {
					t.Fatalf("port change accepted blocked sessions: %v", err)
				}
			}
			if err := validateEffectiveSSHDKeyAuth(blocked, true); err == nil || !strings.Contains(err.Error(), test.name) {
				t.Fatalf("key setup accepted blocked sessions: %v", err)
			}
		})
	}
}

func TestSSHPortAuthenticationPreservesSessionSettings(t *testing.T) {
	for _, test := range []struct {
		name, old, next string
	}{
		{"maxsessions", "10", "1"},
		{"maxauthtries", "6", "2"},
		{"permittty", "yes", "no"},
		{"pamservicename", "sshd", "sshd-alt"},
		{"refuseconnection", "no", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := "pubkeyauthentication yes\npasswordauthentication yes\n"
			before := base + test.name + " " + test.old + "\n"
			after := base
			if test.next != "" {
				after += test.name + " " + test.next + "\n"
			}
			if err := validateSSHPortAuthentication(before, before, false); err != nil {
				t.Fatalf("unchanged policy rejected: %v", err)
			}
			if err := validateSSHPortAuthentication(before, after, false); err == nil || !strings.Contains(err.Error(), test.name) {
				t.Fatalf("changed policy accepted: %v", err)
			}
		})
	}
}

func TestSSHPortAuthenticationPreservesRepeatedRules(t *testing.T) {
	base := "pubkeyauthentication yes\npasswordauthentication yes\n"
	for _, name := range []string{"denyusers", "allowusers", "denygroups", "allowgroups"} {
		old := base + name + " guest\n"
		next := base + name + " admin\n" + name + " guest\n"
		if err := validateSSHPortAuthentication(old, next, false); err == nil {
			t.Errorf("ignored the first %s rule", name)
		}
	}
}

func TestSSHKeyPolicy(t *testing.T) {
	ed25519 := makeWireSSHKey("ssh-ed25519", "ssh-ed25519", "", encodeSSHWireFields(make([]byte, 32)))
	modulus := make([]byte, 257)
	modulus[1], modulus[256] = 0x80, 1
	rsa := makeWireSSHKey("ssh-rsa", "ssh-rsa", "", encodeSSHWireFields([]byte{1, 0, 1}, modulus))
	for _, test := range []struct {
		name, key, policy string
		valid             bool
	}{
		{"ed25519 allowed", ed25519, "pubkeyacceptedalgorithms ssh-ed25519", true},
		{"ed25519 excluded", ed25519, "pubkeyacceptedalgorithms ecdsa-sha2-nistp256", false},
		{"missing policy", ed25519, "", false},
		{"RSA SHA-2", rsa, "pubkeyacceptedalgorithms rsa-sha2-256\nrequiredrsasize 2048", true},
		{"RSA too short", rsa, "pubkeyacceptedalgorithms rsa-sha2-512\nrequiredrsasize 3072", false},
		{"unverified account restriction", ed25519, "pubkeyacceptedalgorithms ssh-ed25519\ndenyusers admin", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateSSHKeyPolicy(test.policy, test.key); (err == nil) != test.valid {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}

func TestIsValidSSHPublicKey(t *testing.T) {
	const validEd25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIFrF7UYEHWaEuRCBHasSmSLUQUP/4k0dm8gRJqSO/Ik user@host"
	const validRSA = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCjz2PKvwmV0b3Y/3S9VekTh/kJ70zuczEc+9+PrpZLmOyMiW7hGEK1pS6z6/ErJXZ7EUDNdAUy/6Oz0usDkMMTyzraNqKRjueeczAyPLY98MaE26tcZcf4y261cMNx9cD33mIaCCtvLU0J7zaQDEuKp/0+7m27JGYWwb14z06leUdpvUWLZo/eoEIf0gFFLNCHSU4j5LlFtFLY2y8+0wjYdDXkwDjScYt/O8dBsSIriV73VtUq3CMRMuVZIzkAlbzZNeIExF8ASP7UoqMOS3TSE3BnslU3rna4Nz0B0MYsDp0zRKovh6x351xbE19CSewCmnzBdNFDuwuFEMX+zwa1"
	edKey, err := base64.StdEncoding.DecodeString(strings.Fields(validEd25519)[1])
	if err != nil {
		t.Fatal(err)
	}
	_, edBody, _ := readSSHWireBytes(edKey)
	edPublic, _, _ := readSSHWireBytes(edBody)
	ecdsaPoint := func(curve elliptic.Curve) []byte {
		params := curve.Params()
		return elliptic.Marshal(curve, params.Gx, params.Gy)
	}
	params := elliptic.P256().Params()
	compressed := elliptic.MarshalCompressed(elliptic.P256(), params.Gx, params.Gy)
	zeroPoint := append([]byte{4}, make([]byte, 64)...)
	invalidP256 := makeWireSSHKey("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256", "", encodeSSHWireFields([]byte("nistp256"), zeroPoint))
	validP256 := makeWireSSHKey("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256", "", encodeSSHWireFields([]byte("nistp256"), ecdsaPoint(elliptic.P256())))
	validP256Compressed := makeWireSSHKey("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256", "", encodeSSHWireFields([]byte("nistp256"), compressed))
	validP384 := makeWireSSHKey("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384", "", encodeSSHWireFields([]byte("nistp384"), ecdsaPoint(elliptic.P384())))
	validP521 := makeWireSSHKey("ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521", "", encodeSSHWireFields([]byte("nistp521"), ecdsaPoint(elliptic.P521())))
	validSK := makeWireSSHKey("sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519@openssh.com", "yubikey", encodeSSHWireFields(edPublic, []byte("ssh:")))
	validSKECDSA := makeWireSSHKey("sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "yubikey", encodeSSHWireFields([]byte("nistp256"), ecdsaPoint(elliptic.P256()), []byte("ssh:")))

	mismatchedWire := makeWireSSHKey("ssh-rsa", "ssh-ed25519", "user@host", encodeSSHWireFields(make([]byte, 32)))
	noPayloadWire := makeWireSSHKey("ssh-ed25519", "ssh-ed25519", "", nil)

	truncEd25519Short := makeWireSSHKey("ssh-ed25519", "ssh-ed25519", "", encodeSSHWireFields(make([]byte, 31)))
	ed25519Body := encodeSSHWireFields(make([]byte, 32))
	truncEd25519Cut := makeWireSSHKey("ssh-ed25519", "ssh-ed25519", "", ed25519Body[:len(ed25519Body)-1])
	extraEd25519 := makeWireSSHKey("ssh-ed25519", "ssh-ed25519", "", append(encodeSSHWireFields(make([]byte, 32)), 0x01))

	truncRSASmallMod := makeWireSSHKey("ssh-rsa", "ssh-rsa", "", encodeSSHWireFields([]byte{0x01, 0x00, 0x01}, make([]byte, 64)))
	rsaBody := encodeSSHWireFields([]byte{0x01, 0x00, 0x01}, append([]byte{0x01}, make([]byte, 127)...))
	truncRSACut := makeWireSSHKey("ssh-rsa", "ssh-rsa", "", rsaBody[:len(rsaBody)-1])

	truncP256Short := makeWireSSHKey("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256", "", encodeSSHWireFields([]byte("nistp256"), make([]byte, 32)))
	badP256Prefix := makeWireSSHKey("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256", "", encodeSSHWireFields([]byte("nistp256"), append([]byte{0x05}, make([]byte, 64)...)))
	mismatchP256Curve := makeWireSSHKey("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256", "", encodeSSHWireFields([]byte("nistp384"), ecdsaPoint(elliptic.P256())))

	truncSKNoApp := makeWireSSHKey("sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519@openssh.com", "", encodeSSHWireFields(make([]byte, 32)))
	emptySKApp := makeWireSSHKey("sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519@openssh.com", "", encodeSSHWireFields(make([]byte, 32), nil))
	trailingSKBytes := makeWireSSHKey("sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519@openssh.com", "", append(encodeSSHWireFields(make([]byte, 32), []byte("ssh:")), 0, 0, 0, 0, 0))
	truncSKShortPK := makeWireSSHKey("sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519@openssh.com", "", encodeSSHWireFields(make([]byte, 31), []byte("ssh:")))
	truncSKECDSANoApp := makeWireSSHKey("sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "", encodeSSHWireFields([]byte("nistp256"), ecdsaPoint(elliptic.P256())))

	overflowRaw := make([]byte, 4+len("ssh-ed25519")+8)
	binary.BigEndian.PutUint32(overflowRaw[:4], 0x7fffffff)
	copy(overflowRaw[4:], "ssh-ed25519")
	overflowKey := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(overflowRaw)

	highBitRaw := make([]byte, 16)
	binary.BigEndian.PutUint32(highBitRaw[:4], 0xffffffff)
	highBitKey := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(highBitRaw)

	tests := []struct {
		name string
		key  string
		want bool
	}{
		{"valid ed25519", validEd25519, true},
		{"valid rsa with mpint leading zero", validRSA, true},
		{"valid ecdsa p256", validP256, true},
		{"invalid ecdsa zero coordinates", invalidP256, false},
		{"valid ecdsa p256 compressed", validP256Compressed, true},
		{"valid ecdsa p384", validP384, true},
		{"valid ecdsa p521", validP521, true},
		{"valid sk-ssh-ed25519", validSK, true},
		{"valid sk-ecdsa-p256", validSKECDSA, true},
		{"empty", "", false},
		{"prefix bypass ssh-ed25519foo", "ssh-ed25519foo " + strings.Fields(validEd25519)[1], false},
		{"non-base64 body", "ssh-ed25519 not-base64!!!", false},
		{"wire algorithm mismatch", mismatchedWire, false},
		{"wire header only without key payload", noPayloadWire, false},
		{"truncated ed25519 31-byte pk", truncEd25519Short, false},
		{"truncated ed25519 1-byte cut", truncEd25519Cut, false},
		{"trailing bytes after ed25519", extraEd25519, false},
		{"truncated rsa modulus < 1024 bits", truncRSASmallMod, false},
		{"truncated rsa wire payload", truncRSACut, false},
		{"truncated ecdsa p256 point", truncP256Short, false},
		{"invalid ecdsa p256 point prefix", badP256Prefix, false},
		{"mismatched ecdsa p256 curve name", mismatchP256Curve, false},
		{"truncated sk-ed25519 missing app", truncSKNoApp, false},
		{"truncated sk-ed25519 empty app", emptySKApp, false},
		{"trailing bytes after sk-ed25519", trailingSKBytes, false},
		{"truncated sk-ed25519 short pk", truncSKShortPK, false},
		{"truncated sk-ecdsa missing app", truncSKECDSANoApp, false},
		{"oversized 0x7fffffff algoLen (32-bit overflow check)", overflowKey, false},
		{"oversized 0xffffffff algoLen (uint32 check)", highBitKey, false},
		{"newline injection", validEd25519 + "\ncommand=\"id\" " + validRSA, false},
		{"carriage return injection", validEd25519 + "\r", false},
		{"control char injection", validEd25519 + "\x00", false},
		{"missing base64 part", "ssh-ed25519", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isValidSSHPublicKey(tt.key); got != tt.want {
				t.Fatalf("isValidSSHPublicKey(%q) = %v, want %v", tt.key, got, tt.want)
			}
		})
	}
}

func TestHasAuthorizedKey(t *testing.T) {
	key1 := makeWireSSHKey("ssh-ed25519", "ssh-ed25519", "laptop", encodeSSHWireFields(make([]byte, 32)))
	key1OtherComment := makeWireSSHKey("ssh-ed25519", "ssh-ed25519", "desktop", encodeSSHWireFields(make([]byte, 32)))

	tests := []struct {
		name    string
		content string
		key     string
		want    bool
	}{
		{"commented out key does not match", "# " + key1 + "\n", key1, false},
		{"restricted command= key does not match", `command="/bin/false" ` + key1 + "\n", key1, false},
		{"unrestricted key matches regardless of comment", key1OtherComment + "\n", key1, true},
		{"empty authorized_keys", "", key1, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasAuthorizedKey(tt.content, tt.key); got != tt.want {
				t.Fatalf("hasAuthorizedKey() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAuthorizedKeyStateRestricted(t *testing.T) {
	key := makeWireSSHKey("ssh-ed25519", "ssh-ed25519", "laptop", encodeSSHWireFields(make([]byte, 32)))
	other := makeWireSSHKey("ssh-ed25519", "ssh-ed25519", "other", encodeSSHWireFields(bytes.Repeat([]byte{1}, 32)))
	for _, option := range []string{`restrict`, `from="192.0.2.1"`, `command="echo hello world"`, `command="echo \"hello\" world",restrict`} {
		t.Run(option, func(t *testing.T) {
			found, restricted := authorizedKeyState(other+"\n"+option+" "+key+"\n"+key, key)
			if !found || !restricted {
				t.Fatalf("got found=%v restricted=%v", found, restricted)
			}
		})
	}
	found, restricted := authorizedKeyState(other, key)
	if found || restricted {
		t.Fatalf("different key matched: %v %v", found, restricted)
	}
}

func TestIsValidPort(t *testing.T) {
	tests := []struct {
		port string
		want bool
	}{
		{"22", true},
		{"1", true},
		{"65535", true},
		{"0443", true},
		{"0", false},
		{"65536", false},
		{"+22", false},
		{"-22", false},
		{" 22", false},
		{"22 ", false},
		{"abc", false},
		{"", false},
	}

	for _, tt := range tests {
		if got := isValidPort(tt.port); got != tt.want {
			t.Errorf("isValidPort(%q) = %v, want %v", tt.port, got, tt.want)
		}
	}
}

func TestIsReservedSSHPort(t *testing.T) {
	reserved := []string{"3", "443", "0443", "8443", "9000", "10443", "40000"}
	for _, p := range reserved {
		if !isReservedSSHPort(p) {
			t.Errorf("expected %q to be reserved", p)
		}
	}
	allowed := []string{"22", "2222", "9049", "65535", "", "abc", "0"}
	for _, p := range allowed {
		if isReservedSSHPort(p) {
			t.Errorf("expected %q NOT to be reserved", p)
		}
	}
}

func TestUFWHasAllowPortTCP(t *testing.T) {
	status := strings.Join([]string{
		"Status: active",
		"",
		"To                         Action      From",
		"--                         ------      ----",
		"2222/tcp                   ALLOW       Anywhere",
		"2223/tcp                   ALLOW IN    Anywhere",
		"2224/tcp                   ALLOW OUT   Anywhere",
		"2225/tcp (v6)              ALLOW       Anywhere (v6)",
		"2226/tcp (v6)              ALLOW OUT   Anywhere (v6)",
		"2227/tcp                   ALLOW       203.0.113.5",
		"2228/tcp                   ALLOW IN    203.0.113.5",
		"6379/tcp                   DENY        Anywhere",
		"443                        ALLOW       Anywhere",
	}, "\n") + "\n"
	if !ufwHasAllowPortTCP(status, "2222") {
		t.Fatal("expected 2222/tcp ALLOW to be detected")
	}
	if !ufwHasAllowPortTCP(status, "02222") {
		t.Fatal("expected normalized 02222/tcp ALLOW to be detected")
	}
	if !ufwHasAllowPortTCP(status, "2223") {
		t.Fatal("expected 2223/tcp ALLOW IN to be detected")
	}
	if ufwHasAllowPortTCP(status, "2224") {
		t.Fatal("expected 2224/tcp ALLOW OUT not to match incoming allow")
	}
	if !ufwHasAllowPortTCP(status, "2225") {
		t.Fatal("expected 2225/tcp (v6) ALLOW to be detected")
	}
	if ufwHasAllowPortTCP(status, "2226") {
		t.Fatal("expected 2226/tcp (v6) ALLOW OUT not to match incoming allow")
	}
	if ufwHasAllowPortTCP(status, "2227") {
		t.Fatal("expected source-restricted 2227/tcp ALLOW 203.0.113.5 not to match Anywhere allow")
	}
	if ufwHasAllowPortTCP(status, "2228") {
		t.Fatal("expected source-restricted 2228/tcp ALLOW IN 203.0.113.5 not to match Anywhere allow")
	}
	if ufwHasAllowPortTCP(status, "6379") {
		t.Fatal("expected 6379/tcp DENY not to match ALLOW")
	}
	if ufwHasAllowPortTCP(status, "9049") {
		t.Fatal("expected absent 9049/tcp not to match")
	}
}

func TestParseSelection(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		wantOK bool
		want   []string
	}{
		{"single", "3", true, []string{"3"}},
		{"comma and range with spaces around dash", "1 - 4, 7, 12", true, []string{"1", "2", "3", "4", "7", "12"}},
		{"all", "ALL", true, []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12"}},
		{"exit 0", "0", false, nil},
		{"empty", "   ", false, nil},
		{"out of range", "13", false, nil},
		{"reversed range", "5-2", false, nil},
		{"plus prefix rejected", "+2", false, nil},
		{"trailing dash rejected", "1-", false, nil},
		{"garbage", "abc", false, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parseSelection(tt.input, 12)
			if ok != tt.wantOK {
				t.Fatalf("parseSelection(%q) ok = %v, want %v", tt.input, ok, tt.wantOK)
			}
			if ok {
				if len(got) != len(tt.want) {
					t.Fatalf("len(got) = %d, want %d (%v)", len(got), len(tt.want), got)
				}
				for _, k := range tt.want {
					if !got[k] {
						t.Fatalf("missing key %q in %v", k, got)
					}
				}
			}
		})
	}
}

func TestGenerateRandomString(t *testing.T) {
	s1, err := generateRandomString(14)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(s1) != 14 {
		t.Fatalf("expected length 14, got %d", len(s1))
	}
	s2, err := generateRandomString(14)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s1 == s2 {
		t.Fatalf("expected distinct random strings, got %q twice", s1)
	}
	if _, err := generateRandomString(-1); err == nil {
		t.Fatal("expected error for negative length")
	}
}

func TestNewHTTPClientTLSMinVersion(t *testing.T) {
	c := newHTTPClient(5 * time.Second)
	if c.Timeout != 5*time.Second {
		t.Fatalf("Timeout = %v, want 5s", c.Timeout)
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr == nil || tr.TLSClientConfig == nil {
		t.Fatal("expected cloned *http.Transport with TLSClientConfig")
	}
	if tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("TLS MinVersion = %x, want >= TLS 1.2", tr.TLSClientConfig.MinVersion)
	}
}

func TestFormatPanelURL(t *testing.T) {
	if got := formatPanelURL("https", "203.0.113.10", "3", "abc123"); got != "https://203.0.113.10:3/abc123/" {
		t.Errorf("HTTPS panel URL = %q", got)
	}
	if got := formatPanelURL("https", "panel.example.org", "3", "abc123"); got != "https://panel.example.org:3/abc123/" {
		t.Errorf("HTTPS domain panel URL = %q", got)
	}
	if got := formatPanelURL("http", "203.0.113.10", "3", "abc123"); got != "http://203.0.113.10:3/abc123/" {
		t.Fatalf("unexpected IPv4 URL: %s", got)
	}
	if got := formatPanelURL("http", "2001:db8::1", "3", "abc123"); got != "http://[2001:db8::1]:3/abc123/" {
		t.Fatalf("unexpected IPv6 URL: %s", got)
	}
	if got := formatPanelURL("http", "<IP_SERVER>", "3", "abc123"); got != "http://<IP_SERVER>:3/abc123/" {
		t.Fatalf("unexpected placeholder URL: %s", got)
	}
}

func TestEnsureFstabSwapContent(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		wantChanged bool
	}{
		{"empty fstab", "", true},
		{"commented /swapfile still adds entry", "# /swapfile none swap sw 0 0\nUUID=123 / ext4 defaults 0 1\n", true},
		{"active /swapfile skips", "UUID=123 / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, changed := ensureFstabSwapContent(tt.input)
			if changed != tt.wantChanged {
				t.Fatalf("changed = %v, want %v", changed, tt.wantChanged)
			}
			if tt.wantChanged && !hasFstabSwapEntry(out) {
				t.Fatalf("expected active /swapfile entry in:\n%s", out)
			}
		})
	}
}

func TestHasZramContentAndSwapPermDenied(t *testing.T) {
	if !hasZramContent("Filename\tType\n/dev/zram0\tpartition\n") {
		t.Fatal("expected true for /dev/zram0")
	}
	if hasZramContent("Filename\tType\n/swapfile\tfile\n") {
		t.Fatal("expected false for /swapfile")
	}
	if hasZramContent("/my-zram-backup file\n") {
		t.Fatal("expected false for non-/dev/zram substring")
	}

	if !isSwapPermissionDenied("swapon: /swapfile: swapon failed: Operation not permitted") {
		t.Fatal("expected Operation not permitted to be detected")
	}
	if !isSwapPermissionDenied("Permission denied") {
		t.Fatal("expected Permission denied to be detected")
	}
	if isSwapPermissionDenied("swapon: /swapfile: swapon failed: Invalid argument") {
		t.Fatal("expected Invalid argument not to be treated as permission denied")
	}
}

func TestReadLineEOF(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("first\r\nlast_without_newline"))
	line1, err := readLine(r)
	if err != nil || line1 != "first" {
		t.Fatalf("line1 = (%q, %v), want (%q, nil)", line1, err, "first")
	}
	line2, err := readLine(r)
	if err != nil || line2 != "last_without_newline" {
		t.Fatalf("line2 = (%q, %v), want (%q, nil)", line2, err, "last_without_newline")
	}
	line3, err := readLine(r)
	if err != io.EOF || line3 != "" {
		t.Fatalf("line3 = (%q, %v), want (%q, io.EOF)", line3, err, "")
	}
}

func TestParseSSHPortFromConfig(t *testing.T) {
	tests := []struct {
		name string
		cfg  string
		want string
	}{
		{"standard Port", "Port 2222\n", "2222"},
		{"leading zero normalized", "Port 0443\n", "443"},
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

func TestParseSSHSocketListenPort(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"ipv6 wildcard stream", "[::]:2222 (Stream)\n", "2222"},
		{"ipv4 stream", "0.0.0.0:9049 (Stream)\n", "9049"},
		{"leading zero normalized", "0.0.0.0:0443 (Stream)\n", "443"},
		{"specific ipv6 literal", "[2001:db8::1]:2222 (Stream)\n", "2222"},
		{"bare port", "2222 (Stream)\n", "2222"},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseSSHSocketListenPort(tt.input); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseSSHSocketDropInPort(t *testing.T) {
	conf := "[Socket]\nListenStream=\nListenStream=2222\n"
	if got := parseSSHSocketDropInPort(conf); got != "2222" {
		t.Fatalf("got %q, want 2222", got)
	}
	leadingZero := "[Socket]\nListenStream=\nListenStream=0443\n"
	if got := parseSSHSocketDropInPort(leadingZero); got != "443" {
		t.Fatalf("got %q, want 443", got)
	}
	resetOnly := "[Socket]\nListenStream=\n"
	if got := parseSSHSocketDropInPort(resetOnly); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}

func TestIsValidScriptContent(t *testing.T) {
	if !isValidScriptContent([]byte("#!/bin/bash\necho ok\n")) {
		t.Fatal("expected valid bash script to pass")
	}
	if isValidScriptContent([]byte("#!/bin/bash\n\x00echo bad\n")) {
		t.Fatal("expected script containing NUL byte to fail")
	}
	if isValidScriptContent([]byte("<html><body>404 Not Found</body></html>")) {
		t.Fatal("expected HTML error page to fail")
	}
	if isValidScriptContent([]byte("   \n\t")) {
		t.Fatal("expected empty content to fail")
	}
}

func TestOptimalTCPBufferMax(t *testing.T) {
	tests := []struct {
		name     string
		meminfo  string
		expected int
	}{
		{"256MB RAM", "MemTotal:         262144 kB\nMemFree:           50000 kB\n", 8388608},
		{"512MB RAM", "MemTotal:         524288 kB\nMemFree:          100000 kB\n", 8388608},
		{"1GB RAM", "MemTotal:        1048576 kB\nMemFree:          200000 kB\n", 16777216},
		{"2GB RAM", "MemTotal:        2097152 kB\nMemFree:          500000 kB\n", 33554432},
		{"4GB RAM", "MemTotal:        4194304 kB\nMemFree:         1000000 kB\n", 67108864},
		{"corrupt or empty meminfo fallback", "garbage data without MemTotal", 8388608},
		{"zero MemTotal fallback", "MemTotal:              0 kB\n", 8388608},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parseOptimalTCPBuffer(tt.meminfo)
			if result != tt.expected {
				t.Fatalf("expected buffer=%d, got %d", tt.expected, result)
			}
		})
	}
}

func TestClampNofileAndRedactSecrets(t *testing.T) {
	if got := clampNofileAfterSetrlimitFailure(100000, 1048576); got != 100000 {
		t.Fatalf("expected LXC origMax 100000 to be preserved on EPERM, got %d", got)
	}
	if got := clampNofileAfterSetrlimitFailure(^uint64(0), 524288); got != 524288 {
		t.Fatalf("expected infinity origMax to clamp to nr_open 524288, got %d", got)
	}
	if got := clampNofileAfterSetrlimitFailure(1048576, 262144); got != 262144 {
		t.Fatalf("expected origMax above nr_open to clamp to 262144, got %d", got)
	}

	raw := "failed applying -password superSecret123 -webBasePath /mySecretPath/"
	redacted := redactSensitiveArgs(raw, "superSecret123", "mySecretPath")
	if strings.Contains(redacted, "superSecret123") || strings.Contains(redacted, "mySecretPath") {
		t.Fatalf("expected secrets to be redacted, got %q", redacted)
	}
}

func TestOptimalNofileHardLimit(t *testing.T) {
	tests := []struct {
		name   string
		curMax uint64
		nrOpen uint64
		want   uint64
	}{
		{"low default raised to 524288", 4096, 1048576, 524288},
		{"exact 524288 preserved", 524288, 1048576, 524288},
		{"ubuntu 24.04 1048576 preserved", 1048576, 1048576, 1048576},
		{"high-tuned 2097152 preserved", 2097152, 2097152, 2097152},
		{"high-tuned 2097152 preserved when nr_open unavailable", 2097152, 0, 2097152},
		{"clamped to container nr_open ceiling 65536", 4096, 65536, 65536},
		{"infinity capped to nr_open", ^uint64(0), 2097152, 2097152},
		{"infinity capped safely at 1048576 when nr_open unavailable", ^uint64(0), 0, 1048576},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseOptimalNofileHardLimit(tt.curMax, tt.nrOpen); got != tt.want {
				t.Fatalf("parseOptimalNofileHardLimit(%d, %d) = %d, want %d", tt.curMax, tt.nrOpen, got, tt.want)
			}
		})
	}
}

func TestOptimalConntrackHashsize(t *testing.T) {
	tests := []struct {
		name       string
		targetMax  int
		curBuckets int
		want       int
	}{
		{"raises hashsize to targetMax/4", 262144, 16384, 65536},
		{"preserves higher existing buckets", 131072, 65536, 65536},
		{"missing buckets file uses targetMax/4", 65536, 0, 16384},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseOptimalConntrackHashsize(tt.targetMax, tt.curBuckets); got != tt.want {
				t.Fatalf("parseOptimalConntrackHashsize(%d, %d) = %d, want %d", tt.targetMax, tt.curBuckets, got, tt.want)
			}
		})
	}
}

func TestOptimalConntrackMax(t *testing.T) {
	tests := []struct {
		name    string
		meminfo string
		curMax  int
		want    int
	}{
		{"512MB RAM raises to 65536", "MemTotal: 524288 kB\n", 16384, 65536},
		{"2GB RAM raises to 131072", "MemTotal: 2097152 kB\n", 65536, 131072},
		{"4GB RAM raises to 262144", "MemTotal: 4194304 kB\n", 65536, 262144},
		{"preserves higher kernel curMax", "MemTotal: 2097152 kB\n", 524288, 524288},
		{"corrupt meminfo falls back to 65536", "garbage", 32768, 65536},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseOptimalConntrackMax(tt.meminfo, tt.curMax); got != tt.want {
				t.Fatalf("got %d, want %d", got, tt.want)
			}
		})
	}
}

func TestUpdateFail2BanSSHPort(t *testing.T) {
	t.Run("single sshd section and idempotency", func(t *testing.T) {
		in := "[sshd]\nenabled = true\nbackend = systemd\nport = 22\nmaxretry = 5\n"
		got, changed := updateFail2BanSSHPort(in, "9049")
		if !changed {
			t.Fatal("expected fail2ban port to change")
		}
		if !strings.Contains(got, "port = 9049\n") || strings.Contains(got, "port = 22\n") {
			t.Fatalf("unexpected jail config:\n%s", got)
		}
		if _, changedAgain := updateFail2BanSSHPort(got, "9049"); changedAgain {
			t.Fatal("expected idempotent no-op when port already matches")
		}
	})

	t.Run("preserves non-sshd sections", func(t *testing.T) {
		in := "[DEFAULT]\nport = 0:65535\n\n[sshd]\nenabled = true\nport = 22\n\n[nginx-http-auth]\nenabled = true\nport = http,https\n"
		got, changed := updateFail2BanSSHPort(in, "9049")
		if !changed {
			t.Fatal("expected sshd port to change")
		}
		if !strings.Contains(got, "port = 0:65535\n") {
			t.Fatalf("DEFAULT port was clobbered:\n%s", got)
		}
		if !strings.Contains(got, "port = http,https\n") {
			t.Fatalf("nginx-http-auth port was clobbered:\n%s", got)
		}
		if !strings.Contains(got, "[sshd]\nenabled = true\nport = 9049\n") {
			t.Fatalf("sshd port was not updated cleanly:\n%s", got)
		}
	})

	t.Run("inserts port when missing from sshd section", func(t *testing.T) {
		in := "[sshd]\nenabled = true\n\n[nginx]\nport = 80\n"
		got, changed := updateFail2BanSSHPort(in, "2222")
		if !changed {
			t.Fatal("expected port to be inserted into [sshd]")
		}
		want := "[sshd]\nenabled = true\nport = 2222\n\n[nginx]\nport = 80\n"
		if got != want {
			t.Fatalf("got:\n%s\nwant:\n%s", got, want)
		}
	})

	t.Run("no sshd section is untouched", func(t *testing.T) {
		in := "[nginx]\nenabled = true\nport = 80\n"
		got, changed := updateFail2BanSSHPort(in, "2222")
		if changed || got != in {
			t.Fatalf("expected no change when [sshd] absent, got changed=%v:\n%s", changed, got)
		}
	})
}

func TestMessagesParity(t *testing.T) {
	check := func(name string, m Messages) {
		v := reflect.ValueOf(m)
		typ := v.Type()
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			fname := typ.Field(i).Name
			switch f.Kind() {
			case reflect.String:
				s := f.String()
				if s == "" {
					t.Errorf("%s.%s is empty", name, fname)
				}
				if strings.Contains(s, "/6]") {
					t.Errorf("%s.%s still contains legacy [/6] fraction: %q", name, fname, s)
				}
			case reflect.Array:
				for j := 0; j < f.Len(); j++ {
					opt := f.Index(j).String()
					prefix := strconv.Itoa(j+1) + ". "
					if !strings.HasPrefix(opt, prefix) {
						t.Errorf("%s.MenuOptions[%d] = %q, want prefix %q", name, j, opt, prefix)
					}
				}
			}
		}
		if !strings.HasPrefix(m.MenuOption0, "0. ") {
			t.Errorf("%s.MenuOption0 = %q, want prefix \"0. \"", name, m.MenuOption0)
		}
	}
	check("ruMsgs", ruMsgs)
	check("enMsgs", enMsgs)
}

func TestRollbackReportsFailureAndContinues(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first")
	blocked := filepath.Join(dir, "blocked")
	var rb fileRollback
	for _, path := range []string{first, blocked} {
		if err := rb.WriteFile(path, []byte("config"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocked, "keep"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := rb.Rollback(); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("missing rollback error: %v", err)
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Fatalf("rollback stopped early: %v", err)
	}
}

func TestEnsureFail2BanSSHDConfig(t *testing.T) {
	t.Run("preserves colon and mixed delimiters", func(t *testing.T) {
		existing := "[sshd]\r\nenabled: false\r\nbackend = polling\r\nport: 22\r\nignoreip: ::1\r\n\r\n[custom]\r\nport: 80\r\n"
		want := strings.Replace(existing, "port: 22", "port: 2222", 1)
		if got := ensureFail2BanSSHDConfig(existing, "2222"); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
		if got, changed := updateFail2BanSSHPort(want, "2222"); changed || got != want {
			t.Fatalf("expected unchanged colon-delimited port, got %q", got)
		}
	})

	t.Run("empty creates default", func(t *testing.T) {
		got := ensureFail2BanSSHDConfig("", "2222")
		want := "[sshd]\nenabled = true\nbackend = systemd\nport = 2222\nmaxretry = 5\nfindtime = 10m\nbantime = 1h\n"
		if got != want {
			t.Fatalf("got:\n%s\nwant:\n%s", got, want)
		}
	})

	t.Run("preserves custom sshd settings and other sections", func(t *testing.T) {
		existing := "[DEFAULT]\nignoreip = 127.0.0.1/8 203.0.113.10\n\n[sshd]\nenabled = true\nbackend = systemd\nport = 22\nmaxretry = 3\nfindtime = 5m\nbantime = 24h\n\n[nginx-http-auth]\nenabled = true\n"
		got := ensureFail2BanSSHDConfig(existing, "2222")
		for _, want := range []string{
			"ignoreip = 127.0.0.1/8 203.0.113.10",
			"port = 2222",
			"maxretry = 3",
			"findtime = 5m",
			"bantime = 24h",
			"[nginx-http-auth]",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("expected %q in:\n%s", want, got)
			}
		}
		if again := ensureFail2BanSSHDConfig(got, "2222"); again != got {
			t.Fatalf("expected idempotent result:\nfirst:\n%s\nsecond:\n%s", got, again)
		}
	})

	t.Run("adds missing enabled and backend to existing sshd section", func(t *testing.T) {
		existing := "[sshd]\nmaxretry = 4\n"
		got := ensureFail2BanSSHDConfig(existing, "22022")
		for _, want := range []string{"maxretry = 4", "port = 22022", "enabled = true", "backend = systemd"} {
			if !strings.Contains(got, want) {
				t.Fatalf("expected %q in:\n%s", want, got)
			}
		}
	})

	t.Run("appends sshd block when section absent", func(t *testing.T) {
		existing := "[recidive]\nenabled = true\n"
		got := ensureFail2BanSSHDConfig(existing, "2222")
		for _, want := range []string{"[recidive]", "[sshd]", "port = 2222"} {
			if !strings.Contains(got, want) {
				t.Fatalf("expected %q in:\n%s", want, got)
			}
		}
	})
}

func makeTestCert(t *testing.T, dnsNames []string, ips []net.IP, caCert *x509.Certificate, caKey *ecdsa.PrivateKey) (certPEM []byte, tlsCert tls.Certificate, parsed *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "test-panel"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	signerCert := tmpl
	signerKey := key
	if caCert != nil && caKey != nil {
		signerCert = caCert
		signerKey = caKey
	} else {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
		tmpl.IsCA = true
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, tlsCert, parsed
}

func makeTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestPanelTLSConfigAndSelectHost(t *testing.T) {
	caCert, caKey := makeTestCA(t)

	tests := []struct {
		name      string
		dns       []string
		ips       []net.IP
		webDomain string
		caSigned  bool
		public    bool
		wantHost  string
	}{
		{
			name:     "wildcard plus concrete SAN prefers concrete",
			dns:      []string{"*.example.org", "panel.example.org"},
			caSigned: true,
			public:   false,
			wantHost: "panel.example.org",
		},
		{
			name:      "wildcard with configured webDomain uses webDomain",
			dns:       []string{"*.example.org"},
			webDomain: "Admin.Example.ORG.",
			caSigned:  true,
			public:    false,
			wantHost:  "admin.example.org",
		},
		{
			name:      "multiple SANs with configured webDomain uses webDomain",
			dns:       []string{"example.org", "admin.example.org"},
			webDomain: "admin.example.org",
			public:    true,
			wantHost:  "admin.example.org",
		},
		{
			name:      "loopback SAN with configured webDomain still uses webDomain",
			dns:       []string{"admin.example.org"},
			ips:       []net.IP{net.ParseIP("127.0.0.1")},
			webDomain: "admin.example.org",
			public:    false,
			wantHost:  "admin.example.org",
		},
		{
			name:     "wildcard plus apex prefers apex",
			dns:      []string{"*.example.org", "example.org"},
			public:   true,
			wantHost: "example.org",
		},
		{
			name:     "wildcard only synthesizes valid hostname",
			dns:      []string{"*.example.org"},
			caSigned: true,
			public:   false,
			wantHost: "panel.example.org",
		},
		{
			name:     "IPv4 SAN verified over TLS",
			ips:      []net.IP{net.ParseIP("203.0.113.5")},
			public:   true,
			wantHost: "203.0.113.5",
		},
		{
			name:     "IPv6 SAN verified over TLS",
			ips:      []net.IP{net.ParseIP("2001:db8::1")},
			public:   true,
			wantHost: "2001:db8::1",
		},
		{
			name:     "loopback preferred over domain for tunnel",
			dns:      []string{"panel.example.org"},
			ips:      []net.IP{net.ParseIP("127.0.0.1")},
			public:   false,
			wantHost: "127.0.0.1",
		},
		{
			name:     "domain preferred over loopback for public",
			dns:      []string{"panel.example.org"},
			ips:      []net.IP{net.ParseIP("127.0.0.1")},
			public:   true,
			wantHost: "panel.example.org",
		},
		{
			name:     "localhost preferred over external domain for tunnel",
			dns:      []string{"panel.example.org", "localhost"},
			public:   false,
			wantHost: "localhost",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var certPEM []byte
			var tlsCert tls.Certificate
			var parsed *x509.Certificate
			if tt.caSigned {
				certPEM, tlsCert, parsed = makeTestCert(t, tt.dns, tt.ips, caCert, caKey)
			} else {
				certPEM, tlsCert, parsed = makeTestCert(t, tt.dns, tt.ips, nil, nil)
			}

			tlsCfg, host, err := panelTLSConfig(certPEM, tt.webDomain, tt.public)
			if err != nil {
				t.Fatalf("panelTLSConfig error: %v", err)
			}
			if host != tt.wantHost {
				t.Fatalf("host = %q, want %q", host, tt.wantHost)
			}
			if err := parsed.VerifyHostname(host); err != nil {
				t.Fatalf("selected host %q failed VerifyHostname: %v", host, err)
			}

			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.webDomain != "" && r.Host != tt.wantHost {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html>ok</html>"))
			}))
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
			srv.StartTLS()
			defer srv.Close()

			client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}, Timeout: 2 * time.Second}
			req, err := http.NewRequest(http.MethodGet, srv.URL+"/panel/", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = host
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("TLS request failed for %s: %v", host, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
		})
	}

	t.Run("rejects webDomain mismatched with certificate", func(t *testing.T) {
		certPEM, _, _ := makeTestCert(t, []string{"panel.example.org"}, nil, caCert, caKey)
		if _, _, err := panelTLSConfig(certPEM, "other.example.org", true); err == nil {
			t.Fatal("expected error when Listen Domain does not match certificate")
		}
		if _, _, err := panelProbeTargets(nil, "https://bad/domain", true); err == nil {
			t.Fatal("expected error for malformed Listen Domain")
		}
		scheme, targets, err := panelProbeTargets(nil, "Admin.Example.ORG.", true)
		if err != nil || scheme != "http" || len(targets) != 1 || targets[0].host != "admin.example.org" {
			t.Fatalf("unexpected HTTP webDomain targets: scheme=%q targets=%+v err=%v", scheme, targets, err)
		}
	})

	t.Run("rejects mismatched certificate from same CA", func(t *testing.T) {
		expectedPEM, _, _ := makeTestCert(t, []string{"*.example.org", "panel.example.org"}, nil, caCert, caKey)
		_, otherTLSCert, _ := makeTestCert(t, []string{"*.example.org", "panel.example.org"}, nil, caCert, caKey)

		tlsCfg, _, err := panelTLSConfig(expectedPEM, "", false)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{otherTLSCert}}
		srv.StartTLS()
		defer srv.Close()

		client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}, Timeout: 2 * time.Second}
		if _, err := client.Get(srv.URL); err == nil {
			t.Fatal("expected TLS verification failure for different certificate")
		}
	})

	t.Run("skips leading non-certificate PEM block", func(t *testing.T) {
		certPEM, _, _ := makeTestCert(t, []string{"panel.example.org"}, nil, nil, nil)
		combined := append(pem.EncodeToMemory(&pem.Block{Type: "COMMENT", Bytes: []byte("meta")}), certPEM...)
		_, host, err := panelTLSConfig(combined, "", true)
		if err != nil || host != "panel.example.org" {
			t.Fatalf("got (%q, %v), want (%q, nil)", host, err, "panel.example.org")
		}
	})

	t.Run("rejects certificate without usable SANs", func(t *testing.T) {
		certPEM, _, _ := makeTestCert(t, nil, nil, nil, nil)
		if _, _, err := panelTLSConfig(certPEM, "", true); err == nil {
			t.Fatal("expected error for certificate without SANs")
		}
		if _, _, err := panelTLSConfig([]byte("not-a-cert"), "", true); err == nil {
			t.Fatal("expected error for invalid PEM")
		}
	})
}

func TestFormatPanelAccess(t *testing.T) {
	t.Run("HTTPS URLs always match certificate VerifyHostname", func(t *testing.T) {
		cases := []struct {
			name       string
			dns        []string
			ips        []net.IP
			webDomain  string
			public     bool
			wantURL    string
			wantTunnel string
			wantNotice string
		}{
			{
				name:    "public domain cert",
				dns:     []string{"panel.example.org"},
				public:  true,
				wantURL: "https://panel.example.org:3/secret/",
			},
			{
				name:       "public wildcard cert without webDomain warns about DNS subdomain",
				dns:        []string{"*.example.org"},
				public:     true,
				wantURL:    "https://panel.example.org:3/secret/",
				wantNotice: "*.example.org",
			},
			{
				name:      "public wildcard cert with webDomain uses webDomain without wildcard warning",
				dns:       []string{"*.example.org"},
				webDomain: "admin.example.org",
				public:    true,
				wantURL:   "https://admin.example.org:3/secret/",
			},
			{
				name:       "tunnel domain cert",
				dns:        []string{"panel.example.org"},
				public:     false,
				wantURL:    "https://panel.example.org:8080/secret/",
				wantTunnel: "ssh -N -L 127.0.0.1:8080:127.0.0.1:3 -p 2222 root@203.0.113.5",
				wantNotice: "--resolve panel.example.org:8080:127.0.0.1",
			},
			{
				name:       "tunnel wildcard cert with webDomain",
				dns:        []string{"*.example.org"},
				webDomain:  "admin.example.org",
				public:     false,
				wantURL:    "https://admin.example.org:8080/secret/",
				wantTunnel: "ssh -N -L 127.0.0.1:8080:127.0.0.1:3 -p 2222 root@203.0.113.5",
				wantNotice: "--resolve admin.example.org:8080:127.0.0.1",
			},
			{
				name:       "tunnel wildcard cert",
				dns:        []string{"*.example.org"},
				public:     false,
				wantURL:    "https://panel.example.org:8080/secret/",
				wantTunnel: "ssh -N -L 127.0.0.1:8080:127.0.0.1:3 -p 2222 root@203.0.113.5",
				wantNotice: "--resolve panel.example.org:8080:127.0.0.1",
			},
			{
				name:       "tunnel public IP cert",
				ips:        []net.IP{net.ParseIP("203.0.113.5")},
				public:     false,
				wantURL:    "https://203.0.113.5:8080/secret/",
				wantTunnel: "ssh -N -L 127.0.0.1:8080:127.0.0.1:3 -p 2222 root@203.0.113.5",
				wantNotice: "--connect-to 203.0.113.5:8080:127.0.0.1:8080",
			},
			{
				name:       "tunnel IPv6 cert",
				ips:        []net.IP{net.ParseIP("2001:db8::1")},
				public:     false,
				wantURL:    "https://[2001:db8::1]:8080/secret/",
				wantTunnel: "ssh -N -L 127.0.0.1:8080:127.0.0.1:3 -p 2222 root@203.0.113.5",
				wantNotice: "--connect-to [2001:db8::1]:8080:127.0.0.1:8080",
			},
			{
				name:       "tunnel loopback IPv4 cert needs no notice",
				ips:        []net.IP{net.ParseIP("127.0.0.1")},
				public:     false,
				wantURL:    "https://127.0.0.1:8080/secret/",
				wantTunnel: "ssh -N -L 127.0.0.1:8080:127.0.0.1:3 -p 2222 root@203.0.113.5",
			},
			{
				name:       "tunnel loopback IPv6 cert binds ::1",
				ips:        []net.IP{net.ParseIP("::1")},
				public:     false,
				wantURL:    "https://[::1]:8080/secret/",
				wantTunnel: "ssh -N -L [::1]:8080:127.0.0.1:3 -p 2222 root@203.0.113.5",
			},
			{
				name:       "tunnel localhost cert binds localhost",
				dns:        []string{"localhost"},
				public:     false,
				wantURL:    "https://localhost:8080/secret/",
				wantTunnel: "ssh -N -L localhost:8080:127.0.0.1:3 -p 2222 root@203.0.113.5",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, _, cert := makeTestCert(t, tc.dns, tc.ips, nil, nil)
				candidates, err := selectPanelCertCandidates(cert, tc.webDomain, tc.public)
				if err != nil {
					t.Fatal(err)
				}
				c := candidates[0]
				tunnel, panelURL, notice := formatPanelAccess(tc.public, "https", c.host, c.wildcard, "203.0.113.5", "2222", "root", "secret", enMsgs)
				if panelURL != tc.wantURL {
					t.Fatalf("panelURL = %q, want %q", panelURL, tc.wantURL)
				}
				if tunnel != tc.wantTunnel {
					t.Fatalf("tunnel = %q, want %q", tunnel, tc.wantTunnel)
				}
				if tc.wantNotice == "" && notice != "" {
					t.Fatalf("unexpected notice %q", notice)
				}
				if tc.wantNotice != "" && !strings.Contains(notice, tc.wantNotice) {
					t.Fatalf("notice %q missing %q", notice, tc.wantNotice)
				}
				u, err := url.Parse(panelURL)
				if err != nil {
					t.Fatal(err)
				}
				if err := cert.VerifyHostname(u.Hostname()); err != nil {
					t.Fatalf("URL hostname %q failed VerifyHostname: %v", u.Hostname(), err)
				}
			})
		}
	})

	t.Run("HTTP public and tunnel with and without webDomain", func(t *testing.T) {
		tunnel, panelURL, notice := formatPanelAccess(true, "http", "", "", "203.0.113.5", "2222", "root", "secret", ruMsgs)
		if tunnel != "" || panelURL != "http://203.0.113.5:3/secret/" || notice != ruMsgs.PanelSecurityNotice {
			t.Fatalf("unexpected public HTTP result: tunnel=%q url=%q notice=%q", tunnel, panelURL, notice)
		}
		tunnel, panelURL, notice = formatPanelAccess(false, "http", "", "", "203.0.113.5", "2222", "root", "secret", ruMsgs)
		if tunnel != "ssh -N -L 127.0.0.1:8080:127.0.0.1:3 -p 2222 root@203.0.113.5" || panelURL != "http://127.0.0.1:8080/secret/" || notice != "" {
			t.Fatalf("unexpected tunnel HTTP result: tunnel=%q url=%q notice=%q", tunnel, panelURL, notice)
		}
		tunnel, panelURL, notice = formatPanelAccess(true, "http", "admin.example.org", "", "203.0.113.5", "2222", "root", "secret", ruMsgs)
		if tunnel != "" || panelURL != "http://admin.example.org:3/secret/" || notice != ruMsgs.PanelSecurityNotice {
			t.Fatalf("unexpected public HTTP webDomain result: tunnel=%q url=%q notice=%q", tunnel, panelURL, notice)
		}
		tunnel, panelURL, notice = formatPanelAccess(false, "http", "admin.example.org", "", "203.0.113.5", "2222", "root", "secret", enMsgs)
		if panelURL != "http://admin.example.org:8080/secret/" || !strings.Contains(notice, "--resolve admin.example.org:8080:127.0.0.1") {
			t.Fatalf("unexpected tunnel HTTP webDomain result: url=%q notice=%q", panelURL, notice)
		}
	})
}

func TestParseServiceActiveState(t *testing.T) {
	exitErr := errors.New("exit status")
	tests := []struct {
		name       string
		stdout     string
		stderr     string
		exitCode   int
		err        error
		wantActive bool
		wantErr    bool
	}{
		{"active", "active\n", "", 0, nil, true, false},
		{"inactive exit 3", "inactive\n", "", 3, exitErr, false, false},
		{"failed exit 3", "failed\n", "", 3, exitErr, false, false},
		{"inactive exit 4", "inactive\n", "", 4, exitErr, false, false},
		{"bus error exit 1", "", "Failed to connect to bus: No such file or directory\n", 1, exitErr, false, true},
		{"empty stdout exit 3", "", "", 3, exitErr, false, true},
		{"activating exit 3", "activating\n", "", 3, exitErr, false, true},
		{"deactivating exit 3", "deactivating\n", "", 3, exitErr, false, true},
		{"reloading exit 0", "reloading\n", "", 0, nil, false, true},
		{"missing binary", "", "", 0, exec.ErrNotFound, false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			active, err := parseServiceActiveState(tt.stdout, tt.stderr, tt.exitCode, tt.err)
			if active != tt.wantActive || (err != nil) != tt.wantErr {
				t.Fatalf("got (%v, %v), want (%v, err=%v)", active, err, tt.wantActive, tt.wantErr)
			}
		})
	}
}

func TestParseServiceEnabledState(t *testing.T) {
	exitErr := errors.New("exit status")
	tests := []struct {
		name        string
		stdout      string
		stderr      string
		exitCode    int
		err         error
		wantEnabled bool
		wantErr     bool
	}{
		{"enabled", "enabled\n", "", 0, nil, true, false},
		{"enabled-runtime", "enabled-runtime\n", "", 0, nil, true, false},
		{"static", "static\n", "", 0, nil, true, false},
		{"indirect", "indirect\n", "", 0, nil, true, false},
		{"disabled exit 1", "disabled\n", "", 1, exitErr, false, false},
		{"masked exit 1", "masked\n", "", 1, exitErr, false, false},
		{"not-found exit 4", "not-found\n", "", 4, exitErr, false, false},
		{"bus error exit 1", "", "Failed to connect to bus\n", 1, exitErr, false, true},
		{"unknown state exit 0", "weird\n", "", 0, nil, false, true},
		{"missing binary", "", "", 0, exec.ErrNotFound, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enabled, err := parseServiceEnabledState(tt.stdout, tt.stderr, tt.exitCode, tt.err)
			if enabled != tt.wantEnabled || (err != nil) != tt.wantErr {
				t.Fatalf("got (%v, %v), want (%v, err=%v)", enabled, err, tt.wantEnabled, tt.wantErr)
			}
		})
	}
}

func TestParseServiceLoadState(t *testing.T) {
	exitErr := errors.New("exit status")
	tests := []struct {
		name          string
		stdout        string
		stderr        string
		exitCode      int
		err           error
		wantInstalled bool
		wantErr       bool
	}{
		{"loaded", "loaded\n", "", 0, nil, true, false},
		{"masked", "masked\n", "", 0, nil, true, false},
		{"not-found", "not-found\n", "", 0, nil, false, false},
		{"bus error exit 1", "", "Failed to connect to bus\n", 1, exitErr, false, true},
		{"empty exit 0", "", "", 0, nil, false, true},
		{"unknown state exit 0", "mystery\n", "", 0, nil, false, true},
		{"missing binary", "", "", 0, exec.ErrNotFound, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			installed, err := parseServiceLoadState(tt.stdout, tt.stderr, tt.exitCode, tt.err)
			if installed != tt.wantInstalled || (err != nil) != tt.wantErr {
				t.Fatalf("got (%v, %v), want (%v, err=%v)", installed, err, tt.wantInstalled, tt.wantErr)
			}
		})
	}
}

func TestParseSQLiteDumpSettingAndEnvFile(t *testing.T) {
	dump := strings.Join([]string{
		`PRAGMA foreign_keys=OFF;`,
		`BEGIN TRANSACTION;`,
		`INSERT INTO "settings" VALUES(1,'webListen','127.0.0.1');`,
		`INSERT INTO "settings" VALUES(2,'webDomain','admin.example.org');`,
		`INSERT INTO settings VALUES(3,'note','it''s quoted');`,
		`INSERT INTO "settings" VALUES(4,'emptyNull',NULL);`,
		`COMMIT;`,
	}, "\n")
	if v, ok := parseSQLiteDumpSetting(dump, "webDomain"); !ok || v != "admin.example.org" {
		t.Fatalf("webDomain = (%q, %v)", v, ok)
	}
	if v, ok := parseSQLiteDumpSetting(dump, "note"); !ok || v != "it's quoted" {
		t.Fatalf("note = (%q, %v)", v, ok)
	}
	if v, ok := parseSQLiteDumpSetting(dump, "emptyNull"); !ok || v != "" {
		t.Fatalf("emptyNull = (%q, %v)", v, ok)
	}
	if _, ok := parseSQLiteDumpSetting(dump, "missing"); ok {
		t.Fatal("expected missing key not to be found")
	}

	vars := parseEnvFileVars("# comment\nexport XUI_DB_FOLDER=\"/custom/x-ui\"\nXUI_DB_TYPE='postgres'\n")
	if vars["XUI_DB_FOLDER"] != "/custom/x-ui" || vars["XUI_DB_TYPE"] != "postgres" {
		t.Fatalf("unexpected env vars: %+v", vars)
	}
}

func TestSanitizePostgresDSNAndPgpass(t *testing.T) {
	t.Run("URI userinfo password with special chars", func(t *testing.T) {
		raw := "postgres://xui:s3cr%3A3t%5Cpw@db.internal:5432/xui?sslmode=disable"
		sanitized, pw, hasPW, err := sanitizePostgresDSN(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !hasPW || pw != `s3cr:3t\pw` {
			t.Fatalf("got (hasPW=%v, pw=%q)", hasPW, pw)
		}
		if strings.Contains(sanitized, "s3cr") || !strings.Contains(sanitized, "postgres://xui@db.internal:5432/xui?sslmode=disable") {
			t.Fatalf("unexpected sanitized URI: %q", sanitized)
		}
		line, err := formatPgpassLine(pw)
		if err != nil {
			t.Fatalf("formatPgpassLine failed: %v", err)
		}
		if line != "*:*:*:*:s3cr\\:3t\\\\pw\n" {
			t.Fatalf("pgpass line = %q", line)
		}
	})

	t.Run("URI query password stripped and sslmode kept", func(t *testing.T) {
		raw := "postgresql://xui@db.internal:5432/xui?password=mySecret&sslmode=require"
		sanitized, pw, hasPW, err := sanitizePostgresDSN(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !hasPW || pw != "mySecret" {
			t.Fatalf("got (hasPW=%v, pw=%q)", hasPW, pw)
		}
		if strings.Contains(sanitized, "mySecret") || strings.Contains(sanitized, "password=") || !strings.Contains(sanitized, "sslmode=require") {
			t.Fatalf("unexpected sanitized URI: %q", sanitized)
		}
	})

	t.Run("URI without password", func(t *testing.T) {
		raw := "postgres://xui@127.0.0.1:5432/xui?sslmode=disable"
		sanitized, pw, hasPW, err := sanitizePostgresDSN(raw)
		if err != nil || hasPW || pw != "" || sanitized != raw {
			t.Fatalf("got (%q, %q, %v, %v)", sanitized, pw, hasPW, err)
		}
	})

	t.Run("libpq unquoted password", func(t *testing.T) {
		raw := "host=127.0.0.1 port=5432 user=xui password=topsecret dbname=xui"
		sanitized, pw, hasPW, err := sanitizePostgresDSN(raw)
		if err != nil || !hasPW || pw != "topsecret" {
			t.Fatalf("got (%q, %q, %v, %v)", sanitized, pw, hasPW, err)
		}
		if strings.Contains(sanitized, "topsecret") || strings.Contains(sanitized, "password=") {
			t.Fatalf("password leaked in sanitized DSN: %q", sanitized)
		}
		if sanitized != "host=127.0.0.1 port=5432 user=xui dbname=xui" {
			t.Fatalf("unexpected sanitized DSN: %q", sanitized)
		}
	})

	t.Run("libpq single-quoted password with escapes", func(t *testing.T) {
		raw := `host='127.0.0.1' user='xui' password='a \'b:c\\d' dbname='xui'`
		sanitized, pw, hasPW, err := sanitizePostgresDSN(raw)
		if err != nil || !hasPW || pw != `a 'b:c\d` {
			t.Fatalf("got (%q, %q, %v, %v)", sanitized, pw, hasPW, err)
		}
		if strings.Contains(sanitized, "password=") || strings.Contains(sanitized, "b:c") {
			t.Fatalf("password leaked in sanitized DSN: %q", sanitized)
		}
	})

	t.Run("malformed DSN errors never leak secret", func(t *testing.T) {
		for _, bad := range []string{
			"postgres://xui:LeakCheck123@bad host/db",
			"host=127.0.0.1 password='LeakCheck123",
		} {
			_, _, _, err := sanitizePostgresDSN(bad)
			if err == nil {
				t.Fatalf("expected error for %q", bad)
			}
			if strings.Contains(err.Error(), "LeakCheck123") {
				t.Fatalf("error leaked secret: %v", err)
			}
		}
		if _, err := formatPgpassLine("bad\npass"); err == nil {
			t.Fatal("expected error for newline in password")
		}
	})

	t.Run("rejects sslpassword without leaking secret", func(t *testing.T) {
		for _, bad := range []string{
			"postgres://xui@127.0.0.1:5432/xui?sslmode=require&sslpassword=TLSKeySecret99",
			"postgresql://xui@127.0.0.1:5432/xui?SSLPassword=TLSKeySecret99",
			"host=127.0.0.1 user=xui dbname=xui sslpassword=TLSKeySecret99",
			"host=127.0.0.1 user=xui sslpassword='TLSKeySecret99'",
		} {
			_, _, _, err := sanitizePostgresDSN(bad)
			if err == nil {
				t.Fatalf("expected sslpassword rejection for %q", bad)
			}
			if !strings.Contains(err.Error(), "sslpassword") || strings.Contains(err.Error(), "TLSKeySecret99") {
				t.Fatalf("unexpected error for %q: %v", bad, err)
			}
		}
	})
}

func TestParseResolvConfServers(t *testing.T) {
	tests := []struct {
		name   string
		config string
		want   []string
	}{
		{
			name: "ignores comments and invalid lines without consuming MAXNS slots",
			config: "# nameserver 1.2.3.4\n; nameserver 9.9.9.9\n" +
				"nameserver invalid\nnameserver 192.0.2.1 extra\n" +
				" nameserver\t127.0.0.53 # stub\n" +
				"nameserver 2001:0db8::53\r\n" +
				"nameserver fe80::1%eth0\n",
			want: []string{"127.0.0.53", "2001:db8::53", "fe80::1%eth0"},
		},
		{
			name: "caps at first three valid nameservers",
			config: "nameserver 1.1.1.1\nnameserver 1.0.0.1\n" +
				"nameserver 8.8.8.8\nnameserver 8.8.4.4\n",
			want: []string{"1.1.1.1", "1.0.0.1", "8.8.8.8"},
		},
		{
			name: "duplicate within first three consumes MAXNS slot before deduplication",
			config: "nameserver 127.0.0.53\nnameserver ::ffff:127.0.0.53\n" +
				"nameserver 2001:0db8::53\nnameserver 198.51.100.53\n",
			want: []string{"127.0.0.53", "2001:db8::53"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseResolvConfServers(tc.config); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("nameservers = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBuildDNSConfig(t *testing.T) {
	v4 := "1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4"
	v6 := "2606:4700:4700::1111 2606:4700:4700::1001 2001:4860:4860::8888 2001:4860:4860::8844"
	tests := []struct {
		name         string
		mode         string
		wantDNS      string
		wantFallback string
	}{
		{"ipv4 only", "1", v4, "1.0.0.1 8.8.4.4"},
		{"ipv6 only", "2", v6, "2606:4700:4700::1001 2001:4860:4860::8844"},
		{"both", "3", v4 + " " + v6, "1.0.0.1 8.8.4.4"},
		{"default empty", "", v4 + " " + v6, "1.0.0.1 8.8.4.4"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := "[Resolve]\nDNS=\nDNS=" + tt.wantDNS + "\nFallbackDNS=\nFallbackDNS=" + tt.wantFallback + "\nDNSStubListener=yes\n"
			if got := buildDNSConfig(tt.mode); got != want {
				t.Fatalf("buildDNSConfig(%q) =\n%s\nwant:\n%s", tt.mode, got, want)
			}
		})
	}
}
