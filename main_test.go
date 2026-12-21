//go:build linux

package main

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

func TestSSHConnectionSpec(t *testing.T) {
	session := "192.0.2.40 42000 127.0.0.1 2222"
	spec, err := sshConnectionSpec("admin", "", session)
	if err != nil || !strings.HasSuffix(spec, ",lport=2222") {
		t.Fatalf("expected session port: %q, %v", spec, err)
	}
	spec, err = sshConnectionSpec("admin", "2222", "2001:db8::1 50000 2001:db8::2 22")
	if err != nil || spec != "user=admin,host=2001:db8::1,addr=2001:db8::1,laddr=2001:db8::2,lport=2222" {
		t.Fatalf("unexpected connection spec %q: %v", spec, err)
	}
	for _, connection := range []string{"", "bad 1234 127.0.0.1 22", "192.0.2.1 1234 127.0.0.1 99999"} {
		if _, err := sshConnectionSpec("admin", "2222", connection); err == nil {
			t.Fatalf("accepted %q", connection)
		}
	}
}

func TestCurrentSSHPorts(t *testing.T) {
	if got := currentSSHSessionPort("192.0.2.40 42000 127.0.0.1 2222"); got != "2222" {
		t.Errorf("session port = %q", got)
	}
	if got := currentSSHSessionPort("not an SSH connection"); got != "" {
		t.Errorf("invalid session yielded port %q", got)
	}
	dump := "port 22\nlistenaddress 127.0.0.1:2222\nlistenaddress [::1]:2222\n"
	if got := listenAddressPort(dump); got != "2222" {
		t.Errorf("listener port = %q", got)
	}
	if got := listenAddressPort(dump + "listenaddress 127.0.0.1:22\n"); got != "" {
		t.Errorf("ambiguous listener port = %q", got)
	}
}

func TestResolveCurrentSSHPort(t *testing.T) {
	for _, test := range []struct {
		session, listener, reachable, want string
	}{
		{"22", "2222", ",2222,", "2222"},
		{"22", "2222", ",22,2222,", ""},
		{"22", "2222", ",22,", ""},
		{"22", "", ",22,", ""},
		{"", "2222", ",2222,", "2222"},
		{"2222", "2222", ",2222,", "2222"},
	} {
		probe := func(port string) error {
			if strings.Contains(test.reachable, ","+port+",") {
				return nil
			}
			return os.ErrNotExist
		}
		if got := resolveCurrentSSHPort(test.session, test.listener, probe); got != test.want {
			t.Errorf("session %q, listener %q: got %q, want %q", test.session, test.listener, got, test.want)
		}
	}
}

func TestSSHListeners(t *testing.T) {
	for _, test := range []struct {
		dump  string
		valid bool
	}{
		{"port 2222\nlistenaddress [::]:2222\nlistenaddress 0.0.0.0:2222", true},
		{"port 2222\nlistenaddress 0.0.0.0:22", false},
		{"port 2222\nlistenaddress [::]:2222\nlistenaddress 0.0.0.0:22", false},
		{"port 2222", false},
		{"port 22\nlistenaddress [::]:2222", false},
	} {
		if err := validateSSHListeners(test.dump, "2222"); (err == nil) != test.valid {
			t.Errorf("%q: %v", test.dump, err)
		}
	}
}

func TestSSHSocketConfig(t *testing.T) {
	dump := "port 2222\nlistenaddress [::]:2222\nlistenaddress 0.0.0.0:2222\n"
	current, err := sshSocketAddresses("[::]:22 (Stream)")
	if err != nil {
		t.Fatal(err)
	}
	got, err := sshSocketConfig(dump, "2222", current, true)
	want := "[Socket]\nListenStream=\nBindIPv6Only=ipv6-only\nListenStream=0.0.0.0:2222\nListenStream=[::]:2222\n"
	if err != nil || got != want {
		t.Fatalf("dual stack: %q, %v", got, err)
	}
	loopback := []string{"127.0.0.1:22"}
	got, err = sshSocketConfig(dump, "2222", loopback, false)
	if err != nil || got != "[Socket]\nListenStream=\nBindIPv6Only=ipv6-only\nListenStream=127.0.0.1:2222\n" {
		t.Fatalf("loopback socket: %q, %v", got, err)
	}
	if _, err := sshSocketConfig("port 2222\nlistenaddress 192.0.2.1:2222", "2222", loopback, false); err == nil {
		t.Fatal("accepted conflicting listener addresses")
	}
}

func TestUFWSSHRuleFallback(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	trace := filepath.Join(dir, "calls")
	t.Setenv("TRACE", trace)
	script := "#!/bin/sh\necho \"$*\" >> \"$TRACE\"\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "ufw"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := allowSSHPort("2222"); err == nil {
		t.Fatal("expected failure when both priority rule commands fail")
	}
	got, err := os.ReadFile(trace)
	if err != nil || string(got) != "prepend allow 2222/tcp comment SSH\ninsert 1 allow 2222/tcp comment SSH\n" {
		t.Fatalf("unexpected firewall commands: %q, %v", got, err)
	}
}

func TestSSHBanner(t *testing.T) {
	for _, banner := range []string{"SSH-2.0-OpenSSH_test\r\n", "HTTP/1.1 200 OK\r\n"} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			conn, err := listener.Accept()
			if err == nil {
				_, _ = conn.Write([]byte(banner))
				conn.Close()
			}
		}()
		err = checkSSHBanner(listener.Addr().String())
		listener.Close()
		if (err == nil) != strings.HasPrefix(banner, "SSH-") {
			t.Fatalf("banner %q: %v", banner, err)
		}
	}
}

func TestPanelStartupRemainsBlockedAfterFailure(t *testing.T) {
	failure := errors.New("injected failure")
	for _, stage := range []string{"installer", "settings", "restart"} {
		t.Run(stage, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir)
			t.Setenv("FAIL_STAGE", stage)
			guard := filepath.Join(dir, "x-ui.service.d", "hold.conf")
			t.Setenv("PANEL_GUARD", guard)
			script := `#!/bin/sh
case "$1" in
  is-active) echo active ;;
  stop|daemon-reload) exit 0 ;;
  restart)
    if [ -e "$PANEL_GUARD" ]; then exit 2; fi
    if [ "$FAIL_STAGE" = restart ]; then exit 1; fi ;;
esac
exit 0
`
			if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			saved, err := configurePanel(guard, func() error {
				if _, err := os.Stat(guard); err != nil {
					t.Fatal(err)
				}
				if stage == "installer" {
					return failure
				}
				return nil
			}, func() (bool, error) {
				if stage == "settings" {
					return true, failure
				}
				return true, nil
			}, func() error { return run("systemctl", "restart", "x-ui") })
			if err == nil || !strings.Contains(err.Error(), guard) || saved != (stage != "installer") {
				t.Fatalf("unexpected result: saved=%v, err=%v", saved, err)
			}
			content, err := os.ReadFile(guard)
			if err != nil || string(content) != "[Unit]\nConditionPathExists=!"+guard+"\n" {
				t.Fatalf("persistent guard = %q, err=%v", content, err)
			}
		})
	}
}

func TestConfigureFail2BanSSH(t *testing.T) {
	const before = "# local settings\n[sshd]\nenabled = false\nbackend = polling\nport = 22\nbanaction = custom\nignoreip = 192.0.2.40\n\n[custom]\nfilter = custom\n"
	for _, stage := range []string{
		"success",
		"already-enabled",
		"validation",
		"enable",
		"enable-partial",
		"is-active-error",
		"is-enabled-error",
		"restart",
		"restart-from-inactive",
		"sync-inactive",
		"sync-is-active-error",
		"sync-validation",
		"sync-restart",
	} {
		t.Run(stage, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir)
			t.Setenv("FAIL_STAGE", stage)
			path := filepath.Join(dir, "sshd.local")
			t.Setenv("JAIL_CONFIG", path)
			trace := filepath.Join(dir, "trace")
			t.Setenv("TRACE", trace)
			enabledFile := filepath.Join(dir, "enabled_state")
			t.Setenv("ENABLED_FILE", enabledFile)
			initEnabled := "disabled"
			if stage == "already-enabled" {
				initEnabled = "enabled"
			}
			if err := os.WriteFile(enabledFile, []byte(initEnabled+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(before), 0600); err != nil {
				t.Fatal(err)
			}
			for name, script := range map[string]string{
				"fail2ban-client": "echo validate >> \"$TRACE\"\n[ \"$1\" = -t ] && [ \"$FAIL_STAGE\" != validation ] && [ \"$FAIL_STAGE\" != sync-validation ]\n",
				"systemctl": `echo "$1" >> "$TRACE"
case "$1" in
  is-active)
    if [ "$FAIL_STAGE" = sync-inactive ] || [ "$FAIL_STAGE" = restart-from-inactive ]; then echo inactive; exit 3; fi
    if [ "$FAIL_STAGE" = sync-is-active-error ] || [ "$FAIL_STAGE" = is-active-error ]; then echo "Failed to connect to bus" >&2; exit 1; fi
    echo active ;;
  is-enabled)
    if [ "$FAIL_STAGE" = is-enabled-error ]; then echo "Failed to connect to bus" >&2; exit 1; fi
    IFS= read -r state < "$ENABLED_FILE"
    echo "$state"
    [ "$state" = enabled ] ;;
  enable)
    if [ "$FAIL_STAGE" = enable ]; then exit 1; fi
    echo enabled > "$ENABLED_FILE"
    if [ "$FAIL_STAGE" = enable-partial ]; then exit 1; fi ;;
  disable)
    echo disabled > "$ENABLED_FILE" ;;
  restart) if [ "$FAIL_STAGE" = restart ] || [ "$FAIL_STAGE" = restart-from-inactive ] || [ "$FAIL_STAGE" = sync-restart ]; then
    while IFS= read -r line; do
      if [ "$line" = 'port = 2222' ]; then exit 1; fi
    done < "$JAIL_CONFIG"
  fi ;;
esac
`,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			err := configureFail2BanSSH(path, "2222", !strings.HasPrefix(stage, "sync-"))
			if (err == nil) != (stage == "success" || stage == "already-enabled" || stage == "sync-inactive") {
				t.Fatalf("unexpected error: %v", err)
			}
			wantConfig, wantTrace, wantEnabled := before, "", initEnabled
			switch stage {
			case "success":
				wantConfig = strings.Replace(before, "port = 22\n", "port = 2222\n", 1)
				wantTrace = "is-active\nis-enabled\nvalidate\nenable\nrestart\n"
				wantEnabled = "enabled"
			case "already-enabled":
				wantConfig = strings.Replace(before, "port = 22\n", "port = 2222\n", 1)
				wantTrace = "is-active\nis-enabled\nvalidate\nrestart\n"
				wantEnabled = "enabled"
			case "is-active-error":
				wantTrace = "is-active\n"
			case "is-enabled-error":
				wantTrace = "is-active\nis-enabled\n"
			case "validation":
				wantTrace = "is-active\nis-enabled\nvalidate\n"
			case "enable":
				wantTrace = "is-active\nis-enabled\nvalidate\nenable\nis-enabled\n"
			case "enable-partial":
				wantTrace = "is-active\nis-enabled\nvalidate\nenable\nis-enabled\ndisable\n"
			case "restart":
				wantTrace = "is-active\nis-enabled\nvalidate\nenable\nrestart\ndisable\nrestart\n"
			case "restart-from-inactive":
				wantTrace = "is-active\nis-enabled\nvalidate\nenable\nrestart\ndisable\n"
			case "sync-inactive":
				wantConfig = strings.Replace(before, "port = 22\n", "port = 2222\n", 1)
				wantTrace = "is-active\nvalidate\n"
			case "sync-is-active-error":
				wantTrace = "is-active\n"
			case "sync-validation":
				wantTrace = "is-active\nvalidate\n"
			case "sync-restart":
				wantTrace = "is-active\nvalidate\nrestart\nrestart\n"
			}
			if content, err := os.ReadFile(path); err != nil || string(content) != wantConfig {
				t.Fatalf("config = %q, err=%v", content, err)
			}
			if content, err := os.ReadFile(trace); err != nil || string(content) != wantTrace {
				t.Fatalf("commands = %q, want %q, err=%v", content, wantTrace, err)
			}
			if content, err := os.ReadFile(enabledFile); err != nil || strings.TrimSpace(string(content)) != wantEnabled {
				t.Fatalf("enabled state = %q, want %q, err=%v", content, wantEnabled, err)
			}
		})
	}
}

func TestPanelOwnsListener(t *testing.T) {
	own := "LISTEN 0 4096 127.0.0.1:3 0.0.0.0:* users:((\"x-ui\",pid=1234,fd=7))\n"
	foreign := strings.Replace(own, "pid=1234", "pid=12345", 1)
	wildcard := strings.Replace(own, "127.0.0.1:3", "0.0.0.0:3", 1)
	for _, test := range []struct {
		listeners    string
		public, want bool
	}{
		{own, false, true},
		{foreign, false, false},
		{own + foreign, false, false},
		{wildcard, false, false},
		{wildcard, true, true},
		{"", false, false},
	} {
		if got := panelOwnsListener([]byte(test.listeners), "1234", "3", test.public); got != test.want {
			t.Errorf("panelOwnsListener(%q, public=%v) = %v, want %v", test.listeners, test.public, got, test.want)
		}
	}
}

func TestPanelReadinessRejectsForeignHTTPListener(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>login</html>"))
	}))
	defer server.Close()
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	for name, script := range map[string]string{
		"systemctl": "#!/bin/sh\nif [ \"$1\" = show ]; then echo 1234; else echo active; fi\n",
		"ss":        "#!/bin/sh\nprintf 'LISTEN 0 4096 127.0.0.1:3 0.0.0.0:* users:((\"x-ui\",pid=%s,fd=7))\\n' \"$LISTENER_PID\"\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("LISTENER_PID", "5678")
	if err := checkPanelReadiness(server.Client(), server.URL+"/panel/", "127.0.0.1", false); err == nil {
		t.Fatal("foreign HTTP service passed readiness check")
	}
	t.Setenv("LISTENER_PID", "1234")
	if err := checkPanelReadiness(server.Client(), server.URL+"/panel/", "127.0.0.1", false); err != nil {
		t.Fatal(err)
	}
}

func TestProbePanelPage(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/panel/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html>login</html>"))
		case "/foreign/":
			_, _ = w.Write([]byte("unrelated response"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	for _, path := range []string{"/panel/", "/foreign/", "/missing/"} {
		err := probePanelPage(server.Client(), server.URL+path, "panel.example")
		if (err == nil) != (path == "/panel/") {
			t.Errorf("%s: %v", path, err)
		}
	}
}

func TestPanelReadinessWildcardTLS(t *testing.T) {
	caCert, caKey := makeTestCA(t)
	for _, tc := range []struct {
		name      string
		dns       []string
		webDomain string
		strict    string
		wantHost  string
	}{
		{"wildcard and concrete", []string{"*.example.org", "panel.example.org"}, "", "", "panel.example.org"},
		{"wildcard only", []string{"*.example.org"}, "", "", "panel.example.org"},
		{"wildcard with Listen Domain", []string{"*.example.org"}, "admin.example.org", "admin.example.org", "admin.example.org"},
		{"multi-SAN with Listen Domain", []string{"example.org", "admin.example.org"}, "admin.example.org", "admin.example.org", "admin.example.org"},
		{"multi-SAN live fallback without DB", []string{"example.org", "admin.example.org"}, "", "admin.example.org", "admin.example.org"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certPEM, tlsCert, _ := makeTestCert(t, tc.dns, nil, caCert, caKey)
			_, targets, err := panelProbeTargets(certPEM, tc.webDomain, true)
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				expected := tc.strict
				if expected == "" {
					expected = tc.wantHost
				}
				if r.Host != expected {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html>login</html>"))
			}))
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
			srv.StartTLS()
			defer srv.Close()

			dir := t.TempDir()
			t.Setenv("PATH", dir)
			for name, script := range map[string]string{
				"systemctl": "#!/bin/sh\nif [ \"$1\" = show ]; then echo 1234; else echo active; fi\n",
				"ss":        "#!/bin/sh\necho 'LISTEN 0 4096 0.0.0.0:3 0.0.0.0:* users:((\"x-ui\",pid=1234,fd=7))'\n",
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			matched, err := checkPanelReadinessTargets(targets, srv.URL+"/panel/", true)
			if err != nil {
				t.Fatalf("readiness failed for %s: %v", tc.name, err)
			}
			if matched.host != tc.wantHost {
				t.Fatalf("matched.host = %q, want %q", matched.host, tc.wantHost)
			}
		})
	}
}

func TestReadPanelWebDomain(t *testing.T) {
	t.Run("sqlite success empty and unmasked errors", func(t *testing.T) {
		dir := t.TempDir()
		dbFile := filepath.Join(dir, "x-ui.db")
		if err := os.WriteFile(dbFile, []byte("sqlite"), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("XUI_DB_FOLDER", dir)
		t.Setenv("XUI_DB_TYPE", "sqlite")
		t.Setenv("PATH", dir)
		sqliteMock := filepath.Join(dir, "sqlite3")
		if err := os.WriteFile(sqliteMock, []byte("#!/bin/sh\necho 'Admin.Example.ORG.'\n"), 0700); err != nil {
			t.Fatal(err)
		}
		got, err := readPanelWebDomain(nil)
		if err != nil || got != "admin.example.org" {
			t.Fatalf("readPanelWebDomain from sqlite3 = (%q, %v), want (%q, nil)", got, err, "admin.example.org")
		}
		got, err = readPanelWebDomain(map[string]string{"webDomain": "cli.example.org"})
		if err != nil || got != "cli.example.org" {
			t.Fatalf("readPanelWebDomain from cli = (%q, %v), want (%q, nil)", got, err, "cli.example.org")
		}

		// Confirmed empty webDomain in sqlite returns ("", nil).
		if err := os.WriteFile(sqliteMock, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
			t.Fatal(err)
		}
		got, err = readPanelWebDomain(nil)
		if err != nil || got != "" {
			t.Fatalf("empty sqlite3 = (%q, %v), want (\"\", nil)", got, err)
		}

		// Failing sqlite3 with x-ui.db present must return diagnostic error, not ("", nil).
		if err := os.WriteFile(sqliteMock, []byte("#!/bin/sh\necho 'Error: malformed database' >&2\nexit 1\n"), 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := readPanelWebDomain(nil); err == nil || !strings.Contains(err.Error(), "malformed database") {
			t.Fatalf("expected malformed database error, got %v", err)
		}

		// Missing all SQLite readers when x-ui.db exists must also return error.
		if err := os.Remove(sqliteMock); err != nil {
			t.Fatal(err)
		}
		if _, err := readPanelWebDomain(nil); err == nil || !strings.Contains(err.Error(), "no SQLite reader") {
			t.Fatalf("expected no SQLite reader error, got %v", err)
		}
	})

	t.Run("postgres uses PGPASSFILE with 0600 and avoids argv password leak", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("PATH", dir)
		t.Setenv("XUI_DB_TYPE", "postgres")
		t.Setenv("XUI_DB_DSN", `postgres://xui:Secret:Pass%5C99@127.0.0.1:5432/xui?sslmode=disable`)
		pgpassRecord := filepath.Join(dir, "pgpass_path")
		t.Setenv("PGPASS_RECORD", pgpassRecord)
		psqlMock := filepath.Join(dir, "psql")
		script := `#!/bin/sh
case "$*" in
  *Secret*) echo "password leaked in argv" >&2; exit 91 ;;
esac
if [ -n "${PGPASSWORD:-}" ]; then
  echo "PGPASSWORD must be unset" >&2
  exit 92
fi
if [ -z "${PGPASSFILE:-}" ] || [ ! -f "$PGPASSFILE" ]; then
  echo "PGPASSFILE missing" >&2
  exit 93
fi
IFS= read -r line < "$PGPASSFILE"
if [ "$line" != '*:*:*:*:Secret\:Pass\\99' ]; then
  echo "unexpected pgpass line: $line" >&2
  exit 94
fi
echo "$PGPASSFILE" > "$PGPASS_RECORD"
echo "Admin.Example.ORG."
`
		if err := os.WriteFile(psqlMock, []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		got, err := readPanelWebDomain(nil)
		if err != nil || got != "admin.example.org" {
			t.Fatalf("postgres readPanelWebDomain = (%q, %v), want (%q, nil)", got, err, "admin.example.org")
		}
		recorded, err := os.ReadFile(pgpassRecord)
		if err != nil {
			t.Fatalf("missing recorded PGPASSFILE path: %v", err)
		}
		if _, statErr := os.Stat(strings.TrimSpace(string(recorded))); !os.IsNotExist(statErr) {
			t.Fatalf("expected temp PGPASSFILE to be removed, stat err = %v", statErr)
		}

		// Confirmed empty webDomain in postgres returns ("", nil).
		if err := os.WriteFile(psqlMock, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
			t.Fatal(err)
		}
		got, err = readPanelWebDomain(nil)
		if err != nil || got != "" {
			t.Fatalf("empty postgres = (%q, %v), want (\"\", nil)", got, err)
		}

		// Postgres connection failure must return redacted diagnostic error, not ("", nil).
		if err := os.WriteFile(psqlMock, []byte("#!/bin/sh\necho 'psql: error: connection refused (Secret:Pass\\99)' >&2\nexit 2\n"), 0700); err != nil {
			t.Fatal(err)
		}
		_, err = readPanelWebDomain(nil)
		if err == nil || !strings.Contains(err.Error(), "connection refused") {
			t.Fatalf("expected connection refused error, got %v", err)
		}
		if strings.Contains(err.Error(), "Secret:Pass") {
			t.Fatalf("postgres error leaked password: %v", err)
		}
	})
}

func TestPanelSettings(t *testing.T) {
	valid := "port: 3\nwebBasePath: /private/\nlistenIP: 127.0.0.1\n"
	if err := verifyPanelSettings(valid, "/private/", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{
		"Failed to set port",
		strings.Replace(valid, "3", "30", 1),
		strings.Replace(valid, "private", "other", 1),
		strings.Replace(valid, "127.0.0.1", "0.0.0.0", 1),
	} {
		if err := verifyPanelSettings(output, "/private/", "127.0.0.1"); err == nil {
			t.Fatalf("accepted invalid settings %q", output)
		}
	}
}

func TestUpgradeStopsOnError(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("DEBIAN_FRONTEND", "")
	t.Setenv("TRACE", filepath.Join(dir, "calls"))
	script := "#!/bin/sh\necho \"$*\" >> \"$TRACE\"\ncase \"$*\" in *dist-upgrade*) exit 42;; esac\n"
	if err := os.WriteFile(filepath.Join(dir, "apt-get"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	previousResults, updated := results, aptUpdated
	defer func() { results, aptUpdated = previousResults, updated }()
	results = nil
	beginStep("APT")
	aptDistUpgrade()
	calls, err := os.ReadFile(os.Getenv("TRACE"))
	if err != nil || !strings.Contains(string(calls), "dist-upgrade") || strings.Contains(string(calls), "autoremove") {
		t.Fatalf("unexpected apt calls %q: %v", calls, err)
	}
	if printResults() != 1 {
		t.Fatal("upgrade failure should set exit code 1")
	}
}

func TestStepResults(t *testing.T) {
	old := results
	defer func() { results = old }()
	results = nil
	beginStep("ok")
	if printResults() != 0 {
		t.Fatal("expected success")
	}
	beginStep("warning")
	warnStep()
	if printResults() != 2 {
		t.Fatal("expected warning")
	}
	beginStep("failed")
	failStep()
	warnStep()
	beginStep("skipped")
	markStep(stepSkipped)
	if printResults() != 1 || results[0].status != stepOK || results[1].status != stepWarning {
		t.Fatalf("unexpected results: %v", results)
	}
}

func TestStrictModesHome(t *testing.T) {
	dir := t.TempDir()
	uid := strconv.Itoa(os.Getuid())
	if err := checkSSHHome(dir, uid); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0775); err != nil {
		t.Fatal(err)
	}
	if err := checkSSHHome(dir, uid); err == nil {
		t.Fatal("group-writable home accepted")
	}
}

func TestUFWAllowsSSHBeforeDeny(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("DEBIAN_FRONTEND", "")
	t.Setenv("SSH_CONNECTION", "192.0.2.40 42000 127.0.0.1 22")
	t.Setenv("TRACE", filepath.Join(dir, "calls"))
	for _, name := range []string{"apt-get", "ufw"} {
		script := "#!/bin/sh\necho \"$*\" >> \"$TRACE\"\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_, _ = conn.Write([]byte("SSH-2.0-test\r\n"))
			conn.Close()
		}
	}()
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	if !configureUFW(port, "", true, false) {
		t.Fatal("expected UFW setup to succeed")
	}
	calls, err := os.ReadFile(os.Getenv("TRACE"))
	if err != nil {
		t.Fatal(err)
	}
	trace := string(calls)
	allow := strings.Index(trace, "prepend allow "+port+"/tcp")
	deny := strings.Index(trace, "default deny incoming")
	if allow < 0 || deny <= allow || strings.Contains(trace, "allow 3/tcp") {
		t.Fatalf("unexpected firewall commands: %s", trace)
	}
}

func TestConfigureDNSRollbackAndVerification(t *testing.T) {
	v4Config := buildDNSConfig("1")
	v6Config := buildDNSConfig("2")

	for _, tc := range []struct {
		name        string
		wasActive   bool
		wasEnabled  bool
		failStage   string
		wantErr     bool
		wantConfig  string
		wantEnabled string
		wantTrace   string
		wantResolv  string
	}{
		{
			name:        "success switches v4 to v6",
			wasActive:   true,
			wasEnabled:  true,
			wantConfig:  v6Config,
			wantEnabled: "enabled",
			wantTrace:   "is-active\nis-enabled\nrestart\nquery\n",
			wantResolv:  "stub",
		},
		{
			name:        "restart failure restores v4 config and restarts service",
			wasActive:   true,
			wasEnabled:  true,
			failStage:   "restart-v6",
			wantErr:     true,
			wantConfig:  v4Config,
			wantEnabled: "enabled",
			wantTrace:   "is-active\nis-enabled\nrestart\nrestart\n",
			wantResolv:  "orig",
		},
		{
			name:        "lookup failure restores v4 config resolv symlink and restarts service",
			wasActive:   true,
			wasEnabled:  true,
			failStage:   "query",
			wantErr:     true,
			wantConfig:  v4Config,
			wantEnabled: "enabled",
			wantTrace:   "is-active\nis-enabled\nrestart\nquery\nquery\nrestart\n",
			wantResolv:  "orig",
		},
		{
			name:        "partial enable failure disables service and restores config",
			wasActive:   false,
			wasEnabled:  false,
			failStage:   "enable-partial",
			wantErr:     true,
			wantConfig:  v4Config,
			wantEnabled: "disabled",
			wantTrace:   "is-active\nis-enabled\nenable\nis-enabled\ndisable\nis-active\n",
			wantResolv:  "orig",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir)
			t.Setenv("FAIL_STAGE", tc.failStage)
			dnsConf := filepath.Join(dir, "dns.conf")
			t.Setenv("DNS_CONF", dnsConf)
			trace := filepath.Join(dir, "trace")
			t.Setenv("TRACE", trace)
			enabledFile := filepath.Join(dir, "enabled")
			t.Setenv("ENABLED_FILE", enabledFile)
			activeState := "inactive"
			if tc.wasActive {
				activeState = "active"
			}
			t.Setenv("ACTIVE_STATE", activeState)
			enabledState := "disabled"
			if tc.wasEnabled {
				enabledState = "enabled"
			}
			if err := os.WriteFile(enabledFile, []byte(enabledState+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dnsConf, []byte(v4Config), 0644); err != nil {
				t.Fatal(err)
			}
			origResolv := filepath.Join(dir, "orig-resolv.conf")
			stubResolv := filepath.Join(dir, "stub-resolv.conf")
			resolvLink := filepath.Join(dir, "resolv.conf")
			if err := os.WriteFile(origResolv, []byte("nameserver 1.1.1.1\n"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(stubResolv, []byte("nameserver 127.0.0.53\n"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(origResolv, resolvLink); err != nil {
				t.Fatal(err)
			}

			for name, script := range map[string]string{
				"systemctl": `echo "$1" >> "$TRACE"
case "$1" in
  is-active)
    echo "$ACTIVE_STATE"
    [ "$ACTIVE_STATE" = active ] || exit 3 ;;
  is-enabled)
    IFS= read -r state < "$ENABLED_FILE"
    echo "$state"
    [ "$state" = enabled ] ;;
  enable)
    echo enabled > "$ENABLED_FILE"
    if [ "$FAIL_STAGE" = enable-partial ]; then exit 1; fi ;;
  disable)
    echo disabled > "$ENABLED_FILE" ;;
  restart)
    if [ "$FAIL_STAGE" = restart-v6 ]; then
      while IFS= read -r line; do
        case "$line" in *2606:4700*) exit 1 ;; esac
      done < "$DNS_CONF"
    fi ;;
esac
`,
				"resolvectl": `echo "$1" >> "$TRACE"
if [ "$FAIL_STAGE" = query ]; then echo "resolve failed" >&2; exit 1; fi
exit 0
`,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0700); err != nil {
					t.Fatal(err)
				}
			}

			err := installAndConfigureDNS(dnsConf, resolvLink, "2", true, nil, func() (string, error) { return stubResolv, nil })
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if got, err := os.ReadFile(dnsConf); err != nil || string(got) != tc.wantConfig {
				t.Fatalf("dns.conf = %q, want %q, err=%v", got, tc.wantConfig, err)
			}
			if got, err := os.ReadFile(enabledFile); err != nil || strings.TrimSpace(string(got)) != tc.wantEnabled {
				t.Fatalf("enabled = %q, want %q, err=%v", got, tc.wantEnabled, err)
			}
			if got, err := os.ReadFile(trace); err != nil || string(got) != tc.wantTrace {
				t.Fatalf("trace = %q, want %q, err=%v", got, tc.wantTrace, err)
			}
			wantTarget := origResolv
			if tc.wantResolv == "stub" {
				wantTarget = stubResolv
			}
			if dest, err := os.Readlink(resolvLink); err != nil || dest != wantTarget {
				t.Fatalf("resolv symlink = %q, want %q, err=%v", dest, wantTarget, err)
			}
		})
	}
}

func TestDNSFirstInstallPermissionsStopErrorAndOldResolvectl(t *testing.T) {
	t.Run("first install failure restores pre-install resolv.conf and mode under umask 0077", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("PATH", dir)
		dnsConf := filepath.Join(dir, "dns.conf")
		resolvPath := filepath.Join(dir, "resolv.conf")
		stubPath := filepath.Join(dir, "stub-resolv.conf")
		trace := filepath.Join(dir, "trace")
		t.Setenv("TRACE", trace)

		origContent := "nameserver 192.0.2.1\n"
		if err := os.WriteFile(resolvPath, []byte(origContent), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(resolvPath, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stubPath, []byte("nameserver 127.0.0.53\n"), 0644); err != nil {
			t.Fatal(err)
		}
		for name, script := range map[string]string{
			"systemctl": `echo "$1" >> "$TRACE"
case "$1" in
  is-active) echo active ;;
  is-enabled) echo enabled ;;
esac
exit 0
`,
			"resolvectl": "echo 'resolve failed' >&2; exit 1\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0700); err != nil {
				t.Fatal(err)
			}
		}

		oldUmask := syscall.Umask(0077)
		defer syscall.Umask(oldUmask)

		err := installAndConfigureDNS(dnsConf, resolvPath, "1", false, func() error {
			// Simulate Debian's systemd-resolved postinst overwriting /etc/resolv.conf.
			return os.WriteFile(resolvPath, []byte("nameserver 127.0.0.53\n"), 0644)
		}, func() (string, error) { return stubPath, nil })
		if err == nil {
			t.Fatal("expected error from failing DNS lookup")
		}
		got, readErr := os.ReadFile(resolvPath)
		if readErr != nil || string(got) != origContent {
			t.Fatalf("resolv.conf = %q, want %q, err=%v", got, origContent, readErr)
		}
		fi, statErr := os.Lstat(resolvPath)
		if statErr != nil || fi.Mode().Perm() != 0644 {
			t.Fatalf("resolv.conf perm = %#o, want 0644, err=%v", fi.Mode().Perm(), statErr)
		}
		if _, statErr := os.Stat(dnsConf); !os.IsNotExist(statErr) {
			t.Fatalf("expected dns.conf to be removed on rollback, stat err = %v", statErr)
		}
		calls, _ := os.ReadFile(trace)
		if !strings.Contains(string(calls), "disable\n") || !strings.Contains(string(calls), "stop\n") {
			t.Fatalf("expected disable and stop on first-install rollback, got %q", calls)
		}
	})

	t.Run("first install apt failure disables and stops newly started service", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("PATH", dir)
		resolvPath := filepath.Join(dir, "resolv.conf")
		trace := filepath.Join(dir, "trace")
		loadFile := filepath.Join(dir, "load_state")
		enabledFile := filepath.Join(dir, "enabled_state")
		activeFile := filepath.Join(dir, "active_state")
		t.Setenv("TRACE", trace)
		t.Setenv("LOAD_FILE", loadFile)
		t.Setenv("ENABLED_FILE", enabledFile)
		t.Setenv("ACTIVE_FILE", activeFile)
		if err := os.WriteFile(resolvPath, []byte("nameserver 192.0.2.1\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(resolvPath, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(loadFile, []byte("not-found\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(enabledFile, []byte("disabled\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(activeFile, []byte("inactive\n"), 0600); err != nil {
			t.Fatal(err)
		}
		script := `echo "$1" >> "$TRACE"
case "$1" in
  show)
    IFS= read -r state < "$LOAD_FILE"
    echo "$state" ;;
  is-enabled)
    IFS= read -r state < "$ENABLED_FILE"
    echo "$state"
    [ "$state" = enabled ] ;;
  is-active)
    IFS= read -r state < "$ACTIVE_FILE"
    echo "$state"
    [ "$state" = active ] || exit 3 ;;
  disable)
    echo disabled > "$ENABLED_FILE" ;;
  stop)
    echo inactive > "$ACTIVE_FILE" ;;
esac
`
		if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\n"+script), 0700); err != nil {
			t.Fatal(err)
		}
		oldUmask := syscall.Umask(0077)
		defer syscall.Umask(oldUmask)
		err := installAndConfigureDNS(filepath.Join(dir, "dns.conf"), resolvPath, "1", false, func() error {
			_ = os.WriteFile(loadFile, []byte("loaded\n"), 0600)
			_ = os.WriteFile(enabledFile, []byte("enabled\n"), 0600)
			_ = os.WriteFile(activeFile, []byte("active\n"), 0600)
			_ = os.WriteFile(resolvPath, []byte("nameserver 127.0.0.53\n"), 0644)
			return errors.New("dpkg configure failed")
		}, func() (string, error) { return filepath.Join(dir, "stub"), nil })
		if err == nil || !strings.Contains(err.Error(), "dpkg configure failed") {
			t.Fatalf("unexpected error: %v", err)
		}
		got, _ := os.ReadFile(resolvPath)
		fi, _ := os.Lstat(resolvPath)
		if string(got) != "nameserver 192.0.2.1\n" || fi.Mode().Perm() != 0644 {
			t.Fatalf("resolv.conf = %q (mode %#o), want original 0644", got, fi.Mode().Perm())
		}
		en, _ := os.ReadFile(enabledFile)
		act, _ := os.ReadFile(activeFile)
		if strings.TrimSpace(string(en)) != "disabled" || strings.TrimSpace(string(act)) != "inactive" {
			t.Fatalf("service state after partial install rollback: enabled=%q active=%q, want disabled/inactive", en, act)
		}
	})

	t.Run("first install apt failure before unpacking skips disable and stop", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("PATH", dir)
		resolvPath := filepath.Join(dir, "resolv.conf")
		trace := filepath.Join(dir, "trace")
		t.Setenv("TRACE", trace)
		if err := os.WriteFile(resolvPath, []byte("nameserver 192.0.2.1\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\necho \"$1\" >> \"$TRACE\"\nif [ \"$1\" = show ]; then echo not-found; fi\n"), 0700); err != nil {
			t.Fatal(err)
		}
		err := installAndConfigureDNS(filepath.Join(dir, "dns.conf"), resolvPath, "1", false, func() error {
			return errors.New("apt download failed")
		}, func() (string, error) { return filepath.Join(dir, "stub"), nil })
		if err == nil || !strings.Contains(err.Error(), "apt download failed") {
			t.Fatalf("unexpected error: %v", err)
		}
		calls, _ := os.ReadFile(trace)
		if strings.Contains(string(calls), "disable") || strings.Contains(string(calls), "stop") {
			t.Fatalf("unexpected disable/stop for uninstalled unit: %q", calls)
		}
	})

	t.Run("rollback preserves is-active error and attempts stop for inactive unit", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("PATH", dir)
		dnsConf := filepath.Join(dir, "dns.conf")
		resolvPath := filepath.Join(dir, "resolv.conf")
		stubPath := filepath.Join(dir, "stub-resolv.conf")
		trace := filepath.Join(dir, "trace")
		countFile := filepath.Join(dir, "active_count")
		t.Setenv("TRACE", trace)
		t.Setenv("COUNT_FILE", countFile)
		if err := os.WriteFile(resolvPath, []byte("nameserver 192.0.2.1\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stubPath, []byte("nameserver 127.0.0.53\n"), 0644); err != nil {
			t.Fatal(err)
		}
		script := `echo "$1" >> "$TRACE"
case "$1" in
  is-active)
    if [ ! -e "$COUNT_FILE" ]; then
      echo 1 > "$COUNT_FILE"
      echo inactive
      exit 3
    fi
    echo "Failed to connect to bus" >&2
    exit 1 ;;
  is-enabled)
    echo disabled
    exit 1 ;;
  restart)
    exit 1 ;;
esac
exit 0
`
		if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\n"+script), 0700); err != nil {
			t.Fatal(err)
		}
		err := installAndConfigureDNS(dnsConf, resolvPath, "1", true, nil, func() (string, error) { return stubPath, nil })
		if err == nil || !strings.Contains(err.Error(), "Failed to connect to bus") {
			t.Fatalf("expected rollback is-active bus error to be preserved, got %v", err)
		}
		calls, _ := os.ReadFile(trace)
		if !strings.Contains(string(calls), "stop\n") {
			t.Fatalf("expected stop attempt even when rollback is-active failed, got %q", calls)
		}
	})

	t.Run("old resolvectl without --cache=no falls back cleanly", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("PATH", dir)
		trace := filepath.Join(dir, "trace")
		t.Setenv("TRACE", trace)
		script := `echo "$*" >> "$TRACE"
for arg in "$@"; do
  if [ "$arg" = "--cache=no" ]; then
    echo "resolvectl: unrecognized option '--cache=no'" >&2
    exit 1
  fi
done
exit 0
`
		if err := os.WriteFile(filepath.Join(dir, "resolvectl"), []byte("#!/bin/sh\n"+script), 0700); err != nil {
			t.Fatal(err)
		}
		if err := verifyDNSResolution(); err != nil {
			t.Fatalf("expected fallback resolvectl query to succeed, got %v", err)
		}
		calls, _ := os.ReadFile(trace)
		want := "query --cache=no cloudflare.com\nquery cloudflare.com\n"
		if string(calls) != want {
			t.Fatalf("resolvectl calls = %q, want %q", calls, want)
		}
	})

	t.Run("config write rejection does not restart active service", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("PATH", dir)
		trace := filepath.Join(dir, "trace")
		t.Setenv("TRACE", trace)
		targetConf := filepath.Join(dir, "real-dns.conf")
		dnsConf := filepath.Join(dir, "dns.conf")
		resolvPath := filepath.Join(dir, "resolv.conf")
		if err := os.WriteFile(targetConf, []byte("[Resolve]\nDNS=1.1.1.1\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(targetConf, dnsConf); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(resolvPath, []byte("nameserver 127.0.0.53\n"), 0644); err != nil {
			t.Fatal(err)
		}
		script := `echo "$1" >> "$TRACE"
case "$1" in
  is-active) echo active ;;
  is-enabled) echo enabled ;;
esac
exit 0
`
		if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\n"+script), 0700); err != nil {
			t.Fatal(err)
		}
		err := installAndConfigureDNS(dnsConf, resolvPath, "1", true, nil, func() (string, error) {
			return filepath.Join(dir, "stub-resolv.conf"), nil
		})
		if err == nil || !strings.Contains(err.Error(), "non-regular") {
			t.Fatalf("expected non-regular path rejection, got %v", err)
		}
		calls, readErr := os.ReadFile(trace)
		if readErr != nil || string(calls) != "is-active\nis-enabled\n" {
			t.Fatalf("systemctl calls = %q, want only is-active and is-enabled, err=%v", calls, readErr)
		}
	})
}
