//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func sshConnectionSpec(user, port, connection string) (string, error) {
	fields := strings.Fields(connection)
	if len(fields) != 4 || net.ParseIP(fields[0]) == nil || net.ParseIP(fields[2]) == nil ||
		!isValidPort(fields[1]) || !isValidPort(fields[3]) || strings.ContainsAny(user, ",=") {
		return "", fmt.Errorf("missing or invalid SSH_CONNECTION or target port")
	}
	if port == "" {
		port = fields[3]
	}
	if !isValidPort(port) {
		return "", fmt.Errorf("invalid target SSH port")
	}
	// The current session still reports the old port after a port change.
	return fmt.Sprintf("user=%s,host=%s,addr=%s,laddr=%s,lport=%s", user, fields[0], fields[0], fields[2], port), nil
}

// These callers inspect global listener directives. Supply a complete context
// so OpenSSH can also evaluate any unrelated Match clauses.
func sshListenerDump(port string) ([]byte, error) {
	spec, err := sshConnectionSpec("root", port, os.Getenv("SSH_CONNECTION"))
	if err != nil {
		if port == "" {
			port = "22"
		}
		spec, err = sshConnectionSpec("root", port, "127.0.0.1 49152 127.0.0.1 22")
		if err != nil {
			return nil, err
		}
	}
	return runSSHDTestDump(spec)
}

func runSSHDTestDump(spec string) ([]byte, error) {
	_ = os.MkdirAll("/run/sshd", 0755)
	args := []string{"-T"}
	if spec != "" {
		args = append(args, "-C", spec)
	}
	out, err := exec.Command("sshd", args...).Output()
	if err != nil {
		return nil, fmt.Errorf("sshd -T failed: %w", err)
	}
	return out, nil
}

func validateSSHListeners(dump, port string) error {
	ports := parseAllSSHPortsFromConfig(dump)
	if len(ports) != 1 || ports[0] != port {
		return fmt.Errorf("effective SSH ports %v do not match %s", ports, port)
	}
	found := false
	for _, line := range strings.Split(dump, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.EqualFold(fields[0], "listenaddress") {
			continue
		}
		if len(fields) < 2 {
			return fmt.Errorf("empty ListenAddress")
		}
		_, listenPort, err := net.SplitHostPort(fields[1])
		if err != nil || listenPort != port {
			return fmt.Errorf("ListenAddress %s conflicts with port %s", fields[1], port)
		}
		found = true
	}
	if !found {
		return fmt.Errorf("sshd -T did not report ListenAddress")
	}
	return nil
}

func sshSocketAddresses(listen string) ([]string, error) {
	fields := strings.Fields(listen)
	if len(fields) == 0 || len(fields)%2 != 0 {
		return nil, fmt.Errorf("cannot determine effective ssh.socket addresses")
	}
	var addresses []string
	for i := 0; i < len(fields); i += 2 {
		host, port, err := net.SplitHostPort(fields[i])
		ip, ipErr := netip.ParseAddr(host)
		if fields[i+1] != "(Stream)" || err != nil || ipErr != nil || !isValidPort(port) {
			return nil, fmt.Errorf("unsupported ssh.socket listener %q", fields[i])
		}
		addresses = append(addresses, net.JoinHostPort(ip.String(), port))
	}
	return addresses, nil
}

func sshSocketConfig(dump, port string, addresses []string, dualStack bool) (string, error) {
	allowed := make(map[string]bool)
	for _, line := range strings.Split(dump, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "listenaddress" {
			host, _, err := net.SplitHostPort(fields[1])
			if err == nil {
				allowed[host] = true
			}
		}
	}
	var config strings.Builder
	config.WriteString("[Socket]\nListenStream=\nBindIPv6Only=ipv6-only\n")
	seen := make(map[string]bool)
	var hosts []string
	for _, address := range addresses {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return "", err
		}
		hosts = append(hosts, host)
		if host == "::" && dualStack {
			hosts = append(hosts, "0.0.0.0")
		}
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		if seen[host] {
			continue
		}
		seen[host] = true
		wildcard := "0.0.0.0"
		if strings.Contains(host, ":") {
			wildcard = "::"
		}
		if !allowed[host] && !allowed[wildcard] {
			return "", fmt.Errorf("ssh.socket address %s conflicts with sshd ListenAddress", host)
		}
		listener := net.JoinHostPort(host, port)
		if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() != "" {
			listener = net.JoinHostPort(ip.WithZone("").String(), port) + "%" + ip.Zone()
		}
		fmt.Fprintf(&config, "ListenStream=%s\n", strings.ReplaceAll(listener, "%", "%%"))
	}
	return config.String(), nil
}

func currentSSHSocketConfig(dump, port string) (string, error) {
	listen, err := exec.Command("systemctl", "show", "-p", "Listen", "--value", "ssh.socket").Output()
	if err != nil {
		return "", fmt.Errorf("read ssh.socket listeners: %w", err)
	}
	addresses, err := sshSocketAddresses(string(listen))
	if err != nil {
		return "", err
	}
	dualStack := false
	for _, address := range addresses {
		host, _, _ := net.SplitHostPort(address)
		if host != "::" {
			continue
		}
		bindMode, err := exec.Command("systemctl", "show", "-p", "BindIPv6Only", "--value", "ssh.socket").Output()
		if err != nil {
			return "", fmt.Errorf("read ssh.socket BindIPv6Only: %w", err)
		}
		switch strings.TrimSpace(string(bindMode)) {
		case "both":
			dualStack = true
		case "ipv6-only":
		case "default":
			mode, err := os.ReadFile("/proc/sys/net/ipv6/bindv6only")
			if err != nil {
				return "", err
			}
			dualStack = strings.TrimSpace(string(mode)) == "0"
		default:
			return "", fmt.Errorf("unknown ssh.socket BindIPv6Only setting")
		}
		break
	}
	return sshSocketConfig(dump, port, addresses, dualStack)
}

func checkSSHBanner(address string) error {
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	var prefix [8]byte
	if _, err := io.ReadFull(conn, prefix[:]); err != nil {
		return err
	}
	if string(prefix[:]) != "SSH-2.0-" {
		return fmt.Errorf("unexpected protocol on %s", address)
	}
	return nil
}

func verifySSHPort(port string) error {
	hosts := []string{"127.0.0.1", "::1"}
	if fields := strings.Fields(os.Getenv("SSH_CONNECTION")); len(fields) == 4 && net.ParseIP(fields[2]) != nil {
		hosts = []string{fields[2]}
	}
	deadline := time.Now().Add(4 * time.Second)
	for {
		var err error
		for _, host := range hosts {
			if err = checkSSHBanner(net.JoinHostPort(host, port)); err == nil {
				return nil
			}
		}
		if !errors.Is(err, syscall.ECONNREFUSED) || time.Now().After(deadline) {
			return fmt.Errorf("cannot verify SSH on port %s: %w", port, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func restoreSSHFiles(rb *fileRollback) bool {
	if err := rb.Rollback(); err != nil {
		failStep()
		log.Printf("❌ SSH configuration rollback incomplete: %v\n", err)
		return false
	}
	return true
}

func restartSSHDaemon() error {
	if err := exec.Command("systemctl", "restart", "sshd").Run(); err == nil {
		return nil
	}
	return run("systemctl", "restart", "ssh")
}

func getCurrentSSHPort() string {
	outActive, _ := exec.Command("systemctl", "is-active", "ssh.socket").Output()
	outEnabled, _ := exec.Command("systemctl", "is-enabled", "ssh.socket").Output()
	if isSSHSocketActive(string(outActive), string(outEnabled)) {
		if listenOut, err := exec.Command("systemctl", "show", "-p", "Listen", "--value", "ssh.socket").Output(); err == nil {
			if port := parseSSHSocketListenPort(string(listenOut)); port != "" {
				return port
			}
		}
		if matches, err := filepath.Glob("/etc/systemd/system/ssh.socket.d/*.conf"); err == nil {
			sort.Strings(matches)
			var combined strings.Builder
			for _, m := range matches {
				if data, err := os.ReadFile(m); err == nil {
					combined.Write(data)
					combined.WriteByte('\n')
				}
			}
			if port := parseSSHSocketDropInPort(combined.String()); port != "" {
				return port
			}
		}
	}

	if out, err := sshListenerDump(""); err == nil {
		if port := parseSSHPortFromConfig(string(out)); port != "" {
			return port
		}
	}

	data, mainErr := os.ReadFile("/etc/ssh/sshd_config")
	if mainErr != nil || hasActiveSSHDInclude(string(data)) {
		if matches, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
			sort.Strings(matches)
			for _, p := range matches {
				if dropData, err := os.ReadFile(p); err == nil {
					if port := parseSSHPortFromConfig(string(dropData)); port != "" {
						return port
					}
				}
			}
		}
	}

	if mainErr != nil {
		return "22"
	}
	if port := parseSSHPortFromConfig(string(data)); port != "" {
		return port
	}
	return "22"
}

func applySSHPort(port, prevPort string) error {
	prevMainCfg, mainCfgErr := os.ReadFile("/etc/ssh/sshd_config")
	useDropIn := mainCfgErr != nil || hasActiveSSHDInclude(string(prevMainCfg))

	dropInPath := "/etc/ssh/sshd_config.d/00-port.conf"
	legacyDropInPath := "/etc/ssh/sshd_config.d/99-port.conf"

	var rb fileRollback

	if useDropIn {
		if err := os.MkdirAll("/etc/ssh/sshd_config.d", 0755); err != nil {
			return fmt.Errorf("failed to create /etc/ssh/sshd_config.d: %w", err)
		}
		if err := rb.WriteFile(dropInPath, []byte("Port "+port+"\n"), 0644); err != nil {
			restoreSSHFiles(&rb)
			return fmt.Errorf("failed to write %s: %w", dropInPath, err)
		}
		if err := rb.Remove(legacyDropInPath); err != nil {
			restoreSSHFiles(&rb)
			return fmt.Errorf("failed to remove %s: %w", legacyDropInPath, err)
		}

		if mainCfgErr == nil {
			if newCfg, changed := commentActivePorts(string(prevMainCfg)); changed {
				if err := rb.WriteFile("/etc/ssh/sshd_config", []byte(newCfg), 0644); err != nil {
					restoreSSHFiles(&rb)
					return fmt.Errorf("failed to comment out old Port in /etc/ssh/sshd_config: %w", err)
				}
			}
			if dropIns, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
				for _, p := range dropIns {
					if p == dropInPath {
						continue
					}
					if dData, err := os.ReadFile(p); err == nil {
						if updatedDropIn, changed := commentActivePorts(string(dData)); changed {
							if err := rb.WriteFile(p, []byte(updatedDropIn), 0644); err != nil {
								restoreSSHFiles(&rb)
								return fmt.Errorf("failed to comment out old Port in %s: %w", p, err)
							}
						}
					}
				}
			}
		}
	} else {
		if err := rb.Remove(dropInPath); err != nil {
			restoreSSHFiles(&rb)
			return fmt.Errorf("failed to remove %s: %w", dropInPath, err)
		}
		if err := rb.Remove(legacyDropInPath); err != nil {
			restoreSSHFiles(&rb)
			return fmt.Errorf("failed to remove %s: %w", legacyDropInPath, err)
		}
		cfgStr := string(prevMainCfg)
		newCfg := updateSSHDConfigPort(cfgStr, port)
		if newCfg != cfgStr {
			if err := rb.WriteFile("/etc/ssh/sshd_config", []byte(newCfg), 0644); err != nil {
				restoreSSHFiles(&rb)
				return fmt.Errorf("failed to write /etc/ssh/sshd_config: %w", err)
			}
		}
	}

	// Validate syntax (sshd -t) and effective port (sshd -T) before touching UFW or restarting daemons
	_ = os.MkdirAll("/run/sshd", 0755)
	if out, err := exec.Command("sshd", "-t").CombinedOutput(); err != nil {
		restoreSSHFiles(&rb)
		return fmt.Errorf("sshd -t failed, reverting changes: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	outT, err := sshListenerDump(port)
	if err != nil {
		restoreSSHFiles(&rb)
		return fmt.Errorf("sshd -T verification failed, reverting changes: %w", err)
	}
	if err := validateSSHListeners(string(outT), port); err != nil {
		restoreSSHFiles(&rb)
		return err
	}

	outActive, _ := exec.Command("systemctl", "is-active", "ssh.socket").Output()
	outEnabled, _ := exec.Command("systemctl", "is-enabled", "ssh.socket").Output()
	socket := isSSHSocketActive(string(outActive), string(outEnabled))
	var socketConfig string
	if socket {
		socketConfig, err = currentSSHSocketConfig(string(outT), port)
		if err != nil {
			restoreSSHFiles(&rb)
			return err
		}
	}

	ufwActive := false
	ufwRuleAdded := false
	ufwCmd := exec.Command("ufw", "status")
	ufwCmd.Env = append(os.Environ(), "LC_ALL=C")
	status, err := ufwCmd.Output()
	if err != nil && !errors.Is(err, exec.ErrNotFound) {
		restoreSSHFiles(&rb)
		return fmt.Errorf("cannot check UFW status: %w", err)
	}
	if strings.Contains(string(status), "Status: active") {
		ufwActive = true
		if err := allowSSHPort(port); err != nil {
			restoreSSHFiles(&rb)
			return err
		}
		ufwRuleAdded = !ufwHasAllowPortTCP(string(status), port)
	}

	activeUnit := ""
	if socket {
		if isServiceActive("ssh") {
			activeUnit = "ssh"
		} else if isServiceActive("sshd") {
			activeUnit = "sshd"
		}
	}

	restart := func() error {
		if !socket {
			return restartSSHDaemon()
		}
		if err := run("systemctl", "daemon-reload"); err != nil {
			return err
		}
		// Let systemd order both units in a single restart transaction.
		if activeUnit != "" {
			return run("systemctl", "restart", "ssh.socket", activeUnit)
		}
		return run("systemctl", "restart", "ssh.socket")
	}

	rollback := func(restartNeeded bool) {
		restored := restoreSSHFiles(&rb)
		if restartNeeded && restored {
			if err := restart(); err != nil {
				log.Printf("❌ Failed to restart SSH during rollback: %v\n", err)
				return
			}
			if prevPort != "" {
				if err := verifySSHPort(prevPort); err != nil {
					log.Printf("❌ SSH rollback verification failed: %v\n", err)
					return
				}
			}
		}
		if restored && ufwRuleAdded {
			_ = run("ufw", "delete", "allow", port+"/tcp")
		}
	}
	if socket {
		const dir = "/etc/systemd/system/ssh.socket.d"
		if err := os.MkdirAll(dir, 0755); err != nil {
			rollback(false)
			return err
		}
		// Override earlier ListenStream directives without deleting administrator drop-ins.
		if err := rb.WriteFile(dir+"/zz-fast-vps-port.conf", []byte(socketConfig), 0644); err != nil {
			rollback(false)
			return err
		}
	}
	if err := restart(); err != nil {
		rollback(true)
		return fmt.Errorf("SSH restart failed: %w", err)
	}
	if socket {
		listen, err := exec.Command("systemctl", "show", "-p", "Listen", "--value", "ssh.socket").Output()
		effective, parseErr := sshSocketAddresses(string(listen))
		effectiveConfig, configErr := sshSocketConfig(string(outT), port, effective, false)
		validPorts := true
		for _, address := range effective {
			_, actualPort, _ := net.SplitHostPort(address)
			validPorts = validPorts && actualPort == port
		}
		if err != nil || parseErr != nil || configErr != nil || !validPorts ||
			effectiveConfig != socketConfig || !isServiceActive("ssh.socket") {
			rollback(true)
			return fmt.Errorf("ssh.socket did not confirm port %s", port)
		}
	}
	if err := verifySSHPort(port); err != nil {
		rollback(true)
		return err
	}

	if ufwActive && prevPort != "" && prevPort != port {
		deleteUFWSSHPort(prevPort)
	}
	return nil
}

func writeAuthorizedKeyToHome(homeDir string, uid, gid int, key string) error {
	if homeDir == "" || !filepath.IsAbs(homeDir) {
		return fmt.Errorf("invalid home directory %q", homeDir)
	}
	homeFi, err := os.Lstat(homeDir)
	if err != nil {
		return fmt.Errorf("cannot stat home directory %s: %w", homeDir, err)
	}
	if homeFi.Mode()&os.ModeSymlink != 0 || !homeFi.IsDir() {
		return fmt.Errorf("home path %s is not a regular directory", homeDir)
	}

	sshDir := filepath.Join(homeDir, ".ssh")
	if fi, err := os.Lstat(sshDir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%s is a symlink or not a directory", sshDir)
		}
	} else if os.IsNotExist(err) {
		if err := os.Mkdir(sshDir, 0700); err != nil {
			return fmt.Errorf("failed to create %s: %w", sshDir, err)
		}
	} else {
		return fmt.Errorf("failed to stat %s: %w", sshDir, err)
	}
	dirF, err := os.OpenFile(sshDir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("failed to open %s safely: %w", sshDir, err)
	}
	if err := dirF.Chmod(0700); err != nil {
		_ = dirF.Close()
		return fmt.Errorf("failed to chmod %s: %w", sshDir, err)
	}
	if err := dirF.Chown(uid, gid); err != nil {
		_ = dirF.Close()
		return fmt.Errorf("failed to chown %s: %w", sshDir, err)
	}

	authPath := filepath.Join(sshDir, "authorized_keys")
	openFlags := syscall.O_RDWR | syscall.O_CREAT | syscall.O_APPEND | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	fd, openErr := syscall.Openat(int(dirF.Fd()), "authorized_keys", openFlags, 0600)
	if closeErr := dirF.Close(); closeErr != nil && openErr == nil {
		_ = syscall.Close(fd)
		return fmt.Errorf("failed to close %s: %w", sshDir, closeErr)
	}
	if openErr != nil {
		return fmt.Errorf("failed to open %s: %w", authPath, openErr)
	}
	f := os.NewFile(uintptr(fd), authPath)
	fi, statErr := f.Stat()
	if statErr != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return fmt.Errorf("%s is not a regular file", authPath)
	}
	authKeys, err := io.ReadAll(f)
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to read %s: %w", authPath, err)
	}

	if !hasAuthorizedKey(string(authKeys), key) {
		prefix := ""
		if len(authKeys) > 0 && !strings.HasSuffix(string(authKeys), "\n") {
			prefix = "\n"
		}
		if _, err := f.WriteString(prefix + key + "\n"); err != nil {
			_ = f.Close()
			return fmt.Errorf("failed to write key to %s: %w", authPath, err)
		}
	}

	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to chmod %s: %w", authPath, err)
	}
	if err := f.Chown(uid, gid); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to chown %s: %w", authPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("failed to close %s: %w", authPath, err)
	}
	return nil
}

func checkSSHHome(home, uid string) error {
	fi, err := os.Lstat(home)
	if err != nil {
		return err
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 ||
		(stat.Uid != 0 && strconv.FormatUint(uint64(stat.Uid), 10) != uid) {
		return fmt.Errorf("unsafe owner or permissions on SSH home %s", home)
	}
	return nil
}

func setupSSHKey(key, port string) {
	key = strings.TrimSpace(key)
	if !isValidSSHPublicKey(key) {
		failStep()
		log.Println(T.InvalidSSHKey)
		return
	}
	check := exec.Command("ssh-keygen", "-lf", "-")
	check.Stdin = strings.NewReader(key + "\n")
	if err := check.Run(); err != nil {
		failStep()
		log.Printf("❌ OpenSSH public key check failed: %v", err)
		return
	}

	if _, err := os.Lstat("/root"); os.IsNotExist(err) {
		if err := os.MkdirAll("/root", 0700); err != nil {
			failStep()
			log.Printf("❌ Failed to create /root: %v\n", err)
			return
		}
	}
	if err := writeAuthorizedKeyToHome("/root", 0, 0, key); err != nil {
		failStep()
		log.Printf("❌ Failed to install SSH key for root: %v. Password auth will NOT be disabled!\n", err)
		return
	}

	hasSudoTarget := false
	checkUser := "root"
	checkHome := "/root"
	checkUID := "0"
	if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
		u, err := user.Lookup(sudoUser)
		if err != nil {
			failStep()
			log.Printf("❌ Failed to look up SUDO_USER %q: %v. Password auth will NOT be disabled!\n", sudoUser, err)
			return
		}
		uid, errU := strconv.Atoi(u.Uid)
		gid, errG := strconv.Atoi(u.Gid)
		if errU != nil || errG != nil {
			failStep()
			log.Printf("❌ Invalid UID/GID for SUDO_USER %q (%s:%s). Password auth will NOT be disabled!\n", sudoUser, u.Uid, u.Gid)
			return
		}
		if err := writeAuthorizedKeyToHome(u.HomeDir, uid, gid, key); err != nil {
			failStep()
			log.Printf("❌ Failed to install SSH key for sudo user %q: %v. Password auth will NOT be disabled!\n", sudoUser, err)
			return
		}
		hasSudoTarget = true
		checkUser = sudoUser
		checkHome = u.HomeDir
		checkUID = u.Uid
	}

	spec, err := sshConnectionSpec(checkUser, port, os.Getenv("SSH_CONNECTION"))
	if err != nil {
		warnStep()
		log.Printf("⚠️ Key installed, keeping current authentication settings: %v", err)
		return
	}

	prevMainCfg, mainCfgErr := os.ReadFile("/etc/ssh/sshd_config")
	useDropIn := mainCfgErr != nil || hasActiveSSHDInclude(string(prevMainCfg))

	dropinPath := "/etc/ssh/sshd_config.d/00-disable-passwords.conf"
	legacyDropinPath := "/etc/ssh/sshd_config.d/99-disable-passwords.conf"

	var rb fileRollback

	if useDropIn {
		if err := os.MkdirAll("/etc/ssh/sshd_config.d", 0755); err != nil {
			failStep()
			log.Printf("⚠️ Failed to create /etc/ssh/sshd_config.d: %v\n", err)
			return
		}
		dropinCfg := "PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
		if err := rb.WriteFile(dropinPath, []byte(dropinCfg), 0644); err != nil {
			failStep()
			restoreSSHFiles(&rb)
			log.Printf("⚠️ Failed to write %s: %v\n", dropinPath, err)
			return
		}
		if err := rb.Remove(legacyDropinPath); err != nil {
			failStep()
			restoreSSHFiles(&rb)
			log.Printf("⚠️ Failed to remove %s: %v\n", legacyDropinPath, err)
			return
		}
		if dropIns, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
			for _, p := range dropIns {
				if p == dropinPath {
					continue
				}
				if dData, err := os.ReadFile(p); err == nil {
					if updatedDropIn, changed := commentWeakSSHDAuthDirectives(string(dData)); changed {
						if err := rb.WriteFile(p, []byte(updatedDropIn), 0644); err != nil {
							failStep()
							restoreSSHFiles(&rb)
							log.Printf("⚠️ Failed to update %s: %v\n", p, err)
							return
						}
					}
				}
			}
		}
	} else {
		if err := rb.Remove(dropinPath); err != nil {
			failStep()
			restoreSSHFiles(&rb)
			log.Printf("⚠️ Failed to remove %s: %v\n", dropinPath, err)
			return
		}
		if err := rb.Remove(legacyDropinPath); err != nil {
			failStep()
			restoreSSHFiles(&rb)
			log.Printf("⚠️ Failed to remove %s: %v\n", legacyDropinPath, err)
			return
		}
	}

	needMainCfgUpdate := false
	if mainCfgErr == nil {
		cfgStr := string(prevMainCfg)
		if !useDropIn || hasPasswordAuthBeforeInclude(cfgStr) {
			needMainCfgUpdate = true
			newCfg := updateLegacySSHDPasswordAuth(cfgStr, true)
			if newCfg != cfgStr {
				if err := rb.WriteFile("/etc/ssh/sshd_config", []byte(newCfg), 0644); err != nil {
					failStep()
					restoreSSHFiles(&rb)
					log.Printf("⚠️ Failed to write /etc/ssh/sshd_config: %v\n", err)
					return
				}
			}
		}
	}

	_ = os.MkdirAll("/run/sshd", 0755)
	out, valErr := exec.Command("sshd", "-t").CombinedOutput()
	if valErr != nil && strings.Contains(string(out), "KbdInteractiveAuthentication") {
		log.Printf("⚠️ sshd -t rejected KbdInteractiveAuthentication, retrying with ChallengeResponseAuthentication...\n")
		if useDropIn {
			dropinCfgFallback := "PubkeyAuthentication yes\nPasswordAuthentication no\nChallengeResponseAuthentication no\n"
			if err := rb.WriteFile(dropinPath, []byte(dropinCfgFallback), 0644); err != nil {
				failStep()
				restoreSSHFiles(&rb)
				log.Printf("⚠️ Failed to rewrite %s: %v\n", dropinPath, err)
				return
			}
		}
		if needMainCfgUpdate {
			fallbackMain := updateLegacySSHDPasswordAuth(string(prevMainCfg), false)
			if err := rb.WriteFile("/etc/ssh/sshd_config", []byte(fallbackMain), 0644); err != nil {
				failStep()
				restoreSSHFiles(&rb)
				log.Printf("⚠️ Failed to rewrite /etc/ssh/sshd_config: %v\n", err)
				return
			}
		}
		out, valErr = exec.Command("sshd", "-t").CombinedOutput()
	}

	if valErr != nil {
		failStep()
		restoreSSHFiles(&rb)
		log.Printf("❌ sshd -t failed, reverting changes: %v (%s)\n", valErr, strings.TrimSpace(string(out)))
		return
	}

	outT, err := runSSHDTestDump(spec)
	if err != nil {
		failStep()
		restoreSSHFiles(&rb)
		log.Printf("⚠️ Keeping password authentication enabled because sshd -T failed: %v\n", err)
		return
	}
	if hasOutputLine(string(outT), "strictmodes yes") {
		if err := checkSSHHome(checkHome, checkUID); err != nil {
			failStep()
			restoreSSHFiles(&rb)
			log.Printf("⚠️ Reverting authentication changes: %v", err)
			return
		}
	}
	if err := validateEffectiveSSHDKeyAuth(string(outT), hasSudoTarget); err != nil {
		failStep()
		restoreSSHFiles(&rb)
		log.Printf("⚠️ Keeping password authentication enabled to prevent lockout: %v\n", err)
		return
	}
	if err := validateSSHKeyPolicy(string(outT), key); err != nil {
		failStep()
		restoreSSHFiles(&rb)
		log.Printf("⚠️ Reverting authentication changes: %v", err)
		return
	}
	if err := validateEffectiveSSHDKeyFile(string(outT), checkHome, checkUser, checkUID); err != nil {
		failStep()
		restoreSSHFiles(&rb)
		log.Printf("⚠️ Keeping password authentication enabled because key path for %s is not effective: %v\n", checkUser, err)
		return
	}

	outActive, _ := exec.Command("systemctl", "is-active", "ssh.socket").Output()
	outEnabled, _ := exec.Command("systemctl", "is-enabled", "ssh.socket").Output()
	if isSSHSocketActive(string(outActive), string(outEnabled)) {
		activeUnit := ""
		if isServiceActive("ssh") {
			activeUnit = "ssh"
		} else if isServiceActive("sshd") {
			activeUnit = "sshd"
		}
		if activeUnit != "" {
			if err := run("systemctl", "restart", activeUnit); err != nil {
				failStep()
				if restoreSSHFiles(&rb) {
					_ = run("systemctl", "restart", activeUnit)
				}
				log.Printf("⚠️ SSH restart failed, reverting configuration: %v\n", err)
			}
		}
	} else {
		if err := restartSSHDaemon(); err != nil {
			failStep()
			if restoreSSHFiles(&rb) {
				_ = restartSSHDaemon()
			}
			log.Printf("⚠️ SSH restart failed, reverting configuration: %v\n", err)
		}
	}
}

func disableSSHSocket() {
	socketExists := exec.Command("systemctl", "cat", "ssh.socket").Run() == nil
	outActive, _ := exec.Command("systemctl", "is-active", "ssh.socket").Output()
	outEnabled, _ := exec.Command("systemctl", "is-enabled", "ssh.socket").Output()
	wasActive := strings.TrimSpace(string(outActive)) == "active"
	enState := strings.TrimSpace(string(outEnabled))
	wasEnabled := enState == "enabled" || enState == "enabled-runtime"
	sshWasActive := isServiceActive("ssh")
	sshdWasActive := !sshWasActive && isServiceActive("sshd")

	preservedPort := getCurrentSSHPort()

	// Keep socket drop-ins intact for a future re-enable or a rollback.
	rollbackSocket := func() {
		_ = run("systemctl", "daemon-reload")
		if wasEnabled {
			_ = run("systemctl", "enable", "ssh.socket")
		}
		if wasActive {
			if err := exec.Command("systemctl", "restart", "ssh.socket").Run(); err != nil {
				_ = exec.Command("systemctl", "stop", "ssh").Run()
				_ = exec.Command("systemctl", "stop", "sshd").Run()
				_ = run("systemctl", "restart", "ssh.socket")
			}
			if sshWasActive || isServiceActive("ssh") {
				_ = run("systemctl", "restart", "ssh")
			} else if sshdWasActive || isServiceActive("sshd") {
				_ = run("systemctl", "restart", "sshd")
			}
		}
	}

	if err := exec.Command("systemctl", "enable", "sshd").Run(); err != nil {
		if err2 := run("systemctl", "enable", "ssh"); err2 != nil {
			failStep()
			rollbackSocket()
			return
		}
	}
	// Disable ssh.socket AFTER enabling ssh/sshd because Ubuntu's ssh.service has [Install] Also=ssh.socket
	if socketExists || wasActive || wasEnabled {
		if err := run("systemctl", "disable", "--now", "ssh.socket"); err != nil {
			failStep()
			rollbackSocket()
			return
		}
	}
	if err := run("systemctl", "daemon-reload"); err != nil {
		failStep()
		rollbackSocket()
		return
	}

	if preservedPort != "" && getCurrentSSHPort() != preservedPort {
		if err := applySSHPort(preservedPort, ""); err != nil {
			log.Printf("⚠️ Failed to preserve SSH port %s in sshd_config, rolling back ssh.socket: %v\n", preservedPort, err)
			rollbackSocket()
			failStep()
		}
		return
	}
	err := restartSSHDaemon()
	if err == nil {
		err = verifySSHPort(preservedPort)
	}
	if err != nil {
		failStep()
		log.Printf("⚠️ Failed to start standalone SSH, restoring ssh.socket: %v", err)
		rollbackSocket()
	}
}
