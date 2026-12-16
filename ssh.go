//go:build linux

package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

func runSSHDTestDump(targetUser string) ([]byte, error) {
	_ = os.MkdirAll("/run/sshd", 0755)
	if targetUser == "" {
		targetUser = "root"
	}
	out, err := exec.Command("sshd", "-T", "-C", fmt.Sprintf("user=%s,host=localhost,addr=127.0.0.1", targetUser)).Output()
	if err != nil {
		return nil, fmt.Errorf("sshd -T -C for user %q failed: %w", targetUser, err)
	}
	return out, nil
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

	if out, err := runSSHDTestDump("root"); err == nil {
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
			rb.Rollback()
			return fmt.Errorf("failed to write %s: %w", dropInPath, err)
		}
		if err := rb.Remove(legacyDropInPath); err != nil {
			rb.Rollback()
			return fmt.Errorf("failed to remove %s: %w", legacyDropInPath, err)
		}

		if mainCfgErr == nil {
			if newCfg, changed := commentActivePorts(string(prevMainCfg)); changed {
				if err := rb.WriteFile("/etc/ssh/sshd_config", []byte(newCfg), 0644); err != nil {
					rb.Rollback()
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
								rb.Rollback()
								return fmt.Errorf("failed to comment out old Port in %s: %w", p, err)
							}
						}
					}
				}
			}
		}
	} else {
		if err := rb.Remove(dropInPath); err != nil {
			rb.Rollback()
			return fmt.Errorf("failed to remove %s: %w", dropInPath, err)
		}
		if err := rb.Remove(legacyDropInPath); err != nil {
			rb.Rollback()
			return fmt.Errorf("failed to remove %s: %w", legacyDropInPath, err)
		}
		cfgStr := string(prevMainCfg)
		newCfg := updateSSHDConfigPort(cfgStr, port)
		if newCfg != cfgStr {
			if err := rb.WriteFile("/etc/ssh/sshd_config", []byte(newCfg), 0644); err != nil {
				rb.Rollback()
				return fmt.Errorf("failed to write /etc/ssh/sshd_config: %w", err)
			}
		}
	}

	// Validate syntax (sshd -t) and effective port (sshd -T) before touching UFW or restarting daemons
	_ = os.MkdirAll("/run/sshd", 0755)
	if out, err := exec.Command("sshd", "-t").CombinedOutput(); err != nil {
		rb.Rollback()
		return fmt.Errorf("sshd -t failed, changes rolled back: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if outT, err := runSSHDTestDump("root"); err != nil {
		rb.Rollback()
		return fmt.Errorf("sshd -T verification failed, changes rolled back: %w", err)
	} else {
		ports := parseAllSSHPortsFromConfig(string(outT))
		if len(ports) != 1 || ports[0] != port {
			rb.Rollback()
			return fmt.Errorf("sshd -T effective ports %v do not match %s, changes rolled back", ports, port)
		}
	}

	// Open new port in active UFW before restarting SSH to prevent mid-session lockout; clean up on rollback
	ufwActive := false
	ufwRuleAdded := false
	ufwCmd := exec.Command("ufw", "status")
	ufwCmd.Env = append(os.Environ(), "LC_ALL=C")
	if ufwStatus, err := ufwCmd.Output(); err == nil && strings.Contains(string(ufwStatus), "Status: active") {
		ufwActive = true
		alreadyAllowed := ufwHasAllowPortTCP(string(ufwStatus), port)
		if err := exec.Command("ufw", "prepend", "allow", port+"/tcp", "comment", "SSH").Run(); err != nil {
			if err := run("ufw", "allow", port+"/tcp", "comment", "SSH"); err != nil {
				rb.Rollback()
				return fmt.Errorf("failed to allow SSH port %s in active UFW: %w", port, err)
			}
		}
		ufwRuleAdded = !alreadyAllowed
		_ = run("ufw", "reload")
	}
	cleanupUFWOnRollback := func() {
		if ufwRuleAdded {
			deleteUFWSSHPort(port)
			_ = run("ufw", "reload")
		}
	}

	outActive, _ := exec.Command("systemctl", "is-active", "ssh.socket").Output()
	outEnabled, _ := exec.Command("systemctl", "is-enabled", "ssh.socket").Output()

	if isSSHSocketActive(string(outActive), string(outEnabled)) {
		sshWasActive := isServiceActive("ssh")
		sshdWasActive := !sshWasActive && isServiceActive("sshd")

		if err := os.MkdirAll("/etc/systemd/system/ssh.socket.d", 0755); err != nil {
			rb.Rollback()
			cleanupUFWOnRollback()
			return fmt.Errorf("failed to create ssh.socket.d: %w", err)
		}
		listenConfPath := "/etc/systemd/system/ssh.socket.d/listen.conf"
		overridePath := "/etc/systemd/system/ssh.socket.d/override.conf"
		data := fmt.Sprintf("[Socket]\nListenStream=\nListenStream=%s\n", port)
		if err := rb.WriteFile(listenConfPath, []byte(data), 0644); err != nil {
			rb.Rollback()
			cleanupUFWOnRollback()
			return fmt.Errorf("failed to write ssh.socket listen.conf: %w", err)
		}
		if err := rb.Remove(overridePath); err != nil {
			rb.Rollback()
			cleanupUFWOnRollback()
			return fmt.Errorf("failed to remove ssh.socket override.conf: %w", err)
		}

		// Restore all sshd_config and ssh.socket.d files BEFORE daemon-reload so Ubuntu 24.04
		// sshd-socket-generator regenerates addresses from the restored port configuration.
		rollbackSocket := func() {
			rb.Rollback()
			_ = run("systemctl", "daemon-reload")
			_ = exec.Command("systemctl", "restart", "ssh.socket").Run()
			if sshWasActive {
				_ = exec.Command("systemctl", "restart", "ssh").Run()
			} else if sshdWasActive {
				_ = exec.Command("systemctl", "restart", "sshd").Run()
			}
			cleanupUFWOnRollback()
		}

		if err := run("systemctl", "daemon-reload"); err != nil {
			rollbackSocket()
			return fmt.Errorf("systemctl daemon-reload failed: %w", err)
		}
		if err := run("systemctl", "restart", "ssh.socket"); err != nil {
			rollbackSocket()
			return fmt.Errorf("systemctl restart ssh.socket failed: %w", err)
		}
		if sshWasActive {
			if err := run("systemctl", "restart", "ssh"); err != nil {
				rollbackSocket()
				return fmt.Errorf("systemctl restart ssh failed: %w", err)
			}
		} else if sshdWasActive {
			if err := run("systemctl", "restart", "sshd"); err != nil {
				rollbackSocket()
				return fmt.Errorf("systemctl restart sshd failed: %w", err)
			}
		}
	} else {
		if err := restartSSHDaemon(); err != nil {
			rb.Rollback()
			_ = restartSSHDaemon()
			cleanupUFWOnRollback()
			return fmt.Errorf("failed to restart sshd/ssh: %w", err)
		}
	}

	if ufwActive && prevPort != "" && prevPort != port {
		deleteUFWSSHPort(prevPort)
		_ = run("ufw", "reload")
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

func setupSSHKey(key string) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}

	if _, err := os.Lstat("/root"); os.IsNotExist(err) {
		if err := os.MkdirAll("/root", 0700); err != nil {
			operationWarnings = true
			log.Printf("❌ Failed to create /root: %v\n", err)
			return
		}
	}
	if err := writeAuthorizedKeyToHome("/root", 0, 0, key); err != nil {
		operationWarnings = true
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
			operationWarnings = true
			log.Printf("❌ Failed to look up SUDO_USER %q: %v. Password auth will NOT be disabled!\n", sudoUser, err)
			return
		}
		uid, errU := strconv.Atoi(u.Uid)
		gid, errG := strconv.Atoi(u.Gid)
		if errU != nil || errG != nil {
			operationWarnings = true
			log.Printf("❌ Invalid UID/GID for SUDO_USER %q (%s:%s). Password auth will NOT be disabled!\n", sudoUser, u.Uid, u.Gid)
			return
		}
		if err := writeAuthorizedKeyToHome(u.HomeDir, uid, gid, key); err != nil {
			operationWarnings = true
			log.Printf("❌ Failed to install SSH key for sudo user %q: %v. Password auth will NOT be disabled!\n", sudoUser, err)
			return
		}
		hasSudoTarget = true
		checkUser = sudoUser
		checkHome = u.HomeDir
		checkUID = u.Uid
	}

	prevMainCfg, mainCfgErr := os.ReadFile("/etc/ssh/sshd_config")
	useDropIn := mainCfgErr != nil || hasActiveSSHDInclude(string(prevMainCfg))

	dropinPath := "/etc/ssh/sshd_config.d/00-disable-passwords.conf"
	legacyDropinPath := "/etc/ssh/sshd_config.d/99-disable-passwords.conf"

	var rb fileRollback

	if useDropIn {
		if err := os.MkdirAll("/etc/ssh/sshd_config.d", 0755); err != nil {
			operationWarnings = true
			log.Printf("⚠️ Failed to create /etc/ssh/sshd_config.d: %v\n", err)
			return
		}
		dropinCfg := "PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
		if err := rb.WriteFile(dropinPath, []byte(dropinCfg), 0644); err != nil {
			operationWarnings = true
			rb.Rollback()
			log.Printf("⚠️ Failed to write %s: %v\n", dropinPath, err)
			return
		}
		if err := rb.Remove(legacyDropinPath); err != nil {
			operationWarnings = true
			rb.Rollback()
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
							operationWarnings = true
							rb.Rollback()
							log.Printf("⚠️ Failed to update %s: %v\n", p, err)
							return
						}
					}
				}
			}
		}
	} else {
		if err := rb.Remove(dropinPath); err != nil {
			operationWarnings = true
			rb.Rollback()
			log.Printf("⚠️ Failed to remove %s: %v\n", dropinPath, err)
			return
		}
		if err := rb.Remove(legacyDropinPath); err != nil {
			operationWarnings = true
			rb.Rollback()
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
					operationWarnings = true
					rb.Rollback()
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
				operationWarnings = true
				rb.Rollback()
				log.Printf("⚠️ Failed to rewrite %s: %v\n", dropinPath, err)
				return
			}
		}
		if needMainCfgUpdate {
			fallbackMain := updateLegacySSHDPasswordAuth(string(prevMainCfg), false)
			if err := rb.WriteFile("/etc/ssh/sshd_config", []byte(fallbackMain), 0644); err != nil {
				operationWarnings = true
				rb.Rollback()
				log.Printf("⚠️ Failed to rewrite /etc/ssh/sshd_config: %v\n", err)
				return
			}
		}
		out, valErr = exec.Command("sshd", "-t").CombinedOutput()
	}

	if valErr != nil {
		operationWarnings = true
		rb.Rollback()
		log.Printf("❌ sshd -t failed, changes rolled back: %v (%s)\n", valErr, strings.TrimSpace(string(out)))
		return
	}

	outT, err := runSSHDTestDump(checkUser)
	if err != nil {
		operationWarnings = true
		rb.Rollback()
		log.Printf("⚠️ Keeping password authentication enabled because sshd -T failed: %v\n", err)
		return
	}
	if err := validateEffectiveSSHDKeyAuth(string(outT), hasSudoTarget); err != nil {
		operationWarnings = true
		rb.Rollback()
		log.Printf("⚠️ Keeping password authentication enabled to prevent lockout: %v\n", err)
		return
	}
	if err := validateEffectiveSSHDKeyFile(string(outT), checkHome, checkUser, checkUID); err != nil {
		operationWarnings = true
		rb.Rollback()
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
				operationWarnings = true
				rb.Rollback()
				_ = run("systemctl", "restart", activeUnit)
				log.Printf("⚠️ SSH restart failed, configuration changes rolled back: %v\n", err)
			}
		}
	} else {
		if err := restartSSHDaemon(); err != nil {
			operationWarnings = true
			rb.Rollback()
			_ = restartSSHDaemon()
			log.Printf("⚠️ SSH restart failed, configuration changes rolled back: %v\n", err)
		}
	}
}

func disableSSHSocket() {
	failed := false
	socketExists := exec.Command("systemctl", "cat", "ssh.socket").Run() == nil
	outActive, _ := exec.Command("systemctl", "is-active", "ssh.socket").Output()
	outEnabled, _ := exec.Command("systemctl", "is-enabled", "ssh.socket").Output()
	wasActive := strings.TrimSpace(string(outActive)) == "active"
	enState := strings.TrimSpace(string(outEnabled))
	wasEnabled := enState == "enabled" || enState == "enabled-runtime"
	sshWasActive := isServiceActive("ssh")
	sshdWasActive := !sshWasActive && isServiceActive("sshd")

	preservedPort := getCurrentSSHPort()

	var rb fileRollback
	if err := rb.Remove("/etc/systemd/system/ssh.socket.d/listen.conf"); err != nil {
		failed = true
		operationWarnings = true
		rb.Rollback()
		log.Printf("⚠️ Failed to remove ssh.socket listen.conf: %v\n", err)
		return
	}
	if err := rb.Remove("/etc/systemd/system/ssh.socket.d/override.conf"); err != nil {
		failed = true
		operationWarnings = true
		rb.Rollback()
		log.Printf("⚠️ Failed to remove ssh.socket override.conf: %v\n", err)
		return
	}

	rollbackSocket := func() {
		rb.Rollback()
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
			failed = true
			operationWarnings = true
			rollbackSocket()
			return
		}
	}
	// Disable ssh.socket AFTER enabling ssh/sshd because Ubuntu's ssh.service has [Install] Also=ssh.socket
	if socketExists || wasActive || wasEnabled {
		if err := run("systemctl", "disable", "--now", "ssh.socket"); err != nil {
			failed = true
		}
	}
	if err := run("systemctl", "daemon-reload"); err != nil {
		failed = true
	}

	if preservedPort != "" && getCurrentSSHPort() != preservedPort {
		if err := applySSHPort(preservedPort, ""); err != nil {
			log.Printf("⚠️ Failed to preserve SSH port %s in sshd_config, rolling back ssh.socket: %v\n", preservedPort, err)
			rollbackSocket()
			operationWarnings = true
		}
		return
	}
	if err := restartSSHDaemon(); err != nil {
		failed = true
		log.Printf("⚠️ Failed to start standalone sshd/ssh, rolling back ssh.socket: %v\n", err)
		rollbackSocket()
	}
	if failed {
		operationWarnings = true
	}
}
