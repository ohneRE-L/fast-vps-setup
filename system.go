//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func installBasicUtilities() {
	if err := aptInstall("curl", "wget", "jq", "socat", "tar", "unzip", "ca-certificates"); err != nil {
		failStep()
	}
	optional := []string{"htop", "iftop", "iotop", "net-tools", "dnsutils"}
	batchArgs := append([]string{
		"-o", "DPkg::Lock::Timeout=60",
		"install", "-y",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
	}, optional...)
	_ = os.Setenv("DEBIAN_FRONTEND", "noninteractive")
	cmd := exec.Command("apt-get", batchArgs...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		for _, pkg := range optional {
			_ = aptInstall(pkg)
		}
	}
}

func hasZram() bool {
	if data, err := os.ReadFile("/proc/swaps"); err == nil {
		return hasZramContent(string(data))
	}
	if out, err := exec.Command("swapon", "--show").Output(); err == nil {
		return hasZramContent(string(out))
	}
	return false
}

func applySwappiness(val int) {
	if err := os.MkdirAll("/etc/sysctl.d", 0755); err != nil {
		warnStep()
		log.Printf("⚠️ Failed to create /etc/sysctl.d: %v\n", err)
		return
	}
	content := fmt.Sprintf("vm.swappiness=%d\n", val)
	if err := os.WriteFile("/etc/sysctl.d/99-swap.conf", []byte(content), 0644); err != nil {
		warnStep()
		log.Printf("⚠️ Failed to write /etc/sysctl.d/99-swap.conf: %v\n", err)
	} else {
		_ = run("sysctl", "-w", fmt.Sprintf("vm.swappiness=%d", val))
	}
}

func ensureFstabSwap() {
	fstab, err := os.ReadFile("/etc/fstab")
	if err != nil && !os.IsNotExist(err) {
		warnStep()
		log.Printf("⚠️ Failed to read /etc/fstab: %v\n", err)
		return
	}
	updated, changed := ensureFstabSwapContent(string(fstab))
	if !changed {
		return
	}
	f, err := os.OpenFile("/etc/fstab", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		warnStep()
		log.Printf("⚠️ Failed to open /etc/fstab for writing: %v\n", err)
		return
	}
	if _, err := f.WriteString(updated[len(string(fstab)):]); err != nil {
		warnStep()
		log.Printf("⚠️ Failed to write to /etc/fstab: %v\n", err)
	}
	if err := f.Close(); err != nil {
		warnStep()
		log.Printf("⚠️ Failed to close /etc/fstab: %v", err)
	}
}

func precreateSwapfile() error {
	f, err := os.OpenFile("/swapfile", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove("/swapfile")
		return err
	}
	if err := os.Chmod("/swapfile", 0600); err != nil {
		_ = os.Remove("/swapfile")
		return err
	}
	// Disable CoW on Btrfs before allocating extents (best-effort; ignored on ext4/xfs)
	_ = exec.Command("chattr", "+C", "/swapfile").Run()
	return nil
}

func activateNewSwapfile() (permDenied bool, err error) {
	if err := os.Chmod("/swapfile", 0600); err != nil {
		return false, fmt.Errorf("chmod 0600 failed: %w", err)
	}
	if out, err := exec.Command("mkswap", "/swapfile").CombinedOutput(); err != nil {
		return false, fmt.Errorf("mkswap failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("swapon", "/swapfile").CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		denied := isSwapPermissionDenied(msg) || isSwapPermissionDenied(err.Error())
		return denied, fmt.Errorf("swapon failed: %w (%s)", err, msg)
	}
	return false, nil
}

func setupSwap() {
	if hasZram() {
		markStep(stepSkipped)
		return
	}
	out, err := exec.Command("swapon", "--show").Output()
	if err != nil {
		failStep()
		log.Printf("⚠️ Cannot determine active swap: %v", err)
		return
	}
	if strings.TrimSpace(string(out)) != "" {
		if hasFstabSwapEntry(string(out)) {
			ensureFstabSwap()
		}
		applySwappiness(10)
		return
	}

	fi, err := os.Lstat("/swapfile")
	if err != nil && !os.IsNotExist(err) {
		failStep()
		log.Printf("⚠️ Cannot inspect /swapfile: %v", err)
		return
	}
	replace := err == nil
	if replace {
		if !fi.Mode().IsRegular() {
			failStep()
			log.Printf("⚠️ /swapfile is not a regular file (%s)", fi.Mode())
			return
		}
		if out, err := exec.Command("blkid", "-p", "-o", "value", "-s", "TYPE", "/swapfile").Output(); err != nil || strings.TrimSpace(string(out)) != "swap" {
			failStep()
			log.Println("⚠️ Existing /swapfile is not confirmed as swap")
			return
		}
		if err := os.Chmod("/swapfile", 0600); err != nil {
			failStep()
			log.Printf("⚠️ Failed to secure /swapfile: %v", err)
			return
		}
		swOut, err := exec.Command("swapon", "/swapfile").CombinedOutput()
		if err == nil {
			ensureFstabSwap()
			applySwappiness(10)
			return
		}
		msg := strings.TrimSpace(string(swOut))
		if isSwapPermissionDenied(msg) || isSwapPermissionDenied(err.Error()) {
			failStep()
			log.Printf("⚠️ Swap activation is not permitted in this environment (%s)", msg)
			return
		}
		log.Printf("Existing /swapfile cannot be activated (%v: %s), checking replacement space...", err, msg)
	}

	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err != nil || st.Bsize <= 0 {
		failStep()
		log.Printf("⚠️ Cannot determine free disk space on / (block size %d): %v", st.Bsize, err)
		return
	}
	freeBytes := uint64(st.Bavail) * uint64(st.Bsize)
	if freeBytes < 3584<<20 {
		failStep()
		log.Printf("⚠️ Insufficient free disk space on / (%d MiB free, need 3584 MiB)", freeBytes>>20)
		return
	}

	var backup string
	if replace {
		dir, err := os.MkdirTemp("/", ".fast-vps-swap-")
		if err != nil {
			failStep()
			log.Printf("⚠️ Cannot create swap backup directory: %v", err)
			return
		}
		defer os.Remove(dir)
		backup = dir + "/swapfile"
		if err := os.Rename("/swapfile", backup); err != nil {
			failStep()
			log.Printf("⚠️ Cannot back up /swapfile: %v", err)
			return
		}
	}
	if err := createSwap(); err != nil {
		failStep()
		log.Printf("⚠️ Swap setup failed: %v", err)
		if replace {
			if err := os.Rename(backup, "/swapfile"); err != nil {
				log.Printf("❌ Could not restore /swapfile from %s: %v", backup, err)
			}
		}
		return
	}
	if replace {
		if err := os.Remove(backup); err != nil {
			warnStep()
			log.Printf("⚠️ Failed to remove old swap file: %v", err)
		}
	}
	ensureFstabSwap()
	applySwappiness(10)
}

func createSwap() error {
	if err := precreateSwapfile(); err != nil {
		return err
	}
	if err := exec.Command("fallocate", "-l", "2G", "/swapfile").Run(); err == nil {
		denied, err := activateNewSwapfile()
		if err == nil {
			return nil
		}
		if denied {
			_ = os.Remove("/swapfile")
			return err
		}
		log.Printf("Swap activation after fallocate failed (%v), retrying with dd...", err)
	}
	if err := os.Remove("/swapfile"); err != nil {
		return err
	}
	if err := precreateSwapfile(); err != nil {
		return err
	}
	if err := run("dd", "if=/dev/zero", "of=/swapfile", "bs=1M", "count=2048", "status=none"); err != nil {
		_ = os.Remove("/swapfile")
		return err
	}
	if _, err := activateNewSwapfile(); err != nil {
		_ = os.Remove("/swapfile")
		return err
	}
	return nil
}

func setUlimits(for3xUI, forTelemt bool) {
	var nrOpen uint64
	if nrData, err := os.ReadFile("/proc/sys/fs/nr_open"); err == nil {
		if parsed, pErr := strconv.ParseUint(strings.TrimSpace(string(nrData)), 10, 64); pErr == nil && parsed > 0 {
			nrOpen = parsed
		}
	}

	var rLimit syscall.Rlimit
	hardLimit := parseOptimalNofileHardLimit(0, nrOpen)
	canPersistPAMLimits := true
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rLimit); err == nil {
		origMax := rLimit.Max
		hardLimit = parseOptimalNofileHardLimit(origMax, nrOpen)
		softTarget := uint64(65535)
		if hardLimit < softTarget {
			softTarget = hardLimit
		}
		target := rLimit
		if target.Cur < softTarget {
			target.Cur = softTarget
		}
		if target.Max < hardLimit {
			target.Max = hardLimit
		}
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &target); err != nil {
			// Unprivileged containers (e.g. LXC without CAP_SYS_RESOURCE) reject raising rlim_max
			// even when host /proc/sys/fs/nr_open is higher. Clamp persisted limits to origMax so
			// session required pam_limits.so does not reject future SSH logins with EPERM.
			hardLimit = clampNofileAfterSetrlimitFailure(origMax, nrOpen)
			if hardLimit == 0 {
				canPersistPAMLimits = false
			}
			fallbackCur := uint64(65535)
			if hardLimit < fallbackCur {
				fallbackCur = hardLimit
			}
			if rLimit.Cur < fallbackCur {
				fallback := syscall.Rlimit{Cur: fallbackCur, Max: origMax}
				if err2 := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &fallback); err2 != nil {
					warnStep()
					log.Printf("⚠️ Failed to set RLIMIT_NOFILE: %v\n", err2)
					canPersistPAMLimits = false
				}
			}
		}
	}

	softLimit := uint64(65535)
	if hardLimit < softLimit {
		softLimit = hardLimit
	}
	sysdSoft := uint64(1024)
	if hardLimit < sysdSoft {
		sysdSoft = hardLimit
	}

	if canPersistPAMLimits && hardLimit > 0 {
		if err := os.MkdirAll("/etc/security/limits.d", 0755); err != nil {
			warnStep()
			log.Printf("⚠️ Failed to create /etc/security/limits.d: %v\n", err)
		} else {
			content := fmt.Sprintf("* soft nofile %d\n* hard nofile %d\nroot soft nofile %d\nroot hard nofile %d\n", softLimit, hardLimit, softLimit, hardLimit)
			if err := os.WriteFile("/etc/security/limits.d/99-custom.conf", []byte(content), 0644); err != nil {
				warnStep()
				log.Printf("⚠️ Failed to write /etc/security/limits.d/99-custom.conf: %v\n", err)
			}
		}
	}

	if err := os.MkdirAll("/etc/systemd/system.conf.d", 0755); err != nil {
		warnStep()
		log.Printf("⚠️ Failed to create /etc/systemd/system.conf.d: %v\n", err)
	} else {
		// Keep default soft limit at 1024 for legacy select() daemons while never downgrading the hard limit.
		sysdContent := fmt.Sprintf("[Manager]\nDefaultLimitNOFILE=%d:%d\n", sysdSoft, hardLimit)
		if err := os.WriteFile("/etc/systemd/system.conf.d/99-limits.conf", []byte(sysdContent), 0644); err != nil {
			warnStep()
			log.Printf("⚠️ Failed to write /etc/systemd/system.conf.d/99-limits.conf: %v\n", err)
		}
	}

	writeServiceLimit := func(unit string) {
		dir := "/etc/systemd/system/" + unit + ".d"
		if err := os.MkdirAll(dir, 0755); err != nil {
			warnStep()
			log.Printf("⚠️ Failed to create %s: %v\n", dir, err)
			return
		}
		cfg := fmt.Sprintf("[Service]\nLimitNOFILE=%d:%d\n", softLimit, hardLimit)
		if err := os.WriteFile(dir+"/99-limits.conf", []byte(cfg), 0644); err != nil {
			warnStep()
			log.Printf("⚠️ Failed to write %s/99-limits.conf: %v\n", dir, err)
		}
	}
	if for3xUI {
		writeServiceLimit("x-ui.service")
	}
	if forTelemt {
		writeServiceLimit("telemt.service")
	}
	_ = run("systemctl", "daemon-reload")
}

func tuneConntrack() {
	conntrackPath := "/proc/sys/net/netfilter/nf_conntrack_max"
	data, err := os.ReadFile(conntrackPath)
	if err != nil {
		markStep(stepSkipped)
		return
	}

	curMax, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || curMax <= 0 {
		warnStep()
		return
	}

	memData, _ := os.ReadFile("/proc/meminfo")
	targetMax := parseOptimalConntrackMax(string(memData), curMax)
	curBuckets := 0
	if bData, bErr := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_buckets"); bErr == nil {
		if b, parseErr := strconv.Atoi(strings.TrimSpace(string(bData))); parseErr == nil && b > 0 {
			curBuckets = b
		}
	}
	hashsize := parseOptimalConntrackHashsize(targetMax, curBuckets)

	if err := os.MkdirAll("/etc/modules-load.d", 0755); err != nil {
		failStep()
		log.Printf("⚠️ Failed to create /etc/modules-load.d: %v\n", err)
	} else if err := os.WriteFile("/etc/modules-load.d/conntrack.conf", []byte("nf_conntrack\n"), 0644); err != nil {
		failStep()
		log.Printf("⚠️ Failed to write /etc/modules-load.d/conntrack.conf: %v\n", err)
	}

	if err := os.MkdirAll("/etc/modprobe.d", 0755); err != nil {
		failStep()
		log.Printf("⚠️ Failed to create /etc/modprobe.d: %v\n", err)
	} else if err := os.WriteFile("/etc/modprobe.d/conntrack.conf", []byte(fmt.Sprintf("options nf_conntrack hashsize=%d\n", hashsize)), 0644); err != nil {
		failStep()
		log.Printf("⚠️ Failed to write /etc/modprobe.d/conntrack.conf: %v\n", err)
	}

	if err := os.WriteFile("/sys/module/nf_conntrack/parameters/hashsize", []byte(strconv.Itoa(hashsize)+"\n"), 0644); err != nil {
		warnStep()
		log.Printf("⚠️ Failed to apply conntrack hashsize: %v\n", err)
	}

	conntrackCfg := fmt.Sprintf(`# Stateful firewall conntrack optimizations
net.netfilter.nf_conntrack_max = %d
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
net.netfilter.nf_conntrack_tcp_timeout_close_wait = 30
net.netfilter.nf_conntrack_tcp_timeout_fin_wait = 30
`, targetMax)

	if err := os.MkdirAll("/etc/sysctl.d", 0755); err != nil {
		failStep()
		log.Printf("⚠️ Failed to create /etc/sysctl.d: %v\n", err)
		return
	}
	if err := os.WriteFile("/etc/sysctl.d/99-conntrack.conf", []byte(conntrackCfg), 0644); err != nil {
		failStep()
		log.Printf("⚠️ Failed to write /etc/sysctl.d/99-conntrack.conf: %v\n", err)
		return
	}
	_ = run("sysctl", "-p", "/etc/sysctl.d/99-conntrack.conf")
}

func deleteUFWSSHPort(oldPort string) {
	if oldPort == "" || !isValidPort(oldPort) || isReservedSSHPort(oldPort) {
		return
	}
	p, _ := strconv.Atoi(oldPort)
	norm := strconv.Itoa(p)
	_ = exec.Command("ufw", "delete", "allow", norm+"/tcp").Run()
	if norm == "22" {
		_ = exec.Command("ufw", "delete", "allow", "22").Run()
		_ = exec.Command("ufw", "delete", "allow", "OpenSSH").Run()
	}
}

func allowSSHPort(port string) error {
	if err := exec.Command("ufw", "prepend", "allow", port+"/tcp", "comment", "SSH").Run(); err == nil {
		return nil
	}
	return run("ufw", "insert", "1", "allow", port+"/tcp", "comment", "SSH")
}

func configureUFW(sshPort, prevSSHPort string, allow3xUI, allowTelemt bool) bool {
	ok := true
	if err := aptInstall("ufw"); err != nil {
		log.Printf("⚠️ Failed to install ufw: %v\n", err)
		return false
	}
	if err := verifySSHPort(sshPort); err != nil {
		log.Printf("❌ Aborting firewall changes: %v", err)
		return false
	}
	if err := allowSSHPort(sshPort); err != nil {
		log.Printf("❌ Cannot allow SSH port %s in UFW: %v", sshPort, err)
		return false
	}
	if err := run("ufw", "default", "deny", "incoming"); err != nil {
		log.Printf("⚠️ Failed to set ufw default deny incoming: %v\n", err)
		return false
	}
	if err := run("ufw", "default", "allow", "outgoing"); err != nil {
		log.Printf("⚠️ Failed to set ufw default allow outgoing: %v\n", err)
		return false
	}

	if prevSSHPort != "" && prevSSHPort != sshPort {
		deleteUFWSSHPort(prevSSHPort)
	}

	if allow3xUI || allowTelemt {
		if err := run("ufw", "allow", "443", "comment", "VPN"); err != nil {
			ok = false
		}
	}
	if allow3xUI {
		if err := run("ufw", "allow", "10443/tcp", "comment", "SUBSCRIPTION"); err != nil {
			ok = false
		}
	}
	if allowTelemt {
		if err := run("ufw", "allow", "8443/tcp", "comment", "telemt"); err != nil {
			ok = false
		}
	}
	_ = run("ufw", "deny", "9000", "comment", "nginx")
	_ = run("ufw", "deny", "40000", "comment", "warp")
	if err := run("ufw", "--force", "enable"); err != nil {
		log.Printf("⚠️ Failed to enable UFW: %v\n", err)
		ok = false
	}
	return ok
}

func downloadScriptToTemp(rawURL string) (string, error) {
	client := newHTTPClient(30 * time.Second)
	resp, err := client.Get(rawURL)
	if err != nil {
		return "", fmt.Errorf("download failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected HTTP status %d for %s", resp.StatusCode, rawURL)
	}
	const maxScriptBytes = 5 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxScriptBytes+1))
	if err != nil {
		return "", fmt.Errorf("failed reading script body: %w", err)
	}
	if int64(len(data)) > maxScriptBytes {
		return "", fmt.Errorf("downloaded script from %s exceeds %d bytes limit", rawURL, maxScriptBytes)
	}
	if !isValidScriptContent(data) {
		return "", fmt.Errorf("downloaded content from %s is empty or not a valid shell script", rawURL)
	}

	tmpFile, err := os.CreateTemp("", "fast-vps-script-*.sh")
	if err != nil {
		return "", fmt.Errorf("failed creating temp script: %w", err)
	}
	tmpPath := tmpFile.Name()
	if err := tmpFile.Chmod(0700); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("failed setting permissions on temp script: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("failed writing temp script: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("failed closing temp script: %w", err)
	}
	return tmpPath, nil
}

func installTelemt() error {
	tmpPath, err := downloadScriptToTemp("https://raw.githubusercontent.com/telemt/telemt/main/install.sh")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmpPath) }()
	return run("sh", tmpPath, "--port", "8443")
}

func setupWarpWatchdog() {
	_, errCLI := exec.LookPath("warp-cli")
	_, errSvc := exec.LookPath("warp-svc")
	if errCLI != nil && errSvc != nil && !fileExists("/usr/bin/warp-svc") {
		failStep()
		fmt.Println("⚠️ " + T.WarpNotInstalled)
		return
	}

	if exec.Command("systemctl", "cat", "cron.service").Run() != nil && exec.Command("systemctl", "cat", "crond.service").Run() != nil {
		ensureAptUpdated()
		if err := aptInstall("cron"); err != nil {
			failStep()
			log.Printf("⚠️ Failed to install cron for WARP Watchdog: %v\n", err)
		}
	}
	if err := exec.Command("systemctl", "enable", "--now", "cron").Run(); err != nil {
		if fallbackErr := exec.Command("systemctl", "enable", "--now", "crond").Run(); fallbackErr != nil {
			failStep()
		}
	}

	script := `#!/bin/bash
set -u

LOG_FILE="/var/log/warp-watchdog.log"
WARP_PORT="40000"

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" >> "$LOG_FILE"
}

# Проверяем, слушает ли warp-svc порт 40000
if ss -lntp | grep -qE ":${WARP_PORT}[[:space:]].*warp-svc"; then
    # Порт слушается, WARP в порядке
    exit 0
else
    log "⚠️  Порт $WARP_PORT не слушается или процесс warp-svc не отвечает. Перезапускаем WARP..."

    # Перезапускаем сервис WARP
    systemctl restart warp-svc

    # Небольшая пауза, чтобы сервис успел запуститься
    sleep 10

    # Повторная проверка
    if ss -lntp | grep -qE ":${WARP_PORT}[[:space:]].*warp-svc"; then
        log "✅ После перезапуска WARP порт $WARP_PORT снова в порядке."
    else
        log "❌ Критическая ошибка: WARP не смог запуститься или порт $WARP_PORT не открылся."
    fi
fi
`
	if err := os.MkdirAll("/usr/local/bin", 0755); err != nil {
		failStep()
		log.Printf("⚠️ Failed to create /usr/local/bin: %v\n", err)
		return
	}
	if err := os.WriteFile("/usr/local/bin/warp-watchdog.sh", []byte(script), 0755); err != nil {
		failStep()
		log.Printf("⚠️ Failed to write /usr/local/bin/warp-watchdog.sh: %v\n", err)
		return
	}
	if err := os.Chmod("/usr/local/bin/warp-watchdog.sh", 0755); err != nil {
		failStep()
		log.Printf("⚠️ Failed to chmod /usr/local/bin/warp-watchdog.sh: %v\n", err)
		return
	}

	if err := os.MkdirAll("/etc/cron.d", 0755); err != nil {
		failStep()
		log.Printf("⚠️ Failed to create /etc/cron.d: %v\n", err)
	} else {
		cronJob := "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n* * * * * root flock -n /run/warp-watchdog.lock /usr/local/bin/warp-watchdog.sh >/dev/null 2>&1\n"
		if err := os.WriteFile("/etc/cron.d/warp-watchdog", []byte(cronJob), 0644); err != nil {
			failStep()
			log.Printf("⚠️ Failed to write /etc/cron.d/warp-watchdog: %v\n", err)
		}
	}

	if err := os.MkdirAll("/etc/logrotate.d", 0755); err != nil {
		warnStep()
		log.Printf("⚠️ Failed to create /etc/logrotate.d: %v\n", err)
	} else {
		logrotateCfg := "/var/log/warp-watchdog.log {\n    weekly\n    rotate 4\n    compress\n    missingok\n    notifempty\n}\n"
		if err := os.WriteFile("/etc/logrotate.d/warp-watchdog", []byte(logrotateCfg), 0644); err != nil {
			warnStep()
			log.Printf("⚠️ Failed to write /etc/logrotate.d/warp-watchdog: %v\n", err)
		}
	}
}

// The upstream installer restarts x-ui before returning. Hold starts until
// the private listener has been written and read back.
func holdPanelStart() (func() error, error) {
	const dir = "/run/systemd/system/x-ui.service.d"
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	guard, err := os.CreateTemp(dir, "fast-vps-*.conf")
	if err != nil {
		return nil, err
	}
	release := func() error {
		if err := os.Remove(guard.Name()); err != nil {
			return err
		}
		return run("systemctl", "daemon-reload")
	}
	_, writeErr := fmt.Fprintf(guard, "[Unit]\nConditionPathExists=!%s\n", guard.Name())
	closeErr := guard.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return nil, errors.Join(err, release())
	}
	if err := run("systemctl", "daemon-reload"); err != nil {
		return nil, errors.Join(err, release())
	}
	return release, nil
}

func setupPanel(user, pass, path string, public bool) (saved bool, err error) {
	var release func() error
	if !public {
		release, err = holdPanelStart()
		if err != nil {
			return false, err
		}
		defer func() {
			if release != nil {
				err = errors.Join(err, release())
			}
		}()
	}
	if err := install3xUIOfficial(); err != nil {
		return false, err
	}
	fmt.Println("\n" + T.Finalizing)
	saved, err = finalConfig(user, pass, path, public)
	if err != nil {
		if !public && release != nil {
			if restoreErr := enforcePanelPrivate(); restoreErr != nil {
				log.Printf("⚠️ Could not confirm 3x-ui private listenIP 127.0.0.1 (%v); keeping systemd start hold in place\n", restoreErr)
				release = nil
			}
		}
		return saved, err
	}
	if release != nil {
		err = release()
		release = nil
		if err != nil {
			return saved, err
		}
	}
	return saved, restartPanel()
}

func enforcePanelPrivate() error {
	const binary = "/usr/local/x-ui/x-ui"
	if !fileExists(binary) {
		return fmt.Errorf("%s not found", binary)
	}
	if out, err := exec.Command(binary, "setting", "-listenIP", "127.0.0.1").CombinedOutput(); err != nil {
		return fmt.Errorf("set listenIP 127.0.0.1: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	settings, err := exec.Command(binary, "setting", "-show", "-getListen").Output()
	if err != nil {
		return fmt.Errorf("read x-ui settings: %w", err)
	}
	if !hasOutputLine(string(settings), "listenIP: 127.0.0.1") {
		return fmt.Errorf("x-ui did not confirm listenIP: 127.0.0.1")
	}
	return nil
}

func install3xUIOfficial() error {
	tmpPath, err := downloadScriptToTemp("https://raw.githubusercontent.com/mhsanaei/3x-ui/master/install.sh")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmpPath) }()

	cmd := exec.Command("bash", tmpPath)
	cmd.Stdin = strings.NewReader("n\n")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func hasOutputLine(output, want string) bool {
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

func verifyPanelSettings(output, path, listen string) error {
	for _, line := range []string{"port: 3", "webBasePath: " + path, "listenIP: " + listen} {
		if !hasOutputLine(output, line) {
			return fmt.Errorf("x-ui did not confirm the requested port, base path and listen IP")
		}
	}
	return nil
}

// Return credential persistence separately so a later restart failure cannot hide a changed password.
func finalConfig(user, pass, path string, public bool) (bool, error) {
	const binary = "/usr/local/x-ui/x-ui"
	if !waitForFile(binary, 30*time.Second) {
		return false, fmt.Errorf("%s not found after installation", binary)
	}
	listen := "127.0.0.1"
	if public {
		listen = "0.0.0.0"
	}
	fullPath := "/" + path + "/"
	out, err := exec.Command(binary, "setting", "-username", user, "-password", pass, "-port", "3", "-webBasePath", fullPath, "-listenIP", listen).CombinedOutput()
	saved := hasOutputLine(string(out), "Username and password updated successfully")
	if err != nil {
		return saved, fmt.Errorf("x-ui setting failed: %w (%s)", err, redactSensitiveArgs(strings.TrimSpace(string(out)), user, pass, path))
	}
	if !saved || !hasOutputLine(string(out), "Port set successfully: 3") ||
		!hasOutputLine(string(out), "Base URI path set successfully") {
		return saved, fmt.Errorf("x-ui did not confirm all settings")
	}
	settings, err := exec.Command(binary, "setting", "-show", "-getListen").Output()
	if err != nil {
		return saved, fmt.Errorf("read x-ui settings: %w", err)
	}
	if err := verifyPanelSettings(string(settings), fullPath, listen); err != nil {
		return saved, err
	}
	if !fileExists("/usr/bin/x-ui") {
		if fileExists("/usr/local/x-ui/x-ui.sh") {
			_ = os.Remove("/usr/bin/x-ui")
			if err := os.Symlink("/usr/local/x-ui/x-ui.sh", "/usr/bin/x-ui"); err != nil {
				warnStep()
				log.Printf("⚠️ Failed to create /usr/bin/x-ui symlink: %v\n", err)
			}
		} else {
			warnStep()
			log.Println("⚠️ /usr/local/x-ui/x-ui.sh not found; 'x-ui' CLI shortcut may be unavailable")
		}
	}
	return saved, nil
}

func restartPanel() error {
	if err := run("systemctl", "restart", "x-ui"); err != nil {
		return err
	}
	for i := 0; i < 20; i++ {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:3", 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			if isServiceActive("x-ui") {
				return nil
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("x-ui service or panel listener on port 3 is unavailable")
}

func getOptimalTCPBufferMax() int {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 8388608
	}
	return parseOptimalTCPBuffer(string(data))
}

func configureJournald() {
	if err := os.MkdirAll("/etc/systemd/journald.conf.d", 0755); err != nil {
		failStep()
		log.Printf("⚠️ Failed to create /etc/systemd/journald.conf.d: %v\n", err)
		return
	}
	cfg := "[Journal]\nSystemMaxUse=200M\nMaxRetentionSec=7day\n"
	if err := os.WriteFile("/etc/systemd/journald.conf.d/99-fast-vps.conf", []byte(cfg), 0644); err != nil {
		failStep()
		log.Printf("⚠️ Failed to write /etc/systemd/journald.conf.d/99-fast-vps.conf: %v\n", err)
		return
	}
	_ = run("systemctl", "restart", "systemd-journald")
}

func enableBBR() {
	if err := run("modprobe", "tcp_bbr"); err != nil {
		warnStep()
		log.Printf("⚠️ modprobe tcp_bbr failed (kernel may lack tcp_bbr or run inside container): %v\n", err)
	}
	_ = os.MkdirAll("/etc/modules-load.d", 0755)
	if err := os.WriteFile("/etc/modules-load.d/bbr.conf", []byte("tcp_bbr\n"), 0644); err != nil {
		failStep()
		log.Printf("⚠️ Failed to write /etc/modules-load.d/bbr.conf: %v\n", err)
	}

	maxBuf := getOptimalTCPBufferMax()

	sysctlSettings := fmt.Sprintf(`# Network BBR, BDP, UDP & TFO Optimizations
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3
net.core.rmem_default = 262144
net.core.wmem_default = 262144
net.core.rmem_max = %d
net.core.wmem_max = %d
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_rmem = 4096 87380 %d
net.ipv4.tcp_wmem = 4096 65536 %d
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_notsent_lowat = 16384

# Socket reuse and connection queues
net.ipv4.tcp_timestamps = 1
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 30
net.core.somaxconn = 4096
net.ipv4.tcp_max_syn_backlog = 4096

# Keepalive for idle tunnels and long sessions
net.ipv4.tcp_keepalive_time = 600
net.ipv4.tcp_keepalive_intvl = 60
net.ipv4.tcp_keepalive_probes = 3
`, maxBuf, maxBuf, maxBuf, maxBuf)

	if err := os.MkdirAll("/etc/sysctl.d", 0755); err != nil {
		failStep()
		log.Printf("⚠️ Failed to create /etc/sysctl.d: %v\n", err)
		return
	}
	if err := os.WriteFile("/etc/sysctl.d/99-bbr.conf", []byte(sysctlSettings), 0644); err != nil {
		failStep()
		log.Printf("⚠️ Failed to write /etc/sysctl.d/99-bbr.conf: %v\n", err)
		return
	}
	if err := run("sysctl", "-p", "/etc/sysctl.d/99-bbr.conf"); err != nil {
		failStep()
		log.Printf("⚠️ sysctl -p /etc/sysctl.d/99-bbr.conf failed; BBR may not be supported on this kernel: %v\n", err)
	}
	if avail, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control"); err == nil {
		if !strings.Contains(string(avail), "bbr") {
			warnStep()
			log.Printf("⚠️ Kernel does not list 'bbr' in tcp_available_congestion_control (%s)\n", strings.TrimSpace(string(avail)))
		}
	}
}

func installFail2Ban(sshPort string) {
	if err := aptInstall("fail2ban", "python3-systemd"); err != nil {
		failStep()
		log.Printf("⚠️ Failed to install fail2ban: %v\n", err)
		return
	}
	if err := os.MkdirAll("/etc/fail2ban/jail.d", 0755); err != nil {
		failStep()
		log.Printf("⚠️ Failed to create /etc/fail2ban/jail.d: %v\n", err)
		return
	}
	const jailPath = "/etc/fail2ban/jail.d/sshd.local"
	existing, err := os.ReadFile(jailPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		failStep()
		log.Printf("⚠️ Failed to read existing %s: %v\n", jailPath, err)
		return
	}
	jailConfig := ensureFail2BanSSHDConfig(string(existing), sshPort)
	if err := os.WriteFile(jailPath, []byte(jailConfig), 0644); err != nil {
		failStep()
		log.Printf("⚠️ Failed to write %s: %v\n", jailPath, err)
		return
	}
	if err := enableAndRestartService("fail2ban"); err != nil {
		failStep()
		log.Printf("⚠️ Failed to enable/restart fail2ban: %v\n", err)
	}
}

func syncFail2BanSSHPort(sshPort string) {
	jailPath := "/etc/fail2ban/jail.d/sshd.local"
	data, err := os.ReadFile(jailPath)
	if err != nil {
		warnStep()
		log.Printf("⚠️ Cannot read %s: %v", jailPath, err)
		return
	}
	updated, changed := updateFail2BanSSHPort(string(data), sshPort)
	if !changed {
		return
	}
	if err := os.WriteFile(jailPath, []byte(updated), 0644); err != nil {
		failStep()
		log.Printf("⚠️ Failed to update SSH port in %s: %v\n", jailPath, err)
		return
	}
	if isServiceActive("fail2ban") {
		if err := run("systemctl", "restart", "fail2ban"); err != nil {
			failStep()
		}
	}
}

func backupResolvConf() bool {
	if _, err := os.Lstat("/etc/resolv.conf.bak"); !os.IsNotExist(err) {
		return true
	}
	fi, statErr := os.Lstat("/etc/resolv.conf")
	if statErr != nil || !fi.Mode().IsRegular() {
		return true
	}
	data, readErr := os.ReadFile("/etc/resolv.conf")
	if readErr != nil {
		failStep()
		log.Printf("⚠️ Failed to read /etc/resolv.conf for backup: %v\n", readErr)
		return false
	}
	if writeErr := os.WriteFile("/etc/resolv.conf.bak", data, 0644); writeErr != nil {
		failStep()
		log.Printf("⚠️ Failed to back up /etc/resolv.conf: %v\n", writeErr)
		return false
	}
	return true
}

func setupDNS() {
	if !backupResolvConf() {
		return
	}
	if err := exec.Command("systemctl", "cat", "systemd-resolved.service").Run(); err != nil {
		if err := aptInstall("systemd-resolved"); err != nil {
			failStep()
			log.Printf("⚠️ Failed to install systemd-resolved: %v\n", err)
			return
		}
	}
	config := "[Resolve]\nDNS=1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 2606:4700:4700::1111 2606:4700:4700::1001 2001:4860:4860::8888 2001:4860:4860::8844\nFallbackDNS=1.0.0.1 8.8.4.4\nDNSStubListener=yes\n"
	if err := os.MkdirAll("/etc/systemd/resolved.conf.d", 0755); err != nil {
		failStep()
		log.Printf("⚠️ Failed to create /etc/systemd/resolved.conf.d: %v\n", err)
		return
	}
	if err := os.WriteFile("/etc/systemd/resolved.conf.d/dns.conf", []byte(config), 0644); err != nil {
		failStep()
		log.Printf("⚠️ Failed to write /etc/systemd/resolved.conf.d/dns.conf: %v\n", err)
		return
	}
	if err := enableAndRestartService("systemd-resolved"); err != nil {
		failStep()
		log.Printf("⚠️ Failed to enable/restart systemd-resolved: %v\n", err)
		return
	}

	targetResolv := "/run/systemd/resolve/stub-resolv.conf"
	if !waitForFile(targetResolv, 3*time.Second) {
		if fileExists("/run/systemd/resolve/resolv.conf") {
			targetResolv = "/run/systemd/resolve/resolv.conf"
		} else {
			log.Println("⚠️ systemd-resolved stub-resolv.conf not found, leaving /etc/resolv.conf unchanged")
			failStep()
			return
		}
	}
	if linkDest, err := os.Readlink("/etc/resolv.conf"); err == nil && linkDest == targetResolv {
		return
	}
	if fi, err := os.Lstat("/etc/resolv.conf"); err == nil && fi.Mode().IsRegular() {
		_ = exec.Command("chattr", "-i", "/etc/resolv.conf").Run()
	}

	tmpLink := "/etc/resolv.conf.fast-vps-tmp"
	_ = os.Remove(tmpLink)
	if err := os.Symlink(targetResolv, tmpLink); err != nil {
		failStep()
		log.Printf("⚠️ Failed to create temp symlink for /etc/resolv.conf: %v\n", err)
		return
	}
	if err := os.Rename(tmpLink, "/etc/resolv.conf"); err != nil {
		_ = os.Remove(tmpLink)
		failStep()
		log.Printf("⚠️ Failed to update /etc/resolv.conf symlink: %v\n", err)
	}
}
