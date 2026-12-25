//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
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
		log.Printf("⚠️ Invalid nf_conntrack_max value %q: %v", strings.TrimSpace(string(data)), err)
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

func cronServiceInstalled() (bool, error) {
	for _, unit := range []string{"cron.service", "crond.service"} {
		installed, err := isServiceInstalled(unit)
		if err != nil {
			return false, fmt.Errorf("inspect %s: %w", unit, err)
		}
		if installed {
			return true, nil
		}
	}
	return false, nil
}

func setupWarpWatchdog() {
	_, errCLI := exec.LookPath("warp-cli")
	_, errSvc := exec.LookPath("warp-svc")
	if errCLI != nil && errSvc != nil && !fileExists("/usr/bin/warp-svc") {
		failStep()
		fmt.Println("⚠️ " + T.WarpNotInstalled)
		return
	}

	installed, err := cronServiceInstalled()
	if err != nil {
		failStep()
		log.Printf("⚠️ Cannot determine cron service state: %v", err)
		return
	}
	if !installed {
		ensureAptUpdated()
		if err := aptInstall("cron"); err != nil {
			failStep()
			log.Printf("⚠️ Failed to install cron for WARP Watchdog: %v\n", err)
			return
		}
	}
	if out, err := exec.Command("systemctl", "enable", "--now", "cron").CombinedOutput(); err != nil {
		if fallbackOut, fallbackErr := exec.Command("systemctl", "enable", "--now", "crond").CombinedOutput(); fallbackErr != nil {
			failStep()
			log.Printf("⚠️ Failed to start cron (%v: %s) and crond (%v: %s)", err, strings.TrimSpace(string(out)), fallbackErr, strings.TrimSpace(string(fallbackOut)))
			return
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

// Keep the guard across reboots until the requested listener is verified.
const panelStartGuard = "/etc/systemd/system/x-ui.service.d/zz-fast-vps-setup-hold.conf"

func holdPanelStart(guard string) error {
	if err := os.MkdirAll(filepath.Dir(guard), 0755); err != nil {
		return err
	}
	config := fmt.Sprintf("[Unit]\nConditionPathExists=!%s\n", guard)
	var rb fileRollback
	if err := rb.WriteFile(guard, []byte(config), 0644); err != nil {
		return errors.Join(err, rb.Rollback())
	}
	return run("systemctl", "daemon-reload")
}

func setupPanel(user, pass, path string, public bool) (saved bool, scheme, host, wildcard string, err error) {
	if _, err := exec.LookPath("ss"); err != nil {
		if err := aptInstall("iproute2"); err != nil {
			return false, "", "", "", fmt.Errorf("install socket inspection tool: %w", err)
		}
	}
	saved, err = configurePanel(panelStartGuard, install3xUIOfficial, func() (bool, error) {
		fmt.Println("\n" + T.Finalizing)
		return finalConfig(user, pass, path, public)
	}, func() error {
		var err error
		scheme, host, wildcard, err = restartPanel(path, public)
		return err
	})
	return saved, scheme, host, wildcard, err
}

func configurePanel(guard string, install func() error, configure func() (bool, error), start func() error) (saved bool, err error) {
	if err := holdPanelStart(guard); err != nil {
		return false, fmt.Errorf("hold x-ui startup: %w", err)
	}
	defer func() {
		if err != nil {
			err = fmt.Errorf("x-ui setup incomplete (startup guard %s, retry setup to release it): %w", guard, err)
		}
	}()
	// An existing listener must stop before the installer changes its settings.
	active, err := isServiceActive("x-ui.service")
	if err != nil {
		return false, err
	}
	if active {
		if err := run("systemctl", "stop", "x-ui.service"); err != nil {
			return false, err
		}
	}
	if err := install(); err != nil {
		return false, err
	}
	saved, err = configure()
	if err != nil {
		return saved, err
	}
	if err := os.Remove(guard); err != nil {
		return saved, err
	}
	if err = run("systemctl", "daemon-reload"); err == nil {
		err = start()
	}
	if err != nil {
		holdErr := holdPanelStart(guard)
		stopErr := run("systemctl", "stop", "x-ui.service")
		return saved, errors.Join(err, holdErr, stopErr)
	}
	return saved, nil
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

func xuiDatabaseConfig() (dbFolder, dbType, dbDSN string) {
	merged := make(map[string]string)
	for _, envPath := range []string{"/etc/default/x-ui", "/etc/conf.d/x-ui", "/etc/sysconfig/x-ui"} {
		data, err := os.ReadFile(envPath)
		if err != nil {
			continue
		}
		for k, v := range parseEnvFileVars(string(data)) {
			if _, exists := merged[k]; !exists {
				merged[k] = v
			}
		}
	}
	get := func(key string) string {
		if v, ok := os.LookupEnv(key); ok {
			return strings.TrimSpace(v)
		}
		return strings.TrimSpace(merged[key])
	}
	dbFolder = get("XUI_DB_FOLDER")
	if dbFolder == "" {
		dbFolder = "/etc/x-ui"
	}
	switch strings.ToLower(get("XUI_DB_TYPE")) {
	case "postgres", "postgresql", "pg":
		dbType = "postgres"
	default:
		dbType = "sqlite"
	}
	dbDSN = get("XUI_DB_DSN")
	return dbFolder, dbType, dbDSN
}

const panelDBQueryTimeout = 5 * time.Second

func formatCmdFailure(err error, ctx context.Context, stderr string, secrets ...string) string {
	msg := redactSensitiveArgs(strings.TrimSpace(stderr), secrets...)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		if msg != "" {
			return fmt.Sprintf("timed out after %s (%s)", panelDBQueryTimeout, msg)
		}
		return fmt.Sprintf("timed out after %s", panelDBQueryTimeout)
	}
	if msg != "" {
		return fmt.Sprintf("%v (%s)", err, msg)
	}
	return err.Error()
}

func queryPostgresWebDomain(rawDSN string) (string, error) {
	if strings.TrimSpace(rawDSN) == "" {
		return "", fmt.Errorf("x-ui PostgreSQL backend is enabled (XUI_DB_TYPE=postgres) but XUI_DB_DSN is empty")
	}
	sanitizedDSN, password, hasPassword, err := sanitizePostgresDSN(rawDSN)
	if err != nil {
		return "", err
	}
	psqlPath, err := exec.LookPath("psql")
	if err != nil {
		return "", fmt.Errorf("cannot read x-ui PostgreSQL settings: psql not found: %w", err)
	}
	tmpDir, err := os.MkdirTemp("", "fast-vps-pg-*")
	if err != nil {
		return "", fmt.Errorf("create temp dir for PGPASSFILE: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	baseEnv := os.Environ()
	env := make([]string, 0, len(baseEnv)+2)
	for _, entry := range baseEnv {
		if strings.HasPrefix(entry, "PGPASSWORD=") || strings.HasPrefix(entry, "PGPASSFILE=") || strings.HasPrefix(entry, "PGCONNECT_TIMEOUT=") {
			continue
		}
		env = append(env, entry)
	}
	env = append(env, "PGCONNECT_TIMEOUT=5")

	if hasPassword {
		line, err := formatPgpassLine(password)
		if err != nil {
			return "", err
		}
		pgpassPath := filepath.Join(tmpDir, "pgpass")
		f, err := os.OpenFile(pgpassPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return "", fmt.Errorf("create PGPASSFILE: %w", err)
		}
		chmodErr := f.Chmod(0600)
		_, writeErr := f.WriteString(line)
		closeErr := f.Close()
		if err := errors.Join(chmodErr, writeErr, closeErr); err != nil {
			return "", fmt.Errorf("write PGPASSFILE: %w", err)
		}
		env = append(env, "PGPASSFILE="+pgpassPath)
	}

	ctx, cancel := context.WithTimeout(context.Background(), panelDBQueryTimeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, psqlPath, "-d", sanitizedDSN, "-w", "-X", "-A", "-t", "-q", "-c", "SELECT value FROM settings WHERE key='webDomain' LIMIT 1")
	cmd.Env = env
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("query x-ui PostgreSQL webDomain failed: %s", formatCmdFailure(err, ctx, stderr.String(), password, rawDSN))
	}
	return normalizePanelDomain(stdout.String())
}

func readPanelWebDomain(cliSettings map[string]string) (string, error) {
	if raw, ok := cliSettings["webDomain"]; ok {
		return normalizePanelDomain(raw)
	}
	dbFolder, dbType, dbDSN := xuiDatabaseConfig()
	if dbType == "postgres" {
		return queryPostgresWebDomain(dbDSN)
	}

	dbPath := filepath.Join(dbFolder, "x-ui.db")
	fi, statErr := os.Stat(dbPath)
	if statErr != nil {
		if !errors.Is(statErr, os.ErrNotExist) {
			return "", fmt.Errorf("cannot access x-ui SQLite database %s: %w", dbPath, statErr)
		}
		if fileExists("/usr/local/x-ui/x-ui") {
			ctx, cancel := context.WithTimeout(context.Background(), panelDBQueryTimeout)
			defer cancel()
			if out, err := exec.CommandContext(ctx, "/usr/local/x-ui/x-ui", "setting", "-show").Output(); err == nil {
				for _, line := range strings.Split(string(out), "\n") {
					if name, value, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && name == "webDomain" {
						return normalizePanelDomain(value)
					}
				}
			}
		}
		return "", nil
	}
	if fi.IsDir() {
		return "", fmt.Errorf("x-ui SQLite database path %s is a directory", dbPath)
	}

	var readerErrs []string
	if py, err := exec.LookPath("python3"); err == nil {
		const pyQuery = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); r=c.execute(\"SELECT value FROM settings WHERE key='webDomain' LIMIT 1\").fetchone(); sys.stdout.write(r[0] if r and r[0] else '')"
		ctx, cancel := context.WithTimeout(context.Background(), panelDBQueryTimeout)
		var stdout, stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, py, "-c", pyQuery, dbPath)
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		if runErr == nil {
			cancel()
			return normalizePanelDomain(stdout.String())
		}
		readerErrs = append(readerErrs, "python3: "+formatCmdFailure(runErr, ctx, stderr.String()))
		cancel()
	}
	if sq, err := exec.LookPath("sqlite3"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), panelDBQueryTimeout)
		var stdout, stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, sq, dbPath, "SELECT value FROM settings WHERE key='webDomain' LIMIT 1;")
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		if runErr == nil {
			cancel()
			return normalizePanelDomain(stdout.String())
		}
		readerErrs = append(readerErrs, "sqlite3: "+formatCmdFailure(runErr, ctx, stderr.String()))
		cancel()
	}
	if fileExists("/usr/local/x-ui/x-ui") {
		tmpDir, err := os.MkdirTemp("", "fast-vps-xui-*")
		if err != nil {
			readerErrs = append(readerErrs, "x-ui migrate-db: "+err.Error())
		} else {
			defer func() { _ = os.RemoveAll(tmpDir) }()
			dumpPath := filepath.Join(tmpDir, "dump.sql")
			ctx, cancel := context.WithTimeout(context.Background(), panelDBQueryTimeout)
			var stderr bytes.Buffer
			cmd := exec.CommandContext(ctx, "/usr/local/x-ui/x-ui", "migrate-db", "--src", dbPath, "--dump", dumpPath)
			cmd.Stderr = &stderr
			runErr := cmd.Run()
			if runErr != nil {
				readerErrs = append(readerErrs, "x-ui migrate-db: "+formatCmdFailure(runErr, ctx, stderr.String()))
				cancel()
			} else {
				cancel()
				data, readErr := os.ReadFile(dumpPath)
				if readErr != nil {
					readerErrs = append(readerErrs, "x-ui migrate-db: "+readErr.Error())
				} else if !strings.Contains(string(data), "COMMIT;") {
					readerErrs = append(readerErrs, "x-ui migrate-db: incomplete SQL dump")
				} else {
					val, _ := parseSQLiteDumpSetting(string(data), "webDomain")
					return normalizePanelDomain(val)
				}
			}
		}
	}
	if len(readerErrs) == 0 {
		return "", fmt.Errorf("cannot read x-ui SQLite settings from %s: no SQLite reader (python3, sqlite3, or x-ui migrate-db) is available", dbPath)
	}
	return "", fmt.Errorf("cannot read x-ui SQLite settings from %s: %s", dbPath, strings.Join(readerErrs, "; "))
}

func newPanelHTTPClient(tlsCfg *tls.Config) (*http.Client, *http.Transport) {
	// Use a direct connection and refuse redirects so the panel path stays local.
	transport := &http.Transport{TLSClientConfig: tlsCfg}
	client := &http.Client{
		Transport: transport,
		Timeout:   time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client, transport
}

func panelReadinessTargets(public bool) (string, []panelProbeTarget, error) {
	output, err := exec.Command("/usr/local/x-ui/x-ui", "setting", "-getCert").Output()
	if err != nil {
		return "", nil, fmt.Errorf("read x-ui certificate settings: %w", err)
	}
	cliSettings := make(map[string]string, 3)
	for _, line := range strings.Split(string(output), "\n") {
		name, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && (name == "cert" || name == "key" || name == "webDomain") {
			cliSettings[name] = strings.TrimSpace(value)
		}
	}
	certPath, hasCert := cliSettings["cert"]
	keyPath, hasKey := cliSettings["key"]
	if !hasCert || !hasKey || (certPath == "") != (keyPath == "") {
		return "", nil, fmt.Errorf("x-ui did not report complete TLS settings")
	}
	webDomain, err := readPanelWebDomain(cliSettings)
	if err != nil {
		return "", nil, err
	}
	var certPEM []byte
	if certPath != "" {
		certPEM, err = os.ReadFile(certPath)
		if err != nil {
			return "", nil, fmt.Errorf("read x-ui certificate: %w", err)
		}
	}
	return panelProbeTargets(certPEM, webDomain, public)
}

func panelOwnsListener(listeners []byte, pid, port string, public bool) bool {
	if !isValidPort(port) || pid == "" {
		return false
	}
	owner := "(\"x-ui\",pid=" + pid + ",fd="
	var matched bool
	for _, row := range strings.Split(string(listeners), "\n") {
		fields := strings.Fields(row)
		if len(fields) < 4 || fields[0] != "LISTEN" {
			continue
		}
		host, actualPort, err := net.SplitHostPort(fields[3])
		if err != nil || actualPort != port {
			continue
		}
		expectedAddress := host == "127.0.0.1"
		if public {
			expectedAddress = host == "0.0.0.0" || host == "*" || host == "::"
		}
		if len(fields) < 6 || !expectedAddress {
			return false
		}
		processes := strings.Join(fields[5:], " ")
		owners := strings.Count(processes, owner)
		if owners == 0 || owners != strings.Count(processes, ",pid=") {
			return false
		}
		matched = true
	}
	return matched
}

type panelHTTPStatusError struct {
	code        int
	contentType string
}

func (e *panelHTTPStatusError) Error() string {
	return fmt.Sprintf("x-ui web endpoint returned HTTP %d (%s)", e.code, e.contentType)
}

func probePanelPage(client *http.Client, rawURL, host string) error {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	probeHost := host
	if probeHost == "" {
		probeHost = "127.0.0.1"
	}
	if ip := net.ParseIP(probeHost); ip != nil && ip.To4() == nil {
		port := "3"
		if u, err := url.Parse(rawURL); err == nil && u.Port() != "" {
			port = u.Port()
		}
		req.Host = net.JoinHostPort(probeHost, port)
	} else {
		req.Host = probeHost
	}
	resp, err := client.Do(req)
	if err != nil {
		// Avoid printing the secret web base path from url.Error.
		return fmt.Errorf("x-ui web endpoint is unavailable")
	}
	defer resp.Body.Close()
	contentType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || contentType != "text/html" {
		return &panelHTTPStatusError{code: resp.StatusCode, contentType: contentType}
	}
	return nil
}

func restartPanel(path string, public bool) (string, string, string, error) {
	scheme, targets, err := panelReadinessTargets(public)
	if err != nil {
		return "", "", "", err
	}
	if err := run("systemctl", "restart", "x-ui"); err != nil {
		return "", "", "", err
	}
	endpointURL := scheme + "://127.0.0.1:3/" + path + "/"
	var readinessErr error
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		var matched panelProbeTarget
		matched, readinessErr = checkPanelReadinessTargets(targets, endpointURL, public)
		if readinessErr == nil {
			return scheme, matched.host, matched.wildcard, nil
		}
	}
	return "", "", "", fmt.Errorf("x-ui not ready: %w", readinessErr)
}

func checkPanelProcessAndSocket(public bool) error {
	out, err := exec.Command("systemctl", "show", "-p", "MainPID", "--value", "x-ui").Output()
	pid := strings.TrimSpace(string(out))
	n, pidErr := strconv.Atoi(pid)
	if err != nil || pidErr != nil || n <= 0 {
		return fmt.Errorf("x-ui has no running main process")
	}
	listeners, err := exec.Command("ss", "-H", "-ltnp", "sport", "=", ":3").Output()
	if err != nil || !panelOwnsListener(listeners, pid, "3", public) {
		return fmt.Errorf("x-ui does not own the expected listener on port 3")
	}
	return nil
}

func checkPanelServiceActive() error {
	active, err := isServiceActive("x-ui")
	if err != nil {
		return err
	}
	if !active {
		return fmt.Errorf("x-ui service is not active")
	}
	return nil
}

func checkPanelReadinessTargets(targets []panelProbeTarget, rawURL string, public bool) (panelProbeTarget, error) {
	if err := checkPanelProcessAndSocket(public); err != nil {
		return panelProbeTarget{}, err
	}
	var lastErr error
	for _, target := range targets {
		client, transport := newPanelHTTPClient(target.tlsCfg)
		err := probePanelPage(client, rawURL, target.host)
		transport.CloseIdleConnections()
		if err == nil {
			if err := checkPanelServiceActive(); err != nil {
				return panelProbeTarget{}, err
			}
			return target, nil
		}
		lastErr = err
		var statusErr *panelHTTPStatusError
		if !errors.As(err, &statusErr) {
			break
		}
	}
	return panelProbeTarget{}, lastErr
}

func checkPanelReadiness(client *http.Client, rawURL, host string, public bool) error {
	if err := checkPanelProcessAndSocket(public); err != nil {
		return err
	}
	if err := probePanelPage(client, rawURL, host); err != nil {
		return err
	}
	return checkPanelServiceActive()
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
	if err := os.MkdirAll("/etc/modules-load.d", 0755); err != nil {
		failStep()
		log.Printf("⚠️ Failed to create /etc/modules-load.d: %v\n", err)
	} else if err := os.WriteFile("/etc/modules-load.d/bbr.conf", []byte("tcp_bbr\n"), 0644); err != nil {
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
	if err := configureFail2BanSSH("/etc/fail2ban/jail.d/sshd.local", sshPort, true); err != nil {
		failStep()
		log.Printf("⚠️ Failed to configure Fail2Ban: %v", err)
	}
}

func configureFail2BanSSH(jailPath, sshPort string, install bool) error {
	existing, err := os.ReadFile(jailPath)
	if err != nil && !(install && errors.Is(err, os.ErrNotExist)) {
		return err
	}
	var config string
	if install {
		config = ensureFail2BanSSHDConfig(string(existing), sshPort)
	} else {
		config, _ = updateFail2BanSSHPort(string(existing), sshPort)
		if config == string(existing) {
			return nil
		}
	}
	wasActive, err := isServiceActive("fail2ban")
	if err != nil {
		return err
	}
	wasEnabled := false
	if install {
		wasEnabled, err = isServiceEnabled("fail2ban")
		if err != nil {
			return err
		}
	}

	var rb fileRollback
	if config != string(existing) {
		if err := rb.WriteFile(jailPath, []byte(config), 0644); err != nil {
			return errors.Join(err, rb.Rollback())
		}
	}
	if err := run("fail2ban-client", "-t"); err != nil {
		return errors.Join(err, rb.Rollback())
	}
	enabledChanged := false
	if install && !wasEnabled {
		if err := run("systemctl", "enable", "fail2ban"); err != nil {
			var disableErr error
			if nowEnabled, stateErr := isServiceEnabled("fail2ban"); stateErr != nil {
				disableErr = errors.Join(stateErr, run("systemctl", "disable", "fail2ban"))
			} else if nowEnabled {
				disableErr = run("systemctl", "disable", "fail2ban")
			}
			return errors.Join(err, disableErr, rb.Rollback())
		}
		enabledChanged = true
	}
	if !install && !wasActive {
		return nil
	}
	if err := run("systemctl", "restart", "fail2ban"); err != nil {
		var rollbackErrs []error
		if !wasActive {
			rollbackErrs = append(rollbackErrs, run("systemctl", "stop", "fail2ban"))
		}
		if enabledChanged {
			rollbackErrs = append(rollbackErrs, run("systemctl", "disable", "fail2ban"))
		}
		if restoreErr := rb.Rollback(); restoreErr != nil {
			rollbackErrs = append(rollbackErrs, restoreErr)
		} else if wasActive {
			rollbackErrs = append(rollbackErrs, run("systemctl", "restart", "fail2ban"))
		}
		return errors.Join(append([]error{err}, rollbackErrs...)...)
	}
	return nil
}

func syncFail2BanSSHPort(sshPort string) {
	if err := configureFail2BanSSH("/etc/fail2ban/jail.d/sshd.local", sshPort, false); err != nil {
		failStep()
		log.Printf("⚠️ Failed to sync Fail2Ban SSH port: %v", err)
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

type resolvSnapshot struct {
	path string
	kind string // "none", "symlink", "regular"
	link string
	data []byte
	perm os.FileMode
}

func snapshotResolvConf(resolvPath string) (resolvSnapshot, error) {
	snap := resolvSnapshot{path: resolvPath, kind: "none"}
	fi, err := os.Lstat(resolvPath)
	if err != nil {
		if os.IsNotExist(err) {
			return snap, nil
		}
		return snap, err
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		linkDest, readErr := os.Readlink(resolvPath)
		if readErr != nil {
			return snap, readErr
		}
		snap.kind = "symlink"
		snap.link = linkDest
	case fi.Mode().IsRegular():
		data, readErr := os.ReadFile(resolvPath)
		if readErr != nil {
			return snap, readErr
		}
		snap.kind = "regular"
		snap.data = data
		snap.perm = fi.Mode().Perm()
	default:
		return snap, fmt.Errorf("refusing to modify non-regular %s (%s)", resolvPath, fi.Mode())
	}
	return snap, nil
}

func (s resolvSnapshot) equal(other resolvSnapshot) bool {
	return s.kind == other.kind && s.link == other.link && s.perm == other.perm && bytes.Equal(s.data, other.data)
}

func (s resolvSnapshot) restore() error {
	switch s.kind {
	case "symlink":
		return replaceResolvSymlink(s.link, s.path)
	case "regular":
		return replaceResolvFile(s.path, s.data, s.perm)
	case "none":
		if err := os.Remove(s.path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func replaceResolvFile(dest string, data []byte, perm os.FileMode) error {
	file, err := os.CreateTemp(filepath.Dir(dest), ".fast-vps-resolv-*")
	if err != nil {
		return err
	}
	tmp := file.Name()
	_, writeErr := file.Write(data)
	chmodErr := file.Chmod(perm)
	closeErr := file.Close()
	if err := errors.Join(writeErr, chmodErr, closeErr); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	if err := os.Rename(tmp, dest); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	return nil
}

func replaceResolvSymlink(target, dest string) error {
	for i := 0; i < 5; i++ {
		suffix, err := generateRandomString(12)
		if err != nil {
			return err
		}
		tmp := filepath.Join(filepath.Dir(dest), ".fast-vps-resolv-"+suffix)
		if err := os.Symlink(target, tmp); err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return err
		}
		if err := os.Rename(tmp, dest); err != nil {
			return errors.Join(err, os.Remove(tmp))
		}
		return nil
	}
	return fmt.Errorf("could not create a unique temporary resolv.conf symlink")
}

const dnsVerificationTimeout = 5 * time.Second

func resolvedOwnsStub(listeners, server, pid string) bool {
	owner := ",pid=" + pid + ",fd="
	var udp, tcp bool
	for _, line := range strings.Split(listeners, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		host, port, err := net.SplitHostPort(fields[4])
		host, _, _ = strings.Cut(host, "%")
		if err != nil || host != server || port != "53" {
			continue
		}
		_, processes, _ := strings.Cut(line, "users:")
		if owners := strings.Count(processes, owner); owners == 0 || owners != strings.Count(processes, ",pid=") {
			return false
		}
		udp = udp || (fields[0] == "udp" && fields[1] == "UNCONN")
		tcp = tcp || (fields[0] == "tcp" && fields[1] == "LISTEN")
	}
	return udp && tcp
}

func verifyResolvedStub(ctx context.Context, server string) error {
	out, err := exec.CommandContext(ctx, "systemctl", "show", "-p", "MainPID", "--value", "systemd-resolved.service").Output()
	if err != nil {
		return fmt.Errorf("read systemd-resolved MainPID: %w", err)
	}
	pid := strings.TrimSpace(string(out))
	n, err := strconv.Atoi(pid)
	if err != nil || n <= 0 {
		return fmt.Errorf("systemd-resolved has no running main process")
	}
	sockets, err := exec.CommandContext(ctx, "ss", "-H", "-luntp", "sport", "=", ":53").Output()
	if err != nil {
		return fmt.Errorf("inspect DNS listeners with ss (iproute2): %w", err)
	}
	if !resolvedOwnsStub(string(sockets), server, pid) {
		return fmt.Errorf("systemd-resolved does not own both UDP and TCP listeners on %s", net.JoinHostPort(server, "53"))
	}
	return nil
}

func verifyDNSResolution(resolvPath string) error {
	return verifyResolvServers(resolvPath, queryDNSSocket)
}

func verifyResolvServers(resolvPath string, query func(context.Context, string) error) error {
	config, err := os.ReadFile(resolvPath)
	if err != nil {
		return fmt.Errorf("read DNS servers from %s: %w", resolvPath, err)
	}
	servers := parseResolvConfServers(string(config))
	if len(servers) == 0 {
		return fmt.Errorf("no valid nameserver in %s", resolvPath)
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsVerificationTimeout)
	defer cancel()

	for _, server := range servers {
		if server == "127.0.0.53" || server == "127.0.0.54" {
			if err := verifyResolvedStub(ctx, server); err != nil {
				return err
			}
		}
	}

	var failures []error
	for i, server := range servers {
		deadline, _ := ctx.Deadline()
		timeout := time.Until(deadline) / time.Duration(len(servers)-i)
		attempt, done := context.WithTimeout(ctx, timeout)
		endpoint := net.JoinHostPort(server, "53")
		err := query(attempt, endpoint)
		done()
		if err == nil {
			return nil
		}
		failures = append(failures, fmt.Errorf("DNS query to %s: %w", endpoint, err))
	}
	return errors.Join(failures...)
}

func queryDNSSocket(ctx context.Context, endpoint string) error {
	var dialer net.Dialer
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, endpoint)
		},
	}
	// NS lookups go to DNS even if a probe name appears in /etc/hosts.
	var lastErr error
	for _, host := range []string{"cloudflare.com.", "google.com."} {
		records, err := resolver.LookupNS(ctx, host)
		if err == nil && len(records) > 0 {
			return nil
		}
		if err == nil {
			err = fmt.Errorf("empty NS response for %s", host)
		}
		lastErr = err
	}
	return lastErr
}

func restoreResolvIfChanged(snap resolvSnapshot) error {
	cur, err := snapshotResolvConf(snap.path)
	if err == nil && snap.equal(cur) {
		return nil
	}
	return snap.restore()
}

func rollbackSystemdResolved(wasActive, wasEnabled, enabledChanged, startAttempted bool) error {
	var errs []error
	if !wasEnabled {
		nowEnabled, stateErr := isServiceEnabled("systemd-resolved")
		if stateErr != nil {
			errs = append(errs, stateErr)
		}
		if enabledChanged || stateErr != nil || nowEnabled {
			errs = append(errs, run("systemctl", "disable", "systemd-resolved"))
		}
	}
	if wasActive {
		if startAttempted {
			errs = append(errs, run("systemctl", "restart", "systemd-resolved"))
		}
	} else {
		nowActive, stateErr := isServiceActive("systemd-resolved")
		if stateErr != nil {
			errs = append(errs, stateErr)
		}
		if startAttempted || stateErr != nil || nowActive {
			errs = append(errs, run("systemctl", "stop", "systemd-resolved"))
		}
	}
	return errors.Join(errs...)
}

func configureDNSWithState(dnsConfPath, resolvPath, mode string, snap resolvSnapshot, wasActive, wasEnabled, installed bool, resolveTarget func() (string, error), verify func(string) error) error {
	resolvChanged := false
	enabledChanged := false
	startAttempted := installed
	var rb fileRollback
	rollback := func() error {
		var errs []error
		if resolvChanged || installed {
			if err := restoreResolvIfChanged(snap); err != nil {
				errs = append(errs, err)
			}
		}
		if err := rb.Rollback(); err != nil {
			errs = append(errs, err)
		}
		if err := rollbackSystemdResolved(wasActive, wasEnabled, enabledChanged, startAttempted); err != nil {
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	}

	if err := os.MkdirAll(filepath.Dir(dnsConfPath), 0755); err != nil {
		return errors.Join(fmt.Errorf("create %s: %w", filepath.Dir(dnsConfPath), err), rollback())
	}
	if err := rb.WriteFile(dnsConfPath, []byte(buildDNSConfig(mode)), 0644); err != nil {
		return errors.Join(fmt.Errorf("write %s: %w", dnsConfPath, err), rollback())
	}
	if !wasEnabled {
		if err := run("systemctl", "enable", "systemd-resolved"); err != nil {
			return errors.Join(err, rollback())
		}
		enabledChanged = true
	}
	startAttempted = true
	if err := run("systemctl", "restart", "systemd-resolved"); err != nil {
		return errors.Join(err, rollback())
	}

	targetResolv, err := resolveTarget()
	if err != nil {
		return errors.Join(err, rollback())
	}
	cur, curErr := snapshotResolvConf(resolvPath)
	if curErr != nil {
		return errors.Join(curErr, rollback())
	}
	if cur.kind != "symlink" || cur.link != targetResolv {
		if err := replaceResolvSymlink(targetResolv, resolvPath); err != nil {
			if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
				err = fmt.Errorf("%s is protected against replacement (check immutable flag and permissions): %w", resolvPath, err)
			}
			return errors.Join(fmt.Errorf("update %s symlink: %w", resolvPath, err), rollback())
		}
		resolvChanged = true
	}
	if err := verify(resolvPath); err != nil {
		return errors.Join(err, rollback())
	}
	return nil
}

func installAndConfigureDNS(dnsConfPath, resolvPath, mode string, unitInstalled bool, install func() error, resolveTarget func() (string, error), verify func(string) error) error {
	snap, err := snapshotResolvConf(resolvPath)
	if err != nil {
		return err
	}
	if unitInstalled {
		wasActive, err := isServiceActive("systemd-resolved")
		if err != nil {
			return err
		}
		wasEnabled, err := isServiceEnabled("systemd-resolved")
		if err != nil {
			return err
		}
		return configureDNSWithState(dnsConfPath, resolvPath, mode, snap, wasActive, wasEnabled, false, resolveTarget, verify)
	}
	if err := install(); err != nil {
		errs := []error{fmt.Errorf("install systemd-resolved: %w", err), restoreResolvIfChanged(snap)}
		if nowInstalled, stateErr := isServiceInstalled("systemd-resolved.service"); stateErr != nil {
			errs = append(errs, stateErr)
		} else if nowInstalled {
			errs = append(errs, rollbackSystemdResolved(false, false, false, false))
		}
		return errors.Join(errs...)
	}
	return configureDNSWithState(dnsConfPath, resolvPath, mode, snap, false, false, true, resolveTarget, verify)
}

func setupDNS(mode string) {
	if _, err := exec.LookPath("ss"); err != nil {
		if err := aptInstall("iproute2"); err != nil {
			failStep()
			log.Printf("⚠️ Failed to install iproute2 for DNS listener verification: %v\n", err)
			return
		}
	}
	if !backupResolvConf() {
		return
	}
	unitInstalled, err := isServiceInstalled("systemd-resolved.service")
	if err != nil {
		failStep()
		log.Printf("⚠️ Failed to check systemd-resolved.service state: %v\n", err)
		return
	}
	install := func() error {
		return aptInstall("systemd-resolved")
	}
	resolveTarget := func() (string, error) {
		targetResolv := "/run/systemd/resolve/stub-resolv.conf"
		if !waitForFile(targetResolv, 3*time.Second) {
			if fileExists("/run/systemd/resolve/resolv.conf") {
				return "/run/systemd/resolve/resolv.conf", nil
			}
			return "", fmt.Errorf("systemd-resolved stub-resolv.conf not found, leaving /etc/resolv.conf unchanged")
		}
		return targetResolv, nil
	}
	if err := installAndConfigureDNS("/etc/systemd/resolved.conf.d/dns.conf", "/etc/resolv.conf", mode, unitInstalled, install, resolveTarget, verifyDNSResolution); err != nil {
		failStep()
		log.Printf("⚠️ Failed to configure DNS: %v\n", err)
	}
}
