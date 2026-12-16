//go:build linux

package main

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

var aptUpdated bool
var operationWarnings bool

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		operationWarnings = true
		log.Printf("⚠️ Command '%s %s' failed: %v\n", name, strings.Join(args, " "), err)
		return err
	}
	return nil
}

func aptUpdate() error {
	_ = os.Setenv("DEBIAN_FRONTEND", "noninteractive")
	if err := run("apt-get", "-o", "DPkg::Lock::Timeout=60", "update"); err != nil {
		return err
	}
	aptUpdated = true
	return nil
}

func ensureAptUpdated() {
	if !aptUpdated {
		_ = aptUpdate()
	}
}

func aptInstall(pkgs ...string) error {
	_ = os.Setenv("DEBIAN_FRONTEND", "noninteractive")
	args := []string{
		"-o", "DPkg::Lock::Timeout=60",
		"install", "-y",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
	}
	args = append(args, pkgs...)
	return run("apt-get", args...)
}

func aptDistUpgrade() {
	if err := aptUpdate(); err != nil {
		return
	}
	_ = run("apt-get",
		"-o", "DPkg::Lock::Timeout=60",
		"dist-upgrade", "-y",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
	)
	_ = run("apt-get", "-o", "DPkg::Lock::Timeout=60", "autoremove", "-y")
}

func isServiceActive(unit string) bool {
	out, err := exec.Command("systemctl", "is-active", unit).Output()
	return err == nil && strings.TrimSpace(string(out)) == "active"
}

func enableAndRestartService(unit string) error {
	if err := run("systemctl", "enable", unit); err != nil {
		return err
	}
	return run("systemctl", "restart", unit)
}

func waitForFile(path string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fi, err := os.Stat(path); err == nil && !fi.IsDir() {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir()
}

func main() {
	if _, err := os.Stat("/etc/debian_version"); os.IsNotExist(err) {
		log.Fatalf("❌ Error: This script is only intended for Debian / Ubuntu! / Ошибка: Этот скрипт предназначен только для Debian / Ubuntu!")
	}
	if os.Getuid() != 0 {
		log.Fatalf("❌ Error: root required / Ошибка: требуется root (sudo)")
	}

	reader := bufio.NewReader(os.Stdin)

	for {
		fmt.Print(ruMsgs.LangSelect)
		lang, err := readLine(reader)
		if err != nil {
			fmt.Println("\n" + ruMsgs.ExitMsg)
			return
		}
		switch strings.TrimSpace(lang) {
		case "1":
			T = ruMsgs
		case "2":
			T = enMsgs
		default:
			continue
		}
		break
	}

	fmt.Println("\n" + T.MenuHeader)
	for _, opt := range T.MenuOptions {
		fmt.Println(opt)
	}
	fmt.Println(T.MenuOption0)

	var chosen map[string]bool
	for {
		fmt.Print("\n" + T.SelectComponents)
		selection, err := readLine(reader)
		if err != nil {
			fmt.Println("\n" + T.ExitMsg)
			return
		}
		if strings.TrimSpace(selection) == "0" {
			fmt.Println(T.ExitMsg)
			return
		}
		var ok bool
		chosen, ok = parseSelection(selection, len(T.MenuOptions))
		if !ok {
			fmt.Println("⚠️ " + T.InvalidSelection)
			continue
		}
		break
	}

	changeSSHPortChoice := chosen["1"]
	setupSSHKeyChoice := chosen["2"]
	configureUFWChoice := chosen["3"]
	install3xUI := chosen["4"]
	installTelemtChoice := chosen["5"]
	installWarpWatchdogChoice := chosen["6"]
	enableBBRChoice := chosen["7"]
	installFail2BanChoice := chosen["8"]
	setupDNSChoice := chosen["9"]
	disableSSHSocketChoice := chosen["10"]
	updateSystemChoice := chosen["11"]
	setupSwapChoice := chosen["12"]

	initialSSHPort := getCurrentSSHPort()
	sshPort := initialSSHPort
	if changeSSHPortChoice {
		for {
			fmt.Print(T.SSHPortPrompt)
			input, err := readLine(reader)
			if err != nil {
				fmt.Println("\n" + T.ExitMsg)
				return
			}
			input = strings.TrimSpace(input)
			if input == "" {
				fmt.Println("⚠️ " + T.SSHPortEmpty)
				continue
			}
			if !isValidPort(input) {
				fmt.Println("⚠️ " + T.InvalidSSHPort)
				continue
			}
			portNum, _ := strconv.Atoi(input)
			normPort := strconv.Itoa(portNum)
			if isReservedSSHPort(normPort) {
				fmt.Printf("⚠️ %s (%s)\n", T.SSHPortConflict, normPort)
				continue
			}
			sshPort = normPort
			break
		}
	}

	sshKey := ""
	if setupSSHKeyChoice {
		for {
			fmt.Print(T.EnterSSHKey)
			input, err := readLine(reader)
			if err != nil {
				fmt.Println("\n" + T.ExitMsg)
				return
			}
			sshKey = strings.TrimSpace(input)
			if sshKey == "" {
				fmt.Println("⚠️ " + T.SSHKeyEmpty)
				continue
			}
			if !isValidSSHPublicKey(sshKey) {
				fmt.Println("⚠️ " + T.InvalidSSHKey)
				continue
			}
			break
		}
	}

	var secretPath, adminUser, adminPass string
	if install3xUI {
		var err error
		secretPath, err = generateRandomString(12)
		if err != nil {
			log.Fatalf("❌ Failed to generate secret path: %v", err)
		}
		adminUser, err = generateRandomString(8)
		if err != nil {
			log.Fatalf("❌ Failed to generate admin username: %v", err)
		}
		adminPass, err = generateRandomString(14)
		if err != nil {
			log.Fatalf("❌ Failed to generate admin password: %v", err)
		}
	}

	if setupSwapChoice {
		fmt.Println("\n" + T.InstallingSwap)
		setupSwap()
	}

	if updateSystemChoice {
		fmt.Println("\n" + T.SystemUpdate)
		aptDistUpgrade()
		fmt.Println("\n" + T.InstallingTools)
		installBasicUtilities()
	} else if configureUFWChoice || installFail2BanChoice || setupDNSChoice || install3xUI || installTelemtChoice {
		ensureAptUpdated()
		fmt.Println("\n" + T.InstallingTools)
		installBasicUtilities()
	}

	if enableBBRChoice || install3xUI || installTelemtChoice {
		fmt.Println("\n" + T.Ulimits)
		for3xUI := install3xUI || fileExists("/usr/local/x-ui/x-ui")
		forTelemt := installTelemtChoice || fileExists("/usr/local/bin/telemt") || fileExists("/usr/bin/telemt") || fileExists("/etc/systemd/system/telemt.service")
		setUlimits(for3xUI, forTelemt)
	}

	if enableBBRChoice {
		fmt.Println("\n" + T.InstallingBBR)
		enableBBR()
	}

	portChanged := false
	if changeSSHPortChoice {
		fmt.Println("\n" + T.SSHChange + sshPort)
		if err := applySSHPort(sshPort, initialSSHPort); err != nil {
			operationWarnings = true
			log.Printf("⚠️ %s: %v\n", T.SSHPortApplyFailed, err)
			sshPort = getCurrentSSHPort()
		} else {
			portChanged = sshPort != initialSSHPort
		}
	}

	if disableSSHSocketChoice {
		fmt.Println("\n" + T.DisablingSocket)
		disableSSHSocket()
		sshPort = getCurrentSSHPort()
	}

	if setupSSHKeyChoice {
		fmt.Println("\n" + T.InstallingSSHKey)
		setupSSHKey(sshKey)
	}

	if setupDNSChoice {
		fmt.Println("\n" + T.InstallingDNS)
		setupDNS()
	}

	if configureUFWChoice {
		fmt.Println("\n" + T.UFWSetup)
		stalePort := ""
		if portChanged {
			stalePort = initialSSHPort
		}
		has3xUI := install3xUI || fileExists("/usr/local/x-ui/x-ui")
		hasTelemt := installTelemtChoice || fileExists("/usr/local/bin/telemt") || fileExists("/usr/bin/telemt") || fileExists("/etc/systemd/system/telemt.service")
		if !configureUFW(sshPort, stalePort, has3xUI, hasTelemt) {
			operationWarnings = true
		}
	}

	if install3xUI || installTelemtChoice {
		_ = exec.Command("systemctl", "enable", "--now", "systemd-timesyncd").Run()
	}

	if installFail2BanChoice {
		fmt.Println("\n" + T.InstallingF2B)
		installFail2Ban(sshPort)
	} else if portChanged {
		syncFail2BanSSHPort(sshPort)
	}

	xuiDownloadOK := false
	if install3xUI {
		fmt.Println("\n" + T.Installing3x)
		if err := install3xUIOfficial(); err != nil {
			operationWarnings = true
			log.Printf("❌ 3x-ui installation failed: %v\n", err)
		} else {
			xuiDownloadOK = true
		}
	}

	if installTelemtChoice {
		fmt.Println("\n" + T.InstallingTelemt)
		if err := installTelemt(); err != nil {
			operationWarnings = true
			log.Printf("❌ telemt installation failed: %v\n", err)
		}
	}

	xuiConfiguredOK := false
	if install3xUI && xuiDownloadOK {
		fmt.Println("\n" + T.Finalizing)
		if err := finalConfig(adminUser, adminPass, secretPath); err != nil {
			operationWarnings = true
			log.Printf("❌ 3x-ui configuration failed: %v\n", err)
		} else {
			xuiConfiguredOK = true
		}
	}

	if installWarpWatchdogChoice {
		fmt.Println("\n" + T.InstallingWarp)
		setupWarpWatchdog()
	}

	if configureUFWChoice || enableBBRChoice || install3xUI || installTelemtChoice {
		tuneConntrack()
	}

	if configureUFWChoice || enableBBRChoice || install3xUI || installTelemtChoice || installFail2BanChoice || installWarpWatchdogChoice {
		configureJournald()
	}

	fmt.Println("\n" + strings.Repeat("=", 50))
	if operationWarnings {
		fmt.Println(T.CompletedWithWarnings)
	} else {
		fmt.Println(T.Success)
	}
	fmt.Println(strings.Repeat("=", 50))
	if xuiConfiguredOK {
		ip := getIP()
		fmt.Printf("%s: %s\n", T.URL, formatPanelURL(ip, secretPath))
		fmt.Printf("%s:  %s\n", T.Login, adminUser)
		fmt.Printf("%s: %s\n", T.Password, adminPass)
		fmt.Println(strings.Repeat("-", 50))
	}
	fmt.Printf("%s: %s\n", T.SSHPort, sshPort)
	fmt.Println(strings.Repeat("=", 50))
	if xuiConfiguredOK {
		fmt.Println(T.XUICommand)
		fmt.Println(T.PanelSecurityNotice)
	}

	if updateSystemChoice || enableBBRChoice {
		fmt.Println("\n" + T.RebootNotice)
	}
}
