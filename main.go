//go:build linux

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var aptUpdated bool

type stepStatus int

const (
	stepOK stepStatus = iota
	stepSkipped
	stepWarning
	stepFailed
)

type stepResult struct {
	label  string
	status stepStatus
}

// CLI operations run sequentially. Keep the highest severity for each step.
var results []stepResult

func beginStep(label string) {
	results = append(results, stepResult{label: label})
}

func markStep(status stepStatus) {
	if len(results) == 0 {
		return
	}
	current := &results[len(results)-1]
	if status > current.status {
		current.status = status
	}
}

func warnStep() { markStep(stepWarning) }
func failStep() { markStep(stepFailed) }

func printResults() int {
	worst := stepOK
	for _, result := range results {
		worst = max(worst, result.status)
	}
	exitCode := 0
	switch worst {
	case stepFailed:
		fmt.Println(T.CompletedWithErrors)
		exitCode = 1
	case stepWarning:
		fmt.Println(T.CompletedWithWarnings)
		exitCode = 2
	default:
		fmt.Println(T.Success)
	}
	icons := [...]string{"✅", "⏭", "⚠️", "❌"}
	for _, result := range results {
		fmt.Println(icons[result.status], result.label)
	}
	return exitCode
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		warnStep()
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
		failStep()
		return
	}
	if err := run("apt-get",
		"-o", "DPkg::Lock::Timeout=60",
		"dist-upgrade", "-y",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
	); err != nil {
		failStep()
		return
	}
	_ = run("apt-get", "-o", "DPkg::Lock::Timeout=60", "autoremove", "-y")
}

func isServiceActive(unit string) (bool, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("systemctl", "is-active", unit)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		exitCode = exitErr.ExitCode()
	}
	return parseServiceActiveState(stdout.String(), stderr.String(), exitCode, err)
}

func isServiceEnabled(unit string) (bool, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("systemctl", "is-enabled", unit)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		exitCode = exitErr.ExitCode()
	}
	return parseServiceEnabledState(stdout.String(), stderr.String(), exitCode, err)
}

func isServiceInstalled(unit string) (bool, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("systemctl", "show", "-p", "LoadState", "--value", unit)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		exitCode = exitErr.ExitCode()
	}
	return parseServiceLoadState(stdout.String(), stderr.String(), exitCode, err)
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

func acquireInstanceLock() (func(), error) {
	f, err := os.OpenFile("/run/fast-vps-setup.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func sshKeyConfirmationPrompt(username, port string) string {
	if username == "" {
		username = "root"
	}
	if !isValidPort(port) {
		port = "CURRENT_PORT"
	}
	return fmt.Sprintf("\nПроверьте вход из второго терминала и оставьте текущую сессию открытой. Пользователь / Login: %q\nЗамените LOGIN, SERVER_ADDRESS и PRIVATE_KEY_PATH своими значениями / Replace these placeholders:\nssh -F /dev/null -o ControlMaster=no -o ControlPath=none -o IdentityFile=none -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -i PRIVATE_KEY_PATH -p %s -l LOGIN SERVER_ADDRESS\nДля Windows замените /dev/null путём к пустому файлу конфигурации / On Windows, replace /dev/null with an empty config file.\nИспользуйте приватный ключ, соответствующий введённому публичному ключу. Введите yes только после успешного входа / Enter yes only after this key succeeds: ", username, port)
}

func stageAndConfirmSSHKey(reader *bufio.Reader, stage func(*[]func(bool) error) error, prompt string, journals ...*sshKeyJournal) (edits []func(bool) error, confirmed bool, interrupted os.Signal, err error) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer func() {
		var journal *sshKeyJournal
		if len(journals) > 0 {
			journal = journals[0]
		}
		if confirmed && journal != nil {
			if e := journal.remove(); e != nil {
				confirmed = false
				err = errors.Join(err, fmt.Errorf("finalize SSH recovery journal: %w", e))
			}
		}
		if !confirmed {
			rollbackErr := finishSSHKeyEdits(&edits, false)
			err = errors.Join(err, rollbackErr)
			if rollbackErr == nil && journal != nil {
				err = errors.Join(err, journal.remove())
			}
		}
		signal.Stop(signals)
	}()
	err = stage(&edits)
	select {
	case interrupted = <-signals:
		return
	default:
	}
	if err != nil {
		return
	}
	fmt.Print(prompt)
	type readResult struct {
		line string
		err  error
	}
	result := make(chan readResult, 1)
	go func() { line, e := readLine(reader); result <- readResult{line, e} }()
	select {
	case interrupted = <-signals:
		return
	case r := <-result:
		select {
		case interrupted = <-signals:
			return
		default:
		}
		confirmed = r.err == nil && strings.EqualFold(strings.TrimSpace(r.line), "yes")
		return
	}
}

func openPublicPanelPort(ufwConfiguredOK, publicPanel bool) {
	if ufwConfiguredOK && publicPanel {
		_ = run("ufw", "allow", "3/tcp", "comment", "PANEL")
	}
}

func confirmUFWSSHPort(reader *bufio.Reader, port string, signals <-chan os.Signal) (bool, error) {
	fmt.Printf("\nОставьте текущую сессию открытой. Во втором терминале проверьте вход на новый порт.\nssh -o ControlMaster=no -o ControlPath=none -p %s LOGIN@SERVER_ADDRESS\nВведите yes в течение 5 минут после успешного входа / Keep this session open. Test login in another terminal and enter yes within 5 minutes: ", port)
	timer := time.NewTimer(5 * time.Minute)
	defer timer.Stop()
	type readResult struct {
		line string
		err  error
	}
	result := make(chan readResult, 1)
	go func() { line, err := readLine(reader); result <- readResult{line, err} }()
	select {
	case <-timer.C:
		return false, fmt.Errorf("SSH port confirmation timed out")
	case sig := <-signals:
		return false, &sshPortInterrupted{signal: sig}
	case r := <-result:
		if err := sshPortSignalError(signals); err != nil {
			return false, err
		}
		if r.err != nil {
			return false, r.err
		}
		return strings.EqualFold(strings.TrimSpace(r.line), "yes"), nil
	}
}

func main() {
	if _, err := os.Stat("/etc/debian_version"); os.IsNotExist(err) {
		log.Fatalf("❌ Error: This script is only intended for Debian / Ubuntu! / Ошибка: Этот скрипт предназначен только для Debian / Ubuntu!")
	}
	if os.Getuid() != 0 {
		log.Fatalf("❌ Error: root required / Ошибка: требуется root (sudo)")
	}
	unlock, err := acquireInstanceLock()
	if err != nil {
		log.Fatalf("❌ Error: another fast-vps-setup instance is running or lock failed / Ошибка: другой экземпляр уже запущен или не удалось создать lock: %v", err)
	}
	defer unlock()
	keysRecovered, keyErr := recoverSSHKeyJournal(sshKeyJournalDir)
	ufwRecovered, ufwErr := recoverUFWSSHJournal(sshKeyJournalDir, systemUFWSSHBackend(), verifyOriginalSSHPort)
	if keysRecovered {
		log.Print("Recovered unconfirmed SSH key changes from a previous interrupted run")
	}
	if ufwRecovered {
		log.Print("Rolled back interrupted SSH port migration in UFW")
	}
	if err := errors.Join(keyErr, ufwErr); err != nil {
		log.Fatalf("❌ SSH recovery failed; inspect %s before continuing: %v", sshKeyJournalDir, err)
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

	initialSSHPort := resolveCurrentSSHPort(currentSSHSessionPort(os.Getenv("SSH_CONNECTION")), getCurrentSSHPort(), verifySSHPort)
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
	publicPanel := false
	if install3xUI {
		for {
			fmt.Print(T.PanelAccess)
			choice, err := readLine(reader)
			if err != nil && err != io.EOF {
				fmt.Println(T.ExitMsg)
				return
			}
			choice = strings.TrimSpace(choice)
			if choice == "" || choice == "1" || choice == "2" {
				publicPanel = choice == "2"
				break
			}
		}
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

	dnsMode := "3"
	if setupDNSChoice {
		for {
			fmt.Print(T.DNSMode)
			choice, err := readLine(reader)
			if err != nil && err != io.EOF {
				fmt.Println(T.ExitMsg)
				return
			}
			choice = strings.TrimSpace(choice)
			if choice == "" || choice == "1" || choice == "2" || choice == "3" {
				if choice != "" {
					dnsMode = choice
				}
				break
			}
		}
	}

	if setupSwapChoice {
		beginStep(T.MenuOptions[11])
		fmt.Println("\n" + T.InstallingSwap)
		setupSwap()
	}

	if updateSystemChoice {
		beginStep(T.MenuOptions[10])
		fmt.Println("\n" + T.SystemUpdate)
		aptDistUpgrade()
	}
	if updateSystemChoice || configureUFWChoice || installFail2BanChoice || setupDNSChoice || install3xUI || installTelemtChoice {
		beginStep(T.ToolsLabel)
		if !updateSystemChoice {
			ensureAptUpdated()
		}
		fmt.Println("\n" + T.InstallingTools)
		installBasicUtilities()
	}

	has3xUI := fileExists("/usr/local/x-ui/x-ui")
	hasTelemt := fileExists("/usr/local/bin/telemt") || fileExists("/usr/bin/telemt") || fileExists("/etc/systemd/system/telemt.service")
	if enableBBRChoice || install3xUI || installTelemtChoice {
		beginStep("nofile")
		fmt.Println("\n" + T.Ulimits)
		setUlimits(install3xUI || has3xUI, installTelemtChoice || hasTelemt)
	}

	if enableBBRChoice {
		beginStep(T.MenuOptions[6])
		fmt.Println("\n" + T.InstallingBBR)
		enableBBR()
	}

	// Install the key first while existing authentication remains available.
	// The operator must verify the corresponding private key in a second session.
	var stagedKeyEdits []func(bool) error
	stagedKeyCommitted := false
	sshChangeFailed := false
	if setupSSHKeyChoice {
		var stageRollback fileRollback
		var confirmed bool
		var interrupted os.Signal
		var err error
		journal, err := createSSHKeyJournal(sshKeyJournalDir)
		if err == nil {
			stagedKeyEdits, confirmed, interrupted, err = stageAndConfirmSSHKey(reader, func(edits *[]func(bool) error) error {
				_, e := prepareSSHKey(sshKey, initialSSHPort, &stageRollback, edits, false, true, journal)
				return e
			}, sshKeyConfirmationPrompt(strings.TrimSpace(os.Getenv("SUDO_USER")), initialSSHPort), journal)
		}
		if interrupted != nil {
			if err != nil {
				log.Printf("SSH key recovery remains pending: %v", err)
			}
			log.Printf("SSH key confirmation interrupted by %v", interrupted)
			if sig, ok := interrupted.(syscall.Signal); ok {
				os.Exit(128 + int(sig))
			}
			os.Exit(1)
		}
		if err != nil {
			log.Fatalf("SSH key staging or recovery failed: %v", err)
		}
		if err != nil || !confirmed {
			beginStep(T.MenuOptions[1])
			failStep()
			log.Printf("SSH key login was not confirmed; SSH settings were not changed: %v", err)
			sshChangeFailed = changeSSHPortChoice
			if changeSSHPortChoice {
				sshPort = initialSSHPort
			}
			setupSSHKeyChoice = false
			changeSSHPortChoice = false
		}
	}

	portChanged := false
	ufwMigration := false
	sshPortUncertain := false
	if changeSSHPortChoice {
		portStep := len(results)
		beginStep(T.MenuOptions[0])
		fmt.Println("\n" + T.SSHChange + sshPort)
		if setupSSHKeyChoice {
			beginStep(T.MenuOptions[1])
			fmt.Println("\n" + T.InstallingSSHKey)
		}
		if err := applySSHPort(sshPort, initialSSHPort, sshKey, func(port string, signals <-chan os.Signal) (bool, error) {
			ufwMigration = true
			return confirmUFWSSHPort(reader, port, signals)
		}); err != nil {
			sshChangeFailed = true
			results[portStep].status = stepFailed
			failStep()
			log.Printf("⚠️ %s: %v\n", T.SSHPortApplyFailed, err)
			var interrupted *sshPortInterrupted
			if errors.As(err, &interrupted) {
				finishSSHKeyEdits(&stagedKeyEdits, false)
				if sig, ok := interrupted.signal.(syscall.Signal); ok {
					os.Exit(128 + int(sig))
				}
				os.Exit(1)
			}
			sshPort = initialSSHPort
			sshPortUncertain = !isValidPort(sshPort) || verifySSHPort(sshPort) != nil
			if sshPortUncertain {
				sshPort = ""
			}
		} else {
			portChanged = sshPort != initialSSHPort
			stagedKeyCommitted = setupSSHKeyChoice
		}
	}

	if disableSSHSocketChoice {
		beginStep(T.MenuOptions[9])
		fmt.Println("\n" + T.DisablingSocket)
		if sshChangeFailed || !isValidPort(sshPort) || sshPortUncertain {
			failStep()
			log.Print("⚠️ Cannot switch SSH socket mode without a confirmed port")
		} else if ufwMigration && verifyStandaloneBindings(sshPort) != nil {
			warnStep()
			log.Print("⚠️ Keeping ssh.socket because standalone SSH bindings could not be verified")
		} else {
			disableSSHSocket(sshPort)
			if results[len(results)-1].status == stepFailed && verifySSHPort(sshPort) != nil {
				sshPortUncertain = true
				sshPort = ""
			}
		}
	}

	if setupSSHKeyChoice && !changeSSHPortChoice {
		beginStep(T.MenuOptions[1])
		fmt.Println("\n" + T.InstallingSSHKey)
		if sshPortUncertain {
			failStep()
			log.Print("⚠️ Cannot configure SSH authentication without a confirmed port")
		} else {
			setupSSHKey(sshKey, sshPort)
			stagedKeyCommitted = results[len(results)-1].status != stepFailed
		}
	}
	finishSSHKeyEdits(&stagedKeyEdits, stagedKeyCommitted)

	if setupDNSChoice {
		beginStep(T.MenuOptions[8])
		fmt.Println("\n" + T.InstallingDNS)
		setupDNS(dnsMode)
	}

	ufwConfiguredOK := false
	if configureUFWChoice {
		beginStep(T.MenuOptions[2])
		fmt.Println("\n" + T.UFWSetup)
		stalePort := ""
		if portChanged {
			stalePort = initialSSHPort
		}
		if sshChangeFailed {
			failStep()
			log.Print("⚠️ UFW setup skipped because the requested SSH port change failed")
		} else if !isValidPort(sshPort) {
			failStep()
			log.Print("⚠️ Cannot configure UFW without a confirmed SSH port")
		} else if ufwMigration {
			warnStep()
			log.Print("⚠️ UFW setup skipped after SSH port migration to preserve existing firewall policy")
		} else if active, err := isUFWActive(); err != nil {
			failStep()
			log.Printf("⚠️ Cannot configure UFW: %v", err)
		} else if changeSSHPortChoice && active {
			warnStep()
			log.Print("⚠️ UFW setup skipped to preserve the existing SSH rules")
		} else {
			ufwConfiguredOK = configureUFW(sshPort, stalePort, install3xUI || has3xUI, installTelemtChoice || hasTelemt)
			if !ufwConfiguredOK {
				failStep()
			}
		}
	}

	if install3xUI || installTelemtChoice {
		beginStep("systemd-timesyncd")
		_ = run("systemctl", "enable", "--now", "systemd-timesyncd")
	}

	if installFail2BanChoice {
		beginStep(T.MenuOptions[7])
		fmt.Println("\n" + T.InstallingF2B)
		if !isValidPort(sshPort) {
			failStep()
			log.Print("⚠️ Cannot configure Fail2Ban without a confirmed SSH port")
		} else {
			installFail2Ban(sshPort)
		}
	} else if portChanged && isValidPort(sshPort) && fileExists("/etc/fail2ban/jail.d/sshd.local") {
		beginStep("Fail2Ban SSH")
		syncFail2BanSSHPort(sshPort)
	}

	xuiConfiguredOK := false
	credentialsSaved := false
	panelScheme := ""
	panelHost := ""
	panelWildcard := ""
	if install3xUI {
		beginStep(T.MenuOptions[3])
		fmt.Println("\n" + T.Installing3x)
		var err error
		credentialsSaved, panelScheme, panelHost, panelWildcard, err = setupPanel(adminUser, adminPass, secretPath, publicPanel)
		if err != nil {
			failStep()
			log.Printf("❌ 3x-ui setup failed: %v\n", err)
		} else {
			xuiConfiguredOK = true
			openPublicPanelPort(ufwConfiguredOK, publicPanel)
		}
	}

	if installTelemtChoice {
		beginStep(T.MenuOptions[4])
		fmt.Println("\n" + T.InstallingTelemt)
		if err := installTelemt(); err != nil {
			failStep()
			log.Printf("❌ telemt installation failed: %v\n", err)
		}
	}

	if installWarpWatchdogChoice {
		beginStep(T.MenuOptions[5])
		fmt.Println("\n" + T.InstallingWarp)
		setupWarpWatchdog()
	}

	if configureUFWChoice || enableBBRChoice || install3xUI || installTelemtChoice {
		beginStep("Conntrack")
		tuneConntrack()
	}

	if configureUFWChoice || enableBBRChoice || install3xUI || installTelemtChoice || installFail2BanChoice || installWarpWatchdogChoice {
		beginStep("Journald")
		configureJournald()
	}

	fmt.Println("\n" + strings.Repeat("=", 50))
	exitCode := printResults()
	fmt.Println(strings.Repeat("=", 50))
	if xuiConfiguredOK {
		ip := getIP()
		login := os.Getenv("SUDO_USER")
		if login == "" {
			login = "root"
		}
		tunnelCmd, panelURL, notice := formatPanelAccess(publicPanel, panelScheme, panelHost, panelWildcard, ip, sshPort, login, secretPath, T)
		if tunnelCmd != "" {
			fmt.Println(tunnelCmd)
		}
		fmt.Printf("%s: %s\n", T.URL, panelURL)
		if notice != "" {
			fmt.Println(notice)
		}
	}
	if credentialsSaved {
		if !xuiConfiguredOK {
			fmt.Println(T.PanelUnverified)
		}
		fmt.Printf("%s:  %s\n", T.Login, adminUser)
		fmt.Printf("%s: %s\n", T.Password, adminPass)
		fmt.Println(strings.Repeat("-", 50))
	}
	if sshPort == "" {
		sshPort = T.UnknownSSHPort
	}
	fmt.Printf("%s: %s\n", T.SSHPort, sshPort)
	fmt.Println(strings.Repeat("=", 50))
	if xuiConfiguredOK && fileExists("/usr/bin/x-ui") {
		fmt.Println(T.XUICommand)
	}

	if updateSystemChoice || enableBBRChoice {
		fmt.Println("\n" + T.RebootNotice)
	}
	os.Exit(exitCode)
}
