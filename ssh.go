//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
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

func currentSSHSessionPort(connection string) string {
	if _, err := sshConnectionSpec("root", "", connection); err != nil {
		return ""
	}
	port, _ := strconv.Atoi(strings.Fields(connection)[3])
	return strconv.Itoa(port)
}

func resolveCurrentSSHPort(session, listener string, probe func(string) error) string {
	if listener == "" || listener == session || session == "" {
		return listener
	}
	// The original session can outlive a change to the listener.
	if probe(listener) == nil && probe(session) != nil {
		return listener
	}
	return ""
}

func listenAddressPort(dump string) string {
	port := ""
	for _, line := range strings.Split(dump, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "listenaddress" {
			continue
		}
		if len(fields) != 2 {
			return ""
		}
		_, candidate, err := net.SplitHostPort(fields[1])
		if err != nil || !isValidPort(candidate) || (port != "" && port != candidate) {
			return ""
		}
		port = candidate
	}
	return port
}

func getCurrentSSHPort() string {
	if active, err := isServiceActive("ssh.socket"); err == nil && active {
		out, err := exec.Command("systemctl", "show", "-p", "Listen", "--value", "ssh.socket").Output()
		if err != nil {
			return ""
		}
		addresses, err := sshSocketAddresses(string(out))
		if err != nil {
			return ""
		}
		port := ""
		for _, address := range addresses {
			_, candidate, _ := net.SplitHostPort(address)
			if port != "" && port != candidate {
				return ""
			}
			port = candidate
		}
		return port
	}
	if out, err := sshListenerDump(""); err == nil {
		return listenAddressPort(string(out))
	}
	return ""
}

func checkSSHPortAuthentication(oldPort, newPort string) error {
	login := strings.TrimSpace(os.Getenv("SUDO_USER"))
	if login == "" {
		login = "root"
	}
	connection := os.Getenv("SSH_CONNECTION")
	if currentSSHSessionPort(connection) == "" || !isValidPort(oldPort) {
		return fmt.Errorf("a valid SSH_CONNECTION and confirmed current port are required")
	}
	read := func(port string) (string, error) {
		spec, err := sshConnectionSpec(login, port, connection)
		if err != nil {
			return "", err
		}
		out, err := runSSHDTestDump(spec)
		return string(out), err
	}
	before, err := read(oldPort)
	if err != nil {
		return err
	}
	after, err := read(newPort)
	if err != nil {
		return err
	}
	return validateSSHPortAuthentication(before, after, login == "root")
}

type sshPortInterrupted struct{ signal os.Signal }

func (e *sshPortInterrupted) Error() string {
	return fmt.Sprintf("SSH port migration interrupted by %v", e.signal)
}

func sshPortSignalError(signals <-chan os.Signal) error {
	select {
	case sig := <-signals:
		return &sshPortInterrupted{signal: sig}
	default:
		return nil
	}
}

// Inspect the actual listeners, including systemd-owned sockets. Reject
// scoped/device-bound addresses that a plain sshd cannot safely reproduce.
func sshListenerHosts(output, port string, pid int) ([]string, error) {
	var hosts []string
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		host, actualPort, err := net.SplitHostPort(fields[3])
		if err != nil || actualPort != port {
			continue
		}
		if len(fields) < 6 {
			return nil, fmt.Errorf("unknown owner of %s", fields[3])
		}
		processes := strings.Join(fields[5:], " ")
		owners := strings.Count(processes, ",pid=")
		if pid != 0 {
			if owners == 0 || strings.Count(processes, fmt.Sprintf(",pid=%d,", pid)) != owners {
				return nil, fmt.Errorf("unexpected owner of %s", fields[3])
			}
		} else if owners == 0 || strings.Count(processes, `("sshd",pid=`)+strings.Count(processes, `("systemd",pid=1,`) != owners {
			return nil, fmt.Errorf("non-SSH listener on %s", fields[3])
		}
		if host == "*" {
			hosts = append(hosts, "::", "0.0.0.0")
			continue
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || addr.Zone() != "" || addr.Is4In6() {
			return nil, fmt.Errorf("unsupported SSH listener %s", fields[3])
		}
		hosts = append(hosts, addr.String())
	}
	sort.Strings(hosts)
	return slices.Compact(hosts), nil
}

func readSSHListeners() (string, error) {
	out, err := exec.Command("ss", "-H", "-ltnp").Output()
	if err != nil {
		return "", fmt.Errorf("inspect SSH listeners: %w", err)
	}
	return string(out), nil
}

// ListenAddress is additive in sshd_config. Check the exact effective set
// before spawning the daemon, so a wildcard cannot broaden a socket binding.
func sshdHosts(dump, port string) ([]string, error) {
	if err := validateSSHListeners(dump, port); err != nil {
		return nil, err
	}
	var hosts []string
	for _, line := range strings.Split(dump, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "listenaddress" {
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("unsupported ListenAddress %q", line)
		}
		host, _, _ := net.SplitHostPort(fields[1])
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	return slices.Compact(hosts), nil
}

type temporarySSHD struct {
	path        string
	args, hosts []string
}

func verifySocketBindings(dump, port string, hosts []string, config string) error {
	listeners := make([]string, len(hosts))
	for i, host := range hosts {
		listeners[i] = net.JoinHostPort(host, port)
	}
	want, err := sshSocketConfig(dump, port, listeners, false)
	if err != nil || want != config {
		return fmt.Errorf("ssh.socket configuration does not match the original SSH bindings")
	}
	return nil
}

func verifyStandaloneBindings(port string) error {
	out, err := readSSHListeners()
	if err != nil {
		return err
	}
	current, err := sshListenerHosts(out, port, 0)
	if err != nil {
		return err
	}
	dump, err := sshListenerDump(port)
	if err != nil {
		return err
	}
	hosts, err := sshdHosts(string(dump), port)
	if err != nil || !slices.Equal(hosts, current) {
		return fmt.Errorf("standalone sshd would change SSH bindings from %v to %v", current, hosts)
	}
	return nil
}

func planTemporarySSHD(oldPort, port string) (*temporarySSHD, error) {
	path, err := exec.LookPath("sshd")
	if err != nil {
		return nil, fmt.Errorf("find sshd: %w", err)
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("sshd path must be absolute")
	}
	out, err := readSSHListeners()
	if err != nil {
		return nil, err
	}
	if occupied, err := sshListenerHosts(out, port, 0); err != nil || len(occupied) != 0 {
		return nil, fmt.Errorf("new SSH port %s is already in use", port)
	}
	hosts, err := sshListenerHosts(out, oldPort, 0)
	if err != nil || len(hosts) == 0 {
		return nil, fmt.Errorf("cannot determine original SSH listeners on %s: %v", oldPort, err)
	}
	socket, err := sshSocketInUse()
	if err != nil {
		return nil, err
	}
	if socket {
		bind, err := exec.Command("systemctl", "show", "-p", "BindToDevice", "--value", "ssh.socket").Output()
		if err != nil || strings.TrimSpace(string(bind)) != "" {
			return nil, fmt.Errorf("cannot safely duplicate ssh.socket device binding")
		}
		dump, err := sshListenerDump(oldPort)
		if err != nil {
			return nil, err
		}
		config, err := currentSSHSocketConfig(string(dump), oldPort)
		if err != nil {
			return nil, err
		}
		if err := verifySocketBindings(string(dump), oldPort, hosts, config); err != nil {
			return nil, err
		}
	} else if err := verifyStandaloneBindings(oldPort); err != nil {
		return nil, err
	}
	args := []string{"-p", port, "-o", "PidFile=none"}
	for _, host := range hosts {
		args = append(args, "-o", "ListenAddress="+net.JoinHostPort(host, port))
	}
	spec, err := sshConnectionSpec("root", port, os.Getenv("SSH_CONNECTION"))
	if err != nil {
		return nil, err
	}
	dump, err := exec.Command(path, append([]string{"-T", "-C", spec}, args...)...).Output()
	if err != nil {
		return nil, fmt.Errorf("check temporary sshd configuration: %w", err)
	}
	effective, err := sshdHosts(string(dump), port)
	if err != nil || !slices.Equal(effective, hosts) {
		return nil, fmt.Errorf("temporary sshd addresses %v do not match %v: %v", effective, hosts, err)
	}
	return &temporarySSHD{path: path, args: args, hosts: hosts}, nil
}

func startTemporarySSHD(port string, plan *temporarySSHD) (func() error, error) {
	cmd := exec.Command(plan.path, append([]string{"-D", "-e"}, plan.args...)...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start temporary SSH listener: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stop := func() error {
		select {
		case err := <-done:
			return fmt.Errorf("temporary SSH listener exited early: %v", err)
		default:
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			<-done
			return err
		}
		err := <-done
		var exitErr *exec.ExitError
		if err != nil && (!errors.As(err, &exitErr) || !exitErr.ProcessState.Sys().(syscall.WaitStatus).Signaled()) {
			return err
		}
		return nil
	}
	if err := verifySSHPort(port); err != nil {
		_ = stop()
		return nil, fmt.Errorf("temporary SSH listener failed: %w", err)
	}
	out, err := readSSHListeners()
	if err != nil {
		return nil, errors.Join(err, stop())
	}
	got, err := sshListenerHosts(out, port, cmd.Process.Pid)
	if err != nil || !slices.Equal(got, plan.hosts) {
		return nil, errors.Join(fmt.Errorf("cannot verify temporary SSH listener ownership or bindings: %v", err), stop())
	}
	return stop, nil
}

func finishSSHKeyEdits(edits *[]func(bool) error, commit bool) error {
	var failures []error
	for i := len(*edits) - 1; i >= 0; i-- {
		if err := (*edits)[i](commit); err != nil {
			failures = append(failures, err)
			failStep()
			log.Printf("❌ Could not finalize authorized_keys: %v", err)
		}
	}
	*edits = nil
	return errors.Join(failures...)
}

const sshManagedMarker = "# Managed by fast-vps-setup\n"

func writeManagedSSHConfig(rb *fileRollback, path, body string) error {
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil && !strings.HasPrefix(string(data), sshManagedMarker) {
		return fmt.Errorf("refusing to overwrite unmanaged SSH config %s", path)
	}
	return rb.WriteFile(path, []byte(sshManagedMarker+body), 0644)
}

// Old releases wrote this exact, narrowly defined socket override without a marker.
// Extra directives or noncanonical addresses are never adopted.
func isLegacySSHSocketConfig(data string) bool {
	const header = "[Socket]\nListenStream=\nBindIPv6Only=ipv6-only\n"
	if !strings.HasPrefix(data, header) || !strings.HasSuffix(data, "\n") {
		return false
	}
	lines := strings.Split(strings.TrimSuffix(strings.TrimPrefix(data, header), "\n"), "\n")
	if len(lines) == 0 {
		return false
	}
	previous, previousPort := "", ""
	for _, line := range lines {
		if !strings.HasPrefix(line, "ListenStream=") {
			return false
		}
		address := strings.TrimPrefix(line, "ListenStream=")
		base, zone, hasZone := strings.Cut(address, "%%")
		host, port, err := net.SplitHostPort(base)
		if hasZone {
			host += "%" + zone
		}
		ip, ipErr := netip.ParseAddr(host)
		portNumber, portErr := strconv.Atoi(port)
		if err != nil || ipErr != nil || !isValidPort(port) || portErr != nil || strconv.Itoa(portNumber) != port || (previousPort != "" && port != previousPort) || (hasZone && ip.Zone() == "") || (previous != "" && host <= previous) {
			return false
		}
		canonical := net.JoinHostPort(ip.String(), port)
		if ip.Zone() != "" {
			canonical = net.JoinHostPort(ip.WithZone("").String(), port) + "%%" + ip.Zone()
		}
		if canonical != address {
			return false
		}
		previous = host
		previousPort = port
	}
	return true
}

func writeManagedSSHSocketConfig(rb *fileRollback, path, body string) error {
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil && !strings.HasPrefix(string(data), sshManagedMarker) && !isLegacySSHSocketConfig(string(data)) {
		return fmt.Errorf("refusing to overwrite unmanaged SSH socket config %s", path)
	}
	return rb.WriteFile(path, []byte(sshManagedMarker+body), 0644)
}

func verifyOriginalSSHPort(port string) error {
	if getCurrentSSHPort() != port {
		return fmt.Errorf("original SSH listener on %s cannot be confirmed", port)
	}
	return verifySSHPort(port)
}

func applySSHPort(port, prevPort, key string, confirmPort ...func(string, <-chan os.Signal) (bool, error)) (resultErr error) {
	var signals chan os.Signal
	var ufwTx *ufwSSHTransaction
	var temporary *temporarySSHD
	active, err := isUFWActive()
	if err != nil {
		return err
	}
	if active && port != prevPort {
		if len(confirmPort) == 0 || confirmPort[0] == nil {
			return fmt.Errorf("UFW SSH migration requires confirmation from a second session")
		}
		signals = make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		defer signal.Stop(signals)
		defer func() {
			if resultErr != nil {
				resultErr = errors.Join(resultErr, sshPortSignalError(signals))
			}
		}()
		if err := checkUFWFramework("/etc/ufw", "/usr/share/ufw"); err != nil {
			return err
		}
		ufwTx, err = beginUFWSSHTransaction(systemUFWSSHBackend(), prevPort, port)
		if err != nil {
			return fmt.Errorf("cannot safely migrate UFW SSH rules: %w", err)
		}
	}
	// Compare original policies before making the intentional key changes.
	if err := checkSSHPortAuthentication(prevPort, port); err != nil {
		return fmt.Errorf("cannot confirm SSH authentication on port %s: %w", port, err)
	}
	var rb fileRollback
	var keyEdits []func(bool) error
	var restartOnFailure func() error
	journaled := false
	committed := false
	defer func() {
		if committed {
			finishSSHKeyEdits(&keyEdits, true)
			return
		}
		fileErr := rb.Rollback()
		resultErr = errors.Join(resultErr, fileErr, finishSSHKeyEdits(&keyEdits, false))
		if fileErr == nil && restartOnFailure != nil {
			if err := restartOnFailure(); err != nil {
				fileErr = fmt.Errorf("restart original SSH service: %w", err)
			} else if !journaled {
				if err := verifySSHPort(prevPort); err != nil {
					fileErr = fmt.Errorf("verify original SSH port: %w", err)
				}
			}
			resultErr = errors.Join(resultErr, fileErr)
		}
		if journaled {
			if fileErr == nil {
				fileErr = verifyOriginalSSHPort(prevPort)
			}
			if fileErr != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("keeping UFW rules and recovery journal because original SSH access is uncertain: %w", fileErr))
				return
			}
			if ufwTx.EditingSSH {
				resultErr = errors.Join(resultErr, ufwTx.markEditingSSH(sshKeyJournalDir, false))
			}
			if err := ufwTx.rollback(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("UFW rollback failed, recovery journal retained: %w", err))
			} else {
				resultErr = errors.Join(resultErr, removeSSHJournal(sshKeyJournalDir, ufwSSHJournalName))
			}
		}
	}()
	if ufwTx != nil {
		temporary, err = planTemporarySSHD(prevPort, port)
		if err != nil {
			return err
		}
		if err := verifyOriginalSSHPort(prevPort); err != nil {
			return err
		}
		if err := sshPortSignalError(signals); err != nil {
			return err
		}
		if err := ufwTx.save(sshKeyJournalDir); err != nil {
			return fmt.Errorf("record UFW migration: %w", err)
		}
		journaled = true
		if err := ufwTx.apply(); err != nil {
			return fmt.Errorf("cannot prepare UFW rules: %w", err)
		}
		if err := sshPortSignalError(signals); err != nil {
			return err
		}
		stopTemporary, err := startTemporarySSHD(port, temporary)
		if err != nil {
			return err
		}
		confirmed, confirmErr := confirmPort[0](port, signals)
		stopErr := stopTemporary()
		if confirmErr != nil || !confirmed || stopErr != nil {
			return errors.Join(fmt.Errorf("SSH login on new port was not confirmed"), confirmErr, stopErr)
		}
		if err := ufwTx.check(len(ufwTx.planned)); err != nil {
			return err
		}
		if err := sshPortSignalError(signals); err != nil {
			return err
		}
		if err := ufwTx.markEditingSSH(sshKeyJournalDir, true); err != nil {
			return fmt.Errorf("record SSH configuration change: %w", err)
		}
	}
	prevMainCfg, mainCfgErr := os.ReadFile("/etc/ssh/sshd_config")
	useDropIn := mainCfgErr != nil || hasActiveSSHDInclude(string(prevMainCfg))

	dropInPath := "/etc/ssh/sshd_config.d/00-fast-vps-port.conf"

	if useDropIn {
		if err := os.MkdirAll("/etc/ssh/sshd_config.d", 0755); err != nil {
			return fmt.Errorf("failed to create /etc/ssh/sshd_config.d: %w", err)
		}
		if err := writeManagedSSHConfig(&rb, dropInPath, "Port "+port+"\n"); err != nil {
			return fmt.Errorf("failed to write %s: %w", dropInPath, err)
		}

		if mainCfgErr == nil {
			if newCfg, changed := commentActivePorts(string(prevMainCfg)); changed {
				if err := rb.WriteFile("/etc/ssh/sshd_config", []byte(newCfg), 0644); err != nil {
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
								return fmt.Errorf("failed to comment out old Port in %s: %w", p, err)
							}
						}
					}
				}
			}
		}
	} else {
		cfgStr := string(prevMainCfg)
		newCfg := updateSSHDConfigPort(cfgStr, port)
		if newCfg != cfgStr {
			if err := rb.WriteFile("/etc/ssh/sshd_config", []byte(newCfg), 0644); err != nil {
				return fmt.Errorf("failed to write /etc/ssh/sshd_config: %w", err)
			}
		}
	}

	if err := sshPortSignalError(signals); err != nil {
		return err
	}
	// Validate the installed configuration before restarting the main service.
	_ = os.MkdirAll("/run/sshd", 0755)
	if out, err := exec.Command("sshd", "-t").CombinedOutput(); err != nil {
		return fmt.Errorf("sshd -t failed, reverting changes: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	outT, err := sshListenerDump(port)
	if err != nil {
		return fmt.Errorf("sshd -T verification failed, reverting changes: %w", err)
	}
	if err := validateSSHListeners(string(outT), port); err != nil {
		return err
	}

	socket, err := sshSocketInUse()
	if err != nil {
		return fmt.Errorf("cannot determine ssh.socket state: %w", err)
	}
	var socketConfig string
	if socket {
		socketConfig, err = currentSSHSocketConfig(string(outT), port)
		if err != nil {
			return err
		}
	}

	if temporary != nil {
		if socket {
			if err := verifySocketBindings(string(outT), port, temporary.hosts, socketConfig); err != nil {
				return err
			}
		} else if hosts, err := sshdHosts(string(outT), port); err != nil || !slices.Equal(hosts, temporary.hosts) {
			return fmt.Errorf("sshd would change the original SSH bindings")
		}
	}
	if key != "" {
		if _, err := prepareSSHKey(key, port, &rb, &keyEdits, true, false); err != nil {
			return err
		}
	}

	activeUnit := ""
	if socket {
		if active, err := isServiceActive("ssh"); err != nil {
			return fmt.Errorf("cannot determine ssh service state: %w", err)
		} else if active {
			activeUnit = "ssh"
		} else if active, err := isServiceActive("sshd"); err != nil {
			return fmt.Errorf("cannot determine sshd service state: %w", err)
		} else if active {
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

	if socket {
		const dir = "/etc/systemd/system/ssh.socket.d"
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		// Override earlier ListenStream directives without deleting administrator drop-ins.
		if err := writeManagedSSHSocketConfig(&rb, dir+"/zz-fast-vps-port.conf", socketConfig); err != nil {
			return err
		}
	}
	if err := sshPortSignalError(signals); err != nil {
		return err
	}
	restartOnFailure = restart
	if err := restart(); err != nil {
		return fmt.Errorf("SSH restart failed: %w", err)
	}
	if err := sshPortSignalError(signals); err != nil {
		return err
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
		active, activeErr := isServiceActive("ssh.socket")
		if err != nil || parseErr != nil || configErr != nil || !validPorts ||
			effectiveConfig != socketConfig || activeErr != nil || !active {
			return fmt.Errorf("ssh.socket did not confirm port %s", port)
		}
	}
	if err := verifySSHPort(port); err != nil {
		return err
	}
	if ufwTx != nil {
		out, err := readSSHListeners()
		if err != nil {
			return err
		}
		got, err := sshListenerHosts(out, port, 0)
		if err != nil || !slices.Equal(got, temporary.hosts) {
			return fmt.Errorf("final SSH bindings differ from original listeners: %v", err)
		}
		if old, err := sshListenerHosts(out, prevPort, 0); err != nil || len(old) != 0 {
			return fmt.Errorf("old SSH port %s still has a listener", prevPort)
		}
		if err := ufwTx.check(len(ufwTx.planned)); err != nil {
			return err
		}
		if err := sshPortSignalError(signals); err != nil {
			return err
		}
		if err := removeSSHJournal(sshKeyJournalDir, ufwSSHJournalName); err != nil {
			return err
		}
		log.Printf("SSH migrated to port %s. Original UFW rules for %s retained / Старые правила UFW для порта %s сохранены.", port, prevPort, prevPort)
	}
	committed = true
	return nil
}

func writeAuthorizedKeyToHome(homeDir string, uid, gid int, key string) error {
	return appendAuthorizedKey(homeDir, uid, gid, key, nil)
}

func appendAuthorizedKey(homeDir string, uid, gid int, key string, edits *[]func(bool) error, journals ...*sshKeyJournal) error {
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

	retained := false
	defer func() {
		if !retained {
			_ = f.Close()
		}
	}()
	found, restricted := authorizedKeyState(string(authKeys), key)
	if restricted {
		return fmt.Errorf("key already exists with restrictions in %s; refusing to add an unrestricted copy", authPath)
	}
	if !found {
		prefix := ""
		if len(authKeys) > 0 && !strings.HasSuffix(string(authKeys), "\n") {
			prefix = "\n"
		}
		addition := prefix + key + "\n"
		var journal *sshKeyJournal
		if len(journals) > 0 {
			journal = journals[0]
		}
		if journal != nil {
			// Make the file and its directory entries durable before recording its inode.
			if err := f.Sync(); err != nil {
				return err
			}
			for _, path := range []string{sshDir, homeDir} {
				d, err := os.Open(path)
				if err != nil {
					return err
				}
				err = d.Sync()
				_ = d.Close()
				if err != nil {
					return err
				}
			}
			if err := journal.record(authPath, f, authKeys, addition); err != nil {
				return fmt.Errorf("record SSH key recovery: %w", err)
			}
		}
		if edits != nil {
			retained = true
			*edits = append(*edits, func(commit bool) (err error) {
				defer func() { err = errors.Join(err, f.Close()) }()
				if commit {
					return nil
				}
				if _, err := f.Seek(0, io.SeekStart); err != nil {
					return err
				}
				got, err := io.ReadAll(io.LimitReader(f, int64(len(authKeys)+len(addition)+1)))
				if err != nil {
					return err
				}
				if bytes.Equal(got, authKeys) {
					return nil
				}
				if !bytes.HasPrefix(got, authKeys) || !bytes.HasPrefix([]byte(addition), got[len(authKeys):]) {
					return fmt.Errorf("%s changed during SSH setup", authPath)
				}
				if err := f.Truncate(int64(len(authKeys))); err != nil {
					return err
				}
				return f.Sync()
			})
		}
		if _, err := f.WriteString(addition); err != nil {
			return fmt.Errorf("failed to write key to %s: %w", authPath, err)
		}
		if journal != nil {
			if err := f.Sync(); err != nil {
				return fmt.Errorf("sync %s: %w", authPath, err)
			}
		}
	}

	if err := f.Chmod(0600); err != nil {
		return fmt.Errorf("failed to chmod %s: %w", authPath, err)
	}
	if err := f.Chown(uid, gid); err != nil {
		return fmt.Errorf("failed to chown %s: %w", authPath, err)
	}
	if len(journals) > 0 && journals[0] != nil {
		if err := f.Sync(); err != nil {
			return fmt.Errorf("sync %s metadata: %w", authPath, err)
		}
	}
	if retained {
		return nil
	}
	retained = true // The explicit Close below reports any close error.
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

func prepareSSHKey(key, port string, rb *fileRollback, edits *[]func(bool) error, requireContext, installOnly bool, journals ...*sshKeyJournal) (bool, error) {
	key = strings.TrimSpace(key)
	if !isValidSSHPublicKey(key) {
		return false, fmt.Errorf("%s", T.InvalidSSHKey)
	}
	check := exec.Command("ssh-keygen", "-lf", "-")
	check.Stdin = strings.NewReader(key + "\n")
	if err := check.Run(); err != nil {
		return false, fmt.Errorf("OpenSSH public key check failed: %v", err)
	}

	var keyUID, keyGID int
	hasSudoTarget := false
	checkUser := "root"
	checkHome := "/root"
	checkUID := "0"
	if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
		u, err := user.Lookup(sudoUser)
		if err != nil {
			return false, fmt.Errorf("Failed to look up SUDO_USER %q: %v", sudoUser, err)
		}
		uid, errU := strconv.Atoi(u.Uid)
		gid, errG := strconv.Atoi(u.Gid)
		if errU != nil || errG != nil {
			return false, fmt.Errorf("Invalid UID/GID for SUDO_USER %q (%s:%s)", sudoUser, u.Uid, u.Gid)
		}
		keyUID, keyGID = uid, gid
		hasSudoTarget = true
		checkUser = sudoUser
		checkHome = u.HomeDir
		checkUID = u.Uid
	}

	install := func() (bool, error) {
		if _, err := os.Lstat("/root"); os.IsNotExist(err) {
			if err := os.MkdirAll("/root", 0700); err != nil {
				return false, fmt.Errorf("Failed to create /root: %w", err)
			}
		}
		if err := appendAuthorizedKey("/root", 0, 0, key, edits, journals...); err != nil {
			return false, fmt.Errorf("Failed to install SSH key for root: %v", err)
		}
		if hasSudoTarget {
			if err := appendAuthorizedKey(checkHome, keyUID, keyGID, key, edits, journals...); err != nil {
				return false, fmt.Errorf("install key for %s: %w", checkUser, err)
			}
		}
		return true, nil
	}
	if installOnly {
		return install()
	}

	spec, err := sshConnectionSpec(checkUser, port, os.Getenv("SSH_CONNECTION"))
	if !isValidPort(port) {
		err = fmt.Errorf("current listening SSH port is unknown")
	}
	if err != nil {
		if requireContext {
			return false, err
		}
		if _, installErr := install(); installErr != nil {
			return false, installErr
		}
		warnStep()
		log.Printf("⚠️ Key installed, keeping current authentication settings: %v", err)
		return false, nil
	}

	prevMainCfg, mainCfgErr := os.ReadFile("/etc/ssh/sshd_config")
	useDropIn := mainCfgErr != nil || hasActiveSSHDInclude(string(prevMainCfg))

	dropinPath := "/etc/ssh/sshd_config.d/00-fast-vps-auth.conf"

	if useDropIn {
		if err := os.MkdirAll("/etc/ssh/sshd_config.d", 0755); err != nil {
			return false, fmt.Errorf("Failed to create /etc/ssh/sshd_config.d: %v", err)
		}
		dropinCfg := "PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
		if err := writeManagedSSHConfig(rb, dropinPath, dropinCfg); err != nil {
			return false, fmt.Errorf("Failed to write %s: %v", dropinPath, err)
		}
		if dropIns, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
			for _, p := range dropIns {
				if p == dropinPath {
					continue
				}
				if dData, err := os.ReadFile(p); err == nil {
					if updatedDropIn, changed := commentWeakSSHDAuthDirectives(string(dData)); changed {
						if err := rb.WriteFile(p, []byte(updatedDropIn), 0644); err != nil {
							return false, fmt.Errorf("Failed to update %s: %v", p, err)
						}
					}
				}
			}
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
					return false, fmt.Errorf("Failed to write /etc/ssh/sshd_config: %v", err)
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
			if err := writeManagedSSHConfig(rb, dropinPath, dropinCfgFallback); err != nil {
				return false, fmt.Errorf("Failed to rewrite %s: %v", dropinPath, err)
			}
		}
		if needMainCfgUpdate {
			fallbackMain := updateLegacySSHDPasswordAuth(string(prevMainCfg), false)
			if err := rb.WriteFile("/etc/ssh/sshd_config", []byte(fallbackMain), 0644); err != nil {
				return false, fmt.Errorf("Failed to rewrite /etc/ssh/sshd_config: %v", err)
			}
		}
		out, valErr = exec.Command("sshd", "-t").CombinedOutput()
	}

	if valErr != nil {
		return false, fmt.Errorf("sshd -t failed, reverting changes: %v (%s)", valErr, strings.TrimSpace(string(out)))
	}

	outT, err := runSSHDTestDump(spec)
	if err != nil {
		return false, fmt.Errorf("cannot confirm SSH authentication: %w", err)
	}
	if hasOutputLine(string(outT), "strictmodes yes") {
		if err := checkSSHHome(checkHome, checkUID); err != nil {
			return false, fmt.Errorf("Reverting authentication changes: %v", err)
		}
	}
	if err := validateEffectiveSSHDKeyAuth(string(outT), hasSudoTarget); err != nil {
		return false, fmt.Errorf("cannot confirm SSH authentication: %v", err)
	}
	if err := validateSSHKeyPolicy(string(outT), key); err != nil {
		return false, fmt.Errorf("Reverting authentication changes: %v", err)
	}
	if err := validateEffectiveSSHDKeyFile(string(outT), checkHome, checkUser, checkUID); err != nil {
		return false, fmt.Errorf("key path for %s is not effective: %w", checkUser, err)
	}

	return install()
}

func setupSSHKey(key, port string) {
	var rb fileRollback
	var edits []func(bool) error
	committed := false
	defer func() { finishSSHKeyEdits(&edits, committed) }()
	configured, err := prepareSSHKey(key, port, &rb, &edits, false, false)
	if err != nil {
		failStep()
		restoreSSHFiles(&rb)
		log.Printf("⚠️ SSH key setup failed: %v", err)
		return
	}
	if !configured {
		committed = true
		return
	}

	socket, err := sshSocketInUse()
	if err != nil {
		failStep()
		finishSSHKeyEdits(&edits, false)
		restoreSSHFiles(&rb)
		log.Printf("⚠️ Could not determine ssh.socket state, reverting configuration: %v", err)
		return
	}
	if socket {
		activeUnit := ""
		if active, err := isServiceActive("ssh"); err != nil {
			failStep()
			finishSSHKeyEdits(&edits, false)
			restoreSSHFiles(&rb)
			log.Printf("⚠️ Could not determine ssh service state, reverting configuration: %v\n", err)
			return
		} else if active {
			activeUnit = "ssh"
		} else if active, err := isServiceActive("sshd"); err != nil {
			failStep()
			finishSSHKeyEdits(&edits, false)
			restoreSSHFiles(&rb)
			log.Printf("⚠️ Could not determine sshd service state, reverting configuration: %v\n", err)
			return
		} else if active {
			activeUnit = "sshd"
		}
		if activeUnit != "" {
			if err := run("systemctl", "restart", activeUnit); err != nil {
				failStep()
				finishSSHKeyEdits(&edits, false)
				if restoreSSHFiles(&rb) {
					_ = run("systemctl", "restart", activeUnit)
				}
				log.Printf("⚠️ SSH restart failed, reverting configuration: %v\n", err)
				return
			}
		}
	} else {
		if err := restartSSHDaemon(); err != nil {
			failStep()
			finishSSHKeyEdits(&edits, false)
			if restoreSSHFiles(&rb) {
				_ = restartSSHDaemon()
			}
			log.Printf("⚠️ SSH restart failed, reverting configuration: %v\n", err)
			return
		}
	}
	committed = true
}

type sshUnitSnapshot struct {
	name, enabled string
	active        bool
}

func sshSocketInUse() (bool, error) {
	installed, err := isServiceInstalled("ssh.socket")
	if err != nil || !installed {
		return false, err
	}
	active, err := isServiceActive("ssh.socket")
	if err != nil {
		return false, err
	}
	enabled, err := sshUnitEnabledState("ssh.socket")
	if err != nil {
		return false, err
	}
	return active || enabled == "enabled" || enabled == "enabled-runtime", nil
}

func sshUnitEnabledState(name string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("systemctl", "is-enabled", name)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmdErr := cmd.Run()
	code := 0
	var exitErr *exec.ExitError
	if errors.As(cmdErr, &exitErr) {
		code = exitErr.ExitCode()
	}
	if _, err := parseServiceEnabledState(stdout.String(), stderr.String(), code, cmdErr); err != nil {
		return "", err
	}
	return strings.TrimSpace(stdout.String()), nil
}

func snapshotSSHUnit(name string) (sshUnitSnapshot, error) {
	s := sshUnitSnapshot{name: name}
	var err error
	s.active, err = isServiceActive(name)
	if err != nil {
		return s, err
	}
	s.enabled, err = sshUnitEnabledState(name)
	if err != nil {
		return s, err
	}
	switch s.enabled {
	case "enabled", "enabled-runtime", "disabled", "static", "indirect", "alias", "generated":
	default:
		return s, fmt.Errorf("unsupported enabled state for %s: %q", name, s.enabled)
	}
	return s, nil
}

func restoreSSHUnitEnablement(s sshUnitSnapshot) error {
	switch s.enabled {
	case "enabled":
		return run("systemctl", "enable", s.name)
	case "enabled-runtime":
		if err := run("systemctl", "disable", s.name); err != nil {
			return err
		}
		return run("systemctl", "enable", "--runtime", s.name)
	case "disabled":
		return run("systemctl", "disable", s.name)
	default:
		return nil
	}
}

func disableSSHSocket(preservedPort string) {
	socketExists, err := isServiceInstalled("ssh.socket")
	if err != nil {
		failStep()
		log.Printf("Cannot inspect ssh.socket: %v", err)
		return
	}
	var socket sshUnitSnapshot
	if socketExists {
		socket, err = snapshotSSHUnit("ssh.socket")
		if err != nil {
			failStep()
			log.Printf("Cannot inspect ssh.socket state: %v", err)
			return
		}
	}
	serviceName := ""
	for _, name := range []string{"ssh", "sshd"} {
		installed, e := isServiceInstalled(name)
		if e != nil {
			failStep()
			log.Printf("Cannot inspect %s: %v", name, e)
			return
		}
		if installed {
			serviceName = name
			break
		}
	}
	if serviceName == "" {
		failStep()
		log.Print("SSH service not found")
		return
	}
	service, err := snapshotSSHUnit(serviceName)
	if err != nil {
		failStep()
		log.Printf("Cannot inspect SSH service state: %v", err)
		return
	}

	// Keep socket drop-ins intact for a future re-enable or a rollback.
	rollbackSocket := func() {
		if err := run("systemctl", "daemon-reload"); err != nil {
			log.Printf("SSH rollback daemon-reload failed: %v", err)
		}
		if !service.active {
			if err := run("systemctl", "stop", service.name); err != nil {
				log.Printf("SSH service stop during rollback failed: %v", err)
			}
		}
		if err := restoreSSHUnitEnablement(service); err != nil {
			log.Printf("SSH service enablement rollback failed: %v", err)
		}
		if socketExists {
			if err := restoreSSHUnitEnablement(socket); err != nil {
				log.Printf("SSH socket enablement rollback failed: %v", err)
			}
			if socket.active {
				args := []string{"restart", "ssh.socket"}
				if service.active {
					args = append(args, service.name)
				}
				if err := run("systemctl", args...); err != nil {
					log.Printf("SSH socket rollback failed: %v", err)
				}
			}
		}
		if service.active && !socket.active {
			if err := run("systemctl", "restart", service.name); err != nil {
				log.Printf("SSH service rollback failed: %v", err)
			}
		}
		if socketExists && socket.active {
			if active, err := isServiceActive("ssh.socket"); err != nil || !active {
				log.Printf("SSH socket rollback state verification failed: active=%v err=%v", active, err)
			}
		}
		if service.active {
			if active, err := isServiceActive(service.name); err != nil || !active {
				log.Printf("SSH service rollback state verification failed: active=%v err=%v", active, err)
			}
		}
		if preservedPort != "" {
			if err := verifySSHPort(preservedPort); err != nil {
				log.Printf("SSH rollback verification failed: %v", err)
			}
		}
	}

	if err := run("systemctl", "enable", serviceName); err != nil {
		failStep()
		rollbackSocket()
		return
	}
	// Disable ssh.socket AFTER enabling ssh/sshd because Ubuntu's ssh.service has [Install] Also=ssh.socket
	if socketExists {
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
		if err := applySSHPort(preservedPort, preservedPort, ""); err != nil {
			log.Printf("⚠️ Failed to preserve SSH port %s in sshd_config, rolling back ssh.socket: %v\n", preservedPort, err)
			rollbackSocket()
			failStep()
		}
		return
	}
	err = restartSSHDaemon()
	if err == nil {
		err = verifySSHPort(preservedPort)
	}
	if err != nil {
		failStep()
		log.Printf("⚠️ Failed to start standalone SSH, restoring ssh.socket: %v", err)
		rollbackSocket()
	}
}
