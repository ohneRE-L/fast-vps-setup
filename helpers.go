package main

import (
	"bufio"
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const sshdDelim = `(?:[\t ]*=[\t ]*|[\t ]+)`

var (
	reActiveSSHDInclude      = regexp.MustCompile(`(?im)^[\t ]*Include` + sshdDelim + `[^#\r\n]*sshd_config\.d/(?:\*|0\*|00-\*)(?:\.conf)?(?:[\t "#\r]|$)`)
	reActivePortDirective    = regexp.MustCompile(`(?im)^[\t ]*Port` + sshdDelim + `[^\r\n]*$`)
	reActiveNumericPort      = regexp.MustCompile(`(?im)^[\t ]*Port` + sshdDelim + `\d+\b[^\r\n]*$`)
	reAnyPortDirective       = regexp.MustCompile(`(?im)^[\t ]*#?[\t ]*Port` + sshdDelim + `\d+\b[^\r\n]*$`)
	reActivePortValue        = regexp.MustCompile(`(?im)^[\t ]*Port` + sshdDelim + `(\d+)\b`)
	reMatchBlock             = regexp.MustCompile(`(?im)^[\t ]*Match` + sshdDelim + `[^\r\n]+`)
	reDashWithSpaces         = regexp.MustCompile(`[\t ]*-[\t ]*`)
	reWeakAuthDirective      = regexp.MustCompile(`(?im)^[\t ]*(?:(?:PasswordAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication)` + sshdDelim + `yes|PubkeyAuthentication` + sshdDelim + `no)\b[^\r\n]*$`)
	reSSHSocketListenPortEnd = regexp.MustCompile(`(?:^|:)(\d+)$`)
	rePubkeyAuthEffective    = regexp.MustCompile(`(?im)^[\t ]*pubkeyauthentication[\t ]+(\S+)`)
	rePasswordAuthEffective  = regexp.MustCompile(`(?im)^[\t ]*passwordauthentication[\t ]+(\S+)`)
	reKbdInteractiveEff      = regexp.MustCompile(`(?im)^[\t ]*kbdinteractiveauthentication[\t ]+(\S+)`)
	reChallengeRespEff       = regexp.MustCompile(`(?im)^[\t ]*challengeresponseauthentication[\t ]+(\S+)`)
	rePermitRootEffective    = regexp.MustCompile(`(?im)^[\t ]*permitrootlogin[\t ]+(\S+)`)
)

var validSSHKeyTypes = map[string]bool{
	"ssh-rsa":                            true,
	"ssh-ed25519":                        true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

type fileSnapshot struct {
	path    string
	existed bool
	data    []byte
	perm    os.FileMode
}

type fileRollback struct {
	snaps []fileSnapshot
	seen  map[string]bool
}

func (r *fileRollback) snapshot(path string, defaultPerm os.FileMode) error {
	if r.seen == nil {
		r.seen = make(map[string]bool)
	}
	if r.seen[path] {
		return nil
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			r.seen[path] = true
			r.snaps = append(r.snaps, fileSnapshot{path: path, existed: false, perm: defaultPerm})
			return nil
		}
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing to modify non-regular path %s (%s)", path, fi.Mode())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	r.seen[path] = true
	r.snaps = append(r.snaps, fileSnapshot{
		path:    path,
		existed: true,
		data:    data,
		perm:    fi.Mode().Perm(),
	})
	return nil
}

func (r *fileRollback) WriteFile(path string, data []byte, perm os.FileMode) error {
	if err := r.snapshot(path, perm); err != nil {
		return err
	}
	return os.WriteFile(path, data, perm)
}

func (r *fileRollback) Remove(path string) error {
	if err := r.snapshot(path, 0644); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (r *fileRollback) Rollback() error {
	var failures []error
	for i := len(r.snaps) - 1; i >= 0; i-- {
		s := r.snaps[i]
		if !s.existed {
			if err := os.Remove(s.path); err != nil && !os.IsNotExist(err) {
				failures = append(failures, err)
			}
			continue
		}
		if err := os.WriteFile(s.path, s.data, s.perm); err != nil {
			failures = append(failures, err)
		}
		if err := os.Chmod(s.path, s.perm); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func isSSHSocketActive(activeOut, enabledOut string) bool {
	isActive := strings.TrimSpace(activeOut) == "active"
	enState := strings.TrimSpace(enabledOut)
	return isActive || enState == "enabled" || enState == "enabled-runtime"
}

func hasActiveSSHDInclude(cfg string) bool {
	globalPart, _, _ := splitAtFirstMatch(cfg)
	return reActiveSSHDInclude.MatchString(globalPart)
}

func splitAtFirstMatch(cfg string) (globalPart, matchPart string, hasMatch bool) {
	loc := reMatchBlock.FindStringIndex(cfg)
	if loc == nil {
		return cfg, "", false
	}
	return cfg[:loc[0]], cfg[loc[0]:], true
}

func appendGlobalDirective(globalPart, directiveLine string) string {
	if globalPart == "" {
		return directiveLine + "\n"
	}
	if !strings.HasSuffix(globalPart, "\n") {
		globalPart += "\n"
	}
	return globalPart + directiveLine + "\n"
}

func commentActivePorts(cfg string) (string, bool) {
	if !reActivePortDirective.MatchString(cfg) {
		return cfg, false
	}
	updated := reActivePortDirective.ReplaceAllStringFunc(cfg, func(line string) string {
		return "#" + line
	})
	return updated, updated != cfg
}

func commentWeakSSHDAuthDirectives(cfg string) (string, bool) {
	globalPart, matchPart, hasMatch := splitAtFirstMatch(cfg)
	if !reWeakAuthDirective.MatchString(globalPart) {
		return cfg, false
	}
	updatedGlobal := reWeakAuthDirective.ReplaceAllStringFunc(globalPart, func(line string) string {
		return "#" + line
	})
	if hasMatch {
		if updatedGlobal != "" && !strings.HasSuffix(updatedGlobal, "\n") {
			updatedGlobal += "\n"
		}
		out := updatedGlobal + matchPart
		return out, out != cfg
	}
	return updatedGlobal, updatedGlobal != cfg
}

func updateSSHDConfigPort(cfg, port string) string {
	globalPart, matchPart, hasMatch := splitAtFirstMatch(cfg)

	if reActiveNumericPort.MatchString(globalPart) {
		replaced := false
		globalPart = reActiveNumericPort.ReplaceAllStringFunc(globalPart, func(line string) string {
			if !replaced {
				replaced = true
				return "Port " + port
			}
			return "#" + line
		})
	} else if reAnyPortDirective.MatchString(globalPart) {
		replaced := false
		globalPart = reAnyPortDirective.ReplaceAllStringFunc(globalPart, func(line string) string {
			if !replaced {
				replaced = true
				return "Port " + port
			}
			return line
		})
	} else {
		globalPart = appendGlobalDirective(globalPart, "Port "+port)
	}

	if hasMatch {
		if globalPart != "" && !strings.HasSuffix(globalPart, "\n") {
			globalPart += "\n"
		}
		return globalPart + matchPart
	}
	return globalPart
}

func setGlobalDirectiveValue(globalPart, directive, value string) string {
	reActive := regexp.MustCompile(`(?im)^[\t ]*` + regexp.QuoteMeta(directive) + sshdDelim + `(?:yes|no)\b[^\r\n]*$`)
	if reActive.MatchString(globalPart) {
		replaced := false
		return reActive.ReplaceAllStringFunc(globalPart, func(line string) string {
			if !replaced {
				replaced = true
				return directive + " " + value
			}
			return "#" + line
		})
	}

	reAny := regexp.MustCompile(`(?im)^[\t ]*#?[\t ]*` + regexp.QuoteMeta(directive) + sshdDelim + `(?:yes|no)\b[^\r\n]*$`)
	if reAny.MatchString(globalPart) {
		replaced := false
		return reAny.ReplaceAllStringFunc(globalPart, func(line string) string {
			if !replaced {
				replaced = true
				return directive + " " + value
			}
			return line
		})
	}

	return appendGlobalDirective(globalPart, directive+" "+value)
}

func setGlobalDirectiveNo(globalPart, directive string) string {
	return setGlobalDirectiveValue(globalPart, directive, "no")
}

func updateLegacySSHDPasswordAuth(cfg string, useKbdInteractive bool) string {
	globalPart, matchPart, hasMatch := splitAtFirstMatch(cfg)

	globalPart = setGlobalDirectiveValue(globalPart, "PubkeyAuthentication", "yes")
	globalPart = setGlobalDirectiveNo(globalPart, "PasswordAuthentication")
	if useKbdInteractive {
		globalPart = setGlobalDirectiveNo(globalPart, "KbdInteractiveAuthentication")
		reActiveChallenge := regexp.MustCompile(`(?im)^[\t ]*ChallengeResponseAuthentication` + sshdDelim + `yes\b[^\r\n]*$`)
		globalPart = reActiveChallenge.ReplaceAllString(globalPart, "ChallengeResponseAuthentication no")
	} else {
		reActiveKbd := regexp.MustCompile(`(?im)^[\t ]*KbdInteractiveAuthentication` + sshdDelim + `[^\r\n]*$`)
		globalPart = reActiveKbd.ReplaceAllStringFunc(globalPart, func(line string) string {
			return "#" + line
		})
		globalPart = setGlobalDirectiveNo(globalPart, "ChallengeResponseAuthentication")
	}

	if hasMatch {
		if globalPart != "" && !strings.HasSuffix(globalPart, "\n") {
			globalPart += "\n"
		}
		return globalPart + matchPart
	}
	return globalPart
}

func hasPasswordAuthBeforeInclude(cfg string) bool {
	globalPart, _, _ := splitAtFirstMatch(cfg)
	includeLoc := reActiveSSHDInclude.FindStringIndex(globalPart)
	if includeLoc == nil {
		return false
	}
	beforeInclude := globalPart[:includeLoc[0]]
	return reWeakAuthDirective.MatchString(beforeInclude)
}

func parseAllSSHPortsFromConfig(cfg string) []string {
	matches := reActivePortValue.FindAllStringSubmatch(cfg, -1)
	var ports []string
	seen := make(map[string]bool)
	for _, m := range matches {
		if len(m) > 1 && isValidPort(m[1]) {
			p, _ := strconv.Atoi(m[1])
			norm := strconv.Itoa(p)
			if !seen[norm] {
				seen[norm] = true
				ports = append(ports, norm)
			}
		}
	}
	return ports
}

func parseSSHPortFromConfig(cfg string) string {
	ports := parseAllSSHPortsFromConfig(cfg)
	if len(ports) > 0 {
		return ports[0]
	}
	return ""
}

func sshPolicySettings(dump string) map[string][]string {
	values := make(map[string][]string)
	for _, line := range strings.Split(dump, "\n") {
		name, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok {
			values[name] = append(values[name], strings.TrimSpace(value))
		}
	}
	return values
}

func validateSSHSessionPolicy(settings map[string][]string) error {
	if slices.Contains(settings["refuseconnection"], "yes") {
		return fmt.Errorf("RefuseConnection blocks SSH connections")
	}
	if slices.Contains(settings["maxsessions"], "0") {
		return fmt.Errorf("MaxSessions disables SSH login sessions")
	}
	return nil
}

func validateSSHPortAuthentication(before, after string, root bool) error {
	old, next := sshPolicySettings(before), sshPolicySettings(after)
	if err := validateSSHSessionPolicy(next); err != nil {
		return err
	}
	// Without the client's credentials, preserve the effective login policy
	// of the old port instead of guessing which authentication method it uses.
	for _, name := range []string{
		"pubkeyauthentication", "passwordauthentication", "kbdinteractiveauthentication",
		"challengeresponseauthentication", "authenticationmethods", "permitrootlogin",
		"pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes", "requiredrsasize",
		"authorizedkeysfile", "authorizedkeyscommand", "authorizedkeyscommanduser",
		"allowusers", "denyusers", "allowgroups", "denygroups", "revokedkeys",
		"trustedusercakeys", "authorizedprincipalsfile", "authorizedprincipalscommand",
		"authorizedprincipalscommanduser", "pubkeyauthoptions", "strictmodes",
		"hostbasedauthentication", "gssapiauthentication", "kerberosauthentication",
		"forcecommand", "chrootdirectory", "usepam", "pamservicename",
		"refuseconnection", "maxsessions", "maxauthtries", "permittty",
	} {
		if !slices.Equal(old[name], next[name]) {
			return fmt.Errorf("%s differs between the old and new SSH ports", name)
		}
	}
	if root && slices.Contains(next["permitrootlogin"], "no") {
		return fmt.Errorf("root login is disabled")
	}
	for _, name := range []string{
		"pubkeyauthentication", "passwordauthentication", "kbdinteractiveauthentication",
		"challengeresponseauthentication", "hostbasedauthentication", "gssapiauthentication",
		"kerberosauthentication",
	} {
		if slices.Contains(next[name], "yes") {
			return nil
		}
	}
	return fmt.Errorf("no enabled SSH login method found")
}

func validateEffectiveSSHDKeyAuth(sshdTOutput string, hasSudoUser bool) error {
	if strings.TrimSpace(sshdTOutput) == "" {
		return fmt.Errorf("empty sshd -T output")
	}
	if err := validateSSHSessionPolicy(sshPolicySettings(sshdTOutput)); err != nil {
		return err
	}
	mPub := rePubkeyAuthEffective.FindStringSubmatch(sshdTOutput)
	if len(mPub) < 2 || !strings.EqualFold(mPub[1], "yes") {
		got := "<missing>"
		if len(mPub) > 1 {
			got = mPub[1]
		}
		return fmt.Errorf("effective PubkeyAuthentication is %q (expected yes)", got)
	}
	mPass := rePasswordAuthEffective.FindStringSubmatch(sshdTOutput)
	if len(mPass) < 2 || !strings.EqualFold(mPass[1], "no") {
		got := "<missing>"
		if len(mPass) > 1 {
			got = mPass[1]
		}
		return fmt.Errorf("effective PasswordAuthentication is %q (expected no)", got)
	}
	if mKbd := reKbdInteractiveEff.FindStringSubmatch(sshdTOutput); len(mKbd) > 1 && strings.EqualFold(mKbd[1], "yes") {
		return fmt.Errorf("effective KbdInteractiveAuthentication is %q (expected no)", mKbd[1])
	}
	if mChal := reChallengeRespEff.FindStringSubmatch(sshdTOutput); len(mChal) > 1 && strings.EqualFold(mChal[1], "yes") {
		return fmt.Errorf("effective ChallengeResponseAuthentication is %q (expected no)", mChal[1])
	}
	for _, line := range strings.Split(sshdTOutput, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.EqualFold(fields[0], "authenticationmethods") {
			continue
		}
		if !slices.Contains(fields[1:], "any") && !slices.Contains(fields[1:], "publickey") {
			return fmt.Errorf("AuthenticationMethods requires additional authentication")
		}
	}
	if !hasSudoUser {
		if m := rePermitRootEffective.FindStringSubmatch(sshdTOutput); len(m) > 1 {
			val := strings.ToLower(m[1])
			if val == "no" || val == "forced-commands-only" {
				return fmt.Errorf("effective PermitRootLogin is %q while no non-root SUDO_USER is set", m[1])
			}
		}
	}
	return nil
}

func validateSSHKeyPolicy(dump, key string) error {
	if !isValidSSHPublicKey(key) {
		return fmt.Errorf("invalid SSH public key")
	}
	keyFields := strings.Fields(key)
	keyType := keyFields[0]
	algorithms := []string{keyType}
	var rsaBits int
	if keyType == "ssh-rsa" {
		algorithms = []string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}
		wire, _ := base64.StdEncoding.DecodeString(keyFields[1])
		_, body, _ := readSSHWireBytes(wire)
		_, body, _ = readSSHWireBytes(body)
		modulus, _, _ := readSSHWireBytes(body)
		rsaBits = new(big.Int).SetBytes(modulus).BitLen()
	}

	accepted := false
	for _, line := range strings.Split(dump, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes":
			configured := strings.Split(fields[1], ",")
			for _, algorithm := range algorithms {
				accepted = accepted || slices.Contains(configured, algorithm)
			}
		case "requiredrsasize":
			if keyType == "ssh-rsa" {
				minimum, err := strconv.Atoi(fields[1])
				if err != nil || minimum <= 0 || rsaBits < minimum {
					return fmt.Errorf("RSA key size %d does not satisfy RequiredRSASize %s", rsaBits, fields[1])
				}
			}
		case "allowusers", "denyusers", "allowgroups", "denygroups", "revokedkeys":
			if fields[1] != "none" || fields[0] != "revokedkeys" {
				return fmt.Errorf("cannot confirm key login under SSH policy %s", fields[0])
			}
		}
	}
	if !accepted {
		return fmt.Errorf("effective PubkeyAcceptedAlgorithms does not permit the %s key", keyType)
	}
	return nil
}

func expandSSHDAuthorizedKeysPath(pattern, homeDir, username, uidStr string) string {
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '%' && i+1 < len(pattern) {
			i++
			switch pattern[i] {
			case '%':
				b.WriteByte('%')
			case 'h':
				b.WriteString(homeDir)
			case 'u':
				b.WriteString(username)
			case 'U':
				b.WriteString(uidStr)
			default:
				b.WriteByte('%')
				b.WriteByte(pattern[i])
			}
			continue
		}
		b.WriteByte(pattern[i])
	}
	expanded := b.String()
	if !path.IsAbs(expanded) {
		expanded = path.Join(homeDir, expanded)
	}
	return path.Clean(expanded)
}

func validateEffectiveSSHDKeyFile(sshdTOutput, homeDir, username, uidStr string) error {
	cleanHome := path.Clean(homeDir)
	if cleanHome == "" || !path.IsAbs(cleanHome) {
		return fmt.Errorf("invalid home directory %q", homeDir)
	}
	wantPath := path.Join(cleanHome, ".ssh", "authorized_keys")
	for _, line := range strings.Split(sshdTOutput, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.EqualFold(fields[0], "authorizedkeysfile") {
			continue
		}
		for _, pattern := range fields[1:] {
			if strings.EqualFold(pattern, "none") {
				continue
			}
			if expandSSHDAuthorizedKeysPath(pattern, cleanHome, username, uidStr) == wantPath {
				return nil
			}
		}
		return fmt.Errorf("effective AuthorizedKeysFile does not include %s", wantPath)
	}
	return fmt.Errorf("sshd -T did not report AuthorizedKeysFile")
}

func parseSSHSocketListenPort(showOutput string) string {
	for _, line := range strings.Split(showOutput, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		for _, field := range strings.Fields(line) {
			if match := reSSHSocketListenPortEnd.FindStringSubmatch(field); len(match) > 1 {
				if isValidPort(match[1]) {
					port, _ := strconv.Atoi(match[1])
					return strconv.Itoa(port)
				}
			}
		}
	}
	return ""
}

func parseSSHSocketDropInPort(confContent string) string {
	port := ""
	for _, rawLine := range strings.Split(confContent, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		eqIdx := strings.IndexByte(line, '=')
		if eqIdx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eqIdx])
		if !strings.EqualFold(key, "ListenStream") {
			continue
		}
		val := strings.TrimSpace(line[eqIdx+1:])
		if val == "" {
			port = ""
			continue
		}
		if idx := strings.LastIndexByte(val, ':'); idx >= 0 {
			val = val[idx+1:]
		}
		if isValidPort(val) {
			p, _ := strconv.Atoi(val)
			port = strconv.Itoa(p)
		}
	}
	return port
}

func generateRandomString(n int) (string, error) {
	if n < 0 {
		return "", fmt.Errorf("invalid random string length: %d", n)
	}
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	max := big.NewInt(int64(len(letters)))
	ret := make([]byte, n)
	for i := range ret {
		num, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("crypto/rand failed: %w", err)
		}
		ret[i] = letters[num.Int64()]
	}
	return string(ret), nil
}

func newHTTPClient(timeout time.Duration) *http.Client {
	var transport *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = dt.Clone()
	} else {
		transport = &http.Transport{}
	}
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else if transport.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		cfg := transport.TLSClientConfig.Clone()
		cfg.MinVersion = tls.VersionTLS12
		transport.TLSClientConfig = cfg
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}
}

func getIP() string {
	services := []string{
		"https://api.ipify.org",
		"https://ifconfig.me/ip",
		"https://icanhazip.com",
	}
	client := newHTTPClient(3 * time.Second)
	for _, s := range services {
		resp, err := client.Get(s)
		if err != nil {
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 256))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		res := strings.TrimSpace(string(body))
		if ip := net.ParseIP(res); ip != nil {
			return ip.String()
		}
	}
	return "<IP_SERVER>"
}

type panelCertCandidate struct {
	host     string
	wildcard string
}

type panelProbeTarget struct {
	host     string
	wildcard string
	tlsCfg   *tls.Config
}

func parseFirstCertificate(certPEM []byte) (*x509.Certificate, error) {
	for rest := certPEM; len(rest) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
	return nil, fmt.Errorf("invalid x-ui certificate")
}

func normalizePanelDomain(raw string) (string, error) {
	domain := strings.TrimSpace(raw)
	if domain == "" {
		return "", nil
	}
	if strings.HasPrefix(domain, "[") && strings.HasSuffix(domain, "]") {
		if ip := net.ParseIP(domain[1 : len(domain)-1]); ip != nil {
			return ip.String(), nil
		}
	}
	if ip := net.ParseIP(domain); ip != nil {
		return ip.String(), nil
	}
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	if domain == "" || strings.ContainsAny(domain, " \t\r\n/\\") {
		return "", fmt.Errorf("invalid x-ui Listen Domain %q", raw)
	}
	return domain, nil
}

func parseEnvFileVars(content string) map[string]string {
	vars := make(map[string]string)
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		if key != "" {
			vars[key] = val
		}
	}
	return vars
}

func parseSQLiteTupleStrings(tuple string) ([]string, bool) {
	var fields []string
	i := 0
	n := len(tuple)
	for i < n {
		for i < n && (tuple[i] == ' ' || tuple[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		if tuple[i] == '\'' {
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				if tuple[i] == '\'' {
					if i+1 < n && tuple[i+1] == '\'' {
						sb.WriteByte('\'')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				sb.WriteByte(tuple[i])
				i++
			}
			if !closed {
				return nil, false
			}
			fields = append(fields, sb.String())
		} else {
			start := i
			for i < n && tuple[i] != ',' {
				i++
			}
			token := strings.TrimSpace(tuple[start:i])
			if strings.EqualFold(token, "NULL") {
				token = ""
			}
			fields = append(fields, token)
		}
		for i < n && (tuple[i] == ' ' || tuple[i] == '\t') {
			i++
		}
		if i < n {
			if tuple[i] != ',' {
				return nil, false
			}
			i++
		}
	}
	return fields, true
}

func parseSQLiteDumpSetting(sqlDump, wantKey string) (string, bool) {
	var foundVal string
	var found bool
	for _, rawLine := range strings.Split(sqlDump, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasSuffix(line, ");") {
			continue
		}
		lower := strings.ToLower(line)
		var tuple string
		for _, prefix := range []string{
			`insert into "settings" values(`,
			`insert into settings values(`,
			"insert into `settings` values(",
		} {
			if strings.HasPrefix(lower, prefix) {
				tuple = line[len(prefix) : len(line)-2]
				break
			}
		}
		if tuple == "" {
			continue
		}
		fields, ok := parseSQLiteTupleStrings(tuple)
		if ok && len(fields) >= 3 && fields[1] == wantKey {
			foundVal = fields[2]
			found = true
		}
	}
	return foundVal, found
}

func formatPgpassLine(password string) (string, error) {
	if strings.ContainsAny(password, "\r\n") {
		return "", fmt.Errorf("PostgreSQL password contains unsupported newline")
	}
	escaped := strings.ReplaceAll(password, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, ":", `\:`)
	return "*:*:*:*:" + escaped + "\n", nil
}

func quoteLibpqValue(v string) string {
	if v != "" && !strings.ContainsAny(v, " \t\r\n'\\") {
		return v
	}
	var sb strings.Builder
	sb.WriteByte('\'')
	for i := 0; i < len(v); i++ {
		if v[i] == '\\' || v[i] == '\'' {
			sb.WriteByte('\\')
		}
		sb.WriteByte(v[i])
	}
	sb.WriteByte('\'')
	return sb.String()
}

func isLibpqSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'
}

func sanitizeLibpqConninfo(dsn string) (sanitized, password string, hasPassword bool, err error) {
	var tokens []string
	i := 0
	n := len(dsn)
	for i < n {
		for i < n && isLibpqSpace(dsn[i]) {
			i++
		}
		if i >= n {
			break
		}
		keyStart := i
		for i < n && !isLibpqSpace(dsn[i]) && dsn[i] != '=' {
			i++
		}
		if i == keyStart {
			return "", "", false, fmt.Errorf("invalid PostgreSQL DSN format")
		}
		keyword := dsn[keyStart:i]
		for i < n && isLibpqSpace(dsn[i]) {
			i++
		}
		if i >= n || dsn[i] != '=' {
			return "", "", false, fmt.Errorf("invalid PostgreSQL DSN format")
		}
		i++
		for i < n && isLibpqSpace(dsn[i]) {
			i++
		}

		var val strings.Builder
		if i < n && dsn[i] == '\'' {
			i++
			closed := false
			for i < n {
				if dsn[i] == '\\' {
					i++
					if i >= n {
						return "", "", false, fmt.Errorf("unterminated quoted value in PostgreSQL DSN")
					}
					val.WriteByte(dsn[i])
					i++
					continue
				}
				if dsn[i] == '\'' {
					i++
					closed = true
					break
				}
				val.WriteByte(dsn[i])
				i++
			}
			if !closed {
				return "", "", false, fmt.Errorf("unterminated quoted value in PostgreSQL DSN")
			}
		} else {
			for i < n && !isLibpqSpace(dsn[i]) {
				if dsn[i] == '\\' {
					i++
					if i >= n {
						return "", "", false, fmt.Errorf("invalid escape in PostgreSQL DSN")
					}
				}
				val.WriteByte(dsn[i])
				i++
			}
		}

		v := val.String()
		if strings.EqualFold(keyword, "sslpassword") {
			return "", "", false, fmt.Errorf("unsupported sensitive parameter sslpassword in PostgreSQL DSN")
		}
		if strings.EqualFold(keyword, "password") {
			if v != "" {
				password = v
				hasPassword = true
			}
			continue
		}
		tokens = append(tokens, keyword+"="+quoteLibpqValue(v))
	}
	if len(tokens) == 0 && !hasPassword {
		return "", "", false, fmt.Errorf("empty PostgreSQL DSN")
	}
	if hasPassword {
		if _, err := formatPgpassLine(password); err != nil {
			return "", "", false, err
		}
	}
	return strings.Join(tokens, " "), password, hasPassword, nil
}

func sanitizePostgresDSN(rawDSN string) (sanitized, password string, hasPassword bool, err error) {
	dsn := strings.TrimSpace(rawDSN)
	if dsn == "" {
		return "", "", false, fmt.Errorf("empty PostgreSQL DSN")
	}
	lower := strings.ToLower(dsn)
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		u, parseErr := url.Parse(dsn)
		if parseErr != nil {
			return "", "", false, fmt.Errorf("invalid PostgreSQL URI")
		}
		if u.User != nil {
			if pw, ok := u.User.Password(); ok {
				password = pw
				hasPassword = pw != ""
				if u.User.Username() == "" {
					u.User = nil
				} else {
					u.User = url.User(u.User.Username())
				}
			}
		}
		if u.RawQuery != "" {
			q, qErr := url.ParseQuery(u.RawQuery)
			if qErr != nil {
				return "", "", false, fmt.Errorf("invalid PostgreSQL URI query")
			}
			var deleteKeys []string
			for k, vals := range q {
				if strings.EqualFold(k, "sslpassword") {
					return "", "", false, fmt.Errorf("unsupported sensitive parameter sslpassword in PostgreSQL DSN")
				}
				if strings.EqualFold(k, "password") {
					if !hasPassword {
						for _, v := range vals {
							if v != "" {
								password = v
								hasPassword = true
								break
							}
						}
					}
					deleteKeys = append(deleteKeys, k)
				}
			}
			for _, k := range deleteKeys {
				q.Del(k)
			}
			u.RawQuery = q.Encode()
		}
		if hasPassword {
			if _, err := formatPgpassLine(password); err != nil {
				return "", "", false, err
			}
		}
		return u.String(), password, hasPassword, nil
	}
	return sanitizeLibpqConninfo(dsn)
}

func wildcardCandidate(pattern string) (string, bool) {
	pattern = strings.TrimSpace(pattern)
	if !strings.HasPrefix(pattern, "*.") || len(pattern) <= 2 || strings.Contains(pattern[2:], "*") {
		return "", false
	}
	return "panel." + strings.ToLower(pattern[2:]), true
}

func selectPanelCertCandidates(cert *x509.Certificate, webDomain string, public bool) ([]panelCertCandidate, error) {
	if cert == nil {
		return nil, fmt.Errorf("missing x-ui certificate")
	}
	domain, err := normalizePanelDomain(webDomain)
	if err != nil {
		return nil, err
	}
	if domain != "" {
		if err := cert.VerifyHostname(domain); err != nil {
			return nil, fmt.Errorf("x-ui Listen Domain %q does not match panel certificate: %w", domain, err)
		}
		return []panelCertCandidate{{host: domain}}, nil
	}

	var loopback, concreteDNS, concreteIP, wildcardDNS []panelCertCandidate
	add := func(dst *[]panelCertCandidate, host, wildcard string) {
		if host != "" && !strings.ContainsAny(host, " \t\r\n") && cert.VerifyHostname(host) == nil {
			*dst = append(*dst, panelCertCandidate{host: host, wildcard: wildcard})
		}
	}

	// Prefer 127.0.0.1, localhost, and ::1 for local tunnels in that order.
	for _, ip := range cert.IPAddresses {
		if ip.Equal(net.IPv4(127, 0, 0, 1)) {
			add(&loopback, "127.0.0.1", "")
		}
	}
	for _, name := range cert.DNSNames {
		if strings.EqualFold(name, "localhost") {
			add(&loopback, "localhost", "")
		}
	}
	for _, ip := range cert.IPAddresses {
		if ip.Equal(net.IPv6loopback) {
			add(&loopback, "::1", "")
		}
	}
	for _, name := range cert.DNSNames {
		if strings.EqualFold(name, "localhost") {
			continue
		}
		if strings.Contains(name, "*") {
			if candidate, ok := wildcardCandidate(name); ok {
				add(&wildcardDNS, candidate, strings.ToLower(strings.TrimSpace(name)))
			}
			continue
		}
		add(&concreteDNS, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".")), "")
	}
	for _, ip := range cert.IPAddresses {
		if ip.Equal(net.IPv4(127, 0, 0, 1)) || ip.Equal(net.IPv6loopback) {
			continue
		}
		if ip.IsLoopback() {
			add(&loopback, ip.String(), "")
			continue
		}
		add(&concreteIP, ip.String(), "")
	}

	var groups [][]panelCertCandidate
	if public {
		groups = [][]panelCertCandidate{concreteDNS, concreteIP, wildcardDNS, loopback}
	} else {
		groups = [][]panelCertCandidate{loopback, concreteDNS, concreteIP, wildcardDNS}
	}
	var out []panelCertCandidate
	seen := make(map[string]bool)
	for _, group := range groups {
		for _, c := range group {
			key := strings.ToLower(c.host)
			if !seen[key] {
				seen[key] = true
				out = append(out, c)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("x-ui certificate has no usable DNS or IP SAN")
	}
	return out, nil
}

func selectPanelCertHost(cert *x509.Certificate, webDomain string, public bool) (string, error) {
	candidates, err := selectPanelCertCandidates(cert, webDomain, public)
	if err != nil {
		return "", err
	}
	return candidates[0].host, nil
}

func panelProbeTargets(certPEM []byte, webDomain string, public bool) (string, []panelProbeTarget, error) {
	if len(certPEM) == 0 {
		domain, err := normalizePanelDomain(webDomain)
		if err != nil {
			return "", nil, err
		}
		return "http", []panelProbeTarget{{host: domain}}, nil
	}
	cert, err := parseFirstCertificate(certPEM)
	if err != nil {
		return "", nil, err
	}
	candidates, err := selectPanelCertCandidates(cert, webDomain, public)
	if err != nil {
		return "", nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	targets := make([]panelProbeTarget, 0, len(candidates))
	for _, c := range candidates {
		targets = append(targets, panelProbeTarget{
			host:     c.host,
			wildcard: c.wildcard,
			tlsCfg:   &tls.Config{RootCAs: roots, ServerName: c.host, MinVersion: tls.VersionTLS12},
		})
	}
	return "https", targets, nil
}

func panelTLSConfig(certPEM []byte, webDomain string, public bool) (*tls.Config, string, error) {
	_, targets, err := panelProbeTargets(certPEM, webDomain, public)
	if err != nil || len(targets) == 0 || targets[0].tlsCfg == nil {
		if err == nil {
			err = fmt.Errorf("invalid x-ui certificate")
		}
		return nil, "", err
	}
	return targets[0].tlsCfg, targets[0].host, nil
}

func formatPanelURL(scheme, host, port, secretPath string) string {
	return fmt.Sprintf("%s://%s/%s/", scheme, net.JoinHostPort(host, port), secretPath)
}

func formatPanelAccess(public bool, scheme, panelHost, wildcardPattern, ip, sshPort, login, secretPath string, msgs Messages) (tunnelCmd, panelURL, notice string) {
	if public {
		host := ip
		if panelHost != "" {
			host = panelHost
		}
		panelURL = formatPanelURL(scheme, host, "3", secretPath)
		if scheme == "http" {
			notice = msgs.PanelSecurityNotice
		} else if wildcardPattern != "" {
			notice = fmt.Sprintf(msgs.PanelWildcardNotice, wildcardPattern, host)
		}
		return "", panelURL, notice
	}

	targetHost := "127.0.0.1"
	bindHost := "127.0.0.1"
	if panelHost != "" {
		targetHost = panelHost
		switch {
		case panelHost == "127.0.0.1", panelHost == "::1", strings.EqualFold(panelHost, "localhost"):
			bindHost = panelHost
		}
	}
	if isValidPort(sshPort) {
		tunnelCmd = fmt.Sprintf("ssh -N -L %s:127.0.0.1:3 -p %s %s@%s", net.JoinHostPort(bindHost, "8080"), sshPort, login, ip)
	}
	panelURL = formatPanelURL(scheme, targetHost, "8080", secretPath)
	if !strings.EqualFold(targetHost, bindHost) {
		hostPort := net.JoinHostPort(targetHost, "8080")
		if net.ParseIP(targetHost) != nil {
			notice = fmt.Sprintf(msgs.PanelTLSTunnelIPNotice, targetHost, hostPort, panelURL)
		} else {
			notice = fmt.Sprintf(msgs.PanelTLSTunnelDNSNotice, targetHost, targetHost, hostPort, panelURL)
		}
	}
	return tunnelCmd, panelURL, notice
}

func parseServiceActiveState(stdout, stderr string, exitCode int, err error) (bool, error) {
	state := strings.TrimSpace(stdout)
	if err == nil {
		if state == "active" {
			return true, nil
		}
		return false, fmt.Errorf("unexpected systemctl is-active state %q", state)
	}
	if (exitCode == 3 || exitCode == 4) && (state == "inactive" || state == "failed") {
		return false, nil
	}
	msg := strings.TrimSpace(stderr)
	if msg == "" {
		msg = state
	}
	if msg != "" {
		return false, fmt.Errorf("systemctl is-active failed: %w (%s)", err, msg)
	}
	return false, fmt.Errorf("systemctl is-active failed: %w", err)
}

func parseServiceEnabledState(stdout, stderr string, exitCode int, err error) (bool, error) {
	state := strings.TrimSpace(stdout)
	if err == nil {
		switch state {
		case "enabled", "enabled-runtime", "static", "indirect", "alias", "generated":
			return true, nil
		}
		return false, fmt.Errorf("unexpected systemctl is-enabled state %q", state)
	}
	if exitCode > 0 {
		switch state {
		case "disabled", "linked", "linked-runtime", "masked", "masked-runtime", "not-found":
			return false, nil
		}
	}
	msg := strings.TrimSpace(stderr)
	if msg == "" {
		msg = state
	}
	if msg != "" {
		return false, fmt.Errorf("systemctl is-enabled failed: %w (%s)", err, msg)
	}
	return false, fmt.Errorf("systemctl is-enabled failed: %w", err)
}

func parseServiceLoadState(stdout, stderr string, exitCode int, err error) (bool, error) {
	state := strings.TrimSpace(stdout)
	if err == nil {
		switch state {
		case "not-found":
			return false, nil
		case "loaded", "masked", "stub", "merged", "bad-setting", "error":
			return true, nil
		}
		return false, fmt.Errorf("unexpected systemctl LoadState %q", state)
	}
	msg := strings.TrimSpace(stderr)
	if msg == "" {
		msg = state
	}
	if msg != "" {
		return false, fmt.Errorf("systemctl show LoadState failed (exit %d): %w (%s)", exitCode, err, msg)
	}
	return false, fmt.Errorf("systemctl show LoadState failed (exit %d): %w", exitCode, err)
}

func isValidPort(p string) bool {
	if p == "" {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		return false
	}
	return port >= 1 && port <= 65535
}

func isReservedSSHPort(port string) bool {
	if !isValidPort(port) {
		return false
	}
	p, _ := strconv.Atoi(port)
	switch p {
	case 3, 443, 8443, 9000, 10443, 40000:
		return true
	default:
		return false
	}
}

func ufwHasAllowPortTCP(ufwStatus, port string) bool {
	if !isValidPort(port) {
		return false
	}
	p, _ := strconv.Atoi(port)
	target := strconv.Itoa(p) + "/tcp"
	for _, line := range strings.Split(ufwStatus, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != target {
			continue
		}
		actionIdx := 1
		if fields[actionIdx] == "(v6)" {
			actionIdx++
		}
		if actionIdx >= len(fields) || !strings.EqualFold(fields[actionIdx], "ALLOW") {
			continue
		}
		fromIdx := actionIdx + 1
		if fromIdx < len(fields) && strings.EqualFold(fields[fromIdx], "IN") {
			fromIdx++
		}
		if fromIdx >= len(fields) || !strings.EqualFold(fields[fromIdx], "Anywhere") {
			continue
		}
		return true
	}
	return false
}

func readSSHWireBytes(b []byte) ([]byte, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b[:4])
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	end := 4 + int(n)
	return b[4:end], b[end:], true
}

func isValidECDSAPoint(q []byte, curve elliptic.Curve) bool {
	if len(q) == 0 {
		return false
	}
	if q[0] == 2 || q[0] == 3 {
		x, _ := elliptic.UnmarshalCompressed(curve, q)
		return x != nil
	}
	x, _ := elliptic.Unmarshal(curve, q)
	return x != nil
}

func isValidSSHPublicKey(k string) bool {
	k = strings.Trim(k, " \t")
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		b := k[i]
		if b == '\r' || b == '\n' || (b < 0x20 && b != '\t') || b == 0x7f {
			return false
		}
	}

	parts := strings.Fields(k)
	if len(parts) < 2 {
		return false
	}
	keyType := parts[0]
	if !validSSHKeyTypes[keyType] {
		return false
	}

	decoded, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}

	algo, rest, ok := readSSHWireBytes(decoded)
	if !ok || string(algo) != keyType {
		return false
	}

	switch keyType {
	case "ssh-ed25519":
		pk, rem, ok := readSSHWireBytes(rest)
		return ok && len(pk) == 32 && len(rem) == 0
	case "sk-ssh-ed25519@openssh.com":
		pk, rest2, ok := readSSHWireBytes(rest)
		if !ok || len(pk) != 32 {
			return false
		}
		app, rem, ok := readSSHWireBytes(rest2)
		return ok && len(app) > 0 && !bytes.ContainsRune(app, 0) && len(rem) == 0
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		wantCurve := strings.TrimPrefix(keyType, "ecdsa-sha2-")
		curves := map[string]elliptic.Curve{"nistp256": elliptic.P256(), "nistp384": elliptic.P384(), "nistp521": elliptic.P521()}
		curve, rest2, ok := readSSHWireBytes(rest)
		if !ok || string(curve) != wantCurve {
			return false
		}
		q, rem, ok := readSSHWireBytes(rest2)
		return ok && len(rem) == 0 && isValidECDSAPoint(q, curves[wantCurve])
	case "sk-ecdsa-sha2-nistp256@openssh.com":
		curve, rest2, ok := readSSHWireBytes(rest)
		if !ok || string(curve) != "nistp256" {
			return false
		}
		q, rest3, ok := readSSHWireBytes(rest2)
		if !ok || !isValidECDSAPoint(q, elliptic.P256()) {
			return false
		}
		app, rem, ok := readSSHWireBytes(rest3)
		return ok && len(app) > 0 && !bytes.ContainsRune(app, 0) && len(rem) == 0
	case "ssh-rsa":
		e, rest2, ok := readSSHWireBytes(rest)
		if !ok || len(e) == 0 || e[0]&0x80 != 0 || len(e) > 4 {
			return false
		}
		exponent := new(big.Int).SetBytes(e).Uint64()
		if exponent < 3 || exponent%2 == 0 {
			return false
		}
		n, rem, ok := readSSHWireBytes(rest2)
		if !ok || len(rem) != 0 || len(n) == 0 || n[0]&0x80 != 0 || n[len(n)-1]&1 == 0 {
			return false
		}
		return new(big.Int).SetBytes(n).BitLen() >= 1024
	default:
		return false
	}
}

func authorizedKeyState(authKeysContent, key string) (found, restricted bool) {
	targetParts := strings.Fields(strings.TrimSpace(key))
	if len(targetParts) < 2 || !validSSHKeyTypes[targetParts[0]] {
		return false, false
	}
	targetType, targetBlob := targetParts[0], targetParts[1]

	for _, rawLine := range strings.Split(authKeysContent, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i, quoted, escaped := 0, false, false
		for i < len(line) {
			c := line[i]
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				quoted = !quoted
			} else if !quoted && (c == ' ' || c == '\t') {
				break
			}
			i++
		}
		first, rest := line[:i], strings.Fields(line[i:])
		if first == targetType && len(rest) > 0 && rest[0] == targetBlob {
			found = true
		}
		if len(rest) >= 2 && rest[0] == targetType && rest[1] == targetBlob {
			found, restricted = true, true
		}
	}
	return
}

func hasAuthorizedKey(content, key string) bool {
	found, restricted := authorizedKeyState(content, key)
	return found && !restricted
}

func parsePositiveIntASCII(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseSelection(input string, maxOption int) (map[string]bool, bool) {
	input = strings.ToLower(strings.TrimSpace(input))
	if input == "0" || input == "" {
		return nil, false
	}
	res := make(map[string]bool)
	if input == "all" {
		for i := 1; i <= maxOption; i++ {
			res[strconv.Itoa(i)] = true
		}
		return res, true
	}

	normalized := reDashWithSpaces.ReplaceAllString(input, "-")
	tokens := strings.FieldsFunc(normalized, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';'
	})

	for _, token := range tokens {
		if strings.Contains(token, "-") {
			parts := strings.Split(token, "-")
			if len(parts) != 2 {
				return nil, false
			}
			start, ok1 := parsePositiveIntASCII(parts[0])
			end, ok2 := parsePositiveIntASCII(parts[1])
			if !ok1 || !ok2 || start > end || start < 1 || end > maxOption {
				return nil, false
			}
			for i := start; i <= end; i++ {
				res[strconv.Itoa(i)] = true
			}
		} else {
			val, ok := parsePositiveIntASCII(token)
			if !ok || val < 1 || val > maxOption {
				return nil, false
			}
			res[strconv.Itoa(val)] = true
		}
	}

	if len(res) == 0 {
		return nil, false
	}
	return res, true
}

func readLine(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		if err == io.EOF && len(line) > 0 {
			return strings.TrimRight(line, "\r\n"), nil
		}
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func hasZramContent(content string) bool {
	return strings.Contains(content, "/dev/zram")
}

func isSwapPermissionDenied(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "operation not permitted") || strings.Contains(lower, "permission denied")
}

func hasFstabSwapEntry(fstabContent string) bool {
	for _, rawLine := range strings.Split(fstabContent, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 1 && fields[0] == "/swapfile" {
			return true
		}
	}
	return false
}

func ensureFstabSwapContent(fstabContent string) (string, bool) {
	if hasFstabSwapEntry(fstabContent) {
		return fstabContent, false
	}
	if fstabContent != "" && !strings.HasSuffix(fstabContent, "\n") {
		fstabContent += "\n"
	}
	return fstabContent + "/swapfile none swap sw 0 0\n", true
}

func isValidScriptContent(data []byte) bool {
	if bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	trimmed := bytes.TrimSpace(data)
	return len(trimmed) > 0 && bytes.HasPrefix(trimmed, []byte("#!"))
}

func parseMemTotalMB(meminfoContent string) int64 {
	var memTotalKB int64
	for _, line := range strings.Split(meminfoContent, "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				memTotalKB, _ = strconv.ParseInt(fields[1], 10, 64)
			}
			break
		}
	}
	return memTotalKB / 1024
}

func parseOptimalTCPBuffer(meminfoContent string) int {
	memTotalMB := parseMemTotalMB(meminfoContent)
	if memTotalMB <= 0 {
		return 8388608
	}
	switch {
	case memTotalMB <= 512:
		return 8388608
	case memTotalMB <= 1024:
		return 16777216
	case memTotalMB <= 2048:
		return 33554432
	default:
		return 67108864
	}
}

func clampNofileAfterSetrlimitFailure(origMax, nrOpen uint64) uint64 {
	if origMax == ^uint64(0) {
		return parseOptimalNofileHardLimit(origMax, nrOpen)
	}
	if nrOpen > 0 && origMax > nrOpen {
		return nrOpen
	}
	return origMax
}

func redactSensitiveArgs(msg string, secrets ...string) string {
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "[REDACTED]")
		}
	}
	return msg
}

func parseOptimalNofileHardLimit(curMax, nrOpen uint64) uint64 {
	const (
		minHard            = uint64(524288)
		defaultInfinityCap = uint64(1048576)
	)
	if curMax == ^uint64(0) {
		if nrOpen > 0 {
			curMax = nrOpen
		} else {
			curMax = defaultInfinityCap
		}
	}
	target := curMax
	if target < minHard {
		target = minHard
	}
	if nrOpen > 0 && target > nrOpen {
		target = nrOpen
	}
	return target
}

func parseOptimalConntrackHashsize(targetMax, curBuckets int) int {
	hashsize := targetMax / 4
	if curBuckets > hashsize {
		return curBuckets
	}
	return hashsize
}

func parseOptimalConntrackMax(meminfoContent string, curMax int) int {
	minTarget := 65536
	memTotalMB := parseMemTotalMB(meminfoContent)
	switch {
	case memTotalMB > 2048:
		minTarget = 262144
	case memTotalMB > 1024:
		minTarget = 131072
	}
	if curMax > minTarget {
		return curMax
	}
	return minTarget
}

func updateFail2BanSSHPort(cfg, port string) (string, bool) {
	lines := strings.Split(cfg, "\n")
	inSSHD := false
	sshdFound := false
	insertAfterIdx := -1
	portUpdated := false

	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			if end := strings.IndexByte(trimmed, ']'); end > 0 {
				secName := strings.TrimSpace(trimmed[1:end])
				inSSHD = strings.EqualFold(secName, "sshd")
				if inSSHD && !sshdFound {
					sshdFound = true
					insertAfterIdx = i
				}
			}
			continue
		}
		if !inSSHD {
			continue
		}
		insertAfterIdx = i
		delimiter := strings.IndexAny(trimmed, "=:")
		if delimiter > 0 && strings.EqualFold(strings.TrimSpace(trimmed[:delimiter]), "port") {
			suffix := ""
			if strings.HasSuffix(rawLine, "\r") {
				suffix = "\r"
			}
			if !portUpdated {
				indent := rawLine[:len(rawLine)-len(strings.TrimLeft(rawLine, " \t"))]
				if strings.TrimSpace(trimmed[delimiter+1:]) != port {
					if trimmed[delimiter] == ':' {
						lines[i] = indent + "port: " + port + suffix
					} else {
						lines[i] = indent + "port = " + port + suffix
					}
				}
				portUpdated = true
			} else {
				lines[i] = "#" + rawLine
			}
		}
	}

	if !sshdFound {
		return cfg, false
	}
	if !portUpdated {
		suffix := ""
		if strings.HasSuffix(lines[insertAfterIdx], "\r") {
			suffix = "\r"
		}
		newLine := "port = " + port + suffix
		lines = append(lines[:insertAfterIdx+1], append([]string{newLine}, lines[insertAfterIdx+1:]...)...)
	}

	updated := strings.Join(lines, "\n")
	return updated, updated != cfg
}

func ensureFail2BanSSHDConfig(existing, sshPort string) string {
	defaultBlock := fmt.Sprintf("[sshd]\nenabled = true\nbackend = systemd\nport = %s\nmaxretry = 5\nfindtime = 10m\nbantime = 1h\n", sshPort)
	if strings.TrimSpace(existing) == "" {
		return defaultBlock
	}

	updated, _ := updateFail2BanSSHPort(existing, sshPort)
	lines := strings.Split(updated, "\n")
	inSSHD := false
	sshdFound := false
	insertAfterIdx := -1
	hasEnabled := false
	hasBackend := false

	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			if end := strings.IndexByte(trimmed, ']'); end > 0 {
				secName := strings.TrimSpace(trimmed[1:end])
				inSSHD = strings.EqualFold(secName, "sshd")
				if inSSHD && !sshdFound {
					sshdFound = true
					insertAfterIdx = i
				}
			}
			continue
		}
		if !inSSHD {
			continue
		}
		insertAfterIdx = i
		delimiter := strings.IndexAny(trimmed, "=:")
		if delimiter <= 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:delimiter])
		switch {
		case strings.EqualFold(key, "enabled"):
			hasEnabled = true
		case strings.EqualFold(key, "backend"):
			hasBackend = true
		}
	}

	if !sshdFound {
		sep := "\n\n"
		if strings.HasSuffix(existing, "\n\n") {
			sep = ""
		} else if strings.HasSuffix(existing, "\n") {
			sep = "\n"
		}
		return existing + sep + defaultBlock
	}

	suffix := ""
	if strings.HasSuffix(lines[insertAfterIdx], "\r") {
		suffix = "\r"
	}
	var add []string
	if !hasEnabled {
		add = append(add, "enabled = true"+suffix)
	}
	if !hasBackend {
		add = append(add, "backend = systemd"+suffix)
	}
	if len(add) == 0 {
		return updated
	}
	lines = append(lines[:insertAfterIdx+1], append(add, lines[insertAfterIdx+1:]...)...)
	return strings.Join(lines, "\n")
}

func parseResolvConfServers(config string) []string {
	const maxResolvNameservers = 3
	var servers []string
	seen := make(map[netip.Addr]bool, maxResolvNameservers)
	valid := 0
	for _, line := range strings.Split(config, "\n") {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "nameserver" {
			continue
		}
		ip, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if !seen[ip] {
			seen[ip] = true
			servers = append(servers, ip.String())
		}
		if valid++; valid == maxResolvNameservers {
			break
		}
	}
	return servers
}

func buildDNSConfig(mode string) string {
	const (
		dnsV4         = "1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4"
		dnsV6         = "2606:4700:4700::1111 2606:4700:4700::1001 2001:4860:4860::8888 2001:4860:4860::8844"
		fallbackDNSV4 = "1.0.0.1 8.8.4.4"
		fallbackDNSV6 = "2606:4700:4700::1001 2001:4860:4860::8844"
	)
	dns, fallback := dnsV4+" "+dnsV6, fallbackDNSV4
	switch mode {
	case "1":
		dns, fallback = dnsV4, fallbackDNSV4
	case "2":
		dns, fallback = dnsV6, fallbackDNSV6
	}
	return fmt.Sprintf("[Resolve]\nDNS=\nDNS=%s\nFallbackDNS=\nFallbackDNS=%s\nDNSStubListener=yes\n", dns, fallback)
}
