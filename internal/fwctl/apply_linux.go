//go:build linux

package fwctl

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/abolfazl/w-ui/internal/fwsync"
)

// rootState is what the helper keeps for itself under root's directory: the
// rules it added (so it can take back only its own) and the last SSH request
// it already carried out.
type rootState struct {
	Managed  []Rule     `json:"managed"`
	SSHNonce string     `json:"sshNonce,omitempty"`
	SSH      *SSHResult `json:"ssh,omitempty"`
}

func statePath() string { return filepath.Join(fwsync.RecordDir, "managed.json") }

func loadState() rootState {
	var st rootState
	raw, err := os.ReadFile(statePath())
	if err == nil {
		_ = json.Unmarshal(raw, &st)
	}
	return st
}

func saveState(st rootState) error {
	if err := os.MkdirAll(fwsync.RecordDir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := statePath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, statePath())
}

func run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Apply carries out what the operator asked for in manage.json, then writes
// what it found to status.json. It is run as root by wui-firewall-manage.service
// whenever the panel changes that file.
func Apply(dataDir string, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	now := time.Now()
	st := Status{Version: SchemaVersion, At: now.Unix()}

	desired, ok, err := ReadDesired(dataDir)
	if err != nil {
		st.Error = err.Error()
		desired = Desired{Version: SchemaVersion}
	}
	_ = ok
	st.Enabled = desired.Enabled
	st.Strict = desired.Strict
	st.Manual = desired.Manual

	ufwPath, ufwErr := exec.LookPath("ufw")
	st.UfwInstalled = ufwErr == nil
	if sshd := findSSHD(); sshd != "" {
		st.SSHPorts = sshdPorts(sshd)
	} else {
		st.SSHPorts = configSSHPorts()
	}
	if len(st.SSHPorts) == 0 {
		st.SSHPorts = []int{22}
	}

	var errs []error
	if ufwErr == nil {
		root := loadState()

		// The SSH port change, once per request.
		if desired.SSH != nil && desired.SSH.Nonce != root.SSHNonce {
			res := &SSHResult{Port: desired.SSH.Port, Nonce: desired.SSH.Nonce}
			if err := changeSSHPort(ufwPath, desired.SSH.Port, log); err != nil {
				res.Error = err.Error()
				errs = append(errs, fmt.Errorf("changing the SSH port: %w", err))
				log.Warn("the SSH port was not changed", "port", desired.SSH.Port, "error", err)
			} else {
				res.Applied = true
				log.Info("the SSH port was changed", "port", desired.SSH.Port)
			}
			root.SSHNonce = desired.SSH.Nonce
			root.SSH = res
			if sshd := findSSHD(); sshd != "" {
				st.SSHPorts = sshdPorts(sshd)
			}
		}
		st.SSH = root.SSH

		// What the helper keeps open for the operator: manual ports, the SSH
		// ports sshd listens on now, and the panel's own ports.
		var wanted []Rule
		wanted = append(wanted, desired.Manual...)
		for _, p := range st.SSHPorts {
			wanted = append(wanted, Rule{Proto: "tcp", Port: p})
		}
		for _, p := range desired.PanelPorts {
			wanted = append(wanted, Rule{Proto: "tcp", Port: p})
		}
		wanted = normalizeRules(wanted)

		// Strict mode keeps the default incoming policy at deny so a port that
		// is in no list is closed.
		if desired.Enabled && desired.Strict {
			if _, err := run(ufwPath, "default", "deny", "incoming"); err != nil {
				errs = append(errs, fmt.Errorf("default deny incoming: %w", err))
			}
			if _, err := run(ufwPath, "default", "allow", "outgoing"); err != nil {
				errs = append(errs, fmt.Errorf("default allow outgoing: %w", err))
			}
		}

		managed, merr := applyManaged(ufwPath, wanted, root.Managed)
		if merr != nil {
			errs = append(errs, merr)
		}
		root.Managed = managed
		st.Managed = managed

		if desired.Enabled {
			if _, err := run(ufwPath, "--force", "enable"); err != nil {
				errs = append(errs, fmt.Errorf("enabling ufw: %w", err))
			}
		} else {
			if _, err := run(ufwPath, "--force", "disable"); err != nil {
				errs = append(errs, fmt.Errorf("disabling ufw: %w", err))
			}
		}

		if out, err := run(ufwPath, "status"); err == nil {
			st.Active = strings.Contains(out, "Status: active")
			st.Open = parseOpen(out)
		} else {
			errs = append(errs, fmt.Errorf("reading ufw status: %w", err))
		}
		if err := saveState(root); err != nil {
			errs = append(errs, fmt.Errorf("saving the helper's record: %w", err))
		}
	} else {
		// No ufw: nothing to change. Say so plainly for the page.
		st.Error = "ufw is not installed on this server"
	}
	// After ufw is enabled: when it was off, fwsync saw no firewall and left
	// the tunnel ranges out, and the default FORWARD policy then dropped every
	// tunnel's traffic. Syncing here adds the route/dns rules too.
	st.Inbounds = syncInbounds(dataDir, log)

	if len(errs) > 0 {
		msg := errors.Join(errs...).Error()
		if st.Error != "" {
			st.Error += "; " + msg
		} else {
			st.Error = msg
		}
	}
	st.At = time.Now().Unix()
	if err := WriteStatus(dataDir, st); err != nil {
		return fmt.Errorf("fwctl: writing status: %w", err)
	}
	return nil
}

// syncInbounds lets the panel's tunnel ports through exactly as the existing
// firewall helper does, and returns the TCP/UDP ones for the page to show.
func syncInbounds(dataDir string, log *slog.Logger) []Rule {
	raw, err := os.ReadFile(filepath.Join(dataDir, fwsync.DesiredFile))
	if err != nil {
		return nil
	}
	rules, err := fwsync.Decode(raw)
	if err != nil {
		return nil
	}
	if err := fwsync.Sync(rules, fwsync.Active(), log); err != nil {
		log.Warn("syncing the tunnels' ports", "error", err)
	}
	var out []Rule
	for _, r := range rules {
		if (r.Proto == "tcp" || r.Proto == "udp") && r.From == "" && r.Port > 0 {
			out = append(out, Rule{Proto: r.Proto, Port: r.Port})
		}
	}
	return normalizeRules(out)
}

// hasManaged reports whether ufw already holds the helper's rule for r.
func hasManaged(ufwPath string, r Rule) bool {
	out, err := run(ufwPath, "show", "added")
	if err != nil {
		return false
	}
	want := "ufw allow " + r.String() + " comment "
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, want) && strings.Contains(line, Comment) {
			return true
		}
	}
	return false
}

// applyManaged opens the wanted rules and closes the ones the helper opened
// before that are no longer wanted. A rule the operator had already is left
// alone: only the helper's own are ever closed.
func applyManaged(ufwPath string, wanted, prev []Rule) ([]Rule, error) {
	wantSet := map[Rule]bool{}
	for _, r := range wanted {
		wantSet[r] = true
	}
	prevSet := map[Rule]bool{}
	for _, r := range prev {
		prevSet[r] = true
	}
	var errs []error
	var mine []Rule
	for _, r := range wanted {
		if prevSet[r] || hasManaged(ufwPath, r) {
			mine = append(mine, r)
			continue
		}
		out, err := run(ufwPath, "allow", r.String(), "comment", Comment)
		if err != nil {
			errs = append(errs, fmt.Errorf("opening %s: %w: %s", r, err, strings.TrimSpace(out)))
			continue
		}
		if strings.Contains(out, "Rule added") || strings.Contains(out, "Skipping") {
			if strings.Contains(out, "Rule added") {
				mine = append(mine, r)
			} else if hasManaged(ufwPath, r) {
				mine = append(mine, r)
			}
		}
	}
	for _, r := range prev {
		if wantSet[r] {
			continue
		}
		if _, err := run(ufwPath, "delete", "allow", r.String()); err != nil {
			// Already gone is fine; anything else is reported.
			if hasManaged(ufwPath, r) {
				errs = append(errs, fmt.Errorf("closing %s: %w", r, err))
				mine = append(mine, r)
			}
		}
	}
	return normalizeRules(mine), errors.Join(errs...)
}

var portRE = regexp.MustCompile(`^(\d+)/(tcp|udp)$`)

// parseOpen reads the TCP/UDP ports out of `ufw status`.
func parseOpen(out string) []OpenRule {
	var res []OpenRule
	seen := map[OpenRule]bool{}
	add := func(o OpenRule) {
		if !seen[o] {
			seen[o] = true
			res = append(res, o)
		}
	}
	afterHeader := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "--") {
			afterHeader = true
			continue
		}
		if !afterHeader || line == "" {
			continue
		}
		f := strings.Fields(line)
		allowAt := -1
		for i, w := range f {
			if w == "ALLOW" && i+1 < len(f) && f[i+1] == "IN" {
				allowAt = i
				break
			}
		}
		if allowAt <= 0 {
			continue
		}
		target := strings.Join(f[:allowAt], " ")
		target = strings.TrimSpace(strings.TrimSuffix(target, "(v6)"))
		from := strings.Join(f[allowAt+2:], " ")
		if !strings.Contains(from, "Anywhere") {
			continue
		}
		// "80,443/tcp" is several ports in one rule.
		for _, part := range strings.Split(target, ",") {
			part = strings.TrimSpace(part)
			if m := portRE.FindStringSubmatch(part); m != nil {
				p, _ := strconv.Atoi(m[1])
				add(OpenRule{Proto: m[2], Port: p})
				continue
			}
			if strings.EqualFold(part, "OpenSSH") {
				add(OpenRule{Proto: "tcp", Port: 22, Label: "OpenSSH"})
				continue
			}
			if part != "" {
				add(OpenRule{Label: part})
			}
		}
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Port != res[j].Port {
			return res[i].Port < res[j].Port
		}
		return res[i].Proto < res[j].Proto
	})
	return res
}

// --- sshd --------------------------------------------------------------------

func findSSHD() string {
	for _, p := range []string{"/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("sshd"); err == nil {
		return p
	}
	return ""
}

// sshdPorts is what sshd says it listens on, from sshd -T.
func sshdPorts(sshd string) []int {
	out, err := run(sshd, "-T")
	if err == nil {
		var ports []int
		sc := bufio.NewScanner(strings.NewReader(out))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) == 2 && f[0] == "port" {
				if p, err := strconv.Atoi(f[1]); err == nil && p >= 1 && p <= 65535 {
					ports = append(ports, p)
				}
			}
		}
		if len(ports) > 0 {
			slices.Sort(ports)
			return slices.Compact(ports)
		}
	}
	return configSSHPorts()
}

var sshPortLine = regexp.MustCompile(`^\s*Port\s+(\d+)\s*$`)

// configSSHPorts reads the configured Port lines, without sshd.
func configSSHPorts() []int {
	raw, err := os.ReadFile("/etc/ssh/sshd_config")
	if err != nil {
		return []int{22}
	}
	var ports []int
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		if m := sshPortLine.FindStringSubmatch(sc.Text()); m != nil {
			if p, err := strconv.Atoi(m[1]); err == nil && p >= 1 && p <= 65535 {
				ports = append(ports, p)
			}
		}
	}
	if len(ports) == 0 {
		return []int{22}
	}
	slices.Sort(ports)
	return slices.Compact(ports)
}

type savedFile struct {
	path string
	orig []byte
	mode fs.FileMode
}

func restore(files []savedFile) {
	for _, f := range files {
		_ = os.WriteFile(f.path, f.orig, f.mode)
	}
}

// changeSSHPort moves sshd to port: it rewrites the Port lines (main config and
// any drop-in that sets one), checks the result with sshd -t, opens the port in
// ufw first, then restarts ssh. On any failure the files are put back.
func changeSSHPort(ufwPath string, port int, log *slog.Logger) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port %d is out of range", port)
	}
	sshd := findSSHD()
	if sshd == "" {
		return errors.New("sshd is not installed on this server")
	}
	if slices.Contains(sshdPorts(sshd), port) {
		// Already listening there: nothing to change.
		return nil
	}
	const mainConf = "/etc/ssh/sshd_config"
	raw, err := os.ReadFile(mainConf)
	if err != nil {
		return fmt.Errorf("reading %s: %w", mainConf, err)
	}
	var files []savedFile
	edit := func(path string, body []byte) error {
		fi, err := os.Stat(path)
		if err != nil {
			return err
		}
		// Keep the very first original once, so an operator can always look
		// at what the file was before the panel touched it.
		bak := path + ".wui.bak"
		if _, err := os.Stat(bak); errors.Is(err, fs.ErrNotExist) {
			_ = os.WriteFile(bak, body, fi.Mode().Perm())
		}
		files = append(files, savedFile{path: path, orig: body, mode: fi.Mode().Perm()})
		var lines []string
		changed := false
		sc := bufio.NewScanner(strings.NewReader(string(body)))
		for sc.Scan() {
			l := sc.Text()
			if sshPortLine.MatchString(l) {
				lines = append(lines, "#"+strings.TrimLeft(l, " \t"))
				changed = true
				continue
			}
			lines = append(lines, l)
		}
		if !changed {
			return nil
		}
		return os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), fi.Mode().Perm())
	}
	// Port lines in drop-ins override or add to the main file; they are
	// commented out as well, or sshd would keep listening on the old port.
	dropIns, _ := filepath.Glob("/etc/ssh/sshd_config.d/*.conf")
	sort.Strings(dropIns)
	for _, p := range dropIns {
		b, err := os.ReadFile(p)
		if err == nil {
			if err := edit(p, b); err != nil {
				restore(files)
				return err
			}
		}
	}
	// The main file: comment its Port lines and append the new one.
	var mainLines []string
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		l := sc.Text()
		if sshPortLine.MatchString(l) {
			l = "#" + strings.TrimLeft(l, " \t")
		}
		mainLines = append(mainLines, l)
	}
	mainLines = append(mainLines, "", fmt.Sprintf("Port %d", port))
	fi, _ := os.Stat(mainConf)
	mode := fs.FileMode(0o644)
	if fi != nil {
		mode = fi.Mode().Perm()
	}
	if _, err := os.Stat(mainConf + ".wui.bak"); errors.Is(err, fs.ErrNotExist) {
		_ = os.WriteFile(mainConf+".wui.bak", raw, mode)
	}
	files = append(files, savedFile{path: mainConf, orig: raw, mode: mode})
	if err := os.WriteFile(mainConf, []byte(strings.Join(mainLines, "\n")+"\n"), mode); err != nil {
		restore(files)
		return err
	}
	// Check the new configuration before anything is restarted.
	if out, err := run(sshd, "-t"); err != nil {
		restore(files)
		return fmt.Errorf("sshd refused the new configuration: %s", strings.TrimSpace(out))
	}
	// Let the new port in before closing the old one, so a mistake in the
	// firewall never costs the operator their way back in.
	if ufwPath != "" {
		if out, err := run(ufwPath, "status"); err == nil && strings.Contains(out, "Status: active") {
			if _, err := run(ufwPath, "allow", fmt.Sprintf("%d/tcp", port), "comment", Comment); err != nil {
				restore(files)
				return fmt.Errorf("opening port %d in ufw: %w", port, err)
			}
		}
	}
	// A socket-activated ssh (Ubuntu 22.10+) listens on the socket's port, not
	// the config's. Point the socket at the new port too.
	socketActive := false
	if out, err := run("systemctl", "is-active", "ssh.socket"); err == nil && strings.TrimSpace(out) == "active" {
		socketActive = true
	}
	if socketActive {
		dir := "/etc/systemd/system/ssh.socket.d"
		if err := os.MkdirAll(dir, 0o755); err != nil {
			restore(files)
			return err
		}
		drop := filepath.Join(dir, "10-wui-port.conf")
		body := fmt.Sprintf("[Socket]\nListenStream=\nListenStream=%d\n", port)
		if err := os.WriteFile(drop, []byte(body), 0o644); err != nil {
			restore(files)
			return err
		}
		_, _ = run("systemctl", "daemon-reload")
		if out, err := run("systemctl", "restart", "ssh.socket"); err != nil {
			restore(files)
			_ = os.Remove(drop)
			_, _ = run("systemctl", "daemon-reload")
			return fmt.Errorf("restarting ssh.socket: %w: %s", err, strings.TrimSpace(out))
		}
	}
	restarted := false
	for _, svc := range []string{"ssh", "sshd"} {
		if out, err := run("systemctl", "restart", svc); err == nil {
			log.Info("restarted the SSH service", "service", svc)
			restarted = true
			break
		} else {
			log.Debug("restarting SSH service failed", "service", svc, "output", strings.TrimSpace(out))
		}
	}
	if !restarted && !socketActive {
		restore(files)
		return errors.New("could not restart ssh: no ssh service answered")
	}
	if got := sshdPorts(sshd); !slices.Contains(got, port) {
		if !socketActive {
			restore(files)
			return fmt.Errorf("sshd is still on %v after the change", got)
		}
	}
	return nil
}
