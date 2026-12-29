// Package fwctl is the operator's side of the server firewall: whether ufw is
// on, which ports are open, the ports the operator opened by hand, and the
// SSH port they choose to move sshd to.
//
// Like the tunnel ports (package fwsync), the panel runs unprivileged and
// cannot change the firewall itself. It writes what the operator asked for to
// a file under its data directory, a root helper started on every change of
// that file applies it with ufw and sshd, and writes back what it found. The
// panel only reads that report and shows it.
package fwctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// SchemaVersion is the version of the files this package writes.
const SchemaVersion = 1

// ManageFile and StatusFile are the two files under <dataDir>/firewall.
const (
	ManageFile = "manage.json"
	StatusFile = "status.json"
	// Comment tags every rule the helper adds itself, so it can tell its own
	// rules from the operator's and never closes a rule it did not open.
	Comment = "wui managed"
)

// Rule is one port opened by hand: TCP or UDP, on one port.
type Rule struct {
	Proto string `json:"proto"`
	Port  int    `json:"port"`
}

// Valid reports whether r names a port that can be opened.
func (r Rule) Valid() bool {
	return (r.Proto == "tcp" || r.Proto == "udp") && r.Port >= 1 && r.Port <= 65535
}

// String is how the rule is shown and passed to ufw: "22/tcp".
func (r Rule) String() string { return fmt.Sprintf("%d/%s", r.Port, r.Proto) }

// SSHChange asks the helper to move sshd to Port. Nonce makes one request
// distinct from the next, even when the port is the same, so a request is
// applied once and a stale one is never re-applied after a restart.
type SSHChange struct {
	Port  int    `json:"port"`
	Nonce string `json:"nonce,omitempty"`
}

// Desired is what the operator asked for, written by the panel.
type Desired struct {
	Version int `json:"version"`
	// Enabled is the firewall's wanted state: true to turn it on, false to
	// turn it off.
	Enabled bool `json:"enabled"`
	// Strict keeps the default incoming policy at deny, so a port not listed
	// anywhere is closed.
	Strict bool `json:"strict"`
	// Manual are the ports the operator opened by hand.
	Manual []Rule `json:"manual,omitempty"`
	// PanelPorts are the ports the panel itself answers on; they are kept
	// open so an enabled firewall never locks the operator out of the panel.
	PanelPorts []int `json:"panelPorts,omitempty"`
	// SSH is a request to change the SSH port, when there is one.
	SSH *SSHChange `json:"ssh,omitempty"`
}

// Normalize drops what cannot be a rule, removes duplicates and sorts, so the
// file only changes when what was asked for does.
func Normalize(d Desired) Desired {
	d.Version = SchemaVersion
	d.Manual = normalizeRules(d.Manual)
	ports := make([]int, 0, len(d.PanelPorts))
	for _, p := range d.PanelPorts {
		if p >= 1 && p <= 65535 {
			ports = append(ports, p)
		}
	}
	slices.Sort(ports)
	d.PanelPorts = slices.Compact(ports)
	if d.SSH != nil && (d.SSH.Port < 1 || d.SSH.Port > 65535) {
		d.SSH = nil
	}
	return d
}

func normalizeRules(in []Rule) []Rule {
	seen := map[Rule]bool{}
	out := []Rule{}
	for _, r := range in {
		if r.Valid() && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Port < out[j].Port
	})
	return out
}

var errBadFile = errors.New("fwctl: not a firewall file the panel writes")

// EncodeDesired is the file the panel writes.
func EncodeDesired(d Desired) []byte {
	b, _ := json.MarshalIndent(Normalize(d), "", "  ")
	return append(b, '\n')
}

// DecodeDesired reads it, refusing anything the panel would not have written.
func DecodeDesired(b []byte) (Desired, error) {
	var d Desired
	if err := json.Unmarshal(b, &d); err != nil {
		return Desired{}, fmt.Errorf("%w: %v", errBadFile, err)
	}
	if d.Version != SchemaVersion {
		return Desired{}, errBadFile
	}
	if len(d.Manual) > 1024 || len(d.PanelPorts) > 64 {
		return Desired{}, errBadFile
	}
	for _, r := range d.Manual {
		if !r.Valid() {
			return Desired{}, fmt.Errorf("%w: bad rule %+v", errBadFile, r)
		}
	}
	for _, p := range d.PanelPorts {
		if p < 1 || p > 65535 {
			return Desired{}, fmt.Errorf("%w: bad panel port %d", errBadFile, p)
		}
	}
	if d.SSH != nil && (d.SSH.Port < 1 || d.SSH.Port > 65535) {
		return Desired{}, fmt.Errorf("%w: bad ssh port %d", errBadFile, d.SSH.Port)
	}
	return Normalize(d), nil
}

// OpenRule is one port the firewall currently lets in, as the helper read it
// back from ufw.
type OpenRule struct {
	Proto string `json:"proto"`
	Port  int    `json:"port"`
	Label string `json:"label,omitempty"`
}

// SSHResult is what came of the last SSH port change the helper tried.
type SSHResult struct {
	Port    int    `json:"port"`
	Nonce   string `json:"nonce,omitempty"`
	Applied bool   `json:"applied"`
	Error   string `json:"error,omitempty"`
}

// Status is what the root helper saw and did, written for the panel to read.
type Status struct {
	Version int   `json:"version"`
	At      int64 `json:"at"`
	// UfwInstalled reports whether ufw is on this server at all.
	UfwInstalled bool `json:"ufwInstalled"`
	// Active is ufw's real state when the helper last looked.
	Active bool `json:"active"`
	// Enabled is what the operator asked for.
	Enabled bool `json:"enabled"`
	Strict  bool `json:"strict"`
	// Open is every TCP/UDP port ufw lets in right now.
	Open []OpenRule `json:"open"`
	// Managed are the rules the helper opened itself (manual, SSH and panel).
	Managed []Rule `json:"managed"`
	// Manual are the operator's ports, as last applied.
	Manual []Rule `json:"manual"`
	// Inbounds are the tunnel ports opened for the panel's interfaces.
	Inbounds []Rule `json:"inbounds"`
	// SSHPorts are sshd's effective listening ports right now.
	SSHPorts []int `json:"sshPorts"`
	// SSH is the outcome of the last SSH port change.
	SSH *SSHResult `json:"ssh,omitempty"`
	// Error is the last thing that went wrong, if anything did.
	Error string `json:"error,omitempty"`
}

// Paths of the two files under a data directory.
func managePath(dataDir string) string {
	return filepath.Join(dataDir, "firewall", ManageFile)
}
func statusPath(dataDir string) string {
	return filepath.Join(dataDir, "firewall", StatusFile)
}

// ReadDesired returns what the operator asked for, and whether there was a
// file at all.
func ReadDesired(dataDir string) (Desired, bool, error) {
	raw, err := os.ReadFile(managePath(dataDir))
	if errors.Is(err, fs.ErrNotExist) {
		return Desired{Version: SchemaVersion}, false, nil
	}
	if err != nil {
		return Desired{}, false, err
	}
	d, err := DecodeDesired(raw)
	if err != nil {
		return Desired{Version: SchemaVersion}, false, err
	}
	return d, true, nil
}

// WriteDesired replaces the file whole, so the helper never reads half of it.
func WriteDesired(dataDir string, d Desired) error {
	file := managePath(dataDir)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, EncodeDesired(d), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// EncodeStatus is the report the helper writes.
func EncodeStatus(s Status) []byte {
	b, _ := json.MarshalIndent(s, "", "  ")
	return append(b, '\n')
}

// ReadStatus returns the helper's last report, and whether there is one.
func ReadStatus(dataDir string) (Status, bool) {
	raw, err := os.ReadFile(statusPath(dataDir))
	if err != nil {
		return Status{Version: SchemaVersion}, false
	}
	var s Status
	if err := json.Unmarshal(raw, &s); err != nil || s.Version != SchemaVersion {
		return Status{Version: SchemaVersion}, false
	}
	return s, true
}

// WriteStatus replaces the report whole. It is world-readable: it carries no
// secret, only ports and state the operator's own panel shows.
func WriteStatus(dataDir string, s Status) error {
	file := statusPath(dataDir)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, EncodeStatus(s), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// Label is a stable, lower-case name for a protocol, for messages.
func Label(proto string) string { return strings.ToLower(strings.TrimSpace(proto)) }
