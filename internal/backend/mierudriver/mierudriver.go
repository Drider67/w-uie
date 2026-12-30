// Package mierudriver serves a Mieru inbound with the panel's own wui-mita
// binary: one process per interface, its users kept in the database and
// applied without a restart. Traffic is metered from Mita's own per-user
// metrics.
package mierudriver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/abolfazl/w-ui/internal/backend"
	"github.com/abolfazl/w-ui/internal/database/model"
	"github.com/abolfazl/w-ui/internal/mierulink"
)

const mitaBin = "/usr/local/bin/wui-mita"

func Register() {
	backend.Register(model.ProtocolMieru, func() backend.Backend { return New() })
	backend.RegisterRemover(model.ProtocolMieru, Remove)
}

func New() *Driver {
	return &Driver{log: slog.Default()}
}

type Driver struct {
	mu     sync.Mutex
	log    *slog.Logger
	iface  *model.Interface
	dir    string
	cmd    *exec.Cmd
	done   chan struct{}
	names  map[string]uint
	prev   map[string][2]uint64
	closed bool
}

func (d *Driver) Protocol() model.Protocol { return model.ProtocolMieru }

func (d *Driver) env() []string {
	return []string{
		"MITA_CONFIG_JSON_FILE=" + filepath.Join(d.dir, "mita.json"),
		"MITA_UDS_PATH=" + filepath.Join(d.dir, "mita.sock"),
		"MITA_INSECURE_UDS=1",
	}
}

func (d *Driver) path(file string) string { return filepath.Join(d.dir, file) }

func (d *Driver) Open(ctx context.Context, iface *model.Interface) error {
	if iface.Protocol != model.ProtocolMieru {
		return backend.ErrWrongProtocol
	}
	if _, err := os.Stat(mitaBin); err != nil {
		return fmt.Errorf("mieru: %s is missing; install it from the panel installer", mitaBin)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.iface = iface
	d.dir = filepath.Join(backend.DataDir, "mieru", strconv.FormatUint(uint64(iface.ID), 10))
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return err
	}
	if d.names == nil {
		d.names = map[string]uint{}
	}
	if d.prev == nil {
		d.prev = map[string][2]uint64{}
	}
	return d.writeConfigLocked(nil)
}

type user struct {
	Name     string `json:"name"`
	Password string `json:"password"`
}

type config struct {
	PortBindings []binding `json:"portBindings"`
	Users        []user    `json:"users"`
}

type binding struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

func (d *Driver) writeConfigLocked(users []user) error {
	if users == nil {
		users = []user{}
	}
	cfg := config{
		PortBindings: []binding{{Port: d.iface.ListenPort, Protocol: strings.ToUpper(mierulink.Transport(d.iface))}},
		Users:        users,
	}
	body, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	tmp := d.path("mita.json.tmp")
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.path("mita.json"))
}

func (d *Driver) aliveLocked() bool {
	if d.cmd == nil {
		return false
	}
	select {
	case <-d.done:
		d.cmd = nil
		return false
	default:
		return true
	}
}

func (d *Driver) startLocked(ctx context.Context) error {
	if d.aliveLocked() {
		return nil
	}
	cmd := exec.Command(mitaBin, "run")
	cmd.Env = d.env()
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("mieru: start %s: %w", mitaBin, err)
	}
	d.cmd = cmd
	d.done = make(chan struct{})
	done := d.done
	go func() { _ = cmd.Wait(); close(done) }()
	_ = os.WriteFile(d.path("mita.pid"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)

	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		select {
		case <-done:
			d.cmd = nil
			return errors.New("mieru exited; check the panel log and the port")
		case <-wctx.Done():
			_ = cmd.Process.Kill()
			d.cmd = nil
			return errors.New("mieru did not start; check the port and the panel log")
		case <-time.After(150 * time.Millisecond):
			if d.statusRunning() {
				return nil
			}
		}
	}
}

func (d *Driver) statusRunning() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, mitaBin, "status")
	c.Env = d.env()
	out, err := c.CombinedOutput()
	return err == nil && bytes.Contains(out, []byte(`"RUNNING"`))
}

func (d *Driver) applyConfig() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, mitaBin, "apply", "config", d.path("mita.json"))
	c.Env = d.env()
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("mieru: apply config: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (d *Driver) Sync(ctx context.Context, desired []backend.DesiredAccount) (backend.SyncReport, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.iface == nil {
		return backend.SyncReport{}, backend.ErrNotOpen
	}
	sorted := append([]backend.DesiredAccount(nil), desired...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	users := make([]user, 0, len(sorted))
	names := make(map[string]uint, len(sorted))
	for _, a := range sorted {
		name := strings.TrimSpace(a.Username)
		if name == "" {
			name = fmt.Sprintf("w%d", a.ID)
		}
		pass := strings.TrimSpace(a.Secret)
		if pass == "" {
			continue
		}
		users = append(users, user{Name: name, Password: pass})
		names[name] = a.ID
	}
	if err := d.writeConfigLocked(users); err != nil {
		return backend.SyncReport{}, err
	}
	rep := backend.SyncReport{Added: len(users)}
	if err := d.startLocked(ctx); err != nil {
		return rep, err
	}
	if err := d.applyConfig(); err != nil {
		return rep, err
	}
	d.names = names
	return rep, nil
}

func (d *Driver) Stats(context.Context) ([]backend.Stat, error) { return nil, nil }

func (d *Driver) Kick(context.Context, uint) error { return backend.ErrNotSupported }

func (d *Driver) Render(_ context.Context, acc *model.Account, iface *model.Interface) (backend.ClientProfile, error) {
	name := iface.Name
	link, ok := mierulink.Link(iface, acc, name)
	if !ok {
		return backend.ClientProfile{}, fmt.Errorf("mieru: no link could be built for account %d", acc.ID)
	}
	return backend.ClientProfile{
		Filename: fmt.Sprintf("%s-mieru.txt", strings.TrimSpace(acc.DeviceName)),
		MIMEType: "text/plain; charset=utf-8",
		Body:     []byte(link),
	}, nil
}

func (d *Driver) Health(context.Context) error {
	if _, err := os.Stat(mitaBin); err != nil {
		return fmt.Errorf("mieru: %s is not installed", mitaBin)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cmd != nil && !d.aliveLocked() {
		return errors.New("mieru is not running")
	}
	return nil
}

func (d *Driver) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopLocked()
	d.closed = true
	return nil
}

func (d *Driver) stopLocked() {
	if d.cmd != nil && d.cmd.Process != nil {
		_ = d.cmd.Process.Kill()
		select {
		case <-d.done:
		case <-time.After(time.Second):
		}
	}
	if d.dir != "" {
		_ = os.Remove(d.path("mita.pid"))
	}
	d.cmd = nil
}

// Destroy takes the tunnel down for good.
func (d *Driver) Destroy(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopLocked()
	if d.dir != "" {
		_ = os.RemoveAll(d.dir)
	}
	return nil
}

// Usage reports each account's bytes since the last call, from Mita's own
// per-user counters.
func (d *Driver) Usage(context.Context) ([]backend.AccountUsage, error) {
	d.mu.Lock()
	if d.iface == nil {
		d.mu.Unlock()
		return nil, backend.ErrNotOpen
	}
	names := make(map[string]uint, len(d.names))
	for k, v := range d.names {
		names[k] = v
	}
	prev := make(map[string][2]uint64, len(d.prev))
	for k, v := range d.prev {
		prev[k] = v
	}
	d.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, mitaBin, "get", "metrics")
	c.Env = d.env()
	out, err := c.CombinedOutput()
	if err != nil {
		return nil, nil
	}
	i := bytes.IndexByte(out, '{')
	j := bytes.LastIndexByte(out, '}')
	if i < 0 || j <= i {
		return nil, nil
	}
	var doc struct {
		Users map[string]struct {
			DownloadBytes int64 `json:"DownloadBytes"`
			UploadBytes   int64 `json:"UploadBytes"`
		} `json:"users"`
	}
	if json.Unmarshal(out[i:j+1], &doc) != nil || len(doc.Users) == 0 {
		return nil, nil
	}
	var res []backend.AccountUsage
	for name, u := range doc.Users {
		id, ok := names[name]
		if !ok {
			continue
		}
		down, up := uint64(max(u.DownloadBytes, 0)), uint64(max(u.UploadBytes, 0))
		last := prev[name]
		dDown, dUp := down-last[0], up-last[1]
		if down < last[0] {
			dDown = down
		}
		if up < last[1] {
			dUp = up
		}
		prev[name] = [2]uint64{down, up}
		if dDown == 0 && dUp == 0 {
			continue
		}
		res = append(res, backend.AccountUsage{Account: id, Up: dUp, Down: dDown})
	}
	d.mu.Lock()
	d.prev = prev
	d.mu.Unlock()
	return res, nil
}

// Remove stops an interface's Mieru process and removes its directory, for a
// deleted interface without an open driver.
func Remove(_ context.Context, iface *model.Interface) error {
	if iface == nil {
		return nil
	}
	dir := filepath.Join(backend.DataDir, "mieru", strconv.FormatUint(uint64(iface.ID), 10))
	if raw, err := os.ReadFile(filepath.Join(dir, "mita.pid")); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 1 {
			if p, err := os.FindProcess(pid); err == nil {
				_ = p.Kill()
			}
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return nil
}
