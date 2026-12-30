// Package dnsttdriver serves a DNSTT inbound with the panel's own
// wui-dnstt-server binary: one process per interface, carrying a TCP tunnel
// inside DNS queries. Its target is a Mieru listener on the loopback with the
// interface's own users, so each device signs in with a username and password
// and is metered from Mita's per-user metrics.
package dnsttdriver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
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
	"github.com/abolfazl/w-ui/internal/dnsttlink"
)

const (
	mitaBin = "/usr/local/bin/wui-mita"
	dnsBin  = "/usr/local/bin/wui-dnstt-server"
)

func Register() {
	backend.Register(model.ProtocolDNSTT, func() backend.Backend { return New() })
	backend.RegisterRemover(model.ProtocolDNSTT, Remove)
}

func New() *Driver {
	return &Driver{log: slog.Default()}
}

type Driver struct {
	mu      sync.Mutex
	log     *slog.Logger
	iface   *model.Interface
	dir     string
	mitaCmd *exec.Cmd
	mitaEnd chan struct{}
	dnsCmd  *exec.Cmd
	dnsEnd  chan struct{}
	names   map[string]uint
	prev    map[string][2]uint64
	closed  bool
}

func (d *Driver) Protocol() model.Protocol { return model.ProtocolDNSTT }

func (d *Driver) path(file string) string { return filepath.Join(d.dir, file) }

func (d *Driver) mitaEnv() []string {
	return []string{
		"MITA_CONFIG_JSON_FILE=" + d.path("mita.json"),
		"MITA_UDS_PATH=" + d.path("mita.sock"),
		"MITA_INSECURE_UDS=1",
	}
}

func alive(cmd *exec.Cmd, done chan struct{}) bool {
	if cmd == nil {
		return false
	}
	select {
	case <-done:
		return false
	default:
		return true
	}
}

// freeLoopbackPort asks the kernel for a free TCP port on the loopback.
func freeLoopbackPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	addr := l.Addr().(*net.TCPAddr)
	port := addr.Port
	_ = l.Close()
	return port, nil
}

// mitaPortLocked settles the inner Mieru port: the one already saved, else the
// interface's own port when it is a valid Mieru port, else one derived from the
// interface id, and if that cannot be bound a free loopback one. The chosen
// port is saved for the profile builder.
func (d *Driver) mitaPortLocked() (int, error) {
	if d.dir == "" {
		return 0, backend.ErrNotOpen
	}
	candidate := dnsttlink.MitaPort(d.iface.ID, d.iface.ListenPort)
	if l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(candidate))); err == nil {
		_ = l.Close()
	} else {
		free, ferr := freeLoopbackPort()
		if ferr != nil {
			return 0, fmt.Errorf("dnstt: no free loopback port: %w", ferr)
		}
		candidate = free
	}
	if err := os.WriteFile(d.path("mita.port"), []byte(strconv.Itoa(candidate)), 0o600); err != nil {
		return 0, err
	}
	return candidate, nil
}

func (d *Driver) ensureKeysLocked() error {
	key, pub := d.path("server.key"), d.path("server.pub")
	if _, err := os.Stat(key); err == nil {
		if _, err2 := os.Stat(pub); err2 == nil {
			_ = os.Chmod(key, 0o600)
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, dnsBin, "-gen-key", "-privkey-file", key, "-pubkey-file", pub)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("dnstt: generate key: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if err := os.Chmod(key, 0o600); err != nil {
		return err
	}
	if _, err := os.Stat(pub); err != nil {
		return fmt.Errorf("dnstt: public key was not written: %w", err)
	}
	return nil
}

type user struct {
	Name     string `json:"name"`
	Password string `json:"password"`
}

type binding struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

type mitaConfig struct {
	ListenIPAddress string    `json:"listenIPAddress"`
	PortBindings    []binding `json:"portBindings"`
	Users           []user    `json:"users"`
}

func (d *Driver) writeMitaConfigLocked(port int, users []user) error {
	if users == nil {
		users = []user{}
	}
	cfg := mitaConfig{
		ListenIPAddress: "127.0.0.1",
		PortBindings:    []binding{{Port: port, Protocol: "TCP"}},
		Users:           users,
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

func (d *Driver) Open(ctx context.Context, iface *model.Interface) error {
	if iface.Protocol != model.ProtocolDNSTT {
		return backend.ErrWrongProtocol
	}
	if _, err := os.Stat(dnsBin); err != nil {
		return fmt.Errorf("dnstt: %s is missing; install it from the panel installer", dnsBin)
	}
	if _, err := os.Stat(mitaBin); err != nil {
		return fmt.Errorf("dnstt: %s is missing; install it from the panel installer", mitaBin)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.iface = iface
	d.dir = dnsttlink.Dir(iface.ID)
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return err
	}
	if err := d.ensureKeysLocked(); err != nil {
		return err
	}
	port, err := d.mitaPortLocked()
	if err != nil {
		return err
	}
	if d.names == nil {
		d.names = map[string]uint{}
	}
	if d.prev == nil {
		d.prev = map[string][2]uint64{}
	}
	return d.writeMitaConfigLocked(port, nil)
}

func (d *Driver) mitaStatusRunning() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, mitaBin, "status")
	c.Env = d.mitaEnv()
	out, err := c.CombinedOutput()
	return err == nil && bytes.Contains(out, []byte(`"RUNNING"`))
}

func (d *Driver) startMitaLocked(ctx context.Context) error {
	if alive(d.mitaCmd, d.mitaEnd) {
		return nil
	}
	cmd := exec.Command(mitaBin, "run")
	cmd.Env = d.mitaEnv()
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("dnstt: start %s: %w", mitaBin, err)
	}
	done := make(chan struct{})
	d.mitaCmd, d.mitaEnd = cmd, done
	go func() { _ = cmd.Wait(); close(done) }()
	_ = os.WriteFile(d.path("mita.pid"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)

	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		select {
		case <-done:
			d.mitaCmd = nil
			return errors.New("dnstt: Mieru exited; check the panel log and the port")
		case <-wctx.Done():
			_ = cmd.Process.Kill()
			d.mitaCmd = nil
			return errors.New("dnstt: Mieru did not start; check the port and the panel log")
		case <-time.After(150 * time.Millisecond):
			if d.mitaStatusRunning() {
				return nil
			}
		}
	}
}

func (d *Driver) applyMitaConfig(port int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg := d.path("mita.json")
	c := exec.CommandContext(ctx, mitaBin, "apply", "config", cfg)
	c.Env = d.mitaEnv()
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("dnstt: apply Mieru config: %w: %s", err, strings.TrimSpace(string(out)))
	}
	_ = port
	return nil
}

func (d *Driver) startDNSLocked(ctx context.Context) error {
	if alive(d.dnsCmd, d.dnsEnd) {
		return nil
	}
	zone := strings.ToLower(strings.TrimSpace(d.iface.DNSTT.V.Zone))
	if zone == "" {
		return errors.New("dnstt: DNS domain (zone) is missing")
	}
	port, err := d.mitaPortLocked()
	if err != nil {
		return err
	}
	cmd := exec.Command(dnsBin,
		"-udp", ":"+strconv.Itoa(d.iface.ListenPort),
		"-privkey-file", d.path("server.key"),
		zone,
		net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
	)
	cmd.Env = []string{}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("dnstt: start %s: %w", dnsBin, err)
	}
	done := make(chan struct{})
	d.dnsCmd, d.dnsEnd = cmd, done
	go func() { _ = cmd.Wait(); close(done) }()
	_ = os.WriteFile(d.path("dns.pid"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)

	select {
	case <-done:
		d.dnsCmd = nil
		return errors.New("dnstt: wui-dnstt-server exited; check UDP port and the panel log")
	case <-time.After(300 * time.Millisecond):
		return nil
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		d.dnsCmd = nil
		return ctx.Err()
	}
}

func (d *Driver) Sync(ctx context.Context, desired []backend.DesiredAccount) (backend.SyncReport, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.iface == nil {
		return backend.SyncReport{}, backend.ErrNotOpen
	}
	port, err := d.mitaPortLocked()
	if err != nil {
		return backend.SyncReport{}, err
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
	if err := d.writeMitaConfigLocked(port, users); err != nil {
		return backend.SyncReport{}, err
	}
	rep := backend.SyncReport{Added: len(users)}
	if err := d.startMitaLocked(ctx); err != nil {
		return rep, err
	}
	if err := d.applyMitaConfig(port); err != nil {
		return rep, err
	}
	if err := d.startDNSLocked(ctx); err != nil {
		return rep, err
	}
	d.names = names
	return rep, nil
}

func (d *Driver) Stats(context.Context) ([]backend.Stat, error) { return nil, nil }

func (d *Driver) Kick(context.Context, uint) error { return backend.ErrNotSupported }

func (d *Driver) Render(_ context.Context, acc *model.Account, iface *model.Interface) (backend.ClientProfile, error) {
	name := iface.Name
	body, ok := dnsttlink.Profile(iface, acc, name)
	if !ok {
		return backend.ClientProfile{}, fmt.Errorf("dnstt: no profile could be built for account %d", acc.ID)
	}
	return backend.ClientProfile{
		Filename: fmt.Sprintf("%s-dnstt.txt", strings.TrimSpace(acc.DeviceName)),
		MIMEType: "text/plain; charset=utf-8",
		Body:     []byte(body),
	}, nil
}

func (d *Driver) Health(context.Context) error {
	if _, err := os.Stat(dnsBin); err != nil {
		return fmt.Errorf("dnstt: %s is not installed", dnsBin)
	}
	if _, err := os.Stat(mitaBin); err != nil {
		return fmt.Errorf("dnstt: %s is not installed", mitaBin)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dnsCmd != nil && !alive(d.dnsCmd, d.dnsEnd) {
		return errors.New("dnstt is not running")
	}
	if d.mitaCmd != nil && !alive(d.mitaCmd, d.mitaEnd) {
		return errors.New("dnstt inner Mieru is not running")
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
	for _, p := range []struct {
		cmd  *exec.Cmd
		done chan struct{}
		file string
	}{{d.dnsCmd, d.dnsEnd, "dns.pid"}, {d.mitaCmd, d.mitaEnd, "mita.pid"}} {
		if p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
			select {
			case <-p.done:
			case <-time.After(time.Second):
			}
		}
		if d.dir != "" {
			_ = os.Remove(d.path(p.file))
		}
	}
	d.dnsCmd, d.dnsEnd = nil, nil
	d.mitaCmd, d.mitaEnd = nil, nil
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
	c.Env = []string{
		"MITA_CONFIG_JSON_FILE=" + filepath.Join(d.dir, "mita.json"),
		"MITA_UDS_PATH=" + filepath.Join(d.dir, "mita.sock"),
		"MITA_INSECURE_UDS=1",
	}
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

// Remove stops an interface's DNSTT processes and removes its directory, for a
// deleted interface without an open driver.
func Remove(_ context.Context, iface *model.Interface) error {
	if iface == nil {
		return nil
	}
	dir := dnsttlink.Dir(iface.ID)
	for _, f := range []string{"dns.pid", "mita.pid"} {
		if raw, err := os.ReadFile(filepath.Join(dir, f)); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 1 {
				if p, err := os.FindProcess(pid); err == nil {
					_ = p.Kill()
				}
			}
		}
	}
	return os.RemoveAll(dir)
}
