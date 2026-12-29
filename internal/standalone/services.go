package standalone

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/abolfazl/w-ui/internal/backend/agentkit"
)

type Config struct {
	Mieru     bool   `json:"mieru"`
	Port      int    `json:"port"`
	Transport string `json:"transport"`
	User      string `json:"user"`
	Password  string `json:"password"`
	DNS       bool   `json:"dns"`
	Zone      string `json:"zone"`
	DNSPort   int    `json:"dnsPort"`
	Site      bool   `json:"site"`
	Domain    string `json:"domain"`
	Theme     string `json:"theme"`
	Title     string `json:"title"`
	Text      string `json:"text"`
	HTML      string `json:"html"`
}

var domain = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$`)
var username = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)

func (c Config) validate() error {
	if c.Mieru && (c.Port < 1025 || c.Port > 65535 || (c.Transport != "TCP" && c.Transport != "UDP") || !username.MatchString(c.User) || len(c.Password) < 12 || len(c.Password) > 128) {
		return errors.New("Mieru: port 1025–65535, TCP/UDP, username and 12–128 byte password required")
	}
	if c.DNS && (!c.Mieru || c.Transport != "TCP" || !domain.MatchString(c.Zone) || len(c.Zone) > 100 || c.DNSPort < 1 || c.DNSPort > 65535) {
		return errors.New("DNSTT requires Mieru TCP, a delegated DNS zone and a valid UDP port")
	}
	if len(c.HTML) > 128*1024 || len(c.Title) > 240 || len(c.Text) > 4096 {
		return errors.New("site content too large (HTML: 128 KiB)")
	}
	if c.Site && (!domain.MatchString(c.Domain) || len(c.Domain) > 253 || !validTheme(c)) {
		return errors.New("HTTP: check domain and template")
	}
	return nil
}

type Manager struct {
	mu        sync.Mutex
	dir       string
	cfg       Config
	web       *http.Server
	mita, dns *child
	problem   string
}

type child struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func spawn(cmd *exec.Cmd) (*child, error) {
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &child{cmd, make(chan struct{})}
	go func() { _ = cmd.Wait(); close(p.done) }()
	return p, nil
}
func (p *child) alive() bool {
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}
func (p *child) stop() {
	if p.alive() {
		_ = p.cmd.Process.Kill()
		<-p.done
	}
}

func (m *Manager) Init(dir string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dir = filepath.Join(dir, "standalone")
	m.cfg = Config{Port: 2027, Transport: "TCP", DNSPort: 53, Theme: "ink"}
	if err := os.MkdirAll(m.dir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(m.dir, 0700); err != nil {
		return err
	}
	b, err := os.ReadFile(m.path("settings.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var c Config
	if err = json.Unmarshal(b, &c); err != nil {
		return err
	}
	if err = c.validate(); err != nil {
		return err
	}
	m.cfg = c
	siteErr := m.startSite(c)
	proxyErr := m.startProxy(c)
	if err = errors.Join(siteErr, proxyErr); err != nil {
		m.problem = err.Error()
	}
	return err
}
func (m *Manager) path(file string) string { return filepath.Join(m.dir, file) }
func (m *Manager) Close()                  { m.mu.Lock(); defer m.mu.Unlock(); m.stopProxy(); m.stopSite() }
func (m *Manager) stopProxy()              { m.dns.stop(); m.mita.stop(); m.dns = nil; m.mita = nil }
func (m *Manager) stopSite() {
	if m.web != nil {
		_ = m.web.Close()
		m.web = nil
	}
}
func (m *Manager) View() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.cfg
	c.Password = ""
	pub, _ := os.ReadFile(m.path("server.pub"))
	return map[string]any{"config": c, "hasPassword": m.cfg.Password != "", "publicKey": strings.TrimSpace(string(pub)), "mieru": m.mita.alive(), "dns": m.dns.alive() && m.mita.alive(), "site": m.web != nil, "error": m.problem}
}
func (m *Manager) Save(c Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.cfg
	if c.Password == "" {
		c.Password = old.Password
	}
	if err := c.validate(); err != nil {
		return err
	}
	web := c.Site != old.Site || c.Site && (m.web == nil || c.Domain != old.Domain || c.Theme != old.Theme || c.Title != old.Title || c.Text != old.Text || c.HTML != old.HTML)
	proxy := c.Mieru != old.Mieru || c.Mieru && (!m.mita.alive() || c.User != old.User || c.Password != old.Password || c.Port != old.Port || c.Transport != old.Transport || c.DNS != old.DNS || c.DNS && (!m.dns.alive() || c.Zone != old.Zone || c.DNSPort != old.DNSPort))
	var err error
	if web {
		m.stopSite()
		err = m.startSite(c)
	}
	if err != nil {
		proxy = false
	} else if proxy {
		m.stopProxy()
		err = m.startProxy(c)
	}
	if err == nil {
		b, _ := json.Marshal(c)
		err = agentkit.WriteAtomic(m.path("settings.json"), b, 0600)
	}
	if err != nil {
		if web {
			m.stopSite()
			err = errors.Join(err, m.startSite(old))
		}
		if proxy {
			m.stopProxy()
			err = errors.Join(err, m.startProxy(old))
		}
		m.problem = err.Error()
		return err
	}
	m.cfg = c
	m.problem = ""
	return nil
}

const mitaBin = "/usr/local/bin/wui-mita"
const dnsBin = "/usr/local/bin/wui-dnstt-server"

func (m *Manager) startProxy(c Config) error {
	if !c.Mieru {
		return nil
	}
	cfg := map[string]any{"portBindings": []any{map[string]any{"port": c.Port, "protocol": c.Transport}}, "users": []any{map[string]string{"name": c.User, "password": c.Password}}}
	b, _ := json.Marshal(cfg)
	if err := agentkit.WriteAtomic(m.path("mita.json"), b, 0600); err != nil {
		return err
	}
	// The RPC socket is inside a directory accessible only to the panel user.
	env := []string{"MITA_CONFIG_JSON_FILE=" + m.path("mita.json"), "MITA_UDS_PATH=" + m.path("mita.sock"), "MITA_INSECURE_UDS=1"}
	run := exec.Command(mitaBin, "run")
	run.Env = env
	p, err := spawn(run)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		select {
		case <-p.done:
			return errors.New("Mieru exited; check the service log")
		case <-ctx.Done():
			p.stop()
			return errors.New("Mieru did not start; check the port and service log")
		case <-time.After(150 * time.Millisecond):
			status := exec.CommandContext(ctx, mitaBin, "status")
			status.Env = env
			out, e := status.CombinedOutput()
			if e == nil && strings.Contains(string(out), `"RUNNING"`) {
				m.mita = p
				if !c.DNS {
					return nil
				}
				return m.startDNS(c)
			}
		}
	}
}
func (m *Manager) startDNS(c Config) error {
	key, pub := m.path("server.key"), m.path("server.pub")
	if _, err := os.Stat(key); os.IsNotExist(err) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err = exec.CommandContext(ctx, dnsBin, "-gen-key", "-privkey-file", key, "-pubkey-file", pub).Run(); err != nil {
			return fmt.Errorf("DNSTT key: %w", err)
		}
	}
	if err := os.Chmod(key, 0600); err != nil {
		return err
	}
	if _, err := os.Stat(pub); err != nil {
		return err
	}
	cmd := exec.Command(dnsBin, "-udp", ":"+strconv.Itoa(c.DNSPort), "-privkey-file", key, c.Zone, net.JoinHostPort("127.0.0.1", strconv.Itoa(c.Port)))
	cmd.Env = []string{}
	p, err := spawn(cmd)
	if err != nil {
		return err
	}
	select {
	case <-p.done:
		return errors.New("DNSTT exited; check UDP port and service log")
	case <-time.After(300 * time.Millisecond):
		m.dns = p
	}
	// Never leave a DNS forwarder pointing at a port vacated by Mieru.
	go func(target *child) {
		<-target.done
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.dns == p {
			p.stop()
		}
	}(m.mita)
	return nil
}
