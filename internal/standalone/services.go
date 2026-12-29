package standalone

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"

	"github.com/abolfazl/w-ui/internal/backend"
	"github.com/abolfazl/w-ui/internal/backend/agentkit"
	"github.com/abolfazl/w-ui/internal/database/model"
)

type Config struct {
	Mieru     bool   `json:"mieru"`
	Port      int    `json:"port"`
	Transport string `json:"transport"`
	User      string `json:"user"`
	Password  string `json:"password"`
	// Clients serves the panel's customers: every active customer with an
	// unused quota and an unexpired plan gets their own Mieru user, and their
	// traffic is charged to the same plan. User and Password are ignored then.
	Clients bool `json:"clients"`
	// Host is the address customers connect to in their Mieru links.
	Host    string `json:"host"`
	DNS     bool   `json:"dns"`
	Zone    string `json:"zone"`
	DNSPort int    `json:"dnsPort"`
	Site    bool   `json:"site"`
	Domain  string `json:"domain"`
	Theme   string `json:"theme"`
	Title   string `json:"title"`
	Text    string `json:"text"`
	HTML    string `json:"html"`
}

var domain = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$`)
var username = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)

func validHost(h string) bool {
	return domain.MatchString(h) || net.ParseIP(h) != nil
}

func (c Config) validate() error {
	if c.Mieru && (c.Port < 1025 || c.Port > 65535 || (c.Transport != "TCP" && c.Transport != "UDP") || (!c.Clients && (len(c.Password) < 12 || len(c.Password) > 128))) {
		return errors.New("Mieru: port 1025–65535, TCP/UDP and 12–128 byte password required")
	}
	if c.Mieru && !c.Clients && !username.MatchString(c.User) {
		return errors.New("Mieru: username required")
	}
	if c.Mieru && c.Clients && (c.Host == "" || len(c.Host) > 253 || !validHost(c.Host)) {
		return errors.New("Mieru customers: a server domain or IP address is required")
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
	db        *gorm.DB
	web       *http.Server
	mita, dns *child
	problem   string

	secret  []byte
	stop    chan struct{}
	started bool
	// useMu keeps Mieru user changes and metrics apart from each other, and
	// off the manager lock while the RPC process runs.
	useMu   sync.Mutex
	prevUse map[string][2]uint64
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

func (m *Manager) Init(dir string, db *gorm.DB) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dir = filepath.Join(dir, "standalone")
	m.db = db
	m.cfg = Config{Port: 2027, Transport: "TCP", DNSPort: 53, Theme: "ink"}
	if err := os.MkdirAll(m.dir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(m.dir, 0700); err != nil {
		return err
	}
	if err := m.loadSecret(); err != nil {
		return err
	}
	m.prevUse = map[string][2]uint64{}
	if b, err := os.ReadFile(m.path("usage.json")); err == nil {
		_ = json.Unmarshal(b, &m.prevUse)
	}
	m.stop = make(chan struct{})
	m.started = true
	go m.loop()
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
	if c.Clients && c.Mieru && m.db != nil {
		go m.clientsTick()
	}
	return err
}
func (m *Manager) path(file string) string { return filepath.Join(m.dir, file) }
func (m *Manager) loadSecret() error {
	b, err := os.ReadFile(m.path("clients.secret"))
	if err == nil && len(b) >= 32 {
		m.secret = bytes.TrimSpace(b)
		return nil
	}
	s := make([]byte, 32)
	if _, err := rand.Read(s); err != nil {
		return err
	}
	m.secret = []byte(hex.EncodeToString(s))
	return agentkit.WriteAtomic(m.path("clients.secret"), m.secret, 0600)
}
func (m *Manager) password(id uint) string {
	h := hmac.New(sha256.New, m.secret)
	_, _ = fmt.Fprintf(h, "mieru:%d", id)
	return hex.EncodeToString(h.Sum(nil))
}
func (m *Manager) Close() {
	m.mu.Lock()
	if m.started {
		close(m.stop)
		m.started = false
	}
	m.stopProxy()
	m.stopSite()
	m.mu.Unlock()
}
func (m *Manager) stopProxy() { m.dns.stop(); m.mita.stop(); m.dns = nil; m.mita = nil }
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
	proxy := c.Mieru != old.Mieru || c.Mieru && (!m.mita.alive() || c.Clients != old.Clients || c.Clients && c.Host != old.Host || !c.Clients && (c.User != old.User || c.Password != old.Password) || c.Port != old.Port || c.Transport != old.Transport || c.DNS != old.DNS || c.DNS && (!m.dns.alive() || c.Zone != old.Zone || c.DNSPort != old.DNSPort))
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
	if c.Clients && c.Mieru {
		go m.clientsTick()
	}
	return nil
}

const mitaBin = "/usr/local/bin/wui-mita"
const dnsBin = "/usr/local/bin/wui-dnstt-server"

func (m *Manager) mitaEnv() []string {
	return []string{"MITA_CONFIG_JSON_FILE=" + m.path("mita.json"), "MITA_UDS_PATH=" + m.path("mita.sock"), "MITA_INSECURE_UDS=1"}
}

// customers returns the panel customers Mieru currently serves.
func (m *Manager) customers() []model.Client {
	if m.db == nil {
		return nil
	}
	now := time.Now().UTC()
	var out []model.Client
	_ = m.db.Where("status = ?", model.StatusActive).
		Where("(expires_at IS NULL OR expires_at > ?)", now).
		Where("(quota_bytes = 0 OR used_bytes < quota_bytes)").
		Order("id").Find(&out).Error
	return out
}

// mieruUsers is the user list written into Mieru's configuration.
func (m *Manager) mieruUsers(c Config) []map[string]string {
	if !c.Clients {
		return []map[string]string{{"name": c.User, "password": c.Password}}
	}
	cs := m.customers()
	out := make([]map[string]string, 0, len(cs))
	for _, cl := range cs {
		out = append(out, map[string]string{"name": fmt.Sprintf("w%d", cl.ID), "password": m.password(cl.ID)})
	}
	return out
}

func (m *Manager) startProxy(c Config) error {
	if !c.Mieru {
		return nil
	}
	if c.Clients && m.db == nil {
		return errors.New("Mieru customers need the panel database")
	}
	users := m.mieruUsers(c)
	if c.Clients && len(users) == 0 {
		// Keep the listener up with no user; customers appear on later ticks.
		users = []map[string]string{}
	}
	cfg := map[string]any{"portBindings": []any{map[string]any{"port": c.Port, "protocol": c.Transport}}, "users": users}
	b, _ := json.Marshal(cfg)
	if err := agentkit.WriteAtomic(m.path("mita.json"), b, 0600); err != nil {
		return err
	}
	// The RPC socket is inside a directory accessible only to the panel user.
	env := m.mitaEnv()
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

// loop syncs customers and charges usage every ten seconds while Mieru runs
// in customer mode.
func (m *Manager) loop() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
			m.clientsTick()
		}
	}
}

func (m *Manager) clientsTick() {
	m.useMu.Lock()
	defer m.useMu.Unlock()
	m.mu.Lock()
	c, ok := m.cfg, m.mita != nil && m.mita.alive() && m.cfg.Mieru && m.cfg.Clients && m.db != nil
	env := m.mitaEnv()
	m.mu.Unlock()
	if !ok {
		return
	}

	// Charge what Mieru counted for each customer since the last reading.
	m.collectUsage(c, env)

	// Rebuild the user list after the charge: a customer who just reached the
	// quota drops out here, and an expired one drops out because the query
	// leaves them out.
	users := m.mieruUsers(c)
	cfg := map[string]any{"portBindings": []any{map[string]any{"port": c.Port, "protocol": c.Transport}}, "users": users}
	b, _ := json.Marshal(cfg)
	m.mu.Lock()
	raw, err := os.ReadFile(m.path("mita.json"))
	same := err == nil && bytes.Equal(raw, b)
	if !same {
		_ = agentkit.WriteAtomic(m.path("mita.json"), b, 0600)
	}
	m.mu.Unlock()
	if same {
		return
	}
	// apply config takes effect without dropping the listener or the other
	// customers' sessions.
	cmd := exec.Command(mitaBin, "apply", "config", m.path("mita.json"))
	cmd.Env = env
	_, _ = cmd.Output()
}

func (m *Manager) collectUsage(c Config, env []string) {
	cmd := exec.Command(mitaBin, "get", "metrics")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return
	}
	i := bytes.IndexByte(out, '{')
	j := bytes.LastIndexByte(out, '}')
	if i < 0 || j <= i {
		return
	}
	var doc struct {
		Users map[string]struct {
			DownloadBytes int64 `json:"DownloadBytes"`
			UploadBytes   int64 `json:"UploadBytes"`
		} `json:"users"`
	}
	if json.Unmarshal(out[i:j+1], &doc) != nil || len(doc.Users) == 0 {
		return
	}
	m.mu.Lock()
	prev := m.prevUse
	if prev == nil {
		prev = map[string][2]uint64{}
	}
	m.mu.Unlock()
	changed := false
	for name, u := range doc.Users {
		if !strings.HasPrefix(name, "w") {
			continue
		}
		id, err := strconv.ParseUint(strings.TrimPrefix(name, "w"), 10, 64)
		if err != nil || id == 0 {
			continue
		}
		down, up := uint64(max(u.DownloadBytes, 0)), uint64(max(u.UploadBytes, 0))
		last := prev[name]
		// Counters restart from zero with Mieru, so a lower reading is the
		// first one of a new process rather than a negative delta.
		dDown, dUp := down-last[0], up-last[1]
		if down < last[0] {
			dDown = down
		}
		if up < last[1] {
			dUp = up
		}
		if down == last[0] && up == last[1] {
			continue
		}
		prev[name] = [2]uint64{down, up}
		changed = true
		if dDown == 0 && dUp == 0 {
			continue
		}
		if m.db != nil {
			_ = m.db.Model(&model.Client{}).Where("id = ?", id).Updates(map[string]any{
				"used_bytes": gorm.Expr("used_bytes + ?", dDown+dUp),
				"up_bytes":   gorm.Expr("up_bytes + ?", dUp),
				"down_bytes": gorm.Expr("down_bytes + ?", dDown),
			}).Error
		}
	}
	m.mu.Lock()
	m.prevUse = prev
	if changed {
		if raw, err := json.Marshal(prev); err == nil {
			_ = agentkit.WriteAtomic(m.path("usage.json"), raw, 0600)
		}
	}
	m.mu.Unlock()
}

// LinksFor returns a customer's Mieru share link for their subscription. Empty
// when Mieru is off, does not use customers, or this customer is not served.
func (m *Manager) LinksFor(c *model.Client) []backend.ClientProfile {
	m.mu.Lock()
	cfg, secret := m.cfg, m.secret
	m.mu.Unlock()
	if !cfg.Mieru || !cfg.Clients || cfg.Host == "" || c == nil {
		return nil
	}
	if c.Status != model.StatusActive || c.Expired(time.Now()) || c.QuotaExceeded() {
		return nil
	}
	host := cfg.Host
	if net.ParseIP(host) != nil && strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	u := &url.URL{Scheme: "mierus", User: url.UserPassword(fmt.Sprintf("w%d", c.ID), passwordFor(secret, c.ID)), Host: host}
	q := url.Values{}
	q.Set("profile", "default")
	q.Add("port", strconv.Itoa(cfg.Port))
	q.Add("protocol", cfg.Transport)
	u.RawQuery = q.Encode()
	name := "mieru.txt"
	if c.Name != "" {
		name = c.Name + "-mieru.txt"
	}
	return []backend.ClientProfile{{Filename: name, MIMEType: "text/plain; charset=utf-8", Body: []byte(u.String())}}
}

func passwordFor(secret []byte, id uint) string {
	h := hmac.New(sha256.New, secret)
	_, _ = fmt.Fprintf(h, "mieru:%d", id)
	return hex.EncodeToString(h.Sum(nil))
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
