package standalone

import (
	"fmt"
	"html"
	"net"
	"net/http"
	"strings"
	"time"
)

var themes = map[string]string{
	"ink":   `body{background:#10192d;color:#f3fcff}main{border-left:5px solid #44dcc5;padding:2rem}small{color:#44dcc5}`,
	"paper": `body{background:#fcf6eb;color:#332f28;font-family:Georgia,serif}main{border-block:2px solid;padding-block:3rem;text-align:center}small{letter-spacing:.15em}`,
	"bloom": `body{background:linear-gradient(135deg,#dfd6ff,#ffddca);color:#291d4c}main{background:#ffffffc9;padding:6vw;border-radius:3rem;box-shadow:0 20px 80px #53348b24}small{color:#8446b3}`,
}

func validTheme(c Config) bool {
	return themes[c.Theme] != "" || c.Theme == "custom" && strings.TrimSpace(c.HTML) != ""
}
func page(c Config) string {
	if c.Theme == "custom" {
		return c.HTML
	}
	title := c.Title
	if title == "" {
		title = c.Domain
	}
	return fmt.Sprintf(`<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>%s</title><style>body{margin:0;display:grid;place-items:center;min-height:100svh;font:20px/1.6 system-ui}main{width:min(76vw,800px);overflow-wrap:anywhere}h1{font-size:clamp(36px,7vw,86px);line-height:1.15}p{white-space:pre-wrap}%s</style><main><small>%s</small><h1 dir=auto>%s</h1><p dir=auto>%s</p></main>`, html.EscapeString(title), themes[c.Theme], html.EscapeString(c.Domain), html.EscapeString(title), html.EscapeString(c.Text))
}
func (m *Manager) startSite(c Config) error {
	if !c.Site {
		return nil
	}
	ln, err := net.Listen("tcp", ":80")
	if err != nil {
		return err
	}
	body := []byte(page(c))
	domain := c.Domain
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if !strings.EqualFold(host, domain) || r.URL.Path != "/" || (r.Method != "GET" && r.Method != "HEAD") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		_, _ = w.Write(body)
	})}
	m.web = srv
	go func() {
		err := srv.Serve(ln)
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.web == srv {
			m.web = nil
			m.problem = err.Error()
		}
	}()
	return nil
}
