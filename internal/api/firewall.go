package api

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/abolfazl/w-ui/internal/backend"
	"github.com/abolfazl/w-ui/internal/fwctl"
)

// firewallDataDir is where the helper's files live: the panel's own data
// directory, the same one package fwsync writes the tunnel ports under.
func firewallDataDir() string { return backend.DataDir }

// firewallView is what the page is shown: what the operator asked for, and
// what the root helper last saw.
func (s *Server) firewallView() map[string]any {
	dir := firewallDataDir()
	desired, _, _ := fwctl.ReadDesired(dir)
	status, ok := fwctl.ReadStatus(dir)
	if !ok {
		status = fwctl.Status{
			Version: fwctl.SchemaVersion,
			Enabled: desired.Enabled,
			Strict:  desired.Strict,
			Manual:  desired.Manual,
			Open:    []fwctl.OpenRule{},
			Managed: []fwctl.Rule{},
			Inbounds: []fwctl.Rule{},
		}
	}
	if status.Open == nil {
		status.Open = []fwctl.OpenRule{}
	}
	if status.Managed == nil {
		status.Managed = []fwctl.Rule{}
	}
	if status.Inbounds == nil {
		status.Inbounds = []fwctl.Rule{}
	}
	// What the operator asked for most recently is the truth for the switches;
	// the helper's report can lag a second behind.
	status.Enabled = desired.Enabled
	status.Strict = desired.Strict
	status.Manual = desired.Manual
	return map[string]any{
		"desired":     desired,
		"status":      status,
		"statusFound": ok,
		"panelPorts":  s.panelPorts(),
	}
}

// panelPorts are the ports the panel answers on, kept open so enabling the
// firewall never locks the operator out of the panel.
func (s *Server) panelPorts() []int {
	var out []int
	if p := portOfListen(s.listen); p != 0 {
		out = append(out, p)
	}
	return out
}

// portOfListen reads the port out of an address such as "0.0.0.0:41873" or
// ":41873".
func portOfListen(listen string) int {
	listen = strings.TrimSpace(listen)
	if listen == "" {
		return 0
	}
	if _, p, err := net.SplitHostPort(listen); err == nil {
		if n, err := strconv.Atoi(p); err == nil {
			return n
		}
	}
	if n, err := strconv.Atoi(strings.TrimPrefix(listen, ":")); err == nil {
		return n
	}
	return 0
}

// saveFirewallDesired writes what the operator asked for and answers with the
// fresh view. Writing the file is what starts the root helper.
func (s *Server) saveFirewallDesired(d fwctl.Desired) error {
	d.PanelPorts = s.panelPorts()
	return fwctl.WriteDesired(firewallDataDir(), d)
}

func (s *Server) handleGetFirewall(w http.ResponseWriter, r *http.Request) {
	// The helper writes the report as root; if it is missing but the file
	// exists, it was just written and the helper is about to run.
	if _, err := os.Stat(fwctlStatusPath()); err != nil {
		// Nothing to do: the view reports statusFound false.
		_ = err
	}
	writeJSON(w, http.StatusOK, s.firewallView())
}

func fwctlStatusPath() string {
	return firewallDataDir() + "/firewall/" + fwctl.StatusFile
}

func (s *Server) handleSetFirewall(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled *bool `json:"enabled"`
		Strict  *bool `json:"strict"`
	}
	if !decode(w, r, &in) {
		return
	}
	d, _, _ := fwctl.ReadDesired(firewallDataDir())
	if in.Enabled != nil {
		d.Enabled = *in.Enabled
	}
	if in.Strict != nil {
		d.Strict = *in.Strict
	}
	if err := s.saveFirewallDesired(d); err != nil {
		fail(w, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, s.firewallView())
}

func (s *Server) handleAddFirewallPort(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Port  int    `json:"port"`
		Proto string `json:"proto"`
	}
	if !decode(w, r, &in) {
		return
	}
	in.Proto = strings.ToLower(strings.TrimSpace(in.Proto))
	if in.Proto == "" {
		in.Proto = "tcp"
	}
	rule := fwctl.Rule{Proto: in.Proto, Port: in.Port}
	if !rule.Valid() {
		writeError(w, http.StatusBadRequest, "the port must be 1-65535 and the protocol tcp or udp")
		return
	}
	d, _, _ := fwctl.ReadDesired(firewallDataDir())
	d.Manual = append(d.Manual, rule)
	if err := s.saveFirewallDesired(d); err != nil {
		fail(w, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, s.firewallView())
}

func (s *Server) handleRemoveFirewallPort(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Port  int    `json:"port"`
		Proto string `json:"proto"`
	}
	if !decode(w, r, &in) {
		return
	}
	rule := fwctl.Rule{Proto: strings.ToLower(strings.TrimSpace(in.Proto)), Port: in.Port}
	d, _, _ := fwctl.ReadDesired(firewallDataDir())
	kept := make([]fwctl.Rule, 0, len(d.Manual))
	for _, x := range d.Manual {
		if x != rule {
			kept = append(kept, x)
		}
	}
	d.Manual = kept
	if err := s.saveFirewallDesired(d); err != nil {
		fail(w, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, s.firewallView())
}

func (s *Server) handleSetSSHPort(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Port int `json:"port"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Port < 1 || in.Port > 65535 {
		writeError(w, http.StatusBadRequest, "the SSH port must be 1-65535")
		return
	}
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		fail(w, s.log, err)
		return
	}
	d, _, _ := fwctl.ReadDesired(firewallDataDir())
	d.SSH = &fwctl.SSHChange{Port: in.Port, Nonce: hex.EncodeToString(nonce)}
	if err := s.saveFirewallDesired(d); err != nil {
		fail(w, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, s.firewallView())
}
