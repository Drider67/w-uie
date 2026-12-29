package main

import (
	"errors"
	"log/slog"
	"os"

	"github.com/abolfazl/w-ui/internal/fwctl"
)

// firewallManageCommand applies what the operator asked for on the firewall
// page (package fwctl): ufw on or off, the ports opened by hand, the panel's
// own ports, and an SSH port change. It runs as root by
// wui-firewall-manage.service whenever the panel changes manage.json.
func firewallManageCommand(args []string) error {
	if len(args) != 1 {
		return errors.New("firewall-manage takes the panel's data directory")
	}
	if os.Geteuid() != 0 {
		return errors.New("firewall-manage runs as root: the firewall is root's")
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	parkDnsmasq("/", runQuiet, log)
	return fwctl.Apply(args[0], log)
}
