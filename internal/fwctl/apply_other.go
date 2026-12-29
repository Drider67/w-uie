//go:build !linux

package fwctl

import (
	"errors"
	"log/slog"
)

// Apply is Linux only: ufw and sshd's files are the Linux server's. The
// panel's own API still answers on other systems so the page loads and says
// the helper is not available here.
func Apply(string, *slog.Logger) error {
	return errors.New("firewall management runs on Linux only")
}
