// Package dnsttlink builds the DNSTT client profile and reads the state the
// DNSTT driver keeps on disk (server public key, inner Mieru port and the
// default zone the installer saved). It is shared by the driver and the
// subscription renderer so the two cannot disagree about the settings.
package dnsttlink

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/abolfazl/w-ui/internal/backend"
	"github.com/abolfazl/w-ui/internal/database/model"
)

// Dir is where one DNSTT interface's files live: its server key pair and the
// inner Mieru port.
func Dir(ifaceID uint) string {
	return filepath.Join(backend.DataDir, "dnstt", strconv.FormatUint(uint64(ifaceID), 10))
}

// PublicKey is the server's DNSTT public key, or empty when the key pair has
// not been made yet.
func PublicKey(ifaceID uint) string {
	b, err := os.ReadFile(filepath.Join(Dir(ifaceID), "server.pub"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// MitaPort is the TCP port the inner Mieru listener uses on the loopback. It
// is the port the driver wrote when it opened the interface, else the
// interface's own port when that is a valid Mieru port, else one derived from
// the interface id so the profile is stable before the driver has opened it.
func MitaPort(ifaceID uint, listenPort int) int {
	if b, err := os.ReadFile(filepath.Join(Dir(ifaceID), "mita.port")); err == nil {
		if p, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && p >= 1025 && p <= 65535 {
			return p
		}
	}
	if listenPort >= 1025 && listenPort <= 65535 {
		return listenPort
	}
	return 20000 + int(ifaceID%20000)
}

// DefaultZone is the DNSTT domain the installer saved, or empty.
func DefaultZone() string {
	b, err := os.ReadFile(filepath.Join(backend.DataDir, "dnstt", "zone"))
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(string(b)))
}

// Profile renders one device's DNSTT profile as text instructions carrying
// every value needed to connect: the domain, the server's public key, the
// inner Mieru port and the device's Mieru username and password. False when
// the interface is not DNSTT, its zone or key is missing, or the device has no
// credentials.
func Profile(iface *model.Interface, acc *model.Account, name string) (string, bool) {
	if iface == nil || acc == nil || iface.Protocol != model.ProtocolDNSTT {
		return "", false
	}
	zone := strings.ToLower(strings.TrimSpace(iface.DNSTT.V.Zone))
	pub := PublicKey(iface.ID)
	if zone == "" || iface.ListenPort < 1 || pub == "" || acc.Username == "" || acc.Secret == "" {
		return "", false
	}
	mitaPort := MitaPort(iface.ID, iface.ListenPort)
	var b strings.Builder
	fmt.Fprintf(&b, "DNSTT (DNS tunnel) — %s\n\n", name)
	fmt.Fprintf(&b, "Domain (zone): %s\n", zone)
	fmt.Fprintf(&b, "UDP port: %d\n", iface.ListenPort)
	fmt.Fprintf(&b, "Public key: %s\n\n", pub)
	b.WriteString("1. Delegate the domain to this server: an NS record for " + zone + " pointing at this server.\n")
	fmt.Fprintf(&b, "2. On your device, run dnstt-client:\n   dnstt-client -udp 8.8.8.8:53 -pubkey %s %s 127.0.0.1:%d\n", pub, zone, mitaPort)
	b.WriteString("   (replace 8.8.8.8 with any DNS resolver you can reach)\n")
	b.WriteString("3. In the Mieru client (or app), add this server:\n")
	b.WriteString("   Address: 127.0.0.1\n")
	fmt.Fprintf(&b, "   Port: %d\n", mitaPort)
	b.WriteString("   Protocol: TCP\n")
	b.WriteString("   Profile: default\n")
	fmt.Fprintf(&b, "   Username: %s\n", acc.Username)
	fmt.Fprintf(&b, "   Password: %s\n", acc.Secret)
	b.WriteString("4. Connect the Mieru client. Its SOCKS5/HTTP proxy then carries your traffic through the DNS tunnel.\n")
	return b.String(), true
}
