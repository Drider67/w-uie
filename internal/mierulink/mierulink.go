// Package mierulink builds Mieru share links (mierus://) and reads the
// interface's transport. It is shared by the driver and the subscription
// renderer so the two cannot disagree about the link.
package mierulink

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/abolfazl/w-ui/internal/database/model"
)

// Link builds the mierus:// link for one account on a Mieru interface.
func Link(iface *model.Interface, acc *model.Account, name string) (string, bool) {
	if iface == nil || acc == nil || iface.Protocol != model.ProtocolMieru {
		return "", false
	}
	host := strings.TrimSpace(iface.EndpointHost)
	if host == "" || iface.ListenPort < 1 || acc.Username == "" || acc.Secret == "" {
		return "", false
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	u := &url.URL{
		Scheme: "mierus",
		User:   url.UserPassword(acc.Username, acc.Secret),
		Host:   host,
	}
	q := url.Values{}
	q.Set("profile", "default")
	q.Add("port", strconv.Itoa(iface.ListenPort))
	q.Add("protocol", strings.ToUpper(Transport(iface)))
	u.RawQuery = q.Encode()
	if name != "" {
		u.Fragment = name
	}
	return u.String(), true
}

// Transport is the network Mieru listens on: tcp or udp.
func Transport(iface *model.Interface) string {
	if iface != nil && strings.EqualFold(strings.TrimSpace(iface.Mieru.V.Transport), "udp") {
		return "udp"
	}
	return "tcp"
}
