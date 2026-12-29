package fwctl

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDesiredRoundTripsAndNormalizes(t *testing.T) {
	in := Desired{
		Enabled:    true,
		Strict:     true,
		Manual:     []Rule{{Proto: "udp", Port: 53}, {Proto: "tcp", Port: 443}, {Proto: "tcp", Port: 443}, {Proto: "icmp", Port: 1}},
		PanelPorts: []int{41873, 41873, 0, 99999},
		SSH:        &SSHChange{Port: 2222, Nonce: "abc"},
	}
	raw := EncodeDesired(in)
	got, err := DecodeDesired(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !got.Enabled || !got.Strict {
		t.Fatalf("flags lost: %+v", got)
	}
	if len(got.Manual) != 2 || got.Manual[0] != (Rule{Proto: "tcp", Port: 443}) || got.Manual[1] != (Rule{Proto: "udp", Port: 53}) {
		t.Fatalf("manual rules not normalized: %+v", got.Manual)
	}
	if len(got.PanelPorts) != 1 || got.PanelPorts[0] != 41873 {
		t.Fatalf("panel ports not normalized: %+v", got.PanelPorts)
	}
	if got.SSH == nil || got.SSH.Port != 2222 || got.SSH.Nonce != "abc" {
		t.Fatalf("ssh change lost: %+v", got.SSH)
	}
	if string(EncodeDesired(got)) != string(raw) {
		t.Fatalf("encode is not stable")
	}
}

func TestDecodeRefusesWhatThePanelWouldNotWrite(t *testing.T) {
	cases := []string{
		`{"version":2}`,
		`{"version":1,"manual":[{"proto":"tcp","port":0}]}`,
		`{"version":1,"manual":[{"proto":"sctp","port":80}]}`,
		`{"version":1,"panelPorts":[70000]}`,
		`{"version":1,"ssh":{"port":0}}`,
		`not json`,
	}
	for _, c := range cases {
		if _, err := DecodeDesired([]byte(c)); err == nil {
			t.Errorf("accepted %s", c)
		}
	}
}

func TestReadWriteDesiredAndStatus(t *testing.T) {
	dir := t.TempDir()
	if _, ok, err := ReadDesired(dir); err != nil || ok {
		t.Fatalf("expected no file yet: ok=%v err=%v", ok, err)
	}
	if err := WriteDesired(dir, Desired{Enabled: true, Manual: []Rule{{Proto: "tcp", Port: 22}}}); err != nil {
		t.Fatal(err)
	}
	d, ok, err := ReadDesired(dir)
	if err != nil || !ok || !d.Enabled || len(d.Manual) != 1 {
		t.Fatalf("read back: %+v ok=%v err=%v", d, ok, err)
	}
	if _, ok := ReadStatus(dir); ok {
		t.Fatal("status should not exist yet")
	}
	st := Status{Version: SchemaVersion, At: 10, UfwInstalled: true, Active: true, SSHPorts: []int{22}}
	if err := WriteStatus(dir, st); err != nil {
		t.Fatal(err)
	}
	got, ok := ReadStatus(dir)
	if !ok || !got.Active || len(got.SSHPorts) != 1 || got.SSHPorts[0] != 22 {
		t.Fatalf("status read back: %+v ok=%v", got, ok)
	}
	// Files stay under <dir>/firewall.
	if _, err := os.Stat(filepath.Join(dir, "firewall", ManageFile)); err != nil {
		t.Fatal(err)
	}
}
