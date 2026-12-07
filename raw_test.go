package main

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestParseRawConfigLine(t *testing.T) {
	cfg, err := parseRawConfigLine("RAWCONF:10.70.66.5|1.1.1.1,8.8.8.8|1300|127.0.0.1:9000")
	if err != nil {
		t.Fatalf("parseRawConfigLine: %v", err)
	}
	if cfg.IP.String() != "10.70.66.5" {
		t.Errorf("IP = %s", cfg.IP)
	}
	if len(cfg.DNS) != 2 || cfg.DNS[0].String() != "1.1.1.1" {
		t.Errorf("DNS = %v", cfg.DNS)
	}
	if cfg.MTU != 1300 || cfg.Listen != "127.0.0.1:9000" {
		t.Errorf("MTU/listen = %d/%q", cfg.MTU, cfg.Listen)
	}
}

func TestParseRawConfigLineRejectsInvalid(t *testing.T) {
	for _, line := range []string{
		"RAWCONF:10.70.66.5|1.1.1.1|1300",
		"RAWCONF:not-an-ip|1.1.1.1|1300|127.0.0.1:9000",
		"RAWCONF:10.70.66.5|1.1.1.1|100|127.0.0.1:9000",
		"RAWCONF:10.70.66.5|1.1.1.1|1300|bad",
		"not raw",
	} {
		if _, err := parseRawConfigLine(line); err == nil {
			t.Errorf("%q accepted, want error", line)
		}
	}
}

func TestRawPeerAddr(t *testing.T) {
	cases := []struct {
		srv, port, want string
	}{
		{"1.2.3.4:56000", "56003", "1.2.3.4:56003"},
		{"1.2.3.4", "56003", "1.2.3.4:56003"},
		{"[2001:db8::1]:56000", "56003", "[2001:db8::1]:56003"},
		{"2001:db8::1", "56003", "[2001:db8::1]:56003"},
		{"1.2.3.4:56000", "", "1.2.3.4:56003"},
	}
	for _, c := range cases {
		got, err := rawPeerAddr(c.srv, c.port)
		if err != nil || got != c.want {
			t.Errorf("rawPeerAddr(%q,%q) = %q,%v; want %q", c.srv, c.port, got, err, c.want)
		}
	}
	if _, err := rawPeerAddr("", "56003"); err == nil {
		t.Fatal("empty server accepted")
	}
}

func TestNormalizeTunnelOptions(t *testing.T) {
	if got := normalizeConnMode(" RAW "); got != "raw" {
		t.Errorf("normalizeConnMode = %q", got)
	}
	if got := normalizeConnMode("vpn"); got != "vpn" {
		t.Errorf("normalizeConnMode = %q", got)
	}
	if got := normalizeVKAuth("anonymous"); got != "anonymous" {
		t.Errorf("normalizeVKAuth = %q", got)
	}
	if got := normalizeVKAuth(" TEAMS "); got != "teams" {
		t.Errorf("normalizeVKAuth teams = %q", got)
	}
	if got := normalizeVKAuth(""); got != "account" {
		t.Errorf("normalizeVKAuth default = %q", got)
	}
	if got := normalizeTeamsWorkers("162"); got != "54" {
		t.Errorf("normalizeTeamsWorkers cap = %q", got)
	}
	if got := normalizeTeamsWorkers("17"); got != "9" {
		t.Errorf("normalizeTeamsWorkers step = %q", got)
	}
	if got := normalizeTeamsWorkers("0"); got != "9" {
		t.Errorf("normalizeTeamsWorkers default = %q", got)
	}
	if got := normalizeTeamsWorkers("44"); got != "36" {
		t.Errorf("normalizeTeamsWorkers round down = %q", got)
	}
	if got := normalizeRawPort("70000"); got != defaultRawPort {
		t.Errorf("normalizeRawPort = %q", got)
	}
	if got := normalizeAccountPerHash("0"); got != "8" {
		t.Errorf("normalizeAccountPerHash default = %q", got)
	}
	if got := normalizeAccountPerHash("15"); got != "10" {
		t.Errorf("normalizeAccountPerHash cap = %q", got)
	}
}

func TestStartRawTunnelLifecycle(t *testing.T) {
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	SetWGTunnelGeneration(7)
	cfg := rawConfig{
		IP:     netip.MustParseAddr("10.70.66.2"),
		DNS:    []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		MTU:    1300,
		Listen: ln.LocalAddr().String(),
	}
	if err := StartRawTunnel(cfg, nil, 7); err != nil {
		t.Fatalf("StartRawTunnel: %v", err)
	}
	if !WGTunnelActive() {
		t.Fatal("netstack not active")
	}
	time.Sleep(20 * time.Millisecond)
	StopWGTunnel()
	if WGTunnelActive() {
		t.Fatal("netstack still active after StopWGTunnel")
	}
}

func TestCountVKHashes(t *testing.T) {
	if got := countVKHashes("a,b\n c\n\n"); got != 3 {
		t.Errorf("countVKHashes = %d", got)
	}
	if got := countVKHashes("  "); got != 0 {
		t.Errorf("countVKHashes empty = %d", got)
	}
}
