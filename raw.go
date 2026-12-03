package main

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

const rawConfPrefix = "RAWCONF:"

type rawConfig struct {
	IP     netip.Addr
	DNS    []netip.Addr
	MTU    int
	Listen string
}

// parseRawConfigLine parses the desktop extension emitted by the local
// go_client layer: RAWCONF:ip|dns|mtu|listenAddr.
func parseRawConfigLine(line string) (rawConfig, error) {
	var cfg rawConfig
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, rawConfPrefix) {
		return cfg, fmt.Errorf("не RAWCONF-строка")
	}
	parts := strings.Split(strings.TrimPrefix(line, rawConfPrefix), "|")
	if len(parts) < 3 {
		return cfg, fmt.Errorf("некорректный RAWCONF: %q", line)
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(parts[0]))
	if err != nil || !ip.Is4() {
		return cfg, fmt.Errorf("некорректный RAW IP: %q", parts[0])
	}
	cfg.IP = ip
	cfg.DNS = ParseDNSOverride(parts[1])
	mtu, err := strconv.Atoi(strings.TrimSpace(parts[2]))
	if err != nil || mtu < 576 || mtu > 9000 {
		return cfg, fmt.Errorf("некорректный RAW MTU: %q", parts[2])
	}
	cfg.MTU = mtu
	if len(parts) >= 4 {
		cfg.Listen = strings.TrimSpace(parts[3])
	}
	if cfg.Listen == "" {
		return cfg, fmt.Errorf("RAWCONF без локального UDP-адреса")
	}
	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return cfg, fmt.Errorf("некорректный RAW UDP-адрес: %q", cfg.Listen)
	}
	return cfg, nil
}

// rawPeerAddr replaces the profile's DTLS port with the server's raw listener
// port, keeping the host. Profiles may be stored as host:port or bare host.
func rawPeerAddr(srv, rawPort string) (string, error) {
	port := normalizeRawPort(rawPort)
	host := strings.TrimSpace(srv)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.Trim(host, "[]")
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "", fmt.Errorf("пустой адрес сервера")
	}
	return net.JoinHostPort(host, port), nil
}

// StartRawTunnel builds a userspace gvisor netstack and pumps raw IP packets
// between it and the engine's local UDP socket. No TUN device, driver, or
// administrator rights are required.
func StartRawTunnel(cfg rawConfig, dnsOverride []netip.Addr, gen uint64) error {
	wgTun.mu.Lock()
	defer wgTun.mu.Unlock()

	if gen == 0 || wgTun.gen != gen {
		return errWGTunnelStale
	}
	closeWGTunnelLocked()
	dnsCacheClear()

	dns := cfg.DNS
	if len(dnsOverride) > 0 {
		dns = dnsOverride
	}
	if len(dns) == 0 {
		dns = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}

	dev, tnet, err := netstack.CreateNetTUN([]netip.Addr{cfg.IP}, dns, cfg.MTU)
	if err != nil {
		return fmt.Errorf("netstack: %w", err)
	}
	addr, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		_ = dev.Close()
		return fmt.Errorf("RAW UDP-адрес: %w", err)
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		_ = dev.Close()
		return fmt.Errorf("RAW UDP-соединение: %w", err)
	}
	_ = conn.SetReadBuffer(1 << 20)
	_ = conn.SetWriteBuffer(1 << 20)

	wgTun.rawDev = dev
	wgTun.rawConn = conn
	wgTun.tnet = tnet
	wgTun.dns = dns
	wgTun.active = true

	go rawUplinkLoop(dev, conn)
	go rawDownlinkLoop(dev, conn)
	return nil
}

func rawUplinkLoop(dev wgtunDevice, conn *net.UDPConn) {
	buf := make([]byte, 2048)
	bufs := [][]byte{buf}
	sizes := []int{0}
	for {
		n, err := dev.Read(bufs, sizes, 0)
		if err != nil || n == 0 || sizes[0] <= 0 {
			return
		}
		if _, err := conn.Write(buf[:sizes[0]]); err != nil {
			return
		}
	}
}

func rawDownlinkLoop(dev wgtunDevice, conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		if n <= 0 {
			continue
		}
		if _, err := dev.Write([][]byte{buf[:n]}, 0); err != nil {
			return
		}
	}
}

// wgtunDevice is the subset of wireguard/tun.Device used by the raw pump.
// Keeping it local avoids importing the package just for the interface.
type wgtunDevice interface {
	Read(bufs [][]byte, sizes []int, offset int) (int, error)
	Write(bufs [][]byte, offset int) (int, error)
	Close() error
}
