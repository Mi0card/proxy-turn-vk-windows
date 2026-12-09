package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// parseBracketed parses "[IPv6]" or "[IPv6]:port". Brackets mean IPv6 only —
// the engine's -peer and ssh.Dial both use that convention. The port may be
// empty; callers validate it when they keep it.
func parseBracketed(s string) (host, port string, err error) {
	end := strings.IndexByte(s, ']')
	if end < 0 {
		return "", "", fmt.Errorf("некорректный IPv6-адрес: %q", s)
	}
	host = s[1:end]
	rest := s[end+1:]
	if rest != "" {
		if !strings.HasPrefix(rest, ":") {
			return "", "", fmt.Errorf("некорректный адрес %q", s)
		}
		port = rest[1:]
	}
	addr, perr := netip.ParseAddr(host)
	if perr != nil || !addr.Is6() || addr.IsUnspecified() {
		return "", "", fmt.Errorf("некорректный IPv6-адрес: %q", s)
	}
	return host, port, nil
}

// validateHost checks a host taken from a split "host:port": no spaces, no
// brackets (those belong to the [IPv6] form) and no unspecified address.
func validateHost(host string) error {
	if host == "" {
		return fmt.Errorf("пустой адрес сервера")
	}
	if strings.ContainsAny(host, " \t[]") {
		return fmt.Errorf("некорректный адрес %q", host)
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsUnspecified() {
		return fmt.Errorf("некорректный адрес: %q — неопределённый адрес", host)
	}
	return nil
}

func unspecifiedErr(s string) error {
	return fmt.Errorf("некорректный адрес: %q — неопределённый адрес", s)
}

// peerHost extracts the host from a VPS address typed by the user or read from
// a link. Accepted forms: "host:port", "host", IPv4, IPv6, "[IPv6]" and
// "[IPv6]:port". A port, when present, is syntax only here — the caller decides
// whether to keep it (VPN) or replace it (RAW).
func peerHost(srv string) (string, error) {
	s := strings.TrimSpace(srv)
	if s == "" {
		return "", fmt.Errorf("пустой адрес сервера")
	}
	if strings.HasPrefix(s, "[") {
		host, _, err := parseBracketed(s)
		return host, err
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.IsUnspecified() {
			return "", unspecifiedErr(s)
		}
		return addr.String(), nil
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		if err := validateHost(host); err != nil {
			return "", err
		}
		return host, nil
	}
	if strings.ContainsAny(s, " \t") || strings.Contains(s, ":") {
		return "", fmt.Errorf("некорректный адрес %q: укажите host:port, [IPv6]:port или имя", s)
	}
	return s, nil
}

// normalizePeerAddr turns a user-typed or link-provided address into the
// "host:port" the engine expects. An explicit port wins; otherwise defaultPort
// is appended (56000 in this app, matching wdtt://qwdtt links). IPv6 literals
// are bracketed by net.JoinHostPort. Bare IPv6 is accepted; note that
// "2001:db8::1:5000" is a valid IPv6 literal, so an explicit IPv6 port needs
// brackets.
func normalizePeerAddr(srv, defaultPort string) (string, error) {
	s := strings.TrimSpace(srv)
	if s == "" {
		return "", fmt.Errorf("пустой адрес сервера")
	}
	p, ok := validPort(defaultPort)
	if !ok {
		return "", fmt.Errorf("некорректный порт по умолчанию %q", defaultPort)
	}
	if strings.HasPrefix(s, "[") {
		host, port, err := parseBracketed(s)
		if err != nil {
			return "", err
		}
		if port == "" {
			return net.JoinHostPort(host, p), nil
		}
		pp, ok := validPort(port)
		if !ok {
			return "", fmt.Errorf("некорректный порт %q: ожидается 1–65535", port)
		}
		return net.JoinHostPort(host, pp), nil
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.IsUnspecified() {
			return "", unspecifiedErr(s)
		}
		return net.JoinHostPort(addr.String(), p), nil
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		pp, ok := validPort(port)
		if !ok {
			return "", fmt.Errorf("некорректный порт %q: ожидается 1–65535", port)
		}
		if err := validateHost(host); err != nil {
			return "", err
		}
		return net.JoinHostPort(host, pp), nil
	}
	if strings.ContainsAny(s, " \t") || strings.Contains(s, ":") {
		return "", fmt.Errorf("некорректный адрес %q: укажите host:port, [IPv6]:port или имя", s)
	}
	if err := validateHost(s); err != nil {
		return "", err
	}
	return net.JoinHostPort(s, p), nil
}

// deployHost extracts the SSH destination host. Unlike peerHost it rejects an
// embedded port: the deploy form has a dedicated SSH-port field, and silently
// ignoring one of the two values would hide a typo. A bare IPv6 literal such as
// "2001:db8::1:22" is a valid address and is accepted as the host; brackets are
// the documented way to make an IPv6 port unambiguous.
func deployHost(ip string) (string, error) {
	s := strings.TrimSpace(ip)
	if s == "" {
		return "", fmt.Errorf("пустой адрес VPS")
	}
	if strings.HasPrefix(s, "[") {
		host, port, err := parseBracketed(s)
		if err != nil {
			return "", err
		}
		if port != "" {
			return "", fmt.Errorf("уберите порт из адреса %q: SSH-порт задаётся отдельным полем", s)
		}
		return host, nil
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.IsUnspecified() {
			return "", unspecifiedErr(s)
		}
		return addr.String(), nil
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return "", fmt.Errorf("уберите порт из адреса %q: SSH-порт задаётся отдельным полем", s)
	}
	if strings.ContainsAny(s, " \t") || strings.Contains(s, ":") {
		return "", fmt.Errorf("некорректный адрес VPS: %q", s)
	}
	if err := validateHost(s); err != nil {
		return "", err
	}
	return s, nil
}

// deployHostPort builds the "host:port" passed to ssh.Dial, bracketing IPv6.
func deployHostPort(ip, port string) (string, error) {
	host, err := deployHost(ip)
	if err != nil {
		return "", err
	}
	p, ok := validPort(port)
	if !ok {
		return "", fmt.Errorf("некорректный SSH-порт %q: ожидается 1–65535", port)
	}
	return net.JoinHostPort(host, p), nil
}
