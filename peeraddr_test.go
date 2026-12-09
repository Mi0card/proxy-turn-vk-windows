package main

import "testing"

func TestPeerHost(t *testing.T) {
	cases := []struct{ in, want, err string }{
		{"", "", "err"},
		{"   ", "", "err"},
		{"1.2.3.4", "1.2.3.4", ""},
		{"1.2.3.4:56000", "1.2.3.4", ""},
		{"1.2.3.4:bad", "1.2.3.4", ""}, // port syntax is the caller's concern
		{"[2001:db8::1]:56000", "2001:db8::1", ""},
		{"[2001:db8::1]", "2001:db8::1", ""},
		{"2001:db8::1", "2001:db8::1", ""},
		{"fe80::1%12", "fe80::1%12", ""},
		{"vps.example.com", "vps.example.com", ""},
		{"vps.example.com:56000", "vps.example.com", ""},
		{":56000", "", "err"},
		{":::", "", "err"},
		{"::", "", "err"},      // unspecified
		{"0.0.0.0", "", "err"}, // unspecified
		{"[zzzz]", "", "err"},
		{"[zzzz]:56000", "", "err"},
		{"[1.2.3.4]", "", "err"},       // brackets mean IPv6
		{"[1.2.3.4]:56000", "", "err"}, // brackets mean IPv6
		{"[[2001:db8::1]]", "", "err"}, // repeated brackets
		{"bad host", "", "err"},
		{"my vps:56000", "", "err"}, // space kept in the host
		{"1.2.3.4:22:33", "", "err"},
	}
	for _, c := range cases {
		got, err := peerHost(c.in)
		if c.err != "" {
			if err == nil {
				t.Errorf("peerHost(%q) = %q, ожидалась ошибка", c.in, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("peerHost(%q) = %q,%v; ожидалось %q", c.in, got, err, c.want)
		}
	}
}

func TestNormalizePeerAddr(t *testing.T) {
	cases := []struct{ in, want, err string }{
		{"1.2.3.4", "1.2.3.4:56000", ""},
		{"1.2.3.4:1", "1.2.3.4:1", ""},
		{"1.2.3.4:56001", "1.2.3.4:56001", ""},
		{"1.2.3.4:65535", "1.2.3.4:65535", ""},
		{"[2001:db8::1]", "[2001:db8::1]:56000", ""},
		{"[2001:db8::1]:443", "[2001:db8::1]:443", ""},
		{"2001:db8::1", "[2001:db8::1]:56000", ""},
		{"fe80::1%12", "[fe80::1%12]:56000", ""},
		{"vps.example.com", "vps.example.com:56000", ""},
		{"vps.example.com:443", "vps.example.com:443", ""},
		// Valid IPv6 literal, not host:port — an explicit IPv6 port needs brackets.
		{"2001:db8::1:5000", "[2001:db8::1:5000]:56000", ""},
		{"1.2.3.4:0", "", "err"},
		{"1.2.3.4:65536", "", "err"},
		{"1.2.3.4:", "", "err"},
		{"1.2.3.4:bad", "", "err"},
		{"my vps:56000", "", "err"},
		{"::", "", "err"},
		{"[::]", "", "err"},
		{"[zzzz]:56000", "", "err"},
		{"[1.2.3.4]:56000", "", "err"},
		{"", "", "err"},
	}
	for _, c := range cases {
		got, err := normalizePeerAddr(c.in, "56000")
		if c.err != "" {
			if err == nil {
				t.Errorf("normalizePeerAddr(%q) = %q, ожидалась ошибка", c.in, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("normalizePeerAddr(%q) = %q,%v; ожидалось %q", c.in, got, err, c.want)
		}
	}
	if got, err := normalizePeerAddr("1.2.3.4", "0"); err == nil {
		t.Errorf("normalizePeerAddr с нулевым портом = %q, ожидалась ошибка", got)
	}
}

func TestDeployHostPort(t *testing.T) {
	cases := []struct{ ip, port, want, err string }{
		{"1.2.3.4", "1", "1.2.3.4:1", ""},
		{"1.2.3.4", "22", "1.2.3.4:22", ""},
		{"1.2.3.4", "65535", "1.2.3.4:65535", ""},
		{"2001:db8::1", "2222", "[2001:db8::1]:2222", ""},
		{"[2001:db8::1]", "22", "[2001:db8::1]:22", ""},
		{"vps.example.com", "22", "vps.example.com:22", ""},
		{"vps.example.com.", "22", "vps.example.com.:22", ""},
		{"[2001:db8::1]:22", "22", "", "err"},
		{"vps.example.com:22", "22", "", "err"},
		{"", "22", "", "err"},
		{"::", "22", "", "err"},
		{"[zzzz]", "22", "", "err"},
		{"1.2.3.4", "0", "", "err"},
		{"1.2.3.4", "65536", "", "err"},
	}
	for _, c := range cases {
		got, err := deployHostPort(c.ip, c.port)
		if c.err != "" {
			if err == nil {
				t.Errorf("deployHostPort(%q,%q) = %q, ожидалась ошибка", c.ip, c.port, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("deployHostPort(%q,%q) = %q,%v; ожидалось %q", c.ip, c.port, got, err, c.want)
		}
	}
}
