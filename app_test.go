package main

import (
	"strings"
	"testing"
)

// Проверяет, что строки соединений ("→ ") буферизуются, а не эмитятся сразу.
// Без коалесинга socksLog дёргал бы runtime.EventsEmit на каждую строку.
func TestSocksLogBuffersConnLines(t *testing.T) {
	a := &App{}
	a.socksLog("→ example.com:443 - chrome.exe - [10ms, proxy]", "dim")
	a.socksLog("→ other.com:443 - chrome.exe - [12ms, proxy]", "dim")

	a.connLogMu.Lock()
	n := len(a.connLogBuf)
	a.connLogMu.Unlock()
	if n != 2 {
		t.Fatalf("ожидалось 2 буферизованные строки, получено %d", n)
	}
}

// Проверяет, что статистика коалесится до последнего значения (dirty-флаг),
// а не эмитится на каждый вызов connOpen/connClose.
func TestOnProxyStatsCoalescesLatest(t *testing.T) {
	a := &App{}
	a.onProxyStats(ProxyStats{Active: 1, Total: 1})
	a.onProxyStats(ProxyStats{Active: 5, Total: 7})

	a.statsMu.Lock()
	got, dirty := a.statsLatest, a.statsDirty
	a.statsMu.Unlock()
	if !dirty {
		t.Fatal("statsDirty должен быть true после onProxyStats")
	}
	if got.Active != 5 || got.Total != 7 {
		t.Fatalf("ожидалось последнее значение {5 7}, получено %+v", got)
	}
}

// parseGpuDisabled: ключ отсутствует/JSON битый → set=false (env/дефолт),
// явные значения → set=true. Нужно для приоритета «конфиг > env».
func TestParseGpuDisabled(t *testing.T) {
	cases := []struct {
		name         string
		json         string
		wantDisabled bool
		wantSet      bool
	}{
		{"unset", `{}`, false, false},
		{"enabled", `{"disable_gpu":false}`, false, true},
		{"disabled", `{"disable_gpu":true}`, true, true},
		{"corrupt", `{not json`, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotDisabled, gotSet := parseGpuDisabled([]byte(tc.json))
			if gotDisabled != tc.wantDisabled || gotSet != tc.wantSet {
				t.Fatalf("parseGpuDisabled(%q) = (%v,%v), want (%v,%v)",
					tc.json, gotDisabled, gotSet, tc.wantDisabled, tc.wantSet)
			}
		})
	}
}

// dnsOverride keeps only addresses the IPv4-only netstack can reach. An all-IPv6
// list must fall back to the server DNS (nil override) and warn once per start.
func TestDNSOverrideDropsIPv6(t *testing.T) {
	var logs []string
	logf := func(msg, lv string) { logs = append(logs, lv+": "+msg) }

	if v4 := dnsOverrideWith("1.1.1.1,2606:4700:4700::1111", logf); len(v4) != 1 || v4[0].String() != "1.1.1.1" {
		t.Fatalf("смешанный список = %v, ожидался [1.1.1.1]", v4)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "2606:4700:4700::1111") {
		t.Fatalf("ожидалось одно предупреждение с IPv6-адресом, получено %v", logs)
	}

	logs = nil
	if v4 := dnsOverrideWith("2606:4700:4700::1111", logf); len(v4) != 0 {
		t.Fatalf("только IPv6 = %v, ожидался nil (DNS сервера)", v4)
	}
	if len(logs) != 2 || !strings.Contains(logs[1], "DNS сервера") {
		t.Fatalf("ожидалось предупреждение о DNS сервера, получено %v", logs)
	}

	logs = nil
	if v4 := dnsOverrideWith("", logf); len(v4) != 0 || len(logs) != 0 {
		t.Fatalf("пустой список = %v, логи %v; ожидался nil без предупреждений", v4, logs)
	}
}
