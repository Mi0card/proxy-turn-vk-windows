package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const syntheticLogFixture = "testdata/log_export_037_synthetic.txt"

func readSyntheticLog(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(syntheticLogFixture)
	if err != nil {
		t.Fatalf("фикстура недоступна: %v", err)
	}
	return string(data)
}

// Фикстура моделирует лог 0.3.7: рамка конфига, отдельный ключ, команда
// запуска с путём профиля, device ID, повторяемые endpoints, invite-ссылка.
// Ни одно исходное чувствительное значение не должно попасть в экспорт,
// а диагностический контекст обязан сохраниться.
func TestSanitizeLogExportFixture(t *testing.T) {
	out := sanitizeLogExport(readSyntheticLog(t))

	secrets := []string{
		"S3cret-Passw0rd",
		"hunter2",
		"0g/uOR6ASa24t7sPNYdgi3nKsISzUTUkatXb/HI631E=",
		"0TywZ5bUVFrjcvK/jW+Ei3920pF7uIIihJdGq2V66dE=",
		"daCBrmoYnl0wRZDE/Z6hH7Lw1xVnkg4F8hoEZmtkhjM=",
		"7c9e6679-7425-40de-944b-e07fc1f90ae7",
		"203.0.113.9",
		"198.51.100.7",
		"198.51.100.8",
		"2001:db8::42",
		"vps.example.net",
		"A1b2C3d4E5f6",
		"eyJhbGciOiJIUzI1NiJ9.synthetic.signature",
		`C:\Users\nick`,
	}
	for _, secret := range secrets {
		if strings.Contains(out, secret) {
			t.Errorf("секрет %q остался в экспорте", secret)
		}
	}

	preserved := []string{
		"[14:02:03]",
		"[INFO   ]",
		"WinDTT 0.3.7",
		"Режим: raw",
		"[ВОРКЕР #3]",
		"[READY]",
		"Handshake",
		"Повтор #2 через 2s...",
		"WRAP_AUTH_TIMEOUT",
		"wdtt-client завершён",
		"127.0.0.1:9000",
		":51820",
		"token=***",
		"password=***",
		"PrivateKey = ***",
	}
	for _, fragment := range preserved {
		if !strings.Contains(out, fragment) {
			t.Errorf("диагностический фрагмент %q потерян", fragment)
		}
	}

	// Один и тот же endpoint в одной роли — один placeholder, порт сохранён.
	for placeholder, want := range map[string]int{
		"<vps-1>:56000":  3, // -peer, «сервер» в двух строках
		"<vps-2>:51820":  1, // Endpoint хоста-имени в конфиге
		"<vps-3>:56000":  1, // [IPv6] Endpoint
		"<relay-1>:3478": 2, // TURN-список + [READY]
		"<relay-2>:3478": 1, // второй адрес TURN-списка
		"<dest-1>:443":   1, // → example.com
		"<dest-2>:51820": 1, // → vps.example.net
	} {
		if got := strings.Count(out, placeholder); got != want {
			t.Errorf("placeholder %q встречается %d раз, ожидалось %d", placeholder, got, want)
		}
	}
}

func TestSanitizeLogExportEmpty(t *testing.T) {
	if got := sanitizeLogExport(""); got != "" {
		t.Fatalf("пустой экспорт = %q, ожидалась пустая строка", got)
	}
}

func TestSanitizeLogExportOutsideBlock(t *testing.T) {
	in := "token=abc123 password: hunter2 PrivateKey = c2VjcmV0 and a bare key " +
		"0g/uOR6ASa24t7sPNYdgi3nKsISzUTUkatXb/HI631E= plus C:\\Users\\nick\\x.log"
	out := sanitizeLogExport(in)

	for _, secret := range []string{"abc123", "hunter2", "c2VjcmV0", "0g/uOR6ASa24t7sPNYdgi3nKsISzUTUkatXb/HI631E=", `C:\Users\nick`} {
		if strings.Contains(out, secret) {
			t.Errorf("секрет %q остался: %q", secret, out)
		}
	}
	for _, fragment := range []string{"token=***", "password: ***", "PrivateKey = ***", "<path>"} {
		if !strings.Contains(out, fragment) {
			t.Errorf("ожидался фрагмент %q в %q", fragment, out)
		}
	}
}

// Endpoint-плейсхолдеры: IPv4, [IPv6]:port, hostname; повтор в той же роли
// даёт тот же placeholder, разные роли — разные; локальные адреса не трогаем.
func TestRedactEndpointFormats(t *testing.T) {
	s := newTestSanitizer()

	cases := []struct {
		name  string
		token string
		role  endpointRole
		want  string
	}{
		{"ipv4", "203.0.113.5:56000", roleVPS, "<vps-1>:56000"},
		{"ipv4 same host other port", "203.0.113.5:443", roleVPS, "<vps-1>:443"},
		{"ipv4 distinct", "203.0.113.6:56000", roleVPS, "<vps-2>:56000"},
		{"bracketed ipv6", "[2001:db8::1]:51820", roleVPS, "<vps-3>:51820"},
		{"bare ipv6", "2001:db8::2", roleVPS, "<vps-4>"},
		{"hostname", "vps.example.net:51820", roleVPS, "<vps-5>:51820"},
		{"hostname no port", "vps.example.net", roleVPS, "<vps-5>"},
		{"same host other role", "203.0.113.5:3478", roleRelay, "<relay-1>:3478"},
		{"trailing punctuation", "203.0.113.7:443.", roleDest, "<dest-1>:443."},
		{"loopback ipv4", "127.0.0.1:9000", roleVPS, "127.0.0.1:9000"},
		{"loopback ipv6", "[::1]:9000", roleVPS, "[::1]:9000"},
		{"localhost", "localhost:8080", roleVPS, "localhost:8080"},
		{"not an endpoint", "teams", roleVPS, "teams"},
		{"broken bracket", "[2001:db8::1", roleVPS, "[2001:db8::1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := s.redactEndpoint(tc.token, tc.role); got != tc.want {
				t.Fatalf("redactEndpoint(%q, %s) = %q, ожидалось %q", tc.token, tc.role, got, tc.want)
			}
		})
	}
}

func TestRedactTurnURIsAndLists(t *testing.T) {
	s := newTestSanitizer()

	uri := s.sanitizeLine("transport turn:203.0.113.9:3478?transport=udp")
	if !strings.Contains(uri, "turn:<relay-1>:3478?transport=udp") {
		t.Fatalf("TURN URI не замаскирован: %q", uri)
	}

	list := s.sanitizeLine("Свои TURN-адреса: 203.0.113.9:3478, 203.0.113.10:3478")
	if strings.Contains(list, "203.0.113.9") || strings.Contains(list, "203.0.113.10") {
		t.Fatalf("адреса TURN-списка остались: %q", list)
	}
	if !strings.Contains(list, "<relay-1>:3478, <relay-2>:3478") {
		t.Fatalf("TURN-список замаскирован неверно: %q", list)
	}
}

// Экспорт лога санитизируется, а конфиг WireGuard и настройки — нет.
func TestWgAndConfigExportsStayVerbatim(t *testing.T) {
	dir := t.TempDir()
	wgPath := filepath.Join(dir, "wg-turn.conf")
	cfgPath := filepath.Join(dir, "config.json")
	logPath := filepath.Join(dir, "log.txt")

	const wg = "[Interface]\nPrivateKey = 0g/uOR6ASa24t7sPNYdgi3nKsISzUTUkatXb/HI631E=\n"
	const cfg = `{"vk":"https://vk.me/join/SECRET","device_id":"7c9e6679-7425-40de-944b-e07fc1f90ae7"}`
	const logText = "token=abc\n"

	if err := writeWgConfigFile(wgPath, wg); err != nil {
		t.Fatal(err)
	}
	if err := writeConfigFile(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := writeLogExport(logPath, logText); err != nil {
		t.Fatal(err)
	}

	if got := readFileString(t, wgPath); got != wg {
		t.Fatalf("WireGuard-конфиг изменён при сохранении: %q", got)
	}
	if got := readFileString(t, cfgPath); got != cfg {
		t.Fatalf("экспорт настроек изменён при сохранении: %q", got)
	}
	if got := readFileString(t, logPath); strings.Contains(got, "abc") || !strings.Contains(got, "token=***") {
		t.Fatalf("лог не санитизирован: %q", got)
	}
}

// Ошибки вне рамки конфига тоже не должны светить адреса: SSH-деплой,
// прокси-ошибки и TURN-URI.
func TestSanitizeEndpointErrorContexts(t *testing.T) {
	in := strings.Join([]string{
		"SSH: dial tcp 203.0.113.9:22: i/o timeout",
		"→ example.com:443 - app: ошибка: dial tcp 93.184.216.34:443: refused",
		"transport turn:198.51.100.7:3478?transport=udp — allocation failed",
	}, "\n")
	out := sanitizeLogExport(in)

	for _, secret := range []string{"203.0.113.9", "93.184.216.34", "198.51.100.7"} {
		if strings.Contains(out, secret) {
			t.Errorf("адрес %q остался в экспорте: %q", secret, out)
		}
	}
	for _, fragment := range []string{"SSH: dial tcp <vps-1>:22", "dial tcp <dest-1>:443", "turn:<relay-1>:3478?transport=udp"} {
		if !strings.Contains(out, fragment) {
			t.Errorf("ожидался фрагмент %q в %q", fragment, out)
		}
	}
}

// Обе вкладки лога пишутся через один метод: контекст выбранной вкладки
// сохраняется, идентифицирующие адреса вычищаются одинаково.
func TestWriteLogExportBothTabsKeepContext(t *testing.T) {
	dir := t.TempDir()
	general := strings.Join([]string{
		"[14:02:01] [INFO   ] WinDTT 0.3.7 · режим подключения raw",
		"[14:02:03] [WARN   ] WRAP_AUTH_TIMEOUT: DTLS timeout, пароль не подтверждён",
		"[14:02:09] [ERROR  ] не удалось подключиться к VPS 203.0.113.9:56000",
	}, "\n")
	conns := strings.Join([]string{
		"[14:02:06] [DIM    ] → example.com:443 - chrome.exe - [10ms, proxy]",
		"[14:02:07] [DIM    ] → [2001:db8::7]:8443 - firefox.exe - [12ms, proxy]",
		"[14:02:08] [DIM    ] → vps.example.net:51820 - curl.exe - [30ms, direct]",
	}, "\n")

	generalPath := filepath.Join(dir, "general.txt")
	connsPath := filepath.Join(dir, "conn.txt")
	if err := writeLogExport(generalPath, general); err != nil {
		t.Fatal(err)
	}
	if err := writeLogExport(connsPath, conns); err != nil {
		t.Fatal(err)
	}
	gotGeneral := readFileString(t, generalPath)
	gotConns := readFileString(t, connsPath)

	for _, fragment := range []string{"[14:02:01]", "[INFO   ]", "WinDTT 0.3.7", "режим подключения raw", "WRAP_AUTH_TIMEOUT", "<vps-1>:56000"} {
		if !strings.Contains(gotGeneral, fragment) {
			t.Errorf("общий лог потерял %q: %q", fragment, gotGeneral)
		}
	}
	for _, secret := range []string{"203.0.113.9", "example.com", "2001:db8::7", "vps.example.net"} {
		if strings.Contains(gotGeneral, secret) || strings.Contains(gotConns, secret) {
			t.Errorf("адрес %q остался в экспорте", secret)
		}
	}
	for _, fragment := range []string{"chrome.exe", "firefox.exe", "curl.exe", "[10ms, proxy]", "[30ms, direct]", "<dest-1>:443", "<dest-2>:8443", "<dest-3>:51820"} {
		if !strings.Contains(gotConns, fragment) {
			t.Errorf("лог подключений потерял %q: %q", fragment, gotConns)
		}
	}
}

func newTestSanitizer() *logSanitizer {
	return &logSanitizer{placeholders: map[string]string{}, counts: map[endpointRole]int{}}
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
