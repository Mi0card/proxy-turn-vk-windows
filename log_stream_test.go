package main

import (
	"strings"
	"testing"
	"time"
)

// captureStreamLog прогоняет поток через readStreamWithLog и возвращает все
// записи, которые попали бы в живой лог. Wails-контекст для этого не нужен.
func captureStreamLog(t *testing.T, stream string) []LogEntry {
	t.Helper()
	app := &App{}
	var entries []LogEntry
	app.readStreamWithLog(strings.NewReader(stream), time.Now(), 0, func(msg, lv string) {
		entries = append(entries, LogEntry{Msg: msg, Lv: lv})
	})
	return entries
}

func messages(entries []LogEntry) string {
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(e.Msg)
		b.WriteByte('\n')
	}
	return b.String()
}

const syntheticPrivateKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="

// Поток без блока конфига: обычные строки логируются, статусов о конфиге нет.
func TestReadStreamWithoutWgBox(t *testing.T) {
	got := messages(captureStreamLog(t, "[INFO] обычная строка\n"))
	if !strings.Contains(got, "обычная строка") {
		t.Fatalf("обычная строка не дошла до лога: %q", got)
	}
	if strings.Contains(got, "WireGuard конфиг") {
		t.Fatalf("неожиданный статус конфига без блока: %q", got)
	}
	if entries := captureStreamLog(t, ""); len(entries) != 0 {
		t.Fatalf("пустой поток дал записи: %+v", entries)
	}
}

// Нормальный блок конфига: содержимое не логируется, статус — да, а строки
// после закрывающей рамки продолжают доходить до лога.
func TestReadStreamSuppressesWireGuardConfig(t *testing.T) {
	stream := strings.Join([]string{
		"╔══════════════ WireGuard Конфиг ══════════════╗",
		"║ [Interface]                                  ║",
		"║ PrivateKey = " + syntheticPrivateKey + " ║",
		"║ [Peer]                                       ║",
		"║ PresharedKey = Fp12y3Nq7Xr9Xb4Q0oV6hF1c8mZ2sT5uW9aB3dE7gH0= ║",
		"║ Endpoint = 203.0.113.9:51820                 ║",
		"╚══════════════════════════════════════════════╝",
		"[READY] Поток работает",
	}, "\n")

	got := messages(captureStreamLog(t, stream))

	if strings.Contains(got, syntheticPrivateKey) || strings.Contains(got, "Fp12y3Nq") {
		t.Fatalf("ключи попали в живой лог: %q", got)
	}
	if strings.Contains(got, "PrivateKey") || strings.Contains(got, "Endpoint =") {
		t.Fatalf("содержимое конфига попало в живой лог: %q", got)
	}
	if !strings.Contains(got, "WireGuard конфиг получен") {
		t.Fatalf("нет статуса о полученном конфиге: %q", got)
	}
	if !strings.Contains(got, "[READY] Поток работает") {
		t.Fatalf("строка после блока не дошла до лога: %q", got)
	}
}

// Обрезанный блок (нет нижней рамки): ключи не логируются, а следующая
// диагностическая строка обрабатывается как обычный лог.
func TestReadStreamMalformedWgBlockKeepsDiagnostics(t *testing.T) {
	stream := strings.Join([]string{
		"╔══════════════ WireGuard Конфиг ══════════════╗",
		"║ PrivateKey = " + syntheticPrivateKey + " ║",
		"║ PresharedKey = Fp12y3Nq7Xr9Xb4Q0oV6hF1c8mZ2sT5uW9aB3dE7gH0= ║",
		"WRAP_AUTH_TIMEOUT: DTLS timeout, пароль/WRAP не подтверждён",
		"[READY] Поток работает",
	}, "\n")

	got := messages(captureStreamLog(t, stream))

	if strings.Contains(got, syntheticPrivateKey) || strings.Contains(got, "Fp12y3Nq") {
		t.Fatalf("ключи попали в живой лог: %q", got)
	}
	if !strings.Contains(got, "блок повреждён") {
		t.Fatalf("нет предупреждения о повреждённом блоке: %q", got)
	}
	if !strings.Contains(got, "WRAP_AUTH_TIMEOUT") {
		t.Fatalf("WRAP_AUTH_TIMEOUT потерялся после обрыва блока: %q", got)
	}
	if !strings.Contains(got, "[READY] Поток работает") {
		t.Fatalf("READY потерялся после обрыва блока: %q", got)
	}
}

// Блок, потерявший рамку: строки конфига без ║ всё равно не логируются,
// а следующая диагностика — логируется.
func TestReadStreamWgBlockWithoutDecoration(t *testing.T) {
	stream := strings.Join([]string{
		"╔══════════════ WireGuard Конфиг ══════════════╗",
		"PrivateKey = " + syntheticPrivateKey,
		"[Peer]",
		"WRAP_AUTH_TIMEOUT: DTLS timeout, пароль/WRAP не подтверждён",
		"[READY] Поток работает",
	}, "\n")

	got := messages(captureStreamLog(t, stream))

	if strings.Contains(got, syntheticPrivateKey) || strings.Contains(got, "PrivateKey") {
		t.Fatalf("ключ без рамки попал в живой лог: %q", got)
	}
	if !strings.Contains(got, "WRAP_AUTH_TIMEOUT") || !strings.Contains(got, "[READY] Поток работает") {
		t.Fatalf("диагностика после битого блока потерялась: %q", got)
	}
}

// Переполнение рамки: после лимита строк предупреждаем и не глотаем
// последующую диагностику; остаток рамки по-прежнему не логируется.
func TestReadStreamWgBoxLineCap(t *testing.T) {
	lines := []string{"╔══════════════ WireGuard Конфиг ══════════════╗"}
	for i := 0; i < wgBoxMaxLines+5; i++ {
		lines = append(lines, "║ PrivateKey = "+syntheticPrivateKey+" ║")
	}
	lines = append(lines, "[READY] Поток работает")

	got := messages(captureStreamLog(t, strings.Join(lines, "\n")))

	if strings.Contains(got, syntheticPrivateKey) {
		t.Fatalf("ключ попал в живой лог после переполнения: %q", got)
	}
	if !strings.Contains(got, "блок повреждён") {
		t.Fatalf("нет предупреждения о переполнении: %q", got)
	}
	if !strings.Contains(got, "[READY] Поток работает") {
		t.Fatalf("READY потерялся после переполнения: %q", got)
	}
}

// Поток кончился внутри рамки: одно предупреждение, содержимого нет.
func TestReadStreamTruncatedWgBoxAtEOF(t *testing.T) {
	stream := strings.Join([]string{
		"╔══════════════ WireGuard Конфиг ══════════════╗",
		"║ PrivateKey = " + syntheticPrivateKey + " ║",
	}, "\n")

	got := messages(captureStreamLog(t, stream))

	if strings.Contains(got, syntheticPrivateKey) {
		t.Fatalf("ключ попал в живой лог: %q", got)
	}
	if !strings.Contains(got, "блок обрезан") {
		t.Fatalf("нет предупреждения об обрезанном блоке: %q", got)
	}
}

// Отображаемая команда не содержит credential-значений, но сохраняет имена
// флагов, режим и остальные аргументы. Исходный срез не мутируется.
func TestMaskLaunchArgs(t *testing.T) {
	args := []string{
		"-peer", "203.0.113.9:56000",
		"-vk", "https://vk.me/join/A1b2C3d4E5f6",
		"-password", "S3cret-Passw0rd",
		"-n", "27",
		"--token=abc123",
		"-vk-auth", "teams",
		"-device-id", "7c9e6679-7425-40de-944b-e07fc1f90ae7",
	}

	got := strings.Join(maskLaunchArgs(args), " ")

	for _, secret := range []string{"A1b2C3d4E5f6", "S3cret-Passw0rd", "abc123"} {
		if strings.Contains(got, secret) {
			t.Fatalf("секрет %q остался в команде: %q", secret, got)
		}
	}
	for _, keep := range []string{"-vk ***", "-password ***", "--token=***", "-vk-auth teams", "-peer 203.0.113.9:56000", "-n 27"} {
		if !strings.Contains(got, keep) {
			t.Fatalf("ожидался фрагмент %q в %q", keep, got)
		}
	}
	if args[4] != "-password" || args[5] != "S3cret-Passw0rd" {
		t.Fatalf("исходные аргументы изменены: %v", args)
	}
}
