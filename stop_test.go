package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// testClientSleepEnv включает «режим движка» у тестового бинарника: дочерний
// процесс просто живёт, пока его не убьют, и не разбирает аргументы wdtt-client.
const testClientSleepEnv = "WDTT_TEST_CLIENT_SLEEP"

func TestMain(m *testing.M) {
	if os.Getenv(testClientSleepEnv) != "" {
		time.Sleep(60 * time.Second)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// testClientApp — App с настоящим долгоживущим «движком» (сам тест-бинарник).
// Env наследуется дочерним процессом, поэтому он уходит в 60-секундный сон.
func testClientApp(t *testing.T) *App {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv(testClientSleepEnv, "1")
	a := &App{clientExe: exe}
	t.Cleanup(func() {
		a.tunnelMu.Lock()
		proc := a.tunnelProc
		a.tunnelMu.Unlock()
		if proc != nil && proc.Process != nil {
			proc.Process.Kill()
		}
	})
	return a
}

// shortStopWaits укорачивает ожидания, чтобы тесты остановки не ждали секунды.
func shortStopWaits(t *testing.T) {
	t.Helper()
	oldKill, oldFin, oldRestart := tunnelStopKillWait, tunnelStopFinalizeWait, restartFinalizeWait
	tunnelStopKillWait = 100 * time.Millisecond
	tunnelStopFinalizeWait = 100 * time.Millisecond
	restartFinalizeWait = 100 * time.Millisecond
	t.Cleanup(func() {
		tunnelStopKillWait, tunnelStopFinalizeWait, restartFinalizeWait = oldKill, oldFin, oldRestart
	})
}

func waitChan(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("deadlock: не дождались %s", what)
	}
}

func waitForGate(t *testing.T, a *App) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		a.tunnelMu.Lock()
		gate := a.stopRequested
		a.tunnelMu.Unlock()
		if gate {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("TunnelStop не выставил запрет авторестарта")
}

// Неудачный ручной старт не должен снимать запрет авторестарта.
func TestManualStartKeepsGateOnFailure(t *testing.T) {
	a := &App{clientExe: filepath.Join(t.TempDir(), "missing.exe"), stopRequested: true}

	msg := a.TunnelStart("vk", "srv", "sec", "1", "127.0.0.1:0", "", "", "", "vpn", "", "anonymous", "")
	if msg == "" {
		t.Fatal("ожидалась ошибка запуска (exe отсутствует)")
	}
	a.tunnelMu.Lock()
	gate := a.stopRequested
	a.tunnelMu.Unlock()
	if !gate {
		t.Fatal("неудачный ручной старт снял запрет авторестарта")
	}
}

// Успешный ручной старт — единственный путь, снимающий гейт.
func TestManualStartClearsGate(t *testing.T) {
	a := testClientApp(t)
	shortStopWaits(t)
	a.tunnelMu.Lock()
	a.stopRequested = true
	a.tunnelMu.Unlock()

	if msg := a.TunnelStart("vk", "srv", "sec", "1", "127.0.0.1:0", "", "", "", "vpn", "", "anonymous", ""); msg != "" {
		t.Fatalf("TunnelStart: %s", msg)
	}
	a.tunnelMu.Lock()
	gate := a.stopRequested
	a.tunnelMu.Unlock()
	if gate {
		t.Fatal("успешный ручной старт не снял запрет авторестарта")
	}
	if msg := a.TunnelStop(); msg != "" {
		t.Fatalf("TunnelStop: %s", msg)
	}
}

// Автостарт обязан проверять поколение и гейт в одной секции с запуском.
func TestStartTunnelIfAllowedRejectsGateAndStaleGen(t *testing.T) {
	a := &App{clientExe: filepath.Join(t.TempDir(), "missing.exe"), tunnelGen: 2, stopRequested: true}
	start := func(gen uint64) (string, bool) {
		return a.startTunnelIfAllowed(gen, "vk", "srv", "sec", "1", "127.0.0.1:0", "", "", "", "vpn", "", "anonymous", "", "")
	}

	if _, started := start(2); started {
		t.Fatal("автостарт проигнорировал запрет восстановления")
	}
	a.stopRequested = false
	if _, started := start(1); started {
		t.Fatal("автостарт проигнорировал чужое поколение")
	}
	msg, started := start(2)
	if !started || msg == "" {
		t.Fatalf("текущее поколение без гейта: started=%v msg=%q (ожидалась попытка с ошибкой exe)", started, msg)
	}
}

// Авария → пауза бэкоффа → ручной Stop: автостарт не должен состояться.
func TestStopDuringCrashBackoffBlocksAutoStart(t *testing.T) {
	a := testClientApp(t)
	shortStopWaits(t)
	a.tunnelMu.Lock()
	a.tunnelGen = 1
	a.lastTunnelParams = &tunnelParams{vk: "vk", srv: "srv", sec: "sec", n: "1", listen: "127.0.0.1:0"}
	a.tunnelMu.Unlock()

	entered := make(chan struct{})
	release := make(chan struct{})
	oldPause := crashRestartPause
	crashRestartPause = func(time.Duration) {
		close(entered)
		<-release
	}
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
		crashRestartPause = oldPause
	})

	result := make(chan bool, 1)
	go func() { result <- a.restartAfterExit("тест", 1) }()
	waitChan(t, entered, "вход в паузу бэкоффа")

	stopDone := make(chan string, 1)
	go func() { stopDone <- a.TunnelStop() }()
	var stopMsg string
	select {
	case stopMsg = <-stopDone:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock: TunnelStop")
	}
	if stopMsg != "" {
		t.Fatalf("TunnelStop: %s", stopMsg)
	}

	close(release)
	select {
	case started := <-result:
		if started {
			t.Fatal("автостарт состоялся после ручной остановки")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock: restartAfterExit")
	}

	a.tunnelMu.Lock()
	running, proc := a.tunnelRunning, a.tunnelProc
	a.tunnelMu.Unlock()
	if running || proc != nil {
		t.Fatal("после Stop остался запущенный процесс или живое состояние")
	}
}

// Уже запущенный (авто)процесс: Stop обязан остановить именно его и дождаться.
func TestStopKillsRunningProcess(t *testing.T) {
	a := testClientApp(t)
	shortStopWaits(t)
	a.tunnelMu.Lock()
	a.tunnelGen = 3
	a.tunnelMu.Unlock()

	msg, started := a.startTunnelIfAllowed(3, "vk", "srv", "sec", "1", "127.0.0.1:0", "", "", "", "vpn", "", "anonymous", "", "")
	if !started || msg != "" {
		t.Fatalf("автостарт: started=%v msg=%q", started, msg)
	}
	a.tunnelMu.Lock()
	proc := a.tunnelProc
	a.tunnelMu.Unlock()
	if proc == nil {
		t.Fatal("процесс не запущен")
	}

	stopDone := make(chan string, 1)
	go func() { stopDone <- a.TunnelStop() }()
	var stopMsg string
	select {
	case stopMsg = <-stopDone:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock: TunnelStop")
	}
	if stopMsg != "" {
		t.Fatalf("TunnelStop: %s", stopMsg)
	}

	a.tunnelMu.Lock()
	running, cur := a.tunnelRunning, a.tunnelProc
	a.tunnelMu.Unlock()
	if running || cur != nil {
		t.Fatal("состояние не очищено после остановки")
	}
	// done закрыт только после cmd.Wait — процесс дождан.
	if proc.ProcessState == nil {
		t.Fatal("процесс не дождан (ProcessState пуст)")
	}
}

// Авторестарт ждёт финализацию; во время ожидания приходит ручной Stop.
// Новое поколение не должно остаться запущенным, а старый процесс — живым.
func TestStopDuringRestartWaitStartsNothing(t *testing.T) {
	a := testClientApp(t)
	shortStopWaits(t)

	cmd := exec.Command(a.clientExe)
	if err := cmd.Start(); err != nil {
		t.Fatalf("запуск подставного процесса: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
		cmd.Wait()
	})

	fakeDone := make(chan struct{})
	a.tunnelMu.Lock()
	a.tunnelGen = 5
	a.tunnelRunning = true
	a.tunnelProc = cmd
	a.finalizeDone = fakeDone
	a.lastTunnelParams = &tunnelParams{vk: "vk", srv: "srv", sec: "sec", n: "1", listen: "127.0.0.1:0"}
	a.tunnelMu.Unlock()

	entered := make(chan struct{})
	oldHook := restartWaitHook
	restartWaitHook = func() {
		restartWaitHook = nil
		close(entered)
	}
	t.Cleanup(func() { restartWaitHook = oldHook })

	restartDone := make(chan struct{})
	go func() {
		a.restartTunnel(5)
		close(restartDone)
	}()
	waitChan(t, entered, "restartTunnel в ожидании финализации")

	stopDone := make(chan string, 1)
	go func() { stopDone <- a.TunnelStop() }()
	waitForGate(t, a)

	// Имитируем финализацию: состояние очищено, канал закрыт (как finalizeTunnel).
	a.tunnelMu.Lock()
	a.tunnelProc = nil
	a.tunnelStdin = nil
	a.tunnelRunning = false
	a.finalizeDone = nil
	a.tunnelGen++
	a.tunnelMu.Unlock()
	close(fakeDone)

	select {
	case <-restartDone:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock: restartTunnel")
	}
	select {
	case stopMsg := <-stopDone:
		if stopMsg != "" {
			t.Fatalf("TunnelStop: %s", stopMsg)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock: TunnelStop")
	}

	a.tunnelMu.Lock()
	running, proc, gate := a.tunnelRunning, a.tunnelProc, a.stopRequested
	a.tunnelMu.Unlock()
	if running || proc != nil {
		t.Fatal("после Stop осталось новое поколение")
	}
	if !gate {
		t.Fatal("ручная остановка не удержала запрет авторестарта")
	}
}

// ── Унифицированный выход приложения (stopServices) ──────────────────────────

// quitApp обязан останавливать туннель через общий механизм: процесс дождан,
// гейт авторестарта стоит, локальный прокси остановлен.
func TestQuitPathStopsTunnelViaGate(t *testing.T) {
	a := testClientApp(t)
	shortStopWaits(t)
	a.proxy = NewProxyServer(nil, nil)
	if err := a.proxy.Start("127.0.0.1", "0", "", false, "", ""); err != nil {
		t.Fatalf("старт локального прокси: %v", err)
	}
	t.Cleanup(func() { a.proxy.Stop() })

	a.tunnelMu.Lock()
	a.tunnelGen = 4
	a.tunnelMu.Unlock()
	msg, started := a.startTunnelIfAllowed(4, "vk", "srv", "sec", "1", "127.0.0.1:0", "", "", "", "vpn", "", "anonymous", "", "")
	if !started || msg != "" {
		t.Fatalf("автостарт: started=%v msg=%q", started, msg)
	}
	a.tunnelMu.Lock()
	proc := a.tunnelProc
	a.tunnelMu.Unlock()
	if proc == nil {
		t.Fatal("процесс не запущен")
	}

	svcDone := make(chan error, 1)
	go func() { svcDone <- a.stopServices() }()
	var svcErr error
	select {
	case svcErr = <-svcDone:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock: stopServices")
	}
	if svcErr != nil {
		t.Fatalf("stopServices: %v", svcErr)
	}

	a.tunnelMu.Lock()
	running, cur, gate := a.tunnelRunning, a.tunnelProc, a.stopRequested
	a.tunnelMu.Unlock()
	if running || cur != nil {
		t.Fatal("туннель не остановлен")
	}
	if !gate {
		t.Fatal("stopRequested не удержан после выхода")
	}
	if proc.ProcessState == nil {
		t.Fatal("cmd.Wait() не завершён — процесс не дождан")
	}
	if a.proxy.Running() {
		t.Fatal("локальный прокси не остановлен")
	}

	// Повторный вызов безопасен: прокси уже стоит, туннель уже снят.
	if err := a.stopServices(); err != nil {
		t.Fatalf("повторный stopServices: %v", err)
	}
}

// Авария → ожидающий авторестарт в бэкоффе → выход приложения: после старта
// shutdown ни один фоновый путь не должен поднять новый движок.
func TestQuitPathBlocksPendingCrashRestart(t *testing.T) {
	a := testClientApp(t)
	shortStopWaits(t)
	a.tunnelMu.Lock()
	a.tunnelGen = 1
	a.lastTunnelParams = &tunnelParams{vk: "vk", srv: "srv", sec: "sec", n: "1", listen: "127.0.0.1:0"}
	a.tunnelMu.Unlock()

	entered := make(chan struct{})
	release := make(chan struct{})
	oldPause := crashRestartPause
	crashRestartPause = func(time.Duration) {
		close(entered)
		<-release
	}
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
		crashRestartPause = oldPause
	})

	result := make(chan bool, 1)
	go func() { result <- a.restartAfterExit("тест", 1) }()
	waitChan(t, entered, "restartAfterExit в паузе бэкоффа")

	svcDone := make(chan error, 1)
	go func() { svcDone <- a.stopServices() }()
	var svcErr error
	select {
	case svcErr = <-svcDone:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock: stopServices")
	}
	if svcErr != nil {
		t.Fatalf("stopServices: %v", svcErr)
	}

	// Даже до отпускания паузы фоновый старт запрещён.
	if _, started := a.startTunnelIfAllowed(1, "vk", "srv", "sec", "1", "127.0.0.1:0", "", "", "", "vpn", "", "anonymous", "", ""); started {
		t.Fatal("после начала shutdown автостарт разрешён")
	}

	close(release)
	select {
	case started := <-result:
		if started {
			t.Fatal("автостарт состоялся после начала shutdown")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock: restartAfterExit")
	}

	a.tunnelMu.Lock()
	running, proc, gate := a.tunnelRunning, a.tunnelProc, a.stopRequested
	a.tunnelMu.Unlock()
	if running || proc != nil {
		t.Fatal("после shutdown остался процесс/живое состояние")
	}
	if !gate {
		t.Fatal("гейт авторестарта снят")
	}
}

// Повторные остановки не должны паниковать (double-close) или менять состояние.
func TestStopServicesIsIdempotent(t *testing.T) {
	a := &App{}
	for i := 0; i < 2; i++ {
		if err := a.stopServices(); err != nil {
			t.Fatalf("stopServices #%d: %v", i+1, err)
		}
	}
	for i := 0; i < 2; i++ {
		if msg := a.TunnelStop(); msg != "" {
			t.Fatalf("TunnelStop #%d: %s", i+1, msg)
		}
	}
}

// Wails OnShutdown может прийти повторно: второй вызов — no-op, без double-close.
func TestShutdownIsIdempotent(t *testing.T) {
	a := &App{proxy: NewProxyServer(nil, nil)}
	a.shutdown(context.Background())
	a.shutdown(context.Background())

	if a.proxy.Running() {
		t.Fatal("локальный прокси остался запущен после shutdown")
	}
	if !a.stopRequested {
		t.Fatal("shutdown не выставил запрет авторестарта")
	}
}

// Lifecycle-остановка (OnShutdown) обязана идти через тот же хвост, что и quitApp:
// процесс дождан, гейт стоит, локальный прокси остановлен, повтор безопасен.
func TestShutdownStopsTunnel(t *testing.T) {
	a := testClientApp(t)
	shortStopWaits(t)
	a.proxy = NewProxyServer(nil, nil)
	if err := a.proxy.Start("127.0.0.1", "0", "", false, "", ""); err != nil {
		t.Fatalf("старт локального прокси: %v", err)
	}
	t.Cleanup(func() { a.proxy.Stop() })

	a.tunnelMu.Lock()
	a.tunnelGen = 6
	a.tunnelMu.Unlock()
	msg, started := a.startTunnelIfAllowed(6, "vk", "srv", "sec", "1", "127.0.0.1:0", "", "", "", "vpn", "", "anonymous", "", "")
	if !started || msg != "" {
		t.Fatalf("автостарт: started=%v msg=%q", started, msg)
	}
	a.tunnelMu.Lock()
	proc := a.tunnelProc
	a.tunnelMu.Unlock()
	if proc == nil {
		t.Fatal("процесс не запущен")
	}

	shutDone := make(chan struct{})
	go func() {
		a.shutdown(context.Background())
		close(shutDone)
	}()
	waitChan(t, shutDone, "shutdown")

	a.tunnelMu.Lock()
	running, cur, gate := a.tunnelRunning, a.tunnelProc, a.stopRequested
	a.tunnelMu.Unlock()
	if running || cur != nil {
		t.Fatal("shutdown не остановил туннель")
	}
	if !gate {
		t.Fatal("гейт авторестарта снят после shutdown")
	}
	if proc.ProcessState == nil {
		t.Fatal("cmd.Wait() не завершён — процесс не дождан")
	}
	if a.proxy.Running() {
		t.Fatal("локальный прокси не остановлен")
	}

	// Повторный вызов — no-op благодаря shutdownOnce, без паник.
	shut2 := make(chan struct{})
	go func() {
		a.shutdown(context.Background())
		close(shut2)
	}()
	waitChan(t, shut2, "повторный shutdown")
	if a.proxy.Running() {
		t.Fatal("прокси поднялся после повторного shutdown")
	}
}

func TestStopReportsUnconfirmedShutdown(t *testing.T) {
	a := testClientApp(t)
	shortStopWaits(t)

	cmd := exec.Command(a.clientExe)
	if err := cmd.Start(); err != nil {
		t.Fatalf("запуск подставного процесса: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
		cmd.Wait()
	})

	a.tunnelMu.Lock()
	a.tunnelGen = 7
	a.tunnelRunning = true
	a.tunnelProc = cmd
	a.finalizeDone = make(chan struct{}) // финализация не наступит никогда
	a.tunnelMu.Unlock()

	stopDone := make(chan string, 1)
	go func() { stopDone <- a.TunnelStop() }()
	var stopMsg string
	select {
	case stopMsg = <-stopDone:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock: TunnelStop")
	}
	if stopMsg == "" {
		t.Fatal("TunnelStop сообщил об успехе без подтверждённой финализации")
	}

	a.tunnelMu.Lock()
	running, proc := a.tunnelRunning, a.tunnelProc
	a.tunnelMu.Unlock()
	if !running || proc == nil {
		t.Fatal("при неподтверждённой остановке состояние не должно сбрасываться")
	}
}
