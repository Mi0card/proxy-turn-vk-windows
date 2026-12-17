package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// ── Поколения туннеля: атомарность проверки и мутации ────────────────────────

// Проверка поколения и запись должны быть одной секцией: устаревший хвост не
// имеет права менять состояние нового поколения.
func TestWithTunnelGenIsAtomicOnStaleGeneration(t *testing.T) {
	a := &App{}
	a.tunnelGen = 2

	called := false
	if a.withTunnelGen(1, func() { called = true }) {
		t.Fatal("withTunnelGen вернул true для устаревшего поколения")
	}
	if called {
		t.Fatal("fn вызвана для устаревшего поколения")
	}

	if !a.withTunnelGen(2, func() { a.activeWorkers = 3 }) {
		t.Fatal("withTunnelGen отклонил текущее поколение")
	}
	if a.activeWorkers != 3 {
		t.Fatalf("activeWorkers = %d, ожидалось 3", a.activeWorkers)
	}
}

// Быстрые последовательные смены поколений: каждая запись со старым gen
// отклоняется, поколение растёт монотонно.
func TestFastRestartsRejectEveryStaleGeneration(t *testing.T) {
	a := &App{}
	for i := 0; i < 100; i++ {
		a.tunnelMu.Lock()
		a.tunnelRunning = true
		old := a.tunnelGen
		pc, ws := a.invalidateTunnelLocked()
		cur := a.tunnelGen
		a.tunnelMu.Unlock()
		stopTunnelResources(pc, ws)

		if cur != old+1 {
			t.Fatalf("поколение %d → %d, ожидался шаг +1", old, cur)
		}
		mutated := false
		if a.withTunnelGen(old, func() { mutated = true }) {
			t.Fatalf("итерация %d: withTunnelGen принял устаревшее поколение %d", i, old)
		}
		if mutated {
			t.Fatalf("итерация %d: устаревшее поколение изменило состояние", i)
		}
		if !a.withTunnelGen(cur, func() { a.activeWorkers = i }) {
			t.Fatalf("итерация %d: текущее поколение %d отклонено", i, cur)
		}
	}
}

// Устаревшая finalizeTunnel закрывает только собственный канал: канал нового
// поколения и указатель на него не задеваются.
func TestSignalFinalizeClosesOnlyOwnChannel(t *testing.T) {
	a := &App{}
	oldDone := make(chan struct{})
	newDone := make(chan struct{})
	a.finalizeDone = newDone

	a.signalFinalize(oldDone) // финализация уже устаревшего поколения

	select {
	case <-oldDone:
	default:
		t.Fatal("собственный канал завершения не закрыт")
	}
	select {
	case <-newDone:
		t.Fatal("закрыт канал нового поколения")
	default:
	}
	if a.finalizeDone != newDone {
		t.Fatal("указатель на канал нового поколения затёрт")
	}

	a.signalFinalize(newDone)
	select {
	case <-newDone:
	default:
		t.Fatal("канал текущего поколения не закрыт")
	}
	if a.finalizeDone != nil {
		t.Fatal("finalizeDone должен быть обнулён после закрытия своего канала")
	}

	// nil-канал (финализации не было) — no-op, без паники.
	a.signalFinalize(nil)
}

func TestSetActiveWorkersIgnoresStaleGen(t *testing.T) {
	a := &App{}
	a.tunnelGen = 5
	a.activeWorkers = 2
	a.totalWorkers = 8

	if a.setActiveWorkers(4, 0) {
		t.Fatal("устаревшее поколение опубликовало воркеров")
	}
	if a.activeWorkers != 2 {
		t.Fatalf("activeWorkers = %d, ожидалось 2", a.activeWorkers)
	}
	if !a.setActiveWorkers(5, 3) {
		t.Fatal("текущее поколение не опубликовало воркеров")
	}
	if a.activeWorkers != 3 {
		t.Fatalf("activeWorkers = %d, ожидалось 3", a.activeWorkers)
	}
}

func TestCheckCircuitBreakerIgnoresStaleGen(t *testing.T) {
	a := &App{}
	a.tunnelGen = 5

	a.checkCircuitBreaker("flood control", 4)
	if a.floodCount != 0 {
		t.Fatalf("floodCount = %d после устаревшей строки, ожидался 0", a.floodCount)
	}

	a.checkCircuitBreaker("flood control", 5)
	if a.floodCount != 1 {
		t.Fatalf("floodCount = %d после текущей строки, ожидался 1", a.floodCount)
	}
}

func waitTunnelStopped(a *App, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		a.tunnelMu.Lock()
		stopped := a.stopRequested
		a.tunnelMu.Unlock()
		if stopped {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// 23 здоровых воркера и 4 падающих с WRAP_AUTH_TIMEOUT: ошибки отдельных
// воркеров не должны останавливать туннель, который уже подтвердил авторизацию.
func TestWrapAuthTimeoutDoesNotStopTunnelWithHealthyWorkers(t *testing.T) {
	const gen uint64 = 9
	a := &App{}
	a.tunnelGen = gen
	a.totalWorkers = 27
	a.tunnelRunning = true
	a.procStartedAt = time.Now().Add(-time.Minute).UnixMilli()

	var registrations strings.Builder
	for i := 1; i <= 24; i++ {
		fmt.Fprintf(&registrations, "[ДИСП] Воркер #%d зарегистрирован (всего: %d)\n", i, i)
	}
	registrations.WriteString("[ДИСП] Воркер #24 отключён (осталось: 23)\n")
	a.readStreamWithLog(strings.NewReader(registrations.String()), time.Now(), gen, func(string, string) {})

	a.tunnelMu.Lock()
	active := a.activeWorkers
	confirmed := a.authConfirmed
	lastActive := a.lastActiveAt
	a.tunnelMu.Unlock()
	if active != 23 {
		t.Fatalf("activeWorkers = %d, ожидалось 23", active)
	}
	if !confirmed {
		t.Fatal("положительное число воркеров не подтвердило авторизацию")
	}
	if lastActive == 0 {
		t.Fatal("активность воркеров не обновила lastActiveAt")
	}

	var wraps strings.Builder
	for i := 0; i < 8; i++ {
		fmt.Fprintf(&wraps, "[ВОРКЕР #%d] WRAP_AUTH_TIMEOUT: DTLS timeout, пароль/WRAP не подтверждён\n", i+1)
	}
	a.readStreamWithLog(strings.NewReader(wraps.String()), time.Now(), gen, func(string, string) {})
	time.Sleep(100 * time.Millisecond)

	a.tunnelMu.Lock()
	stopped := a.stopRequested
	wrapCount := a.wrapTimeoutCount
	active = a.activeWorkers
	a.tunnelMu.Unlock()
	if stopped {
		t.Fatal("WRAP-таймауты части воркеров остановили здоровый туннель")
	}
	if wrapCount != 8 {
		t.Fatalf("wrapTimeoutCount = %d, ожидалось 8", wrapCount)
	}
	if active != 23 {
		t.Fatalf("activeWorkers = %d после WRAP-таймаутов, ожидалось 23", active)
	}
}

// Если ни один воркер не авторизовался, серия WRAP_AUTH_TIMEOUT по-прежнему
// распознаётся как неверный пароль и останавливает туннель.
func TestWrapAuthTimeoutStopsUnAuthenticatedTunnel(t *testing.T) {
	const gen uint64 = 4
	a := &App{}
	a.tunnelGen = gen
	a.totalWorkers = 27
	a.tunnelRunning = true
	a.procStartedAt = time.Now().Add(-time.Minute).UnixMilli()

	var wraps strings.Builder
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&wraps, "[ВОРКЕР #%d] WRAP_AUTH_TIMEOUT: DTLS timeout, пароль/WRAP не подтверждён\n", i+1)
	}
	a.readStreamWithLog(strings.NewReader(wraps.String()), time.Now(), gen, func(string, string) {})

	if !waitTunnelStopped(a, 2*time.Second) {
		t.Fatal("без успешной авторизации WRAP-таймауты не остановили туннель")
	}
}

// Новое поколение начинает с неподтверждённой авторизацией: успех старого
// поколения не защищает его от WRAP-таймаутов, а позднее событие старого
// поколения не может подтвердить авторизацию нового.
func TestWrapAuthStateResetsOnNewGeneration(t *testing.T) {
	a := &App{}
	a.tunnelGen = 1
	a.totalWorkers = 27
	a.tunnelRunning = true
	a.procStartedAt = time.Now().Add(-time.Minute).UnixMilli()

	if !a.setActiveWorkers(1, 23) {
		t.Fatal("текущее поколение не опубликовало воркеров")
	}
	a.tunnelMu.Lock()
	confirmed := a.authConfirmed
	a.tunnelMu.Unlock()
	if !confirmed {
		t.Fatal("авторизация первого поколения не подтверждена")
	}

	a.tunnelMu.Lock()
	pc, ws := a.invalidateTunnelLocked()
	gen := a.tunnelGen
	confirmed = a.authConfirmed
	a.procStartedAt = time.Now().Add(-time.Minute).UnixMilli()
	a.lastActiveAt = 0
	a.tunnelRunning = true
	a.tunnelMu.Unlock()
	stopTunnelResources(pc, ws)
	if confirmed {
		t.Fatal("новое поколение унаследовало подтверждение авторизации")
	}

	if a.setActiveWorkers(1, 23) {
		t.Fatal("устаревшее поколение подтвердило авторизацию нового")
	}
	a.tunnelMu.Lock()
	confirmed = a.authConfirmed
	a.tunnelMu.Unlock()
	if confirmed {
		t.Fatal("событие старого поколения подтвердило авторизацию нового")
	}

	var wraps strings.Builder
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&wraps, "[ВОРКЕР #%d] WRAP_AUTH_TIMEOUT: DTLS timeout, пароль/WRAP не подтверждён\n", i+1)
	}
	a.readStreamWithLog(strings.NewReader(wraps.String()), time.Now(), gen, func(string, string) {})
	if !waitTunnelStopped(a, 2*time.Second) {
		t.Fatal("WRAP-таймауты нового поколения не остановили неавторизованный туннель")
	}
}

// Запоздавшая критическая остановка старого поколения не должна трогать
// новое подключение.
func TestStaleHandleCriticalDoesNotStopNewGeneration(t *testing.T) {
	a := &App{}
	a.tunnelGen = 2
	a.tunnelRunning = true

	a.handleCritical(1, "⚠ Неверный пароль или несовместимый WRAP. Остановка.")

	a.tunnelMu.Lock()
	stopped := a.stopRequested
	running := a.tunnelRunning
	a.tunnelMu.Unlock()
	if stopped {
		t.Fatal("остановка старого поколения выставила stopRequested новому")
	}
	if !running {
		t.Fatal("остановка старого поколения изменила состояние нового подключения")
	}
}

// Поздний вывод старого процесса не должен менять состояние нового: пайпы
// дочитываются до EOF, но все мутации отбрасываются.
func TestLateStreamOutputOfOldProcessDoesNotMutateState(t *testing.T) {
	a := &App{}
	a.tunnelGen = 3
	a.tunnelRunning = true
	a.activeWorkers = 10
	a.totalWorkers = 10
	a.lastTrafficMB = 1

	late := strings.Join([]string{
		"[СТАТИСТИКА] активных: 0",
		"[СТАТИСТИКА] трафик: 999.9 МБ",
		"диспетчер: всего: 3",
		"[ВОРКЕР #1] context deadline exceeded",
		"flood control",
		"WireGuard Конфиг",
		"╚══════════════════",
	}, "\n") + "\n"

	a.readStream(strings.NewReader(late), time.Now(), 2) // поколение 2 устарело

	if a.activeWorkers != 10 {
		t.Fatalf("activeWorkers = %d, ожидалось 10", a.activeWorkers)
	}
	if a.lastTrafficMB != 1 {
		t.Fatalf("lastTrafficMB = %v, ожидалось 1", a.lastTrafficMB)
	}
	if a.floodCount != 0 || a.refusedCount != 0 || a.mismatchCount != 0 {
		t.Fatalf("счётчики circuit breaker изменились: flood=%d refused=%d mismatch=%d",
			a.floodCount, a.refusedCount, a.mismatchCount)
	}
	if a.deadlineWorkers != nil {
		t.Fatalf("deadlineWorkers заполнены: %v", a.deadlineWorkers)
	}
}

// Результат капчи, закрытой уже после перезапуска, не должен попасть в stdin
// нового процесса.
type bufWriteCloser struct{ *bytes.Buffer }

func (bufWriteCloser) Close() error { return nil }

func TestSendTunnelCommandGenDoesNotWriteToNewStdin(t *testing.T) {
	var buf bytes.Buffer
	a := &App{tunnelStdin: bufWriteCloser{&buf}}
	a.tunnelGen = 2

	if a.sendTunnelCommandGen(1, "CAPTCHA_RESULT|old") {
		t.Fatal("команда устаревшего поколения принята")
	}
	if buf.Len() != 0 {
		t.Fatalf("stdin нового процесса получил %q", buf.String())
	}

	if !a.sendTunnelCommandGen(2, "CAPTCHA_RESULT|new") {
		t.Fatal("команда текущего поколения отклонена")
	}
	if got := buf.String(); got != "CAPTCHA_RESULT|new\n" {
		t.Fatalf("stdin = %q, ожидалось %q", got, "CAPTCHA_RESULT|new\n")
	}
}

// Рестарт, вызванный для уже сменившегося поколения, не должен трогать
// состояние и запускать процесс.
func TestRestartTunnelIgnoresStaleGeneration(t *testing.T) {
	a := &App{}
	a.tunnelGen = 4
	a.tunnelRunning = true
	a.lastTunnelParams = &tunnelParams{vk: "vk"}

	a.restartTunnel(3) // поколение уже сменилось

	a.tunnelMu.Lock()
	attempts := a.restartAttempts
	running := a.tunnelRunning
	a.tunnelMu.Unlock()
	if attempts != 0 {
		t.Fatalf("restartAttempts = %d, ожидалось 0", attempts)
	}
	if !running {
		t.Fatal("состояние туннеля изменено устаревшим рестартом")
	}
}

// Фатальная ошибка в логе запрещает автоподъём после выхода (D5).
func TestFatalLineDisablesAutoRestart(t *testing.T) {
	a := &App{tunnelGen: 1, tunnelRunning: true, totalWorkers: 1}
	line := "[ВОРКЕР #1] Фатальная ошибка: FATAL_AUTH — неверный пароль подключения\n"
	a.readStream(strings.NewReader(line), time.Now(), 1)
	if !a.stopRequested {
		t.Fatal("фатальная ошибка не запретила автоперезапуск")
	}
}

// ── Аварийный выход движка (I22) ─────────────────────────────────────────────

// Аварийный выход работающего туннеля должен быть замечен и учтён в бюджете
// рестартов (в старом коде finalize просто гасил состояние — I22).
func TestFinalizeTunnelRestartsAfterCrash(t *testing.T) {
	a := &App{}
	a.tunnelGen = 1
	a.tunnelRunning = true
	proc := &exec.Cmd{} // ProcessState нет — crashReason даёт общее сообщение
	a.tunnelProc = proc
	done := make(chan struct{})
	a.finalizeDone = done

	a.finalizeTunnel(proc, time.Now(), 1, done)

	select {
	case <-done:
	default:
		t.Fatal("собственный done не закрыт")
	}
	a.tunnelMu.Lock()
	attempts, gen, running := a.restartAttempts, a.tunnelGen, a.tunnelRunning
	a.tunnelMu.Unlock()
	if attempts != 1 {
		t.Fatalf("restartAttempts = %d, ожидалось 1 (авария учтена)", attempts)
	}
	if gen != 2 || running {
		t.Fatalf("после аварии gen=%d running=%v, ожидалось 2/false", gen, running)
	}
}

// Намеренная остановка (STOP/рестарт) аварией не считается.
func TestFinalizeTunnelDoesNotRestartAfterIntentionalExit(t *testing.T) {
	a := &App{}
	a.tunnelGen = 1
	a.tunnelRunning = true
	a.intentionalExitGen = 1
	proc := &exec.Cmd{}
	a.tunnelProc = proc
	done := make(chan struct{})
	a.finalizeDone = done

	a.finalizeTunnel(proc, time.Now(), 1, done)

	a.tunnelMu.Lock()
	attempts := a.restartAttempts
	a.tunnelMu.Unlock()
	if attempts != 0 {
		t.Fatalf("restartAttempts = %d после намеренной остановки, ожидалось 0", attempts)
	}
}

// intentionalExitGen привязан к поколению: поздняя финализация старого процесса
// не должна превращать аварию нового в «намеренный выход».
func TestFinalizeTunnelIntentionalExitIsPerGeneration(t *testing.T) {
	run := func(intentionalGen uint64) int {
		a := &App{}
		a.tunnelGen = 2
		a.tunnelRunning = true
		a.intentionalExitGen = intentionalGen
		proc := &exec.Cmd{}
		a.tunnelProc = proc
		done := make(chan struct{})
		a.finalizeDone = done
		a.finalizeTunnel(proc, time.Now(), 2, done)
		a.tunnelMu.Lock()
		defer a.tunnelMu.Unlock()
		return a.restartAttempts
	}

	if got := run(1); got != 1 {
		t.Fatalf("авария нового поколения при intentionalExitGen=1: restartAttempts=%d, ожидалось 1", got)
	}
	if got := run(2); got != 0 {
		t.Fatalf("намеренный выход поколения 2: restartAttempts=%d, ожидалось 0", got)
	}
}

// ── Поколение netstack ───────────────────────────────────────────────────────

// Остановка во время запуска netstack: StartWGTunnel для остановленной сессии
// не должен воскрешать устройство.
func TestStopDuringNetstackStartRejectsStaleInstall(t *testing.T) {
	StopWGTunnel()
	SetWGTunnelGeneration(7) // «процесс поколения 7 печатает конфиг»
	StopWGTunnel()           // пользователь остановил туннель

	err := StartWGTunnel("не конфиг", nil, 7)
	if !errors.Is(err, errWGTunnelStale) {
		t.Fatalf("StartWGTunnel err = %v, ожидался errWGTunnelStale", err)
	}
	if WGTunnelActive() {
		t.Fatal("netstack остановленной сессии поднят")
	}
}

// Ошибка создания нового устройства не должна оставлять active=true.
func TestStartWGTunnelClearsActiveOnParseError(t *testing.T) {
	StopWGTunnel()
	SetWGTunnelGeneration(1)
	wgTun.mu.Lock()
	wgTun.active = true // эмулируем живое поколение
	wgTun.mu.Unlock()

	err := StartWGTunnel("не конфиг", nil, 1)
	if err == nil {
		t.Fatal("ожидалась ошибка парсинга конфига")
	}
	if WGTunnelActive() {
		t.Fatal("active не сброшен при ошибке создания устройства")
	}
}

// Смена поколения атомарно снимает устройство предыдущего.
func TestSetWGTunnelGenerationDropsOldDeviceState(t *testing.T) {
	StopWGTunnel()
	SetWGTunnelGeneration(5)
	wgTun.mu.Lock()
	wgTun.active = true
	wgTun.mu.Unlock()

	SetWGTunnelGeneration(6)

	if WGTunnelActive() {
		t.Fatal("устройство предыдущего поколения осталось активным")
	}
	wgTun.mu.Lock()
	gen := wgTun.gen
	wgTun.mu.Unlock()
	if gen != 6 {
		t.Fatalf("wgTun.gen = %d, ожидалось 6", gen)
	}
}

// Остановка, пришедшая из старого поколения, не должна снимать netstack,
// который уже поднялся для нового процесса.
func TestStopWGTunnelForGenerationSkipsNewerSession(t *testing.T) {
	StopWGTunnel()
	SetWGTunnelGeneration(8)
	wgTun.mu.Lock()
	wgTun.active = true
	wgTun.mu.Unlock()

	stopWGTunnelForGeneration(7)
	if !WGTunnelActive() {
		t.Fatal("остановка старого поколения сняла устройство нового")
	}

	stopWGTunnelForGeneration(8)
	if WGTunnelActive() {
		t.Fatal("устройство своего поколения не снято")
	}
}

// Отмена контекста (перезапуск/остановка) должна прерывать dial сразу, а не
// ждать 30-секундный таймаут.
func TestWgDialFallbackContextCancel(t *testing.T) {
	StopWGTunnel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	_, err := wgDialFallbackContext(ctx, "tcp", "192.0.2.1:80", 30*time.Second)
	if err == nil {
		t.Fatal("ожидалась ошибка отменённого контекста")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("dial не прервался по отмене: %v", elapsed)
	}
}

// ── Поллинг окна ─────────────────────────────────────────────────────────────

func TestMinimizePollInterval(t *testing.T) {
	cases := []struct {
		name             string
		visible, enabled bool
		trayOK           bool
		want             time.Duration
	}{
		{"видимо, опция включена", true, true, true, minimizePollActive},
		{"скрыто в трее", false, true, true, minimizePollHidden},
		{"опция выключена", true, false, true, minimizePollHidden},
		{"трей недоступен", true, true, false, minimizePollHidden},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := minimizePollInterval(c.visible, c.enabled, c.trayOK); got != c.want {
				t.Fatalf("minimizePollInterval(%v,%v,%v) = %v, ожидалось %v",
					c.visible, c.enabled, c.trayOK, got, c.want)
			}
		})
	}
}

var _ io.WriteCloser = bufWriteCloser{}
