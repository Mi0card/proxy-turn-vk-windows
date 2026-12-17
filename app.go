package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/crypto/ssh"
)

const AppVersion = "0.3.8.2"

const (
	defaultRawPort        = "56003"
	defaultAccountPerHash = 8
	minAccountPerHash     = 1
	maxAccountPerHash     = 10
	// VK Teams: 9 воркеров на гостя/звонок, не больше 54 — как upstream
	// SettingsStore.TEAMS_MAX_WORKERS / teamsWorkers().
	minTeamsWorkers = 9
	maxTeamsWorkers = 54
)

func normalizeConnMode(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), "raw") {
		return "raw"
	}
	return "vpn"
}

func normalizeVKAuth(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "teams":
		return "teams"
	case "anonymous":
		return "anonymous"
	default:
		return "account"
	}
}

// normalizeTeamsWorkers — потоки в режиме VK Teams: каждые 9 воркеров — это
// отдельный гость и звонок, поэтому допустимо 9..54 и обязательно кратно 9.
func normalizeTeamsWorkers(value string) string {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n < minTeamsWorkers {
		n = minTeamsWorkers
	}
	if n > maxTeamsWorkers {
		n = maxTeamsWorkers
	}
	return strconv.Itoa(n / minTeamsWorkers * minTeamsWorkers)
}

func normalizeRawPort(port string) string {
	n, err := strconv.Atoi(strings.TrimSpace(port))
	if err != nil || n < 1 || n > 65535 {
		return defaultRawPort
	}
	return strconv.Itoa(n)
}

func normalizeAccountPerHash(value string) string {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n < minAccountPerHash {
		return strconv.Itoa(defaultAccountPerHash)
	}
	if n > maxAccountPerHash {
		n = maxAccountPerHash
	}
	return strconv.Itoa(n)
}

// countVKHashes counts non-empty call links without importing go_client.
func countVKHashes(raw string) int {
	n := 0
	for _, h := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	}) {
		if strings.TrimSpace(h) != "" {
			n++
		}
	}
	return n
}

// errTunnelAlreadyRunning — TunnelStart вызван, когда туннель уже идёт.
const errTunnelAlreadyRunning = "already running"

// ── Config ────────────────────────────────────────────────────────────────────

// ConnProfile хранит набор параметров подключения, который можно сохранить,
// переключить, переименовать и удалить через вкладку «Подключение».
type ConnProfile struct {
	Name        string `json:"name"`
	VK          string `json:"vk"`
	Srv         string `json:"srv"`
	Sec         string `json:"sec"`
	N           string `json:"n"`
	Listen      string `json:"listen"`
	CaptchaMode string `json:"captcha_mode"`
	ObfsMode    string `json:"obfs_mode"`
	ConnMode    string `json:"conn_mode,omitempty"` // vpn | raw
}

type Config struct {
	VK          string `json:"vk,omitempty"`
	Srv         string `json:"srv,omitempty"`
	Sec         string `json:"sec,omitempty"`
	N           string `json:"n,omitempty"`
	Listen      string `json:"listen,omitempty"`
	CaptchaMode string `json:"captcha_mode,omitempty"`
	ObfsMode    string `json:"obfs_mode,omitempty"`
	// ConnMode - транспорт активного профиля: vpn (WireGuard) или raw (raw-IP).
	ConnMode string `json:"conn_mode,omitempty"`
	// RawPort - порт raw-слушателя на VPS (-listen-raw), по умолчанию 56003.
	RawPort string `json:"raw_port,omitempty"`
	// VKAuth - режим авторизации VK: account или anonymous. Используется только
	// когда VKTeams выключен.
	VKAuth string `json:"vk_auth,omitempty"`
	// VKTeams - подключение через VK Teams: вход и ссылки на звонки не нужны,
	// движок сам регистрирует гостя и создаёт звонок. Включён по умолчанию;
	// отсутствие ключа в старом конфиге также означает true (как в upstream).
	VKTeams bool `json:"vk_teams"`
	// AccountPerHash - потоков на одну ссылку VK в режиме account (1..10).
	AccountPerHash string `json:"account_per_hash,omitempty"`
	// VKLoggedIn - только UI-подсказка; сессия VK живёт в WebView-профиле.
	VKLoggedIn bool `json:"vk_logged_in,omitempty"`
	// Fingerprint — сохранённый SSH host-key отпечаток VPS для деплоя
	// (DeployGetFingerprint → DeployRun/UndeployRun, защита от MITM).
	Fingerprint    string          `json:"fingerprint,omitempty"`
	DeviceID       string          `json:"device_id"`
	Profiles       []ConnProfile   `json:"profiles"`
	ActiveProfile  string          `json:"active_profile"`
	PxHost         string          `json:"px_host"`
	PxSocksPort    string          `json:"px_socks_port"`
	PxHttpPort     string          `json:"px_http_port"`
	PxUseAuth      bool            `json:"px_use_auth"`
	PxUser         string          `json:"px_user"`
	PxPass         string          `json:"px_pass"`
	Theme          string          `json:"theme"`
	Rulesets       []RulesetConfig `json:"rulesets"`
	RulesViaTunnel bool            `json:"rules_via_tunnel"`
	RoutingDefault string          `json:"routing_default"`
	DNS            string          `json:"dns"`
	TrayOnExit     bool            `json:"tray_on_exit"`
	TrayOnMinimize bool            `json:"tray_on_minimize"`
	// Автовосстановление соединения: перезапуск туннеля после выхода из сна
	// и при смене сети. По умолчанию включено (см. loadConfig).
	AutoRestoreOnWake      bool `json:"auto_restore_on_wake"`
	AutoRestoreOnNetChange bool `json:"auto_restore_on_net_change"`
	// DisableGpu — отключение GPU-ускорения WebView2. Указатель, чтобы отличать
	// «не задано» (nil) от явного false: при nil берётся env WDTT_DISABLE_GPU, иначе
	// дефолт — ускорение включено. Читается в main.go ДО создания окна (WebView2
	// фиксирует флаг при создании окна), поэтому смена применяется после перезапуска.
	DisableGpu *bool `json:"disable_gpu,omitempty"`
}

// ── Log entry ─────────────────────────────────────────────────────────────────

type LogEntry struct {
	Ts  string `json:"ts"`
	Msg string `json:"msg"`
	Lv  string `json:"lv"`
}

// ── Worker stats ──────────────────────────────────────────────────────────────

type WorkerStats struct {
	Active int `json:"active"`
	Total  int `json:"total"`
}

// ── App ───────────────────────────────────────────────────────────────────────

// tunnelParams хранит параметры запуска туннеля для автоперезапуска
type tunnelParams struct {
	vk, srv, sec, n, listen, captchaMode, deviceID, obfsMode string
	connMode, rawPort, vkAuth, accountPerHash                string
	vkCredsFile                                              string
}

type App struct {
	ctx context.Context

	// Пути
	baseDir           string
	clientExe         string
	configFile        string
	overrideClientExe string
	serverBinary      []byte // встроенный wdtt-server (Linux amd64)
	deployScript      []byte // встроенный deploy.sh

	// Туннель
	tunnelMu      sync.Mutex
	tunnelProc    *exec.Cmd
	tunnelStdin   io.WriteCloser
	tunnelRunning bool
	tunnelPaused  bool
	totalWorkers  int
	lastTrafficMB float64
	lastStatTime  time.Time
	wgConfPath    string // путь к wg-turn.conf рядом с wdtt-client.exe
	pingCtx       context.Context
	pingCancel    context.CancelFunc
	vkAuth        *vkAuthState
	vkInitMu      sync.Mutex

	// tunnelGen — поколение экземпляра туннельного процесса (под tunnelMu).
	// Растёт при каждой смене экземпляра; асинхронные хвосты (readStream,
	// pingLoop, watchdog, captcha-callback, запуск netstack) несут своё
	// поколение и не пишут в состояние, если оно уже сменилось.
	tunnelGen uint64

	// stopRequested — жёсткий запрет авторестарта. Ставится ручной остановкой
	// (TunnelStop) и фатальной ошибкой движка (D5); снимается ТОЛЬКО ручным
	// TunnelStart. Фоновые пути (restartTunnel/restartAfterExit) его не снимают
	// и обойти не могут: проверка и запуск идут под одним tunnelMu.
	stopRequested bool

	// intentionalExitGen — поколение, которое restartTunnel убивает намеренно.
	// Привязано к номеру поколения, поэтому поздняя финализация старого
	// процесса не может «позаимствовать» признак у нового.
	intentionalExitGen uint64

	// Watchdog + Circuit Breaker
	watchdogStop     chan struct{}
	lastTunnelParams *tunnelParams // параметры для автоперезапуска
	restartAttempts  int
	floodCount       int
	mismatchCount    int
	refusedCount     int
	wrapTimeoutCount int
	// deadlineWorkers — воркеры, поймавшие «context deadline exceeded» в текущем
	// 60-секундном окне circuit breaker (по ID из строки [ВОРКЕР #N]). Когда в
	// окне «мёртвы» все воркеры — перезапускаем туннель (см. noteWorkerDeadline).
	deadlineWorkers map[int]bool
	lastActiveAt    int64 // unix ms последней активности воркеров
	procStartedAt   int64 // unix ms запуска процесса
	lastCBReset     int64 // unix ms последнего сброса circuit breaker
	activeWorkers   int
	authConfirmed   bool // текущее поколение подтвердило хотя бы одну успешную авторизацию

	// Автовосстановление: wake-монитор + single-flight перезапуска
	wakeStop   chan struct{}
	restartMu  sync.Mutex
	restarting bool

	// Монитор смены сети
	netStop          chan struct{}
	lastNetRestartAt time.Time // под tunnelMu: кулдаун между сетевыми перезапусками

	// Детектор «мёртвый туннель»: кулдаун рестартов по смерти (не сбрасывается
	// активностью воркеров, в отличие от restartAttempts — иначе туннель
	// рестартовал бы бесконечно).
	lastDeadRestartAt time.Time

	// Финализация туннеля: канал принадлежит конкретному поколению и
	// закрывается только его собственной finalizeTunnel.
	finalizeDone chan struct{}

	// Закрытие
	closeAllowed atomic.Bool
	// shutdownOnce — Wails OnShutdown может прийти повторно/после quitApp;
	// повторный вызов не должен закрывать каналы дважды или трогать прокси.
	shutdownOnce sync.Once

	// Видимость окна (для трея): true = окно показано.
	windowVisible atomic.Bool

	// Поллинг сворачивания окна → скрытие в трей (TrayOnMinimize).
	minPollStop chan struct{}

	// Капча: защита от открытия нескольких окон при повторных CAPTCHA_SOLVE
	captchaOpen atomic.Bool

	// Системный прокси (WinINET)
	sysProxyMu   sync.Mutex // защищает sysProxyLn/sysProxySrv/sysProxyHTTP от гонки Enable/Disable
	sysProxyOn   atomic.Bool
	sysProxyLn   net.Listener     // отдельный HTTP-прокси без auth
	sysProxySrv  *http.Server     // для graceful close
	sysProxyHTTP *sysProxyHandler // транспорт-пул, закрывается при выключении

	// Прокси (SOCKS5 + HTTP)
	proxy *ProxyServer

	// Коалесинг высокочастотных UI-событий прокси. Соединения и статистика
	// генерируются на каждое соединение; системный прокси с фоновым трафиком
	// Windows даёт десятки событий в секунду, а WebView2 с отключённым GPU
	// рисует на CPU. Батчим строки лога и троттлим статистику.
	proxyEventStop chan struct{}
	connLogMu      sync.Mutex
	connLogBuf     []LogEntry
	statsMu        sync.Mutex
	statsLatest    ProxyStats
	statsDirty     bool

	// Маршрутизация по правилам (ruleset)
	ruleset *RulesetManager

	// Конфиг
	cfgMu sync.RWMutex // защищает cfg от конкурентных чтений/записей (Wails вызывает бинды конкурентно)
	cfg   Config
}

// ── Regex ────────────────────────────────────────────────────────────────────

var (
	reStat    = regexp.MustCompile(`(?i)\[СТАТИСТИКА\]|\[STAT`)
	reWorkers = regexp.MustCompile(`(?i)всего:\s*(\d+)|осталось:\s*(\d+)|активных:\s*(\d+)`)
	reTraffic = regexp.MustCompile(`(?i)трафик:\s*([\d.]+)\s*(МБ|MB|KB|КБ|GB|ГБ)`)
	reFatal   = regexp.MustCompile(`(?i)фатальн|fatal_auth|fatal auth`)
	// reWorkerID вытаскивает номер воркера из строк вида "[ВОРКЕР #12] ...".
	reWorkerID = regexp.MustCompile(`\[воркер #(\d+)\]`)
)

// deadlineBurstLimit — сколько разных воркеров должно поймать таймаут
// рукопожатия, чтобы счесть туннель мёртвым: все воркеры (минимум 1).
func deadlineBurstLimit(totalWorkers int) int {
	if totalWorkers < 1 {
		return 1
	}
	return totalWorkers
}

// extractClientExe распаковывает встроенный wdtt-client.exe во временную папку.
func extractClientExe(data []byte) (string, error) {
	tmpFile, err := os.CreateTemp("", "wdtt-client-*.exe")
	if err != nil {
		return "", err
	}
	defer tmpFile.Close()
	if _, err := tmpFile.Write(data); err != nil {
		os.Remove(tmpFile.Name())
		return "", err
	}
	// На Windows это no-op (там нет exec-бита), на macOS/Linux — обязательно,
	// иначе exec.Command() падает с "permission denied".
	if err := os.Chmod(tmpFile.Name(), 0o755); err != nil {
		os.Remove(tmpFile.Name())
		return "", err
	}
	return tmpFile.Name(), nil
}

// NewAppWithExe создаёт App с явным путём к wdtt-client.exe (из embed).
// Если exePath пустой — startup ищет exe рядом с WinDTT.exe.
// RulesetManager инициализируется один раз в startup (с корректным baseDir).
func NewAppWithExe(exePath string) *App {
	a := &App{overrideClientExe: exePath}
	a.proxy = NewProxyServer(a.socksLog, a.onProxyStats)
	return a
}

func NewApp() *App {
	a := &App{}
	a.proxy = NewProxyServer(a.socksLog, a.onProxyStats)
	return a
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx

	// Определяем пути
	exe, _ := os.Executable()
	a.baseDir = filepath.Dir(exe)
	a.configFile = filepath.Join(a.baseDir, "windtt_config.json")
	a.ruleset = NewRulesetManager(a.baseDir)

	if a.overrideClientExe != "" {
		a.clientExe = a.overrideClientExe
	} else {
		a.clientExe = filepath.Join(a.baseDir, "wdtt-client.exe")
	}

	// Загружаем конфиг
	a.loadConfig()

	// Настраиваем маршрутизацию: менеджер правил и текущий список правил прокси.
	a.ruleset = NewRulesetManager(a.baseDir)
	a.ruleset.SetLogFn(a.routingLog)
	a.ruleset.SetProgressFn(a.onRulesetProgress)
	a.ruleset.SetViaTunnel(a.getCfg().RulesViaTunnel)
	if a.proxy != nil {
		a.proxy.SetRulesetManager(a.ruleset)
		a.applyRouting()
	}
	// Асинхронно подгружаем правила (из кеша или сети). Если настроены только
	// встроенные правила (domain:/keyword:/...) или правил нет — скачивание не нужно,
	// но при пустом списке всё равно прогреваем кеш для автоподсказок.
	if len(a.getCfg().Rulesets) == 0 || needsDownloadedRulesets(a.getCfg().Rulesets) {
		go func() {
			if err := a.ruleset.EnsureLoaded(); err != nil {
				a.routingLog("Маршрутизация: правила не загружены: "+err.Error(), "warn")
			}
		}()
	}

	// Крэш-восстановление: если остался бэкап системного прокси, значит прошлый
	// сеанс завершился аварийно с включённым перенаправлением — возвращаем настройки.
	if s, ok := a.loadSysProxyBackup(); ok {
		if err := sysProxyRestore(s); err != nil {
			a.log("⚠ Не удалось восстановить системный прокси прошлого сеанса: "+err.Error()+". Бэкап сохранён.", "error")
		} else {
			a.clearSysProxyBackup()
			a.log("Обнаружен и восстановлен системный прокси от прошлого сеанса.", "warn")
		}
	}

	// Трей: иконка создаётся на всех поддерживаемых платформах (Windows, macOS).
	a.windowVisible.Store(true)
	trayInit(a)
	trayUpdateStatus(a)

	// Следим за сворачиванием окна — при включённой опции прячем в трей.
	a.minPollStop = make(chan struct{})
	go a.watchMinimize()

	// Следим за выходом из сна — при пробуждении перезапускаем туннель.
	a.wakeStop = make(chan struct{})
	go a.startWakeMonitor(a.wakeStop, a.onWake)

	// Следим за сменой сети — при изменении интерфейсов перезапускаем туннель.
	a.netStop = make(chan struct{})
	go a.startNetMonitor(a.netStop)

	// Коалесинг высокочастотных событий прокси (лог соединений + статистика).
	a.proxyEventStop = make(chan struct{})
	go a.proxyEventFlusher(a.proxyEventStop)
}

// beforeClose вызывается Wails перед закрытием окна.
func (a *App) beforeClose(ctx context.Context) bool {
	if a.closeAllowed.Load() {
		return false
	}

	// Если в настройках включено сворачивание в трей — прячем окно без диалога.
	if a.getCfg().TrayOnExit && trayAvailable() {
		a.hideWindowToTray()
		return true
	}

	a.tunnelMu.Lock()
	tunnelActive := a.tunnelRunning
	a.tunnelMu.Unlock()
	socksActive := a.proxy.Running()

	// Формируем текст диалога
	var msg string
	if tunnelActive || socksActive {
		parts := []string{}
		if tunnelActive {
			parts = append(parts, "туннель")
		}
		if socksActive {
			parts = append(parts, "Proxy")
		}
		what := strings.Join(parts, " и ")
		msg = "Остановить " + what + " и закрыть программу?"
	} else {
		msg = "Закрыть WinDTT?"
	}

	btn, _ := runtime.MessageDialog(ctx, runtime.MessageDialogOptions{
		Type:          runtime.QuestionDialog,
		Title:         "WinDTT",
		Message:       msg,
		Buttons:       []string{"В трей", "Закрыть", "Отмена"},
		DefaultButton: "Закрыть",
		CancelButton:  "Отмена",
	})

	switch btn {
	case "В трей", "Tray":
		// Сворачиваем в трей, сервисы продолжают работать.
		a.hideWindowToTray()
		return true
	case "Отмена", "Cancel", "No", "":
		return true
	default:
		// «Закрыть» — останавливаем сервисы и выходим.
		a.quitApp()
		return true
	}
}

// hideWindowToTray прячет главное окно (сервисы продолжают работать).
func (a *App) hideWindowToTray() {
	a.windowVisible.Store(false)
	if a.ctx != nil {
		runtime.WindowHide(a.ctx)
	}
	a.emitWindowVisible(false)
	trayUpdateStatus(a)
}

// showWindowFromTray разворачивает и показывает главное окно.
func (a *App) showWindowFromTray() {
	a.windowVisible.Store(true)
	trayActivateApp()
	if a.ctx != nil {
		runtime.WindowUnminimise(a.ctx)
		runtime.WindowShow(a.ctx)
	}
	a.emitWindowVisible(true)
	trayUpdateStatus(a)
}

// emitWindowVisible сообщает фронтенду о видимости окна: скрытый WebView не
// должен превращать поток логов в DOM-узлы, он копит историю и рисует её одной
// пачкой при показе (см. frontend/main.js onWindowVisibility).
func (a *App) emitWindowVisible(visible bool) {
	if a.ctx == nil {
		return
	}
	runtime.EventsEmit(a.ctx, "window:visibility", visible)
}

// Частота поллинга сворачивания окна: пока окно видимо и фича включена —
// 300 мс; иначе 2 с (обращения к оконной подсистеме фактически не нужны, но
// цикл должен замечать включение опции/показ окна).
const (
	minimizePollActive = 300 * time.Millisecond
	minimizePollHidden = 2 * time.Second
)

// minimizePollInterval выбирает период опроса по текущему состоянию окна.
func minimizePollInterval(visible, enabled, trayOK bool) time.Duration {
	if visible && enabled && trayOK {
		return minimizePollActive
	}
	return minimizePollHidden
}

// watchMinimize следит за состоянием окна и прячет его в трей при
// сворачивании, если включена опция TrayOnMinimize. Wails не эмитит событий
// о сворачивании окна, поэтому используем поллинг runtime.WindowIsMinimised
// (на Windows — IsIconic, на macOS — isMiniaturized).
func (a *App) watchMinimize() {
	timer := time.NewTimer(minimizePollInterval(a.windowVisible.Load(), a.getCfg().TrayOnMinimize, trayAvailable()))
	defer timer.Stop()
	wasMin := false
	for {
		select {
		case <-timer.C:
			// Окно скрыто в трее или опция выключена — не трогаем оконную
			// подсистему и не копим ложное «свёрнуто».
			if !a.windowVisible.Load() || !a.getCfg().TrayOnMinimize || !trayAvailable() {
				wasMin = false
				timer.Reset(minimizePollHidden)
				continue
			}
			min := runtime.WindowIsMinimised(a.ctx)
			if min && !wasMin {
				a.hideWindowToTray()
			}
			wasMin = min
			timer.Reset(minimizePollActive)
		case <-a.minPollStop:
			return
		}
	}
}

// blockAutoRestart ставит жёсткий запрет фонового восстановления и сообщает,
// был ли активен туннель (для лога). Идемпотентен.
func (a *App) blockAutoRestart() bool {
	a.tunnelMu.Lock()
	defer a.tunnelMu.Unlock()
	active := a.tunnelRunning || a.tunnelProc != nil
	a.stopRequested = true
	return active
}

// stopServices останавливает сервисы в порядке: системный прокси → туннель →
// локальный прокси. Возвращает ошибку остановки туннеля (nil — финализация
// подтверждена). Вызывающий решает, блокировать ли выход (quitApp — нет).
func (a *App) stopServices() error {
	// Гейт авторестарта ставим до любых ожиданий: пока снимается системный
	// прокси, фоновое восстановление не должно успеть поднять новый движок.
	a.blockAutoRestart()

	// 1. Системный прокси — восстановить настройки до выхода.
	if a.sysProxyOn.Load() {
		a.SystemProxyDisable()
	}
	// 2. Туннель + локальный прокси — общий хвост с lifecycle-остановкой.
	return a.stopTunnelAndProxy()
}

// stopTunnelAndProxy — общий хвост пользовательской и lifecycle-остановки:
// туннель и локальный SOCKS5/HTTP прокси. Туннель останавливаем ВСЕГДА, даже
// без активного процесса: это фиксирует запрет авторестарта и снимает netstack
// оставшегося поколения. Возвращает ошибку подтверждения остановки туннеля;
// локальный прокси останавливается и при этой ошибке.
func (a *App) stopTunnelAndProxy() error {
	a.tunnelMu.Lock()
	wasActive := a.tunnelRunning || a.tunnelProc != nil
	a.tunnelMu.Unlock()

	if wasActive {
		a.log("Останавливаю туннель...", "warn")
	}
	stopErr := a.tunnelStop()
	if stopErr != nil {
		a.log("⚠ Не удалось остановить туннель: "+stopErr.Error(), "error")
	} else if wasActive {
		// Успех сообщаем только при подтверждённой финализации.
		a.log("Туннель остановлен.", "warn")
	}

	if a.proxy != nil && a.proxy.Running() {
		a.log("Останавливаю локальный прокси...", "warn")
		a.SocksStop()
		a.log("Локальный прокси остановлен.", "warn")
	}
	return stopErr
}

// quitApp останавливает сервисы и завершает приложение. Вызывается из трея
// и из диалога закрытия. Guard через closeAllowed — второй вызов игнорируется.
func (a *App) quitApp() {
	if !a.closeAllowed.CompareAndSwap(false, true) {
		return
	}
	// Запрет восстановления ставим синхронно, до запуска горутины: с этого
	// момента ни один фоновый путь не может запустить новый движок.
	a.blockAutoRestart()
	go func() {
		defer func() { recover() }()
		// stopServices ставит гейт авторестарта, поэтому выходящее приложение не
		// оставит за собой новый движок. Ошибку уже залогировали — выход не
		// блокируем (TunnelStop имеет свои таймауты).
		_ = a.stopServices()
		if a.ctx != nil {
			runtime.Quit(a.ctx)
		}
	}()
}

// trayStatusText формирует строку статуса для меню трея.
func (a *App) trayStatusText() string {
	a.tunnelMu.Lock()
	running := a.tunnelRunning
	paused := a.tunnelPaused
	workers := a.activeWorkers
	a.tunnelMu.Unlock()
	switch {
	case paused:
		return "Туннель: пауза"
	case running:
		return fmt.Sprintf("Туннель: активен (%d воркеров)", workers)
	default:
		return "Туннель: выключен"
	}
}

func (a *App) shutdown(ctx context.Context) {
	a.shutdownOnce.Do(func() {
		if a.minPollStop != nil {
			close(a.minPollStop)
			a.minPollStop = nil
		}
		if a.wakeStop != nil {
			close(a.wakeStop)
			a.wakeStop = nil
		}
		if a.netStop != nil {
			close(a.netStop)
			a.netStop = nil
		}
		if a.proxyEventStop != nil {
			close(a.proxyEventStop)
			a.proxyEventStop = nil
		}
		trayRemove(a)
		// Lifecycle-остановка: те же сервисные шаги, что и в quitApp, но
		// системный прокси восстанавливаем безусловно (добираем бэкап прошлого
		// сеанса), а netstack снимаем глобально — приложение уже завершается.
		a.blockAutoRestart()
		a.SystemProxyDisable() // снять перенаправление и восстановить настройки
		_ = a.stopTunnelAndProxy()
		StopWGTunnel()
	})
}

// ── Config API ────────────────────────────────────────────────────────────────

// configFilePath возвращает путь к конфигу рядом с исполняемым файлом. Общий для
// startup и для чтения настроек до создания окна (main.go читает GPU-флаг).
func configFilePath() string {
	exe, err := os.Executable()
	if err != nil {
		return "windtt_config.json"
	}
	return filepath.Join(filepath.Dir(exe), "windtt_config.json")
}

// gpuDisabledFromConfig читает флаг отключения GPU-ускорения из конфига ДО
// создания окна. set == false означает, что ключа нет (или файл отсутствует/
// повреждён) — вызывающий тогда решает по env-переменной и дефолту.
func gpuDisabledFromConfig() (disabled, set bool) {
	data, err := os.ReadFile(configFilePath())
	if err != nil {
		return false, false
	}
	return parseGpuDisabled(data)
}

// parseGpuDisabled разбирает флаг disable_gpu из сырого JSON конфига.
// set == false — ключа нет или JSON невалиден.
func parseGpuDisabled(data []byte) (disabled, set bool) {
	var c Config
	if json.Unmarshal(data, &c) != nil || c.DisableGpu == nil {
		return false, false
	}
	return *c.DisableGpu, true
}

// GpuSupported сообщает фронтенду, доступна ли настройка GPU-ускорения (Windows).
func (a *App) GpuSupported() bool { return gpuSupported() }

func (a *App) loadConfig() {
	// Дефолты автовосстановления — включено: старые конфиги (без этих ключей),
	// свежий конфиг без полей и отсутствующий файл не должны молча менять
	// поведение существующих пользователей. Присутствующие в файле ключи
	// перезапишут эти значения ниже.
	a.cfg.AutoRestoreOnWake = true
	a.cfg.AutoRestoreOnNetChange = true
	a.cfg.ConnMode = "vpn"
	a.cfg.RawPort = defaultRawPort
	a.cfg.VKAuth = "account"
	a.cfg.VKTeams = true
	a.cfg.AccountPerHash = strconv.Itoa(defaultAccountPerHash)

	data, err := os.ReadFile(a.configFile)
	if err != nil {
		return
	}
	a.cfgMu.Lock()
	defer a.cfgMu.Unlock()
	json.Unmarshal(data, &a.cfg)
	a.cfg.ConnMode = normalizeConnMode(a.cfg.ConnMode)
	if strings.TrimSpace(a.cfg.RawPort) == "" {
		a.cfg.RawPort = defaultRawPort
	} else {
		a.cfg.RawPort = normalizeRawPort(a.cfg.RawPort)
	}
	a.cfg.VKAuth = normalizeVKAuth(a.cfg.VKAuth)
	if strings.TrimSpace(a.cfg.AccountPerHash) == "" {
		a.cfg.AccountPerHash = strconv.Itoa(defaultAccountPerHash)
	} else {
		a.cfg.AccountPerHash = normalizeAccountPerHash(a.cfg.AccountPerHash)
	}
	for i := range a.cfg.Profiles {
		a.cfg.Profiles[i].ConnMode = normalizeConnMode(a.cfg.Profiles[i].ConnMode)
	}
	a.migrateLegacyProfileLocked()
}

// migrateLegacyProfileLocked: если профили подключения ещё не созданы, а в конфиге
// есть ранее сохранённые параметры подключения (без имени профиля) — сохраняем их
// как «Профиль 1» и делаем активным. Вызывается при загрузке, cfgMu уже взят.
func (a *App) migrateLegacyProfileLocked() {
	if len(a.cfg.Profiles) > 0 {
		return
	}
	if strings.TrimSpace(a.cfg.VK) == "" && strings.TrimSpace(a.cfg.Srv) == "" && strings.TrimSpace(a.cfg.Sec) == "" {
		return
	}
	p := ConnProfile{
		Name:        "Профиль 1",
		VK:          a.cfg.VK,
		Srv:         a.cfg.Srv,
		Sec:         a.cfg.Sec,
		N:           a.cfg.N,
		Listen:      a.cfg.Listen,
		CaptchaMode: a.cfg.CaptchaMode,
		ObfsMode:    a.cfg.ObfsMode,
		ConnMode:    normalizeConnMode(a.cfg.ConnMode),
	}
	a.cfg.Profiles = []ConnProfile{p}
	a.cfg.ActiveProfile = p.Name
	a.clearLegacyConnFieldsLocked()
	a.persistConfig()
}

// clearLegacyConnFieldsLocked убирает из конфига старые «безымянные» записи
// параметров подключения — после миграции они живут только в профилях.
// Вызывается при взятой cfgMu.
func (a *App) clearLegacyConnFieldsLocked() {
	a.cfg.VK = ""
	a.cfg.Srv = ""
	a.cfg.Sec = ""
	a.cfg.N = ""
	a.cfg.Listen = ""
	a.cfg.CaptchaMode = ""
	a.cfg.ObfsMode = ""
}

// getCfg возвращает копию конфига под RLock.
func (a *App) getCfg() Config {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	return a.cfg
}

// dnsOverride returns the user's DNS list in the form the IPv4-only netstack can
// use. IPv6 servers are dropped with one warning (mixed lists keep working); if
// nothing usable remains, the tunnel falls back to the server-provided DNS.
func (a *App) dnsOverride() []netip.Addr {
	return dnsOverrideWith(a.getCfg().DNS, a.log)
}

// dnsOverrideWith is dnsOverride with an injectable logger: a.log is a no-op
// without the Wails context, so the warning behavior is tested through this seam.
func dnsOverrideWith(raw string, logf func(msg, lv string)) []netip.Addr {
	v4, dropped := effectiveDNSOverride(raw)
	if logf == nil {
		return v4
	}
	if len(dropped) > 0 {
		logf(fmt.Sprintf("   DNS: IPv6-серверы пропущены (%v) — туннель IPv4-only", dropped), "warn")
	}
	if len(v4) == 0 && len(dropped) > 0 {
		logf("   DNS: используется DNS сервера", "dim")
	}
	return v4
}

func (a *App) GetConfig() Config {
	return a.getCfg()
}

func (a *App) SaveConfig(cfg Config) {
	a.cfgMu.Lock()
	// Фронтенд не отправляет rulesets/device_id через SaveConfig —
	// сохраняем текущие значения, иначе они сбросятся на каждом сохранении.
	if cfg.Rulesets == nil {
		cfg.Rulesets = a.cfg.Rulesets
	}
	if cfg.DeviceID == "" {
		cfg.DeviceID = a.cfg.DeviceID
	}
	if cfg.Profiles == nil {
		cfg.Profiles = a.cfg.Profiles
	}
	if cfg.ActiveProfile == "" {
		cfg.ActiveProfile = a.cfg.ActiveProfile
	}
	cfg.ConnMode = normalizeConnMode(cfg.ConnMode)
	cfg.RawPort = normalizeRawPort(cfg.RawPort)
	cfg.VKAuth = normalizeVKAuth(cfg.VKAuth)
	cfg.AccountPerHash = normalizeAccountPerHash(cfg.AccountPerHash)
	// vk_logged_in is a UI hint written only by the backend; the frontend does
	// not send it, so a normal SaveConfig must not clear it.
	if !cfg.VKLoggedIn {
		cfg.VKLoggedIn = a.cfg.VKLoggedIn
	}
	// Fingerprint (SSH host-key VPS) фронтенд не редактирует — сохраняем текущее,
	// иначе каждое сохранение настроек стирало бы сохранённый отпечаток.
	if cfg.Fingerprint == "" {
		cfg.Fingerprint = a.cfg.Fingerprint
	}
	// Параметры подключения живут только в профилях — не позволяем фронтенду
	// вернуть в конфиг старые «безымянные» записи.
	cfg.VK = ""
	cfg.Srv = ""
	cfg.Sec = ""
	cfg.N = ""
	cfg.Listen = ""
	cfg.CaptchaMode = ""
	cfg.ObfsMode = ""
	a.cfg = cfg
	a.cfgMu.Unlock()
	a.persistConfig()
}

func (a *App) GetVersion() string {
	return AppVersion
}

// ── Профили подключения ────────────────────────────────────────────────────────

// GetProfiles возвращает список сохранённых профилей подключения.
func (a *App) GetProfiles() []ConnProfile {
	return a.getCfg().Profiles
}

// GetActiveProfile возвращает имя активного профиля подключения ("" если нет).
func (a *App) GetActiveProfile() string {
	return a.getCfg().ActiveProfile
}

// SaveProfile сохраняет (создаёт или перезаписывает по имени) профиль подключения.
func (a *App) SaveProfile(p ConnProfile) {
	a.cfgMu.Lock()
	name := strings.TrimSpace(p.Name)
	if name == "" {
		a.cfgMu.Unlock()
		return
	}
	p.Name = name
	p.ConnMode = normalizeConnMode(p.ConnMode)
	idx := -1
	for i, pr := range a.cfg.Profiles {
		if pr.Name == name {
			idx = i
			break
		}
	}
	if idx >= 0 {
		a.cfg.Profiles[idx] = p
	} else {
		a.cfg.Profiles = append(a.cfg.Profiles, p)
	}
	a.cfgMu.Unlock()
	a.persistConfig()
}

// DeleteProfile удаляет профиль подключения по имени. Если удаляется активный
// профиль — активный сбрасывается.
func (a *App) DeleteProfile(name string) {
	a.cfgMu.Lock()
	out := a.cfg.Profiles[:0]
	for _, pr := range a.cfg.Profiles {
		if pr.Name != name {
			out = append(out, pr)
		}
	}
	a.cfg.Profiles = out
	if a.cfg.ActiveProfile == name {
		a.cfg.ActiveProfile = ""
	}
	a.cfgMu.Unlock()
	a.persistConfig()
}

// RenameProfile переименовывает профиль подключения.
func (a *App) RenameProfile(oldName, newName string) {
	a.cfgMu.Lock()
	newName = strings.TrimSpace(newName)
	if newName == "" {
		a.cfgMu.Unlock()
		return
	}
	for i := range a.cfg.Profiles {
		if a.cfg.Profiles[i].Name == oldName {
			a.cfg.Profiles[i].Name = newName
			if a.cfg.ActiveProfile == oldName {
				a.cfg.ActiveProfile = newName
			}
			break
		}
	}
	a.cfgMu.Unlock()
	a.persistConfig()
}

// SetActiveProfile устанавливает активный профиль подключения.
func (a *App) SetActiveProfile(name string) {
	a.cfgMu.Lock()
	a.cfg.ActiveProfile = name
	a.cfgMu.Unlock()
	a.persistConfig()
}

// GetTheme возвращает сохранённую тему, либо "" если пользователь ещё
// не выбирал — фронтенд в этом случае определяет тему по prefers-color-scheme ОС.
func (a *App) GetTheme() string {
	return a.getCfg().Theme
}

func (a *App) SetTheme(theme string) {
	a.cfgMu.Lock()
	a.cfg.Theme = theme
	a.cfgMu.Unlock()
	a.persistConfig()
}

func (a *App) GetClientExeExists() bool {
	_, err := os.Stat(a.clientExe)
	return err == nil
}

// ── Parse wdtt:// & qwdtt://config ─────────────────────────────────────────────

type ParseResult struct {
	OK     bool   `json:"ok"`
	Server string `json:"server"`
	Hash   string `json:"hash"`
	Secret string `json:"secret"`
}

func (a *App) ParseWdtt(link string) ParseResult {
	s := strings.TrimSpace(link)
	if !strings.HasPrefix(s, "wdtt://") {
		return ParseResult{}
	}
	parts := strings.Split(s[7:], ":")
	if len(parts) < 6 {
		return ParseResult{}
	}
	port, err := strconv.Atoi(parts[1])
	if err != nil || port < 1 || port > 65535 {
		return ParseResult{}
	}
	return ParseResult{
		OK:     true,
		Server: parts[0] + ":" + parts[1],
		Hash:   parts[5],
		Secret: parts[4],
	}
}

// ── qwdtt://config ─────────────────────────────────────────────────────────────

// qwdttDefaultDtlsPort — порт DTLS сервера по умолчанию, если в peer qwdtt-ссылки
// нет явного порта (Android-клиент: SettingsStore.serverDtlsPort = 56000).
const qwdttDefaultDtlsPort = 56000

// QwdttResult — результат разбора быстрой ссылки qWDTT: полный профиль
// подключения из query-параметров (см. server/database_bot.go и
// SubscriptionImport.parseQwdttUri в Android-апстриме).
type QwdttResult struct {
	OK      bool   `json:"ok"`
	Name    string `json:"name"`   // имя профиля (по умолчанию "QR Профиль", как в апстриме)
	Peer    string `json:"peer"`   // host:port сервера; без явного порта добавляется :56000
	Hashes  string `json:"hashes"` // VK-хеши через запятую (может быть пусто = глобальные)
	Secret  string `json:"secret"` // пароль подключения (WRAP)
	Workers string `json:"workers"`
	Listen  string `json:"listen"` // локальный адрес 127.0.0.1:<port>
}

func (a *App) ParseQwdtt(link string) QwdttResult {
	name, peer, hashes, secret, listen, workers, ok := parseQwdttLink(link)
	if !ok {
		return QwdttResult{}
	}
	return QwdttResult{
		OK:      true,
		Name:    name,
		Peer:    peer,
		Hashes:  hashes,
		Secret:  secret,
		Workers: strconv.Itoa(workers),
		Listen:  listen,
	}
}

// parseQwdttLink разбирает ссылку вида qwdtt://config?name=..&peer=..&hashes=..
// (&workers=9&port=9000&pass=..). Принимаются и qwdtt:config (без //), как в апстриме.
func parseQwdttLink(link string) (name, peer, hashes, secret, listen string, workers int, ok bool) {
	s := strings.TrimSpace(link)
	norm := strings.Replace(s, "qwdtt:config", "qwdtt://config", 1)
	if !strings.HasPrefix(norm, "qwdtt://config") {
		return "", "", "", "", "", 0, false
	}
	u, err := url.Parse(norm)
	if err != nil || u.Scheme != "qwdtt" {
		return "", "", "", "", "", 0, false
	}
	q := u.Query()

	peer = strings.TrimSpace(q.Get("peer"))
	if peer == "" {
		return "", "", "", "", "", 0, false
	}
	name = strings.TrimSpace(q.Get("name"))
	if name == "" {
		name = "QR Профиль" // дефолт Android-клиента
	}
	hashes = strings.TrimSpace(q.Get("hashes"))
	secret = strings.TrimSpace(q.Get("pass"))
	if secret == "" {
		secret = strings.TrimSpace(q.Get("password"))
	}
	workers = 9
	if v := strings.TrimSpace(q.Get("workers")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return "", "", "", "", "", 0, false
		}
		workers = n
	}
	port := 9000
	if v := strings.TrimSpace(q.Get("port")); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return "", "", "", "", "", 0, false
		}
		port = p
	}
	peer, err = normalizePeerAddr(peer, strconv.Itoa(qwdttDefaultDtlsPort))
	if err != nil {
		return "", "", "", "", "", 0, false
	}
	return name, peer, hashes, secret, fmt.Sprintf("127.0.0.1:%d", port), workers, true
}

// shellQuote экранирует строку для безопасной передачи в shell
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// persistConfig сохраняет конфиг с правами 0600 (содержит секреты).
// Ошибка записи логируется — раньше она молча проглатывалась, из-за чего
// секреты могли не сохраниться (например, exe в защищённой папке).
func (a *App) persistConfig() error {
	data, err := json.MarshalIndent(a.cfg, "", "  ")
	if err != nil {
		a.log("⚠ Не удалось сериализовать конфиг: "+err.Error(), "warn")
		return err
	}
	if err := os.WriteFile(a.configFile, data, 0600); err != nil {
		a.log("⚠ Не удалось сохранить конфиг: "+err.Error(), "warn")
		return err
	}
	return nil
}

// sshHostKeyCallback сверяет ключ хоста с ожидаемым SHA-256 отпечатком
// (формат "AA:BB:...", как отдаёт DeployGetFingerprint). Fail-closed.
func sshHostKeyCallback(expectedFP string) ssh.HostKeyCallback {
	want := strings.ToUpper(strings.TrimSpace(expectedFP))
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		digest := sha256.Sum256(key.Marshal())
		pairs := make([]string, 32)
		for i, b := range digest {
			pairs[i] = fmt.Sprintf("%02X", b)
		}
		got := strings.Join(pairs, ":")
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			return fmt.Errorf("fingerprint не совпал — возможна подмена хоста (MITM).\n  ожидался: %s\n  получен:  %s", want, got)
		}
		return nil
	}
}

// validPort проверяет, что строка — корректный порт 1..65535,
// и возвращает нормализованное значение.
func validPort(s string) (string, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return "", false
	}
	return strconv.Itoa(n), true
}

var (
	reBotToken = regexp.MustCompile(`^\d+:[A-Za-z0-9_-]{20,}$`)
	reAdminID  = regexp.MustCompile(`^\d{1,20}$`)
)

// proxyEventFlushInterval — период сброса накопленных событий прокси в UI:
// один IPC-вызов с пачкой строк вместо вызова на каждую строку.
const proxyEventFlushInterval = 200 * time.Millisecond

// connLogBatchMax — предохранитель: при всплеске соединений сбрасываем батч,
// не дожидаясь тика, чтобы буфер не рос безгранично.
const connLogBatchMax = 500

// socksLog разделяет события прокси на два потока:
//   - строки соединений (начинаются с "→ ") → событие socks:log (вкладка «Подключения»);
//   - события жизни прокси (старт/стоп/системный прокси) → событие log (вкладка «Общий»).
func (a *App) socksLog(msg, lv string) {
	ts := time.Now().Format("15:04:05")
	if strings.HasPrefix(msg, "→ ") {
		a.connLogMu.Lock()
		a.connLogBuf = append(a.connLogBuf, LogEntry{Ts: ts, Msg: msg, Lv: lv})
		full := len(a.connLogBuf) >= connLogBatchMax
		a.connLogMu.Unlock()
		if full {
			a.flushProxyEvents()
		}
		return
	}
	runtime.EventsEmit(a.ctx, "log", LogEntry{Ts: ts, Msg: msg, Lv: lv})
}

func (a *App) onProxyStats(stats ProxyStats) {
	a.statsMu.Lock()
	a.statsLatest = stats
	a.statsDirty = true
	a.statsMu.Unlock()
}

// flushProxyEvents отправляет накопленные события прокси одним IPC-вызовом.
// Безопасно вызывать конкурентно: буферы забираются под замком.
func (a *App) flushProxyEvents() {
	if a.ctx == nil {
		return
	}
	a.connLogMu.Lock()
	batch := a.connLogBuf
	a.connLogBuf = nil
	a.connLogMu.Unlock()
	if len(batch) > 0 {
		runtime.EventsEmit(a.ctx, "socks:log", batch)
	}

	a.statsMu.Lock()
	dirty := a.statsDirty
	latest := a.statsLatest
	a.statsDirty = false
	a.statsMu.Unlock()
	if dirty {
		runtime.EventsEmit(a.ctx, "socks:stats", latest)
	}
}

func (a *App) proxyEventFlusher(stop chan struct{}) {
	ticker := time.NewTicker(proxyEventFlushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			a.flushProxyEvents()
			return
		case <-ticker.C:
			a.flushProxyEvents()
		}
	}
}

func (a *App) deployLog(msg, lv string) {
	ts := time.Now().Format("15:04:05")
	runtime.EventsEmit(a.ctx, "deploy:log", LogEntry{Ts: ts, Msg: msg, Lv: lv})
}

// routingLog пишет события маршрутизации в общий лог (вкладка «Общий»).
func (a *App) routingLog(msg, lv string) {
	ts := time.Now().Format("15:04:05")
	runtime.EventsEmit(a.ctx, "log", LogEntry{Ts: ts, Msg: msg, Lv: lv})
}

// onRulesetProgress транслирует прогресс скачивания правил в UI.
// pct == -1 означает неопределённый прогресс (объём неизвестен).
func (a *App) onRulesetProgress(stage string, pct int) {
	runtime.EventsEmit(a.ctx, "ruleset:progress", map[string]interface{}{
		"stage": stage,
		"pct":   pct,
	})
}

// ── Tunnel API ────────────────────────────────────────────────────────────────

func (a *App) log(msg, lv string) {
	if a.ctx == nil {
		return
	}
	ts := time.Now().Format("15:04:05")
	runtime.EventsEmit(a.ctx, "log", LogEntry{Ts: ts, Msg: msg, Lv: lv})
}

func (a *App) classifyLine(line string) (label, level string) {
	ll := strings.ToLower(line)
	switch {
	case reFatal.MatchString(line):
		return "", "error"
	case strings.Contains(ll, "error") || strings.Contains(ll, "ошибка") ||
		strings.Contains(ll, "failed") || strings.Contains(ll, "failure"):
		return "", "error"
	case strings.Contains(ll, "handshake") || strings.Contains(ll, "рукопожати") ||
		strings.Contains(ll, "dtls"):
		return "Handshake", "info"
	case strings.Contains(ll, "turn") || strings.Contains(ll, "relay") ||
		strings.Contains(ll, "alloc"):
		return "TURN relay", "info"
	case strings.Contains(ll, "воркер") || strings.Contains(ll, "worker") ||
		strings.Contains(ll, "дисп") || strings.Contains(ll, "группа"):
		return "Воркеры", "info"
	case strings.Contains(ll, "сессия") || strings.Contains(ll, "session") ||
		strings.Contains(ll, "udp") || strings.Contains(ll, "tcp"):
		return "Подключение", "info"
	case strings.Contains(line, "═══") || strings.Contains(ll, "слушаю") ||
		strings.Contains(ll, "listen"):
		return "Туннель активен", "success"
	case strings.Contains(ll, "готов к работе") || strings.Contains(ll, "ready"):
		return "Туннель активен", "success"
	case strings.Contains(ll, "пауза") || strings.Contains(ll, "pause"):
		return "Пауза", "warn"
	case strings.Contains(ll, "возобновл") || strings.Contains(ll, "resum"):
		return "Возобновлён", "success"
	default:
		return "", "info"
	}
}

// generateUUID генерирует случайный UUID v4 без внешних зависимостей.

func cryptoReader() io.Reader {
	return rand.Reader
}

func generateUUID() string {
	b := make([]byte, 16)
	if _, err := io.ReadFull(cryptoReader(), b); err != nil {
		// Ретрим один раз — crypto/rand практически всегда доступен.
		if _, err2 := io.ReadFull(cryptoReader(), b); err2 != nil {
			// Крайний fallback: детерминированный хеш времени+PID процесса.
			h := sha256.Sum256([]byte(fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())))
			copy(b, h[:16])
		}
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant bits
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// teamsCachePath — кэш TURN-кредов VK Teams рядом с исполняемым файлом
// (как vk-creds.json). Файл переживает перезапуски и не коммитится в git.
func (a *App) teamsCachePath() string {
	if a.baseDir != "" {
		return filepath.Join(a.baseDir, "teams_creds.json")
	}
	return "teams_creds.json"
}

// resolveTunnelStart применяет к входным данным выбранный режим входа:
// Teams сам создаёт звонок (ссылка — placeholder, воркеры 9..54), аккаунт
// считает потоки как per-hash × число ссылок, anonymous идёт как есть.
func resolveTunnelStart(vk, n, vkAuth, accountPerHash string) (string, int) {
	totalN, _ := strconv.Atoi(n)
	switch vkAuth {
	case "teams":
		totalN, _ = strconv.Atoi(normalizeTeamsWorkers(n))
		return "vkteams", totalN
	case "account":
		perHash, _ := strconv.Atoi(accountPerHash)
		hashes := countVKHashes(vk)
		if hashes < 1 {
			hashes = 1
		}
		return vk, perHash * hashes
	default:
		return vk, totalN
	}
}

// buildClientArgs собирает командную строку wdtt-client. Вынесено отдельно,
// чтобы тесты фиксировали различия режимов account / teams / anonymous.
func buildClientArgs(peerAddr, vk, sec, listen, deviceID, captchaMode, obfsMode,
	connMode, vkAuth, accountPerHash, vkCredsFile, teamsCacheFile string, workers int,
) []string {
	args := []string{
		"-peer", peerAddr,
		"-vk", vk,
		"-password", sec,
		"-n", strconv.Itoa(workers),
		"-listen", listen,
		"-device-id", deviceID,
		"-captcha-mode", captchaMode,
		"-vk-auth", vkAuth,
	}
	if connMode == "raw" {
		args = append(args, "-mode", "raw")
	}
	switch vkAuth {
	case "account":
		args = append(args, "-account-per-hash", accountPerHash)
		if vkCredsFile != "" {
			args = append(args, "-vk-creds-file", vkCredsFile)
		}
	case "teams":
		if teamsCacheFile != "" {
			args = append(args, "-teams-cache", teamsCacheFile)
		}
	}
	if obfsMode != "" && obfsMode != "audio" {
		args = append(args, "-obfs", obfsMode)
	}
	return args
}

// maskedValue заменяет значение credential-флага в отображаемой команде.
const maskedValue = "***"

// sensitiveClientFlags — флаги wdtt-client, значение которых нельзя печатать:
// пароль туннеля, invite-идентификатор VK и токены/ключи. Имена флагов
// остаются видимыми — по ним читается режим запуска.
var sensitiveClientFlags = map[string]bool{
	"password": true, "passwd": true, "pwd": true,
	"token": true, "bot-token": true, "secret": true,
	"api-key": true, "private-key": true, "preshared-key": true, "psk": true,
	"vk": true,
}

// maskLaunchArgs возвращает копию аргументов, пригодную для отображения:
// значения credential-флагов заменены, сами флаги сохранены. Реальный
// exec.Command получает исходный срез — маскируется только показанная строка.
func maskLaunchArgs(args []string) []string {
	masked := make([]string, len(args))
	copy(masked, args)
	for i := 0; i < len(masked); i++ {
		name, hasInline := splitClientFlag(masked[i])
		if !strings.HasPrefix(name, "-") {
			continue
		}
		if !sensitiveClientFlags[strings.ToLower(strings.TrimLeft(name, "-"))] {
			continue
		}
		if hasInline {
			masked[i] = name + "=" + maskedValue
			continue
		}
		if i+1 < len(masked) {
			masked[i+1] = maskedValue
			i++
		}
	}
	return masked
}

// splitClientFlag разбирает форму "-flag" / "--flag=value". hasInline=false
// означает, что значение идёт следующим аргументом.
func splitClientFlag(arg string) (name string, hasInline bool) {
	if !strings.HasPrefix(arg, "-") {
		return arg, false
	}
	if i := strings.IndexByte(arg, '='); i > 0 {
		return arg[:i], true
	}
	return arg, false
}

func (a *App) TunnelStart(
	vk, srv, sec, n, listen, captchaMode, deviceID, obfsMode, connMode, rawPort, vkAuth, accountPerHash string,
) string {
	connMode = normalizeConnMode(connMode)
	rawPort = normalizeRawPort(rawPort)
	vkAuth = normalizeVKAuth(vkAuth)
	accountPerHash = normalizeAccountPerHash(accountPerHash)

	// Account mode: fetch TURN credentials for all links up front. This avoids
	// the engine's per-link VK_AUTH_REQUIRED race when several links start at
	// once; runtime refresh still uses the stdin protocol.
	credsFile := ""
	if vkAuth == "account" {
		prep, prepErr := a.prepareVkCreds(vk)
		a.emitVkEnded(prep.Ended)
		if prepErr != nil {
			return "VK: " + prepErr.Error()
		}
		credsFile = prep.File
		if len(prep.Live) > 0 {
			vk = strings.Join(prep.Live, ",")
		}
	}

	a.tunnelMu.Lock()
	defer a.tunnelMu.Unlock()

	// Ручной старт — единственный путь, снимающий запрет авторестарта. Если
	// попытка не удалась, гейт возвращается к прежнему значению: неудачный
	// клик не должен молча открывать дорогу фоновому восстановлению.
	prev := a.stopRequested
	a.stopRequested = false
	msg := a.startTunnelLocked(vk, srv, sec, n, listen, captchaMode, deviceID, obfsMode,
		connMode, rawPort, vkAuth, accountPerHash, credsFile)
	if msg != "" {
		a.stopRequested = prev
	}
	return msg
}

func (a *App) emitVkEnded(hashes []string) {
	if a.ctx == nil {
		return
	}
	if hashes == nil {
		hashes = []string{}
	}
	runtime.EventsEmit(a.ctx, "vk:ended", hashes)
}

// startTunnelLocked — тело запуска. Требует взятого tunnelMu: проверки и
// спавн процесса выполняются в одной критической секции (см. startTunnelIfAllowed).
func (a *App) startTunnelLocked(
	vk, srv, sec, n, listen, captchaMode, deviceID, obfsMode, connMode, rawPort, vkAuth, accountPerHash, vkCredsFile string,
) string {
	if a.tunnelRunning {
		return errTunnelAlreadyRunning
	}
	if _, err := os.Stat(a.clientExe); err != nil {
		return "wdtt-client.exe не найден"
	}
	if hashes := vkHashList(vk); len(hashes) > 0 {
		vk = strings.Join(hashes, ",")
	}

	// Запоминаем путь к wg-turn.conf — go_client создаст его рядом с собой
	exeDir := filepath.Dir(a.clientExe)
	a.wgConfPath = filepath.Join(exeDir, "wg-turn.conf")

	// Генерируем device_id если пустой и сохраняем в конфиг
	if deviceID == "" {
		deviceID = generateUUID()
		a.cfgMu.Lock()
		a.cfg.DeviceID = deviceID
		a.cfgMu.Unlock()
		a.persistConfig()
	}

	connMode = normalizeConnMode(connMode)
	rawPort = normalizeRawPort(rawPort)
	vkAuth = normalizeVKAuth(vkAuth)
	accountPerHash = normalizeAccountPerHash(accountPerHash)

	peerAddr := srv
	if connMode == "raw" {
		var err error
		peerAddr, err = rawPeerAddr(srv, rawPort)
		if err != nil {
			return "RAW: " + err.Error()
		}
	} else {
		var err error
		peerAddr, err = normalizePeerAddr(srv, strconv.Itoa(qwdttDefaultDtlsPort))
		if err != nil {
			return "VPS: " + err.Error()
		}
	}

	vk, totalN := resolveTunnelStart(vk, n, vkAuth, accountPerHash)
	a.totalWorkers = totalN
	a.activeWorkers = 0

	args := buildClientArgs(peerAddr, vk, sec, listen, deviceID, captchaMode, obfsMode,
		connMode, vkAuth, accountPerHash, vkCredsFile, a.teamsCachePath(), totalN)

	cmd := exec.Command(a.clientExe, args...)
	cmd.Dir = filepath.Dir(a.clientExe) // wg-turn.conf создаётся в этой папке
	cmd.SysProcAttr = sysProcAttr()

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err.Error()
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err.Error()
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err.Error()
	}

	if err := cmd.Start(); err != nil {
		if vkAuth == "account" {
			a.removeVkCredsFile()
		}
		return err.Error()
	}

	// Новое поколение: всё, что было поднято для предыдущего процесса,
	// снимается атомарно (под wgTun.mu) до старта чтения его конфига.
	a.tunnelGen++
	gen := a.tunnelGen
	SetWGTunnelGeneration(gen)

	a.tunnelProc = cmd
	a.tunnelStdin = stdin
	a.tunnelRunning = true
	a.tunnelPaused = false
	a.pingCtx, a.pingCancel = context.WithCancel(context.Background())
	go a.pingLoop(a.pingCtx, gen)
	// Сохраняем параметры для автоперезапуска
	a.lastTunnelParams = &tunnelParams{vk, srv, sec, n, listen, captchaMode, deviceID, obfsMode,
		connMode, rawPort, vkAuth, accountPerHash, vkCredsFile}
	a.procStartedAt = time.Now().UnixMilli()
	a.lastActiveAt = 0
	a.authConfirmed = false
	a.floodCount = 0
	a.mismatchCount = 0
	a.refusedCount = 0
	a.wrapTimeoutCount = 0
	a.deadlineWorkers = nil
	a.lastCBReset = 0
	a.watchdogStop = make(chan struct{})
	go a.watchdog(a.watchdogStop, gen)

	startTs := time.Now()

	a.log("─────────────────────────────────────────────────", "dim")
	a.log(fmt.Sprintf("▶  Запуск wdtt-client  %s", time.Now().Format("15:04:05")), "dim")
	// Логируем команду с замаскированными credential-флагами: значения
	// -password/-vk/... не должны попадать даже в живой лог.
	a.log("$ "+a.clientExe+" "+strings.Join(maskLaunchArgs(args), " "), "dim")
	a.log(fmt.Sprintf("   PID %d", cmd.Process.Pid), "dim")
	if h, _, err := net.SplitHostPort(peerAddr); err == nil {
		if ip, err := netip.ParseAddr(h); err == nil && ip.Unmap().Is6() {
			a.log("   IPv6 VPS: нужен IPv6-relay от VK — при ошибке подключения используйте IPv4-адрес.", "warn")
		}
	}

	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "tunnel:status", map[string]interface{}{
			"running": true, "paused": false,
		})
	}

	// Читаем оба потока; финализируем только после того, как оба пайпа дочитаны
	// до EOF (требование os/exec — нельзя звать Wait() во время чтения пайпов).
	done := make(chan struct{})
	a.finalizeDone = done
	var streamsWG sync.WaitGroup
	streamsWG.Add(2)
	go func() { defer streamsWG.Done(); a.readStream(stderr, startTs, gen) }() // логи go_client
	go func() { defer streamsWG.Done(); a.readStream(stdout, startTs, gen) }() // WireGuard конфиг
	go func() {
		streamsWG.Wait()
		cmd.Wait()
		a.finalizeTunnel(cmd, startTs, gen, done)
	}()

	return ""
}

// startTunnelIfAllowed — запуск для фонового восстановления. Под одним tunnelMu
// проверяет, что поколение не сменилось, туннель не идёт и авторестарт не
// запрещён, и только тогда стартует. started=false — гейт или поколение не
// пустили; started=true с непустым msg — попытка была, но спавн не удался.
func (a *App) startTunnelIfAllowed(gen uint64,
	vk, srv, sec, n, listen, captchaMode, deviceID, obfsMode, connMode, rawPort, vkAuth, accountPerHash, vkCredsFile string,
) (string, bool) {
	a.tunnelMu.Lock()
	defer a.tunnelMu.Unlock()
	if a.tunnelGen != gen || a.tunnelRunning || a.stopRequested {
		return "", false
	}
	return a.startTunnelLocked(vk, srv, sec, n, listen, captchaMode, deviceID, obfsMode,
		connMode, rawPort, vkAuth, accountPerHash, vkCredsFile), true
}

func (a *App) readStream(r io.Reader, startTs time.Time, gen uint64) {
	a.readStreamWithLog(r, startTs, gen, a.log)
}

// wgBoxMaxLines — предохранитель для рамки WireGuard-конфига: настоящий блок
// занимает около десяти строк. Более длинный блок считается повреждённым.
const wgBoxMaxLines = 64

// readStreamWithLog разбирает поток движка. Приёмник лога вынесен параметром,
// чтобы тесты могли подставить свой: Wails EventsEmit требует контекст окна и
// вне его завершает процесс фатально.
func (a *App) readStreamWithLog(r io.Reader, startTs time.Time, gen uint64, logf func(msg, lv string)) {
	defer func() {
		if rec := recover(); rec != nil {
			logf(fmt.Sprintf("   [паника в readStream] %v", rec), "error")
		}
	}()
	scanner := bufio.NewScanner(r)
	// Увеличиваем буфер до 1MB — go_client может выводить длинные строки
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	lastStage := ""

	// Блок WireGuard-конфига печатается рамкой ╔…╚ и содержит PrivateKey.
	// Содержимое не буферизуем и не логируем: полный конфиг приходит событием
	// tunnel:wgconfig из wg-turn.conf. Состояние только распознаёт рамку.
	inWgBox := false
	wgBoxLines := 0
	wgBoxDiscard := false

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}

		// Хвост старого поколения: дочитываем пайп до EOF (иначе cmd.Wait не
		// завершится), но состояние нового поколения не трогаем. Это дешёвый
		// early-out; атомарность каждой мутации ниже обеспечивает withTunnelGen.
		if !a.tunnelGenCurrent(gen) {
			continue
		}

		ll := strings.ToLower(line)

		// RAW: go_client сообщает выданный сервером адрес/DNS/MTU и реальный
		// локальный UDP-порт. Поднимаем userspace netstack и перекачиваем
		// сырые IP-пакеты в движок (без WireGuard и без прав администратора).
		if strings.HasPrefix(line, "RAWCONF:") {
			cfg, err := parseRawConfigLine(line)
			if err != nil {
				logf("   [RAW] "+err.Error(), "warn")
				continue
			}
			dns := a.dnsOverride()
			logf(fmt.Sprintf("   [RAW] ip=%s mtu=%d udp=%s", cfg.IP, cfg.MTU, cfg.Listen), "info")
			go func() {
				err := StartRawTunnel(cfg, dns, gen)
				if errors.Is(err, errWGTunnelStale) {
					return
				}
				if err != nil {
					logf("   [RAW] ошибка netstack: "+err.Error(), "warn")
					return
				}
				logf("   [RAW] userspace netstack готов - трафик идёт через raw-IP.", "success")
			}()
			continue
		}

		// VK отключил анонимный вход: движок уже не сможет подключиться без
		// аккаунта. Останавливаемся и предлагаем пользователю войти в VK.
		if strings.HasPrefix(line, "VK_ANON_DISABLED|") {
			a.withTunnelGen(gen, func() { a.stopRequested = true })
			logf("   VK отключил анонимный вход в звонки — нужен вход через аккаунт VK.", "error")
			if a.ctx != nil && a.tunnelGenCurrent(gen) {
				runtime.EventsEmit(a.ctx, "vk:anon-disabled", nil)
			}
			go a.TunnelStop()
			continue
		}

		// Движок просит TURN-креды для конкретной ссылки (account mode).
		if strings.HasPrefix(line, "VK_AUTH_REQUIRED|") {
			hash := strings.TrimSpace(strings.TrimPrefix(line, "VK_AUTH_REQUIRED|"))
			if hash != "" {
				go a.handleVkAuthRequired(gen, hash)
			}
			continue
		}

		// Блок WireGuard-конфига: содержимое (PrivateKey/PresharedKey) не
		// должно попасть в живой лог. Нижняя рамка закрывает блок; строка вне
		// рамки означает, что блок оборвался — тогда предупреждаем и
		// обрабатываем её как обычный лог, чтобы диагностика после сбоя не
		// пропадала. Флаг discard гасит остаток рамки после переполнения.
		if wgBoxDiscard {
			switch {
			case isWgBoxFooter(line):
				wgBoxDiscard = false
				continue
			case isWgBoxContent(line) || looksLikeWgConfigLine(line):
				continue
			default:
				wgBoxDiscard = false
			}
		}

		if inWgBox {
			switch {
			case isWgBoxFooter(line):
				inWgBox = false
				logf("   WireGuard конфиг получен — содержимое скрыто (вкладка WireGuard).", "info")
				continue
			case isWgBoxContent(line) || looksLikeWgConfigLine(line):
				// Часть вывода может потерять рамку (обрезанная строка,
				// сбой движка). Строку, похожую на конфиг, всё равно не
				// логируем — иначе PrivateKey утёк бы без украшений.
				wgBoxLines++
				if wgBoxLines > wgBoxMaxLines {
					inWgBox = false
					wgBoxDiscard = true
					logf("   WireGuard конфиг: блок повреждён — содержимое скрыто.", "warn")
				}
				continue
			default:
				inWgBox = false
				logf("   WireGuard конфиг: блок повреждён — содержимое скрыто.", "warn")
			}
		}

		if isWgBoxHeader(line) {
			inWgBox = true
			wgBoxLines = 0
			continue
		}

		// Статистика — парсим для статус-бара, но в лог не выводим
		if reStat.MatchString(line) {
			if m := reWorkers.FindStringSubmatch(line); m != nil {
				var n int
				if m[3] != "" {
					n, _ = strconv.Atoi(m[3])
				}
				a.setActiveWorkers(gen, n)
			}
			// Парсим трафик и считаем скорость
			if m := reTraffic.FindStringSubmatch(line); m != nil {
				currentMB, _ := strconv.ParseFloat(m[1], 64)
				// Конвертируем в МБ
				unit := strings.ToUpper(m[2])
				switch {
				case strings.Contains(unit, "KB") || strings.Contains(unit, "КБ"):
					currentMB /= 1024
				case strings.Contains(unit, "GB") || strings.Contains(unit, "ГБ"):
					currentMB *= 1024
				}
				a.publishTraffic(gen, currentMB)
			}
			continue
		}

		// Капча — WebView-протокол: go_client печатает CAPTCHA_SOLVE|mode|redirectURI|sessionToken
		// и ждёт ответ CAPTCHA_RESULT|<результат> через stdin (см. go_client/vk_auth.go).
		// На Windows решаем автоматически через нативный WebView2-попап с перехватом
		// сети (см. captcha_webview_windows.go) — так же, как это делает апстрим
		// Android-приложение через свой нативный WebView.
		if strings.HasPrefix(line, "CAPTCHA_SOLVE|") {
			parts := strings.SplitN(strings.TrimPrefix(line, "CAPTCHA_SOLVE|"), "|", 3)
			if len(parts) < 2 || parts[1] == "" {
				logf("⚠  Капча: некорректный формат запроса", "warn")
				continue
			}
			redirectURI := parts[1]
			logf("⚠  Требуется капча — открываю окно подтверждения VK...", "warn")
			// Не открываем второе окно, пока предыдущее не закрыто.
			if !a.captchaOpen.CompareAndSwap(false, true) {
				logf("⚠  Капча уже решается в открытом окне — повторный запрос проигнорирован", "warn")
				continue
			}
			runtime.EventsEmit(a.ctx, "tunnel:captcha", "webview")
			baseDir := a.baseDir
			go openCaptchaWebView(redirectURI, baseDir, func(result string) {
				// Флаг капчи принадлежит поколению: позднее закрытие окна не
				// должно разблокировать капчу нового процесса.
				a.withTunnelGen(gen, func() { a.captchaOpen.Store(false) })
				// Поздний результат (окно закрыли уже после перезапуска) не
				// должен попасть в stdin нового процесса.
				a.sendTunnelCommandGen(gen, "CAPTCHA_RESULT|"+result)
				if a.ctx != nil && a.tunnelGenCurrent(gen) {
					runtime.EventsEmit(a.ctx, "tunnel:captcha:done", nil)
				}
			})
			continue
		}

		// Капча — прочие информационные строки (прогресс автоматического решения и т.п.)
		if strings.Contains(ll, "captcha") || strings.Contains(ll, "капча") ||
			strings.Contains(ll, "смарт") {
			if strings.Contains(ll, "требуется") || strings.Contains(ll, "needed") ||
				strings.Contains(ll, "нужна") || strings.Contains(ll, "запрос") {
				runtime.EventsEmit(a.ctx, "tunnel:captcha", line)
			}
			logf("⚠  "+line, "warn")
			continue
		}

		// Счётчик воркеров из диспетчера
		if strings.Contains(ll, "дисп") || strings.Contains(ll, "disp") {
			if m := reWorkers.FindStringSubmatch(line); m != nil {
				var n int
				if m[1] != "" {
					n, _ = strconv.Atoi(m[1])
				} else if m[2] != "" {
					n, _ = strconv.Atoi(m[2])
				}
				a.setActiveWorkers(gen, n)
			}
		}

		label, level := a.classifyLine(line)

		// Фатальная ошибка (неверный пароль / мёртвый хеш): даже если движок
		// завершится сам, поднимать его заново нельзя — это нарушило бы D5.
		if reFatal.MatchString(line) {
			a.withTunnelGen(gen, func() { a.stopRequested = true })
		}

		// Circuit Breaker — проверяем строку на критические ошибки
		a.checkCircuitBreaker(line, gen)

		// WireGuard конфиг — читаем файл когда go_client сообщает о сохранении
		if strings.Contains(line, "[КОНФИГ]") && strings.Contains(line, "wg-turn.conf") {
			a.tunnelMu.Lock()
			confPath := a.wgConfPath
			a.tunnelMu.Unlock()
			if confPath != "" {
				if data, err := os.ReadFile(confPath); err == nil {
					conf := strings.TrimSpace(string(data))
					if a.ctx != nil && a.tunnelGenCurrent(gen) {
						runtime.EventsEmit(a.ctx, "tunnel:wgconfig", conf)
					}
					dns := a.dnsOverride()
					// Поднимаем WireGuard userspace для прокси. Поколение
					// проверяет StartWGTunnel под wgTun.mu — конфиг старого
					// процесса не заменит устройство нового.
					go func() {
						err := StartWGTunnel(conf, dns, gen)
						if errors.Is(err, errWGTunnelStale) {
							return
						}
						if err != nil {
							logf("   [WG] Ошибка netstack: "+err.Error(), "warn")
						} else {
							logf("   [WG] Userspace туннель активен — прокси работает через туннель.", "success")
						}
					}()
				}
			}
		}

		// Заголовок этапа — только при смене
		if label != "" && label != lastStage {
			logf("◆  "+label, level)
			lastStage = label
		}

		// Финальный статус
		if level == "success" && strings.Contains(line, "═══") {
			total := time.Since(startTs).Seconds()
			if !a.tunnelGenCurrent(gen) {
				continue
			}
			logf("   "+line, "success")
			logf(fmt.Sprintf("   ✔  Подключено за %.1fs", total), "success")
			continue
		}

		logf("   "+line, level)
	}

	// Поток кончился внутри рамки: конфиг оборван, содержимое так и не
	// показано. Сообщаем один раз, чтобы «пустой» лог не выглядел нормой.
	if inWgBox && a.tunnelGenCurrent(gen) {
		logf("   WireGuard конфиг: блок обрезан — содержимое скрыто.", "warn")
	}
}

// isWgBoxHeader — строка-заголовок блока конфига, который печатает движок.
func isWgBoxHeader(line string) bool {
	return strings.Contains(line, "WireGuard Конфиг")
}

// isWgBoxContent — строка внутри рамки (движок всегда предваряет её ║).
func isWgBoxContent(line string) bool {
	return strings.HasPrefix(strings.TrimLeft(line, " "), "║")
}

// isWgBoxFooter — нижняя граница рамки.
func isWgBoxFooter(line string) bool {
	return strings.HasPrefix(strings.TrimLeft(line, " "), "╚")
}

// wgConfigKeys — ключи, которые печатает движок в сгенерированном конфиге.
// Нужны, чтобы узнать строку конфига, потерявшую рамку, и не залогировать её.
var wgConfigKeys = map[string]bool{
	"privatekey": true, "presharedkey": true, "publickey": true,
	"address": true, "dns": true, "mtu": true, "listenport": true,
	"endpoint": true, "allowedips": true, "persistentkeepalive": true,
}

// looksLikeWgConfigLine — строка вида "Key = value" или заголовок секции.
func looksLikeWgConfigLine(line string) bool {
	inner := strings.TrimSpace(strings.Trim(strings.TrimSpace(line), "║"))
	if inner == "" {
		return true
	}
	switch strings.ToLower(inner) {
	case "[interface]", "[peer]":
		return true
	}
	key, _, ok := strings.Cut(inner, "=")
	if !ok {
		return false
	}
	return wgConfigKeys[strings.ToLower(strings.TrimSpace(key))]
}

// ── Поколения туннеля ─────────────────────────────────────────────────────────
//
// Каждый запуск wdtt-client — отдельное поколение. Асинхронные хвосты старого
// поколения (чтение пайпов, ping, watchdog, captcha-callback, установка
// netstack) доживают до момента, когда состояние уже принадлежит новому.
// Поэтому любая их запись проходит через withTunnelGen: проверка поколения и
// мутация — одна критическая секция, иначе между ними успевает пройти
// перезапуск (проверка «до» ничего не гарантирует).

// tunnelGenCurrent — advisory-проверка (только чтобы пропустить бесполезную
// работу). Гарантии корректности даёт withTunnelGen.
func (a *App) tunnelGenCurrent(gen uint64) bool {
	a.tunnelMu.Lock()
	defer a.tunnelMu.Unlock()
	return a.tunnelGen == gen
}

// withTunnelGen выполняет fn под tunnelMu, только если поколение gen текущее.
// Возвращает false, если fn не вызывалась.
func (a *App) withTunnelGen(gen uint64, fn func()) bool {
	a.tunnelMu.Lock()
	defer a.tunnelMu.Unlock()
	if a.tunnelGen != gen {
		return false
	}
	fn()
	return true
}

// invalidateTunnelLocked помечает текущий экземпляр устаревшим (поколение +1)
// и сбрасывает его состояние. Требует tunnelMu. Возвращает ресурсы, которые
// нельзя останавливать под замком.
func (a *App) invalidateTunnelLocked() (context.CancelFunc, chan struct{}) {
	a.tunnelGen++
	a.tunnelRunning = false
	a.tunnelPaused = false
	a.tunnelProc = nil
	a.tunnelStdin = nil
	a.authConfirmed = false
	a.lastTrafficMB = 0
	a.lastStatTime = time.Time{}
	a.captchaOpen.Store(false)
	pc := a.pingCancel
	a.pingCancel = nil
	a.pingCtx = nil
	ws := a.watchdogStop
	a.watchdogStop = nil
	return pc, ws
}

// stopTunnelResources останавливает ping/watchdog поколения вне tunnelMu.
// cancel идемпотентен, канал закрывается один раз: invalidate забирает его
// из состояния.
func stopTunnelResources(pc context.CancelFunc, ws chan struct{}) {
	if pc != nil {
		pc()
	}
	if ws != nil {
		close(ws)
	}
}

// signalFinalize закрывает канал завершения конкретного поколения и обнуляет
// общий указатель только если он всё ещё указывает на этот канал. Вызывается
// и для устаревшего поколения: ожидающие получают свой сигнал, новый канал
// не задевается.
func (a *App) signalFinalize(done chan struct{}) {
	if done == nil {
		return
	}
	a.tunnelMu.Lock()
	defer a.tunnelMu.Unlock()
	close(done)
	if a.finalizeDone == done {
		a.finalizeDone = nil
	}
}

// setActiveWorkers публикует число активных воркеров поколения gen. Проверка
// поколения и запись — одна секция; события отправляются после неё.
func (a *App) setActiveWorkers(gen uint64, n int) bool {
	var total int
	ok := a.withTunnelGen(gen, func() {
		a.activeWorkers = n
		total = a.totalWorkers
		if n > 0 {
			a.authConfirmed = true
			a.lastActiveAt = time.Now().UnixMilli()
			a.restartAttempts = 0
			a.deadlineWorkers = nil // живая активность снимает подозрение на «смерть»
		}
	})
	if ok && a.ctx != nil {
		runtime.EventsEmit(a.ctx, "tunnel:workers", WorkerStats{Active: n, Total: total})
		trayUpdateStatus(a)
	}
	return ok
}

// publishTraffic обновляет счётчик трафика и скорость поколения gen.
func (a *App) publishTraffic(gen uint64, currentMB float64) bool {
	var speedKBs float64
	ok := a.withTunnelGen(gen, func() {
		now := time.Now()
		if !a.lastStatTime.IsZero() && now.Sub(a.lastStatTime) > 0 {
			diff := currentMB - a.lastTrafficMB
			if diff < 0 {
				diff = 0
			}
			speedKBs = (diff * 1024) / now.Sub(a.lastStatTime).Seconds()
		}
		a.lastTrafficMB = currentMB
		a.lastStatTime = now
	})
	if ok && a.ctx != nil {
		runtime.EventsEmit(a.ctx, "tunnel:stats", map[string]interface{}{
			"trafficMB": currentMB,
			"speedKBs":  speedKBs,
		})
	}
	return ok
}

// sendTunnelCommandGen пишет команду в stdin поколения gen. Поздний callback
// (например, капча, закрытая уже после перезапуска) не должен попадать в stdin
// нового процесса.
func (a *App) sendTunnelCommandGen(gen uint64, cmd string) bool {
	return a.withTunnelGen(gen, func() {
		if a.tunnelStdin != nil {
			fmt.Fprintln(a.tunnelStdin, cmd)
		}
	})
}

// finalizeTunnel выполняется один раз при завершении процесса туннеля.
// Канал завершения принадлежит этому поколению и закрывается всегда — даже
// если поколение уже устарело (иначе ожидающие не разблокируются). Состояние
// трогается только если это всё ещё текущий экземпляр процесса.
func (a *App) finalizeTunnel(proc *exec.Cmd, startTs time.Time, gen uint64, done chan struct{}) {
	defer a.signalFinalize(done)

	a.tunnelMu.Lock()
	if a.tunnelGen != gen || a.tunnelProc != proc { // уже инвалидировано перезапуском/остановкой
		a.tunnelMu.Unlock()
		return
	}
	// Аварийный выход движка. Watchdog это не поймает: finalize гасит
	// tunnelRunning раньше его тика, поэтому решение о новом поколении
	// принимаем здесь (см. I22).
	// Намеренный выход — только для ЭТОГО поколения (intentionalExitGen):
	// поздняя финализация старого процесса не влияет на классификацию нового.
	intentional := a.intentionalExitGen == gen || a.stopRequested
	crashed := shouldRestartAfterExit(a.tunnelRunning, a.tunnelPaused, intentional, a.closeAllowed.Load())
	if crashed {
		a.restartAttempts++
	}
	pc, ws := a.invalidateTunnelLocked()
	invalidGen := a.tunnelGen
	totalWorkers := a.totalWorkers
	a.tunnelMu.Unlock()

	stopTunnelResources(pc, ws)

	// Системный прокси остаётся включённым, но без туннеля запросы будут отклоняться.
	if a.sysProxyOn.Load() {
		a.socksLog("⚠ Туннель остановлен — системный прокси активен, но запросы будут отклоняться до перезапуска туннеля.", "warn")
	}

	total := time.Since(startTs).Seconds()
	a.log(fmt.Sprintf("■  wdtt-client завершён  время=%.1fs", total), "warn")
	a.log("─────────────────────────────────────────────────", "dim")
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "tunnel:status", map[string]interface{}{
			"running": false, "paused": false,
		})
		runtime.EventsEmit(a.ctx, "tunnel:workers", WorkerStats{Active: 0, Total: totalWorkers})
	}
	trayUpdateStatus(a)

	// Новое поколение поднимаем в фоне: finalize не должен ждать бэкофф —
	// ожидающие done разблокируются его defer'ом.
	if crashed {
		go a.restartAfterExit(crashReason(proc), invalidGen)
	}
}

func (a *App) tunnelSend(cmd string) {
	a.tunnelMu.Lock()
	defer a.tunnelMu.Unlock()
	if a.tunnelStdin != nil {
		fmt.Fprintln(a.tunnelStdin, cmd)
	}
}

// ── Circuit Breaker — разбор строк лога ───────────────────────────────────────

func (a *App) checkCircuitBreaker(line string, gen uint64) {
	ll := strings.ToLower(line)
	a.tunnelMu.Lock()
	defer a.tunnelMu.Unlock()

	// Проверка поколения и правка счётчиков — одна секция: иначе рестарт,
	// прошедший между ними, получил бы мусорные счётчики от старого процесса.
	if a.tunnelGen != gen {
		return
	}

	// Сброс счётчиков каждые 60 секунд (как в Android)
	now := time.Now().UnixMilli()
	if a.lastCBReset == 0 {
		a.lastCBReset = now
	}
	if now-a.lastCBReset > 60_000 {
		a.floodCount = 0
		a.mismatchCount = 0
		a.refusedCount = 0
		a.deadlineWorkers = nil
		a.lastCBReset = now
	}

	// Мёртвый туннель: все воркеры подряд ловят таймаут рукопожатия
	// («context deadline exceeded», см. errhint.go в go_client). Отдельный
	// счётчик по отказавшим — один «флапающий» воркер не перезапустит туннель.
	// Решение о рестарте принимает requestDeadRestartLocked (грейс/активность/кулдаун).
	if strings.Contains(ll, "context deadline exceeded") {
		if m := reWorkerID.FindStringSubmatch(ll); m != nil {
			id, _ := strconv.Atoi(m[1])
			if a.noteWorkerDeadline(id) {
				a.requestDeadRestartLocked("⚠ Все воркеры поймали таймаут рукопожатия — соединение мертво. Перезапуск...")
			}
		}
	}

	switch {
	case strings.Contains(ll, "flood control"):
		a.floodCount++
		if a.floodCount >= 5 {
			go a.ensureRestart("⚠ Flood Control — VK ограничил IP. Перезапуск...")
		}
	case strings.Contains(ll, "ip mismatch"):
		a.mismatchCount++
		if a.mismatchCount >= 5 {
			go a.ensureRestart("⚠ IP Mismatch — IP изменился. Перезапуск...")
		}
	case strings.Contains(ll, "connection refused") || strings.Contains(ll, "i/o timeout"):
		a.refusedCount++
		if a.refusedCount >= 400 {
			go a.ensureRestart("⚠ 400+ таймаутов — нет сети. Перезапуск...")
		}
	case strings.Contains(ll, "wrap") && strings.Contains(ll, "timeout"):
		a.wrapTimeoutCount++
		if a.wrapTimeoutCount >= 3 && !a.authConfirmed && now-a.procStartedAt > 30_000 {
			go a.handleCritical(gen, "⚠ Неверный пароль или несовместимый WRAP. Остановка.")
		}
	case strings.Contains(ll, "call not found") || (strings.Contains(ll, "9000") && strings.Contains(ll, "error")):
		// hash error — можно добавить переключение хеша в будущем
	}
}

// noteWorkerDeadline регистрирует воркера workerID, поймавшего таймаут
// рукопожатия в текущем окне circuit breaker. Возвращает true, когда в окне
// «мёртвы» все воркеры (deadlineBurstLimit). Требует взятого tunnelMu.
func (a *App) noteWorkerDeadline(workerID int) bool {
	if a.deadlineWorkers == nil {
		a.deadlineWorkers = make(map[int]bool)
	}
	a.deadlineWorkers[workerID] = true
	return len(a.deadlineWorkers) >= deadlineBurstLimit(a.totalWorkers)
}

// ── Детектор «мёртвый туннель»: единая точка принятия решения ────────────────
// Детектор (все воркеры с context deadline exceeded) зовёт requestDeadRestartLocked.
// Чтобы не рестартовать живой, но флапающий туннель, рестарт разрешён только
// когда туннель работает, не на паузе, уже прошёл стартовую раскачку, давно не
// видел активности воркеров и рестарты по «смерти» не упираются в кулдаун
// (кулдаун не сбрасывается активностью — иначе петля).
const (
	deadRestartCooldown = 3 * time.Minute    // не чаще одного рестарта по «смерти»
	deadStartGrace      = 90 * time.Second   // не судим туннель первые 90 с после старта
	deadActivityStale   = restartStaleWindow // свежая активность воркеров = туннель жив
)

func deadTunnelDue(nowMs, procStartedMs, lastActiveMs int64, lastDeadRestartAt time.Time,
	startGrace, activityStale, cooldown time.Duration, running, paused bool) bool {
	if !running || paused {
		return false
	}
	if nowMs-procStartedMs <= int64(startGrace/time.Millisecond) {
		return false
	}
	if lastActiveMs != 0 && nowMs-lastActiveMs <= int64(activityStale/time.Millisecond) {
		return false
	}
	if !lastDeadRestartAt.IsZero() && time.Since(lastDeadRestartAt) < cooldown {
		return false
	}
	return true
}

// requestDeadRestartLocked — для вызовов из checkCircuitBreaker (там tunnelMu уже
// взят). При отказе сбрасывает подозрение (deadlineWorkers): активность/кулдаун
// означают, что туннель скорее жив, и следующая серия ошибок наберётся заново.
func (a *App) requestDeadRestartLocked(reason string) bool {
	if !deadTunnelDue(time.Now().UnixMilli(), a.procStartedAt, a.lastActiveAt, a.lastDeadRestartAt,
		deadStartGrace, deadActivityStale, deadRestartCooldown, a.tunnelRunning, a.tunnelPaused) {
		a.deadlineWorkers = nil
		return false
	}
	a.lastDeadRestartAt = time.Now()
	a.deadlineWorkers = nil
	go a.ensureRestart(reason)
	return true
}

// handleCritical останавливает туннель поколения gen. Проверка поколения
// входит в саму остановку: поздняя горутина старого процесса не должна
// останавливать уже запущенное новое подключение.
func (a *App) handleCritical(gen uint64, msg string) {
	if !a.tunnelGenCurrent(gen) {
		return
	}
	a.log(msg, "error")
	if err := a.tunnelStopGeneration(gen); err != nil {
		a.log("⚠ Не удалось остановить туннель: "+err.Error(), "error")
	}
}

// ── Watchdog ──────────────────────────────────────────────────────────────────

func (a *App) watchdog(stop chan struct{}, gen uint64) {
	defer func() { recover() }()

	// Даём 10 секунд на старт
	select {
	case <-stop:
		return
	case <-time.After(10 * time.Second):
	}

	zeroWorkersSince := int64(0)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			// Watchdog старого поколения не должен наблюдать за новым процессом.
			if !a.tunnelGenCurrent(gen) {
				return
			}
			a.tunnelMu.Lock()
			proc := a.tunnelProc
			running := a.tunnelRunning
			workers := a.activeWorkers
			attempts := a.restartAttempts
			a.tunnelMu.Unlock()

			if !running {
				return
			}

			// Процесс упал — перезапускаем
			if proc == nil || proc.ProcessState != nil {
				backoff := a.calcBackoff()
				a.log(fmt.Sprintf("⚠ Процесс упал. Перезапуск через %ds (попытка %d)...", backoff/1000, attempts+1), "warn")
				time.Sleep(time.Duration(backoff) * time.Millisecond)
				// sameProc: если за время бэкоффа уже случился перезапуск
				// (wake/breaker) — не дублируем его. Проверка поколения и
				// процесса — в одной секции.
				restart := false
				a.withTunnelGen(gen, func() {
					restart = a.tunnelRunning && a.tunnelProc == proc
				})
				if restart {
					a.ensureRestart("⚠ Процесс упал. Перезапуск...")
				}
				return
			}

			// Зомби: процесс жив но 0 воркеров > 90 секунд
			if workers <= 0 {
				if zeroWorkersSince == 0 {
					zeroWorkersSince = time.Now().UnixMilli()
				} else if time.Now().UnixMilli()-zeroWorkersSince > 90_000 {
					restart := false
					a.withTunnelGen(gen, func() {
						restart = a.tunnelProc == proc
					})
					if restart {
						a.log("⚠ Зомби-процесс (0 воркеров 90с). Перезапуск...", "warn")
						a.ensureRestart("Зомби-процесс (0 воркеров 90с)")
					}
					return
				}
			} else {
				zeroWorkersSince = 0
				a.withTunnelGen(gen, func() {
					a.restartAttempts = 0
				})
			}
		}
	}
}

func (a *App) calcBackoff() int64 {
	a.tunnelMu.Lock()
	attempts := a.restartAttempts
	a.tunnelMu.Unlock()
	backoff := int64(1000)
	for i := 0; i < attempts && backoff < 30_000; i++ {
		backoff *= 2
	}
	if backoff > 30_000 {
		backoff = 30_000
	}
	return backoff
}

// restartFinalizeWait — сколько ждём финализацию старого процесса после Kill.
// Обычно пайпы доходят до EOF за доли секунды; таймаут — страховка от зависшего
// чтения, после него поколение инвалидируется принудительно (var для тестов).
var restartFinalizeWait = 3 * time.Second

// restartWaitHook — тестовая точка «restartTunnel ушёл в ожидание финализации».
// В проде nil.
var restartWaitHook func()

// restartTunnel перезапускает туннель с теми же параметрами. gen — поколение,
// за которое ручался вызывающий: если оно уже сменилось (кто-то успел
// остановить/перезапустить туннель), рестарт отменяется.
func (a *App) restartTunnel(gen uint64) {
	a.tunnelMu.Lock()
	if a.tunnelGen != gen || !a.tunnelRunning || a.tunnelPaused || a.stopRequested {
		a.tunnelMu.Unlock()
		return
	}
	params := a.lastTunnelParams
	a.restartAttempts++
	proc := a.tunnelProc
	done := a.finalizeDone
	// Намеренный выход именно этого поколения: finalize не должен считать его
	// аварией. Флаг привязан к gen, поэтому нового процесса не касается.
	a.intentionalExitGen = gen
	a.tunnelMu.Unlock()

	if params == nil {
		return
	}
	paramsCopy := *params
	params = &paramsCopy

	a.log("↺ Перезапуск туннеля...", "warn")
	if proc != nil && proc.Process != nil {
		proc.Process.Kill()
	}

	// Ждём финализацию старого поколения, а не фиксированную паузу.
	if restartWaitHook != nil {
		restartWaitHook()
	}
	if done != nil {
		timer := time.NewTimer(restartFinalizeWait)
		select {
		case <-done:
		case <-timer.C:
			a.log("⚠ Финализация старого процесса не завершилась за 3с — принудительный перезапуск", "warn")
		}
		timer.Stop()
	}

	// Если финализация не успела (таймаут), инвалидируем поколение ДО старта
	// нового: оставшиеся горутины старого процесса уже не смогут записать в
	// состояние нового.
	a.tunnelMu.Lock()
	var pc context.CancelFunc
	var ws chan struct{}
	if a.tunnelRunning || a.tunnelProc != nil || a.finalizeDone != nil {
		pc, ws = a.invalidateTunnelLocked()
	}
	startGen := a.tunnelGen
	a.tunnelMu.Unlock()
	stopTunnelResources(pc, ws)
	if params.vkAuth == "account" {
		prep, prepErr := a.prepareVkCreds(params.vk)
		a.emitVkEnded(prep.Ended)
		if prepErr != nil {
			a.log("✗ VK: "+prepErr.Error(), "error")
			return
		}
		params.vkCredsFile = prep.File
		if len(prep.Live) > 0 {
			params.vk = strings.Join(prep.Live, ",")
		}
	}

	// Старт - только атомарно через гейт: если пользователь нажал Stop, пока
	// мы ждали финализацию, stopRequested уже стоит и запуска не будет.
	msg, started := a.startTunnelIfAllowed(startGen, params.vk, params.srv, params.sec,
		params.n, params.listen, params.captchaMode, params.deviceID, params.obfsMode,
		params.connMode, params.rawPort, params.vkAuth, params.accountPerHash, params.vkCredsFile)
	if started && msg != "" {
		a.log("✗ Ошибка перезапуска: "+msg, "error")
	}
}

// pingLoop — liveness-проба туннеля (только измерение, без рестарта): раз в
// 5 секунд dial к cp.cloudflare.com:80. Через WireGuard, когда netstack активен,
// иначе fallback на прямое соединение — иначе пинг не отображался бы до поднятия
// userspace-туннеля. Провалы не считаются и ни к чему не приводят — решение о
// рестарте принимает только детектор по таймаутам всех воркеров
// (requestDeadRestartLocked). Таймаут 30с: dial через медленный TURN-релей
// занимает 10-15с (видно в логе подключений), в 4с/10с проба не укладывалась
// и пинг не отображался. 30с — значение старого wgDial.
const pingProbeTimeout = 30 * time.Second

func (a *App) pingLoop(ctx context.Context, gen uint64) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Поколение сменилось — дальше наблюдать нечего.
			if !a.tunnelGenCurrent(gen) {
				return
			}
			a.tunnelMu.Lock()
			running := a.tunnelRunning
			paused := a.tunnelPaused
			a.tunnelMu.Unlock()

			// Туннель остановлен/на паузе — не пингуем.
			if !running || paused {
				continue
			}

			start := time.Now()
			// ctx отменяется при перезапуске/остановке: 30-секундный dial
			// прерывается сразу и не удерживает горутину старого поколения.
			c, err := wgDialFallbackContext(ctx, "tcp", "cp.cloudflare.com:80", pingProbeTimeout)
			if err != nil {
				continue
			}
			c.Close()
			if a.ctx != nil && a.tunnelGenCurrent(gen) {
				runtime.EventsEmit(a.ctx, "tunnel:ping", time.Since(start).Milliseconds())
			}
		}
	}
}

func (a *App) TunnelPause() {
	a.tunnelSend("PAUSE")
	a.tunnelMu.Lock()
	a.tunnelPaused = true
	a.tunnelMu.Unlock()
	runtime.EventsEmit(a.ctx, "tunnel:status", map[string]interface{}{
		"running": true, "paused": true,
	})
	trayUpdateStatus(a)
}

func (a *App) TunnelResume() {
	a.tunnelSend("RESUME")
	a.tunnelMu.Lock()
	a.tunnelPaused = false
	a.tunnelMu.Unlock()
	runtime.EventsEmit(a.ctx, "tunnel:status", map[string]interface{}{
		"running": true, "paused": false,
	})
	trayUpdateStatus(a)
}

// Паузы ожидания в TunnelStop (var для тестов).
var (
	// tunnelStopKillWait — сколько ждём штатного завершения после STOP.
	tunnelStopKillWait = 3 * time.Second
	// tunnelStopFinalizeWait — сколько ждём после Kill, прежде чем признать,
	// что завершение не подтверждено.
	tunnelStopFinalizeWait = 2 * time.Second
)

// tunnelStopMaxRounds — сколько сессий готовы остановить: текущая + автостарт,
// успевший проскочить до установки гейта.
const tunnelStopMaxRounds = 3

// waitClosed ждёт закрытия done не дольше d; nil-канал считается закрытым.
func waitClosed(done <-chan struct{}, d time.Duration) bool {
	if done == nil {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// doneClosed — неблокирующая проверка; nil-канал = финализации нет.
func doneClosed(done <-chan struct{}) bool {
	if done == nil {
		return true
	}
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// TunnelStop останавливает туннель по просьбе пользователя и возвращает текст
// ошибки ("" = остановлен). После успеха не остаётся живого процесса движка, а
// фоновое восстановление заблокировано гейтом stopRequested до следующего
// ручного запуска.
func (a *App) TunnelStop() string {
	if err := a.tunnelStop(); err != nil {
		a.log("⚠ Не удалось остановить туннель: "+err.Error(), "error")
		return err.Error()
	}
	return ""
}

// tunnelStop останавливает текущую сессию и любой автостарт, успевший проскочить
// до установки гейта. Критерий успеха — закрытый канал финализации: он
// закрывается только после cmd.Wait(), т.е. процесс гарантированно дождан.
// Если подтвердить не удалось, состояние НЕ сбрасывается, а возвращается ошибка.
func (a *App) tunnelStop() error {
	return a.tunnelStopGen(0, false)
}

// tunnelStopGeneration останавливает туннель только если поколение gen всё
// ещё текущее. Проверка и установка гейта — одна секция tunnelMu, поэтому
// запоздавшая остановка старого поколения не заденет новое подключение.
func (a *App) tunnelStopGeneration(gen uint64) error {
	return a.tunnelStopGen(gen, true)
}

func (a *App) tunnelStopGen(expectedGen uint64, checkGen bool) error {
	for round := 0; round < tunnelStopMaxRounds; round++ {
		a.tunnelMu.Lock()
		if checkGen && a.tunnelGen != expectedGen {
			a.tunnelMu.Unlock()
			return nil
		}
		// Между раундами пользователь мог запустить туннель вручную — это
		// единственный путь, снимающий гейт; тогда не мешаем.
		if round > 0 && !a.stopRequested {
			a.tunnelMu.Unlock()
			return nil
		}
		// Гейт ставится ДО любых действий: автостарт проверяет его под этим же
		// локом и не сможет обойти остановку.
		a.stopRequested = true
		proc := a.tunnelProc
		done := a.finalizeDone
		gen := a.tunnelGen
		stdin := a.tunnelStdin
		a.tunnelMu.Unlock()

		if proc == nil {
			stopWGTunnelForGeneration(gen)
			return nil
		}

		if stdin != nil {
			fmt.Fprintln(stdin, "STOP")
		}
		if !waitClosed(done, tunnelStopKillWait) {
			if proc.Process != nil {
				proc.Process.Kill()
			}
			waitClosed(done, tunnelStopFinalizeWait)
		}

		if !doneClosed(done) {
			if round == tunnelStopMaxRounds-1 {
				pid := 0
				if proc.Process != nil {
					pid = proc.Process.Pid
				}
				return fmt.Errorf("движок не завершился (PID %d)", pid)
			}
			continue
		}

		a.tunnelMu.Lock()
		next := a.tunnelProc
		gate := a.stopRequested
		a.tunnelMu.Unlock()

		stopWGTunnelForGeneration(gen)

		if next == nil || !gate {
			return nil
		}
		// next — автостарт, успевший проскочить до установки гейта: ещё раунд.
	}
	return nil
}

func (a *App) TunnelSendCaptcha(token string) {
	a.tunnelSend("CAPTCHA_RESULT|" + token)
}

func (a *App) TunnelStatus() map[string]interface{} {
	a.tunnelMu.Lock()
	defer a.tunnelMu.Unlock()
	return map[string]interface{}{
		"running":       a.tunnelRunning,
		"paused":        a.tunnelPaused,
		"activeWorkers": a.activeWorkers,
		"totalWorkers":  a.totalWorkers,
	}
}

// ── SOCKS5 API ────────────────────────────────────────────────────────────────

// ── Прокси API (SOCKS5 + HTTP) ───────────────────────────────────────────────

type ProxyStartParams struct {
	Host       string `json:"host"`
	Socks5Port string `json:"socks5_port"`
	HTTPPort   string `json:"http_port"`
	UseAuth    bool   `json:"use_auth"`
	User       string `json:"user"`
	Pass       string `json:"pass"`
}

type SocksStatsResult struct {
	Active int `json:"active"`
	Total  int `json:"total"`
}

func (a *App) ProxyStart(host, socks5Port, httpPort, user, pwd string, useAuth bool) string {
	// Применяем текущие правила маршрутизации к прокси.
	a.applyRouting()
	if err := a.proxy.Start(host, socks5Port, httpPort, useAuth, user, pwd); err != nil {
		return err.Error()
	}
	runtime.EventsEmit(a.ctx, "socks:status", true)
	trayUpdateStatus(a)
	return ""
}

func (a *App) SocksStop() {
	a.proxy.Stop()
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "socks:status", false)
	}
	trayUpdateStatus(a)
}

func (a *App) SocksStatus() bool {
	return a.proxy.Running()
}

func (a *App) SocksStats() SocksStatsResult {
	stats := ProxyStats{Active: int(atomic.LoadInt32(&a.proxy.active))}
	return SocksStatsResult{Active: stats.Active}
}

// ── Ruleset API (маршрутизация) ─────────────────────────────────────────────

type RulesetStatus struct {
	Loaded     bool   `json:"loaded"`
	LastUpdate int64  `json:"last_update"` // unix ms, 0 если никогда
	Error      string `json:"error"`
}

// GetRulesets возвращает текущий список правил маршрутизации.
func (a *App) GetRulesets() []RulesetConfig {
	cfg := a.getCfg()
	if cfg.Rulesets == nil {
		return []RulesetConfig{}
	}
	return cfg.Rulesets
}

// applyRouting применяет правила маршрутизации и политику по умолчанию к прокси.
func (a *App) applyRouting() {
	if a.proxy == nil {
		return
	}
	cfg := a.getCfg()
	a.proxy.SetRulesets(cfg.Rulesets)
	a.proxy.SetDefaultPolicy(cfg.RoutingDefault)
}

// SetRulesets сохраняет список правил (с валидацией) и политику по умолчанию
// в конфиг. Возвращает "" при успехе, иначе текст ошибки.
func (a *App) SetRulesets(configs []RulesetConfig, defaultPolicy string) string {
	if !validPolicy(defaultPolicy) {
		defaultPolicy = PolicyProxy
	}
	filtered := make([]RulesetConfig, 0, len(configs))
	for _, rc := range configs {
		if rc.Rule == "" {
			continue
		}
		// Нормализуем правило: добавляем префикс ruleset: если его нет
		rc.Rule = normalizeRule(rc.Rule)
		if !validateRule(rc.Rule) {
			return "Некорректное правило: " + rc.Rule + " (ожидается ruleset:geosite-..., ruleset:geoip-..., domain:<домен>, domain-suffix:<домен>, keyword:<текст>, regex:<шаблон>, cidr:<подсеть> или ip:<адрес>)"
		}
		if !validPolicy(rc.Policy) {
			return "Некорректная политика: " + rc.Policy + " (допустимо: block, direct, proxy)"
		}
		if rc.Policy == "" {
			rc.Policy = PolicyProxy
		}
		filtered = append(filtered, rc)
	}
	a.cfgMu.Lock()
	a.cfg.Rulesets = filtered
	a.cfg.RoutingDefault = defaultPolicy
	a.cfgMu.Unlock()
	a.persistConfig()
	if a.proxy != nil {
		a.proxy.SetDefaultPolicy(defaultPolicy)
	}
	a.routingLog(fmt.Sprintf("Маршрутизация: сохранено %d правил.", len(filtered)), "info")
	return ""
}

// RulesetTextResult — результат разбора текстового вида правил.
type RulesetTextResult struct {
	Rules []RulesetConfig `json:"rules"`
	Error string          `json:"error"` // "" при успехе
}

// RulesetsToText форматирует правила в редактируемый текст:
// одна строка = правило, "# " в начале — правило выключено.
func (a *App) RulesetsToText(configs []RulesetConfig) string {
	return rulesetsToText(configs)
}

// RulesetsFromText разбирает текст правил (см. ruleset_text.go). При ошибке
// Rules = nil, а Error содержит сообщение с номером строки.
func (a *App) RulesetsFromText(text string) RulesetTextResult {
	rules, errMsg := parseRulesetsText(text)
	return RulesetTextResult{Rules: rules, Error: errMsg}
}

// RulesetGroups возвращает список доступных групп правил для автоподсказок.
type RulesetGroups struct {
	Geosite []string `json:"geosite"`
	Geoip   []string `json:"geoip"`
}

// GetRulesetStatus возвращает статус загруженных правил.
func (a *App) GetRulesetStatus() RulesetStatus {
	if a.ruleset == nil {
		return RulesetStatus{}
	}
	last := a.ruleset.LastUpdate()
	return RulesetStatus{
		Loaded:     a.ruleset.Loaded(),
		LastUpdate: last.UnixMilli(),
	}
}

// GetRulesetGroups возвращает список доступных групп правил (геосайтов и геоIP).
// Возвращает пустые списки если правила ещё не загружены.
func (a *App) GetRulesetGroups() RulesetGroups {
	if a.ruleset == nil {
		return RulesetGroups{}
	}
	geosite, geoip := a.ruleset.ListGroups()
	return RulesetGroups{
		Geosite: geosite,
		Geoip:   geoip,
	}
}

// UpdateRulesets скачивает и перечитывает geosite.dat / geoip.dat.
// Возвращает "" при успехе, иначе текст ошибки.
func (a *App) UpdateRulesets() string {
	if a.ruleset == nil {
		return "роутинг не инициализирован"
	}
	cfg := a.getCfg()
	// Опция «через туннель» — применяем текущее значение и проверяем туннель.
	a.ruleset.SetViaTunnel(cfg.RulesViaTunnel)
	if cfg.RulesViaTunnel && !WGTunnelActive() {
		return "Опция «через туннель» включена, но туннель не активен. Подключите туннель или отключите опцию."
	}
	if err := a.ruleset.UpdateRulesets(); err != nil {
		a.routingLog("Маршрутизация: ошибка обновления правил: "+err.Error(), "error")
		return err.Error()
	}
	// Применяем правила к работающему прокси.
	if a.proxy != nil {
		a.applyRouting()
		a.routingLog(fmt.Sprintf("Маршрутизация: применено %d правил к прокси.", len(a.getCfg().Rulesets)), "info")
	}
	a.routingLog("Маршрутизация: правила обновлены.", "success")
	return ""
}

// EnsureRulesetsLoaded гарантирует, что правила загружены (из кеша или сети).
// Возвращает "" при успехе или когда роутинг не настроен.
// Если настроены только встроенные (inline) правила — domain:/keyword:/regex:/
// cidr:/ip: — скачивание дата-файлов не требуется и не выполняется.
func (a *App) EnsureRulesetsLoaded() string {
	if a.ruleset == nil {
		return ""
	}
	configs := a.getCfg().Rulesets
	if len(configs) == 0 {
		return ""
	}
	if needsDownloadedRulesets(configs) {
		if err := a.ruleset.EnsureLoaded(); err != nil {
			return err.Error()
		}
	}
	if a.proxy != nil {
		a.applyRouting()
	}
	if n := len(configs); n > 0 {
		a.routingLog(fmt.Sprintf("Маршрутизация: правила загружены, применено %d правил к прокси.", n), "info")
	}
	return ""
}

// ── Deploy API ────────────────────────────────────────────────────────────────

type FingerprintResult struct {
	OK          bool   `json:"ok"`
	Fingerprint string `json:"fingerprint"`
	Error       string `json:"error"`
}

// sshExecStream запускает команду и читает вывод построчно в реальном времени
func sshExecStream(client *ssh.Client, cmd string, onLine func(string)) error {
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	pr, pw := io.Pipe()
	sess.Stdout = pw
	sess.Stderr = pw

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		var line strings.Builder
		for {
			n, readErr := pr.Read(buf)
			for _, b := range buf[:n] {
				if b == '\n' {
					onLine(line.String())
					line.Reset()
				} else {
					line.WriteByte(b)
				}
			}
			if readErr != nil {
				if line.Len() > 0 {
					onLine(line.String())
				}
				break
			}
		}
	}()

	runErr := sess.Run(cmd)
	pw.Close()
	<-done
	return runErr
}

func (a *App) DeployGetFingerprint(ip, port string) FingerprintResult {
	portN, _ := strconv.Atoi(port)
	if portN == 0 {
		portN = 22
	}

	var hostKey ssh.PublicKey
	config := &ssh.ClientConfig{
		User: "probe",
		Auth: []ssh.AuthMethod{},
		HostKeyCallback: func(h string, remote net.Addr, key ssh.PublicKey) error {
			hostKey = key
			return fmt.Errorf("key captured")
		},
		Timeout: 10 * time.Second,
	}

	addr, err := deployHostPort(ip, strconv.Itoa(portN))
	if err != nil {
		return FingerprintResult{Error: err.Error()}
	}
	c, _ := ssh.Dial("tcp", addr, config)
	if c != nil {
		c.Close()
	}

	if hostKey == nil {
		return FingerprintResult{Error: "не удалось получить ключ хоста"}
	}

	raw := hostKey.Marshal()
	digest := sha256.Sum256(raw)
	pairs := make([]string, 32)
	for i, b := range digest {
		pairs[i] = fmt.Sprintf("%02X", b)
	}
	fp := strings.Join(pairs, ":")
	// Сохраняем — undeploy и будущие деплои смогут использовать
	a.cfgMu.Lock()
	a.cfg.Fingerprint = fp
	a.cfgMu.Unlock()
	a.persistConfig()
	return FingerprintResult{OK: true, Fingerprint: fp}
}

func (a *App) DeployRun(ip, port, user, pwd, wgPort, wdttPort, rawPort, tunnelPwd, adminID, botToken, fingerprint string) {
	portN, _ := strconv.Atoi(port)
	if portN == 0 {
		portN = 22
	}

	fail := func(msg string) {
		a.deployLog("      ✗ "+msg, "error")
		a.deployLog("■  Деплой прерван.", "error")
		a.deployLog("─────────────────────────────────────────────────", "dim")
	}

	addr, addrErr := deployHostPort(ip, strconv.Itoa(portN))
	if addrErr != nil {
		fail(addrErr.Error())
		return
	}

	a.deployLog("─────────────────────────────────────────────────", "dim")
	a.deployLog(fmt.Sprintf("▶  SSH-деплой  %s", addr), "info")

	// Fail-closed: без отпечатка не подключаемся (защита от MITM).
	if strings.TrimSpace(fingerprint) == "" {
		fail("сначала получите fingerprint сервера (кнопка проверки)")
		return
	}

	// ── Шаг 1: SSH подключение ───────────────────────────────────────────────
	a.deployLog(fmt.Sprintf("[1/4] Подключаюсь %s@%s...", user, addr), "info")
	sshCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pwd)},
		HostKeyCallback: sshHostKeyCallback(fingerprint),
		Timeout:         15 * time.Second,
	}
	client, err := ssh.Dial("tcp", addr, sshCfg)
	if err != nil {
		fail("SSH: " + err.Error())
		return
	}
	defer client.Close()
	a.deployLog("      ✔ Подключено.", "success")

	// Загрузка через stdin SSH
	uploadData := func(data []byte, remotePath string) bool {
		sess, e := client.NewSession()
		if e != nil {
			fail("SSH сессия: " + e.Error())
			return false
		}
		defer sess.Close()
		sess.Stdin = strings.NewReader(string(data))
		var eb strings.Builder
		sess.Stderr = &eb
		if e := sess.Run("cat > " + remotePath); e != nil {
			fail(fmt.Sprintf("Загрузка %s: %s %s", remotePath, e.Error(), eb.String()))
			return false
		}
		return true
	}

	// ── Шаг 2: Получаем бинарник сервера ─────────────────────────────────────
	a.deployLog("[2/4] Подготовка wdtt-server...", "info")
	var serverData []byte
	if len(a.serverBinary) > 64 {
		// Используем встроенный бинарник (amd64)
		serverData = a.serverBinary
		a.deployLog(fmt.Sprintf("      ✔ Встроенный бинарник (%d KB).", len(serverData)/1024), "success")
	} else {
		fail("Встроенный wdtt-server не найден — пересоберите приложение")
		return
	}

	// ── Шаг 3: Загружаем файлы на VPS ───────────────────────────────────────
	a.deployLog("[3/4] Загружаю файлы на VPS...", "info")

	// Берём встроенный deploy.sh — сеть наружу для этого больше не нужна
	if len(a.deployScript) < 64 {
		fail("Встроенный deploy.sh не найден — пересоберите приложение")
		return
	}
	scriptData := bytes.ReplaceAll(a.deployScript, []byte("\r\n"), []byte("\n")) // страховка от CRLF на случай кривого checkout

	if !uploadData(serverData, "/tmp/wdtt-server") {
		return
	}
	a.deployLog("      ✔ wdtt-server → /tmp/wdtt-server", "success")

	if !uploadData(scriptData, "/tmp/deploy.sh") {
		return
	}
	a.deployLog("      ✔ deploy.sh → /tmp/deploy.sh", "success")

	// ── Шаг 4: Запускаем deploy.sh ──────────────────────────────────────────
	a.deployLog("[4/4] Запускаю deploy.sh...", "info")

	// Валидация — пароль туннеля обязателен
	if tunnelPwd == "" {
		a.deployLog("      ✗ Укажите пароль туннеля!", "error")
		a.deployLog("■  Деплой прерван.", "error")
		a.deployLog("─────────────────────────────────────────────────", "dim")
		return
	}

	// Валидация портов и аргументов — защита от инъекции в bash-команду.
	wgP, ok1 := validPort(wgPort)
	wdttP, ok2 := validPort(wdttPort)
	rawP, ok3 := validPort(rawPort)
	sshP, ok4 := validPort(strconv.Itoa(portN))
	if !ok1 || !ok2 || !ok3 || !ok4 {
		fail("некорректный порт (ожидается 1–65535)")
		return
	}
	if adminID != "" && !reAdminID.MatchString(adminID) {
		fail("admin ID должен быть числом")
		return
	}
	if botToken != "" && !reBotToken.MatchString(botToken) {
		fail("bot token имеет неверный формат")
		return
	}

	// Формируем WDTT_ARGS — только флаги поддерживаемые сервером
	// -dns не поддерживается текущей версией wdtt-server
	wdttArgParts := []string{"-password " + tunnelPwd}
	if adminID != "" {
		wdttArgParts = append(wdttArgParts, "-admin "+adminID)
	}
	if botToken != "" {
		wdttArgParts = append(wdttArgParts, "-bot-token "+botToken)
	}
	wdttArgs := strings.Join(wdttArgParts, " ")

	deployCmd := fmt.Sprintf(
		"chmod +x /tmp/wdtt-server /tmp/deploy.sh && WDTT_ARGS=%s WDTT_DTLS_PORT=%s WDTT_WG_PORT=%s WDTT_RAW_PORT=%s WDTT_SSH_PORT=%s bash /tmp/deploy.sh 2>&1",
		shellQuote(wdttArgs), wdttP, wgP, rawP, sshP,
	)

	runErr := sshExecStream(client, deployCmd, func(line string) {
		ll := strings.ToLower(line)
		switch {
		case strings.Contains(line, "✅") || strings.Contains(line, "✓") ||
			strings.Contains(ll, "успешно") || strings.Contains(ll, "active"):
			a.deployLog("  "+line, "success")
		case strings.Contains(line, "✗") || strings.Contains(ll, "error") ||
			strings.Contains(ll, "failed"):
			a.deployLog("  "+line, "error")
		case strings.Contains(line, "⚠") || strings.Contains(ll, "warn"):
			a.deployLog("  "+line, "warn")
		default:
			a.deployLog("  "+line, "dim")
		}
	})

	if runErr != nil {
		a.deployLog("■  Деплой завершён с ошибками.", "error")
	} else {
		endpoint := addr
		if h, _, err := net.SplitHostPort(addr); err == nil {
			endpoint = net.JoinHostPort(h, wdttP)
		}
		a.deployLog(fmt.Sprintf("■  Деплой успешно завершён  →  %s", endpoint), "success")
	}
	a.deployLog("─────────────────────────────────────────────────", "dim")
}

func (a *App) UndeployRun(ip, port, user, pwd, wgPort, wdttPort, fingerprint string) {
	portN, _ := strconv.Atoi(port)
	if portN == 0 {
		portN = 22
	}

	addr, addrErr := deployHostPort(ip, strconv.Itoa(portN))
	if addrErr != nil {
		a.deployLog("      ✗ "+addrErr.Error(), "error")
		return
	}

	a.deployLog("─────────────────────────────────────────────────", "dim")
	a.deployLog(fmt.Sprintf("▶  Удаление wdtt-server  %s", addr), "warn")

	if strings.TrimSpace(fingerprint) == "" {
		a.deployLog("      ✗ Нет fingerprint сервера — операция прервана (защита от MITM).", "error")
		return
	}

	sshCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pwd)},
		HostKeyCallback: sshHostKeyCallback(fingerprint),
		Timeout:         15 * time.Second,
	}
	client, err := ssh.Dial("tcp", addr, sshCfg)
	if err != nil {
		a.deployLog("      ✗ SSH: "+err.Error(), "error")
		return
	}
	defer client.Close()
	a.deployLog("      ✔ Подключено.", "success")

	// Берём встроенный deploy.sh — сеть наружу для этого больше не нужна
	if len(a.deployScript) < 64 {
		a.deployLog("      ✗ Встроенный deploy.sh не найден — пересоберите приложение", "error")
		return
	}
	scriptData := bytes.ReplaceAll(a.deployScript, []byte("\r\n"), []byte("\n")) // страховка от CRLF на случай кривого checkout

	sess, err := client.NewSession()
	if err != nil {
		a.deployLog("      ✗ SSH-сессия: "+err.Error(), "error")
		return
	}
	sess.Stdin = strings.NewReader(string(scriptData))
	sess.Run("cat > /tmp/deploy.sh")
	sess.Close()

	wgP, ok1 := validPort(wgPort)
	wdttP, ok2 := validPort(wdttPort)
	sshP, ok3 := validPort(strconv.Itoa(portN))
	if !ok1 || !ok2 || !ok3 {
		a.deployLog("      ✗ некорректный порт (ожидается 1–65535)", "error")
		return
	}

	uninstallCmd := fmt.Sprintf(
		"WDTT_DTLS_PORT=%s WDTT_WG_PORT=%s WDTT_SSH_PORT=%s bash /tmp/deploy.sh uninstall 2>&1",
		wdttP, wgP, sshP,
	)
	sshExecStream(client, uninstallCmd, func(line string) {
		a.deployLog("  "+line, "dim")
	})

	a.deployLog("■  Удаление завершено.", "warn")
	a.deployLog("─────────────────────────────────────────────────", "dim")
}

func (a *App) PatchWgConfig(conf, endpoint string) string {
	lines := strings.Split(conf, "\n")
	out := make([]string, 0, len(lines))
	ef, mf := false, false
	for _, line := range lines {
		low := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(low, "endpoint") {
			out = append(out, "Endpoint = "+endpoint)
			ef = true
		} else if strings.HasPrefix(low, "mtu") {
			out = append(out, "MTU = 1280")
			mf = true
		} else {
			out = append(out, line)
		}
	}
	if !ef {
		out = append(out, "Endpoint = "+endpoint)
	}
	result := strings.Join(out, "\n")
	if !mf {
		result = strings.Replace(result, "[Interface]", "[Interface]\nMTU = 1280", 1)
	}
	return result
}

// ── Диалог открытия файла ─────────────────────────────────────────────────────

func (a *App) OpenFileDialog(title string) string {
	path, _ := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: title,
		Filters: []runtime.FileFilter{
			{DisplayName: "WireGuard", Pattern: "*.conf"},
			{DisplayName: "All Files", Pattern: "*.*"},
		},
	})
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

func (a *App) SaveWgConfig(content string) bool {
	path, _ := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Сохранить WireGuard конфиг",
		DefaultFilename: "wg-turn.conf",
		Filters: []runtime.FileFilter{
			{DisplayName: "WireGuard", Pattern: "*.conf"},
		},
	})
	if path == "" {
		return false
	}
	return writeWgConfigFile(path, content) == nil
}

func (a *App) SaveFileDialog(content string) bool {
	path, _ := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Сохранить лог (без секретов)",
		DefaultFilename: "wdtt_log.txt",
		Filters: []runtime.FileFilter{
			{DisplayName: "Text", Pattern: "*.txt"},
		},
	})
	if path == "" {
		return false
	}
	return writeLogExport(path, content) == nil
}

// writeLogExport — единственная точка записи лога: контрольные символы
// вычищаются, санитайзер применяется непосредственно перед записью и только
// здесь. Конфиг WireGuard и настройки пишутся другими функциями, чтобы
// санитайзер их никогда не касался. []byte(валидная строка) — это UTF-8.
func writeLogExport(path, content string) error {
	text := sanitizeLogExport(cleanLogText(content))
	return os.WriteFile(path, []byte(text), 0644)
}

// writeWgConfigFile пишет полный .conf без изменений.
func writeWgConfigFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0600)
}

// writeConfigFile пишет экспорт настроек без изменений.
func writeConfigFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0600)
}

// ── Импорт / экспорт конфигурации ─────────────────────────────────────────────

// ExportConfig возвращает текущую конфигурацию в виде JSON-строки
// (pretty-printed, как в windtt_config.json).
func (a *App) ExportConfig() string {
	data, err := json.MarshalIndent(a.getCfg(), "", "  ")
	if err != nil {
		a.log("⚠ Не удалось сериализовать конфиг для экспорта: "+err.Error(), "warn")
		return ""
	}
	return string(data)
}

// SaveConfigResult — результат экспорта конфигурации для фронтенда. Canceled
// отличает отмену диалога от ошибки записи (раньше обе давали false).
type SaveConfigResult struct {
	OK       bool   `json:"ok"`
	Canceled bool   `json:"canceled"`
	Error    string `json:"error"`
}

// SaveConfigDialog сохраняет JSON-конфигурацию через системный диалог
// (права 0600 — файл содержит секреты).
func (a *App) SaveConfigDialog(content string) SaveConfigResult {
	path, _ := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Экспорт конфигурации",
		DefaultFilename: "windtt_config.json",
		Filters: []runtime.FileFilter{
			{DisplayName: "JSON", Pattern: "*.json"},
		},
	})
	if path == "" {
		return SaveConfigResult{Canceled: true}
	}
	if err := writeConfigFile(path, content); err != nil {
		a.log("⚠ Не удалось сохранить конфиг: "+err.Error(), "warn")
		return SaveConfigResult{Error: err.Error()}
	}
	return SaveConfigResult{OK: true}
}

// ImportResult — результат импорта конфигурации для фронтенда.
type ImportResult struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error"`
	Config Config `json:"config"`
}

// applyImportedConfigLocked подставляет импортированный конфиг, сохраняя
// текущий DeviceID (он присваивается сервером и вряд ли подходит из чужого
// файла), и мигрирует легаси-поля в профиль. Вызывается с взятым cfgMu.
func (a *App) applyImportedConfigLocked(imported Config) {
	imported.DeviceID = a.cfg.DeviceID
	imported.ConnMode = normalizeConnMode(imported.ConnMode)
	imported.RawPort = normalizeRawPort(imported.RawPort)
	imported.VKAuth = normalizeVKAuth(imported.VKAuth)
	imported.AccountPerHash = normalizeAccountPerHash(imported.AccountPerHash)
	// The VK session cookie is not part of the export; never import the UI hint.
	imported.VKLoggedIn = false
	for i := range imported.Profiles {
		imported.Profiles[i].ConnMode = normalizeConnMode(imported.Profiles[i].ConnMode)
	}
	a.cfg = imported
	// Легаси-конфиг (поля vk/srv/sec без profiles) мигрируем в профиль сразу,
	// иначе список профилей появился бы только после перезапуска.
	a.migrateLegacyProfileLocked()
}

// ImportConfig открывает диалог выбора JSON-файла, парсит его и заменяет
// текущую конфигурацию. Текущий DeviceID сохраняется — он присваивается
// сервером и вряд ли подходит из импортированного файла. После импорта
// правила маршрутизации применяются к работающему прокси.
func (a *App) ImportConfig() ImportResult {
	path, _ := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Импорт конфигурации",
		Filters: []runtime.FileFilter{
			{DisplayName: "JSON", Pattern: "*.json"},
			{DisplayName: "All Files", Pattern: "*.*"},
		},
	})
	if path == "" {
		return ImportResult{}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ImportResult{OK: false, Error: "Не удалось прочитать файл: " + err.Error()}
	}
	var imported Config
	imported.VKTeams = true // отсутствие ключа в старом конфиге = VK Teams
	if err := json.Unmarshal(data, &imported); err != nil {
		return ImportResult{OK: false, Error: "Некорректный JSON конфигурации: " + err.Error()}
	}
	a.cfgMu.Lock()
	a.applyImportedConfigLocked(imported)
	a.cfgMu.Unlock()
	if err := a.persistConfig(); err != nil {
		return ImportResult{OK: false, Error: err.Error()}
	}
	a.applyRouting()
	a.routingLog("Конфигурация импортирована.", "info")
	return ImportResult{OK: true, Config: a.getCfg()}
}

// ── Platform-specific ─────────────────────────────────────────────────────────

// sysProcAttr определён в отдельных файлах: syscall_windows.go / syscall_unix.go
// (используем build tags для разделения платформ)
