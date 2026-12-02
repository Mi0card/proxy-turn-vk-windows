package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// ── System Proxy (Windows: WinINET / macOS: networksetup) ─────────────────────

// sysProxyOverride — адреса, которые не должны идти через системный прокси.
// Формат зависит от платформы: на Windows это список, разделённый ';' с токеном
// <local>; на macOS networksetup ожидает список доменов через запятую (без
// <local>). Платформенные функции в syscall_*.go приводят к нужному виду.
const sysProxyOverride = "<local>;127.0.0.1;localhost;*.local"

// sysProxySnapshot хранит прежнее состояние системного прокси.
// Определён здесь (платформонезависимо), чтобы JSON backup/restore
// компилировались везде. Платформенные функции в syscall_*.go заполняют/
// используют поля только на своей ОС: Windows — реестр WinINET, macOS —
// настройки сетевых сервисов через networksetup (Darwin).
type sysProxySnapshot struct {
	ProxyEnable   uint32          `json:"proxy_enable"`
	ProxyServer   string          `json:"proxy_server"`
	ProxyOverride string          `json:"proxy_override"`
	AutoConfigURL string          `json:"auto_config_url"`
	HadEnable     bool            `json:"had_enable"`
	HadServer     bool            `json:"had_server"`
	HadOverride   bool            `json:"had_override"`
	HadACU        bool            `json:"had_acu"`
	Darwin        json.RawMessage `json:"darwin,omitempty"`
}

// ── Backup / restore на диск (crash-safe) ────────────────────────────────────

func (a *App) sysProxyBackupPath() string {
	return filepath.Join(a.baseDir, "system_proxy_backup.json")
}

func (a *App) saveSysProxyBackup(s sysProxySnapshot) error {
	data, _ := json.MarshalIndent(s, "", "  ")
	return os.WriteFile(a.sysProxyBackupPath(), data, 0600)
}

func (a *App) loadSysProxyBackup() (sysProxySnapshot, bool) {
	data, err := os.ReadFile(a.sysProxyBackupPath())
	if err != nil {
		return sysProxySnapshot{}, false
	}
	var s sysProxySnapshot
	if json.Unmarshal(data, &s) != nil {
		return sysProxySnapshot{}, false
	}
	return s, true
}

func (a *App) clearSysProxyBackup() {
	os.Remove(a.sysProxyBackupPath())
}

// ── Публичное API (вызывается из фронтенда через Wails) ──────────────────────

// ConfirmDialog показывает нативный OK/Cancel-диалог через рантайм Wails.
// Используется вместо JS confirm() — тот не работает в WKWebView на macOS
// (WebKit не реализует confirm()/alert()/prompt() без явного WKUIDelegate).
func (a *App) ConfirmDialog(title, message string) bool {
	btn, _ := runtime.MessageDialog(a.ctx, runtime.MessageDialogOptions{
		Type:          runtime.QuestionDialog,
		Title:         title,
		Message:       message,
		Buttons:       []string{"OK", "Отмена"},
		DefaultButton: "OK",
		CancelButton:  "Отмена",
	})
	return btn == "OK" || btn == "Yes"
}

// SystemProxyStatus возвращает текущее состояние перенаправления.
func (a *App) SystemProxyStatus() bool {
	return a.sysProxyOn.Load()
}

// SystemProxySupported сообщает фронтенду, доступна ли фича системного прокси
// на текущей ОС (только Windows — WinINET/реестр).
func (a *App) SystemProxySupported() bool {
	return sysProxySupported()
}

// SystemProxyEnable включает системный HTTP-прокси через WinINET.
// Поднимает отдельный HTTP-прокси без аутентификации на случайном порту
// и направляет WinINET на него.
// Возвращает пустую строку при успехе, иначе — текст ошибки для UI.
func (a *App) SystemProxyEnable() string {
	if a.sysProxyOn.Load() {
		return "" // уже включён
	}

	// Поднимаем отдельный листенер без auth на рандомном порту.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "не удалось открыть порт: " + err.Error()
	}
	port := ln.Addr().(*net.TCPAddr).Port
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)

	// Запускаем HTTP-прокси (без auth) на этом листенере.
	handler := newSysProxyHandler(a.proxy)
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 30 * time.Second}
	go srv.Serve(ln)
	a.sysProxyMu.Lock()
	a.sysProxyLn = ln
	a.sysProxySrv = srv
	a.sysProxyHTTP = handler
	a.sysProxyMu.Unlock()

	// cleanup закрывает листенер, сервер и пул соединений транспорта и
	// обнуляет состояние — чтобы не оставить висящий листенер/утечку.
	cleanup := func() {
		srv.Close()
		handler.Close()
		a.sysProxyMu.Lock()
		a.sysProxyLn, a.sysProxySrv, a.sysProxyHTTP = nil, nil, nil
		a.sysProxyMu.Unlock()
	}

	// Снимаем текущее состояние WinINET — для восстановления при отключении/крэше.
	cur, err := sysProxyRead()
	if err != nil {
		cleanup()
		return "чтение настроек прокси: " + err.Error()
	}
	if err := a.saveSysProxyBackup(cur); err != nil {
		cleanup()
		return "сохранение бэкапа: " + err.Error()
	}

	if err := sysProxyApplyStatic(proxyAddr, sysProxyOverride); err != nil {
		cleanup()
		// Частично применённые настройки могли остаться — откатываем к снятому
		// состоянию. Если откат не удался, бэкап НЕ удаляем: его подхватит
		// восстановление при следующем старте.
		if rerr := sysProxyRestore(cur); rerr != nil {
			a.socksLog("⚠ Не удалось откатить настройки прокси: "+rerr.Error()+". Бэкап сохранён для восстановления при старте.", "error")
		} else {
			a.clearSysProxyBackup()
		}
		return "применение: " + err.Error()
	}

	a.sysProxyOn.Store(true)

	a.socksLog(fmt.Sprintf("🌐 Системный прокси включён → %s (порт %d, без auth)", proxyAddr, port), "success")

	if !WGTunnelActive() {
		a.socksLog("⚠ Туннель не активен — браузеры не смогут загружать страницы, пока туннель не будет запущен.", "warn")
	}

	runtime.EventsEmit(a.ctx, "sysproxy:status", true)
	return ""
}

// SystemProxyDisable снимает системный прокси и восстанавливает прежние настройки.
// Безопасно вызывать, даже если прокси не был включён (no-op).
func (a *App) SystemProxyDisable() {
	// Закрываем отдельный листенер системного прокси.
	a.sysProxyMu.Lock()
	srv := a.sysProxySrv
	ln := a.sysProxyLn
	handler := a.sysProxyHTTP
	a.sysProxySrv = nil
	a.sysProxyLn = nil
	a.sysProxyHTTP = nil
	a.sysProxyMu.Unlock()
	if srv != nil {
		srv.Close() // прерывает все in-flight соединения
	}
	if ln != nil {
		ln.Close()
	}
	handler.Close() // закрывает idle-коннекты пула (srv.Close() их не трогает)

	if s, ok := a.loadSysProxyBackup(); ok {
		if err := sysProxyRestore(s); err != nil {
			a.socksLog("⚠ Не удалось восстановить настройки системного прокси: "+err.Error()+". Бэкап сохранён.", "error")
		} else {
			a.clearSysProxyBackup()
		}
	}
	wasOn := a.sysProxyOn.Swap(false)

	if wasOn {
		a.socksLog("Системный прокси выключен, настройки восстановлены.", "warn")
	}
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "sysproxy:status", false)
	}
}
