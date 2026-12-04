//go:build windows

package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	webview2 "github.com/jchv/go-webview2"
)

// openVkLoginWebView opens a persistent WebView2 profile. The session cookie
// survives restarts, so a later call can silently obtain a fresh web_token
// without showing the login form again.
func openVkLoginWebView(baseDir string) (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  filepath.Join(baseDir, "webview2_vk"),
		WindowOptions: webview2.WindowOptions{
			Title:  "WinDTT - вход в VK",
			Width:  480,
			Height: 720,
			Center: true,
		},
	})
	if w == nil {
		return "", errors.New("webview2 недоступен")
	}

	var once sync.Once
	resultCh := make(chan string, 1)
	finish := func(result string) {
		once.Do(func() {
			resultCh <- result
			w.Destroy()
		})
	}

	if err := w.Bind("wdttVkToken", func(token string) {
		finish(strings.TrimSpace(token))
	}); err != nil {
		w.Destroy()
		return "", fmt.Errorf("VK login bind: %w", err)
	}
	if err := w.Bind("wdttVkError", func(msg string) {
		finish("error:" + msg)
	}); err != nil {
		w.Destroy()
		return "", fmt.Errorf("VK login bind: %w", err)
	}
	w.Init(vkLoginJS)
	// Upstream logs in through m.vk.ru; the session cookie then covers
	// login.vk.ru (which mints the web_token used by the VK API).
	w.Navigate("https://m.vk.ru/login")
	w.Run()

	finish("error:cancelled")
	result := <-resultCh
	if strings.HasPrefix(result, "error:") {
		return "", errors.New(strings.TrimPrefix(result, "error:"))
	}
	if result == "" {
		return "", errors.New("VK login cancelled")
	}
	return result, nil
}
