//go:build darwin

package main

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/progrium/darwinkit/dispatch"
	"github.com/progrium/darwinkit/macos/appkit"
	"github.com/progrium/darwinkit/macos/foundation"
	"github.com/progrium/darwinkit/macos/webkit"
	"github.com/progrium/darwinkit/objc"
)

// openVkLoginWebView mirrors the Windows login window using WKWebView. The
// default WKWebsiteDataStore is persistent, so the VK session survives restarts.
func openVkLoginWebView(baseDir string) (string, error) {
	_ = baseDir

	var once sync.Once
	resultCh := make(chan string, 1)
	done := func(result string) {
		once.Do(func() { resultCh <- result })
	}

	dispatch.MainQueue().DispatchAsync(func() {
		defer func() {
			if rec := recover(); rec != nil {
				done(fmt.Sprintf("error:VK login window: %v", rec))
			}
		}()
		w := appkit.NewWindowWithSize(480, 720)
		objc.Retain(&w)
		w.SetTitle("WinDTT - вход в VK")
		w.Center()

		closeWindow := func() {
			dispatch.MainQueue().DispatchAsync(func() { w.Close() })
		}

		delegate := &appkit.WindowDelegate{}
		delegate.SetWindowWillClose(func(notification foundation.Notification) {
			done("error:cancelled")
		})
		w.SetDelegate(delegate)

		configuration := webkit.NewWebViewConfiguration()
		script := webkit.NewUserScriptWithSourceInjectionTimeForMainFrameOnly(
			vkLoginBridgeShimJS+vkLoginJS,
			webkit.UserScriptInjectionTimeAtDocumentStart,
			true,
		)
		configuration.UserContentController().AddUserScript(script)

		view := webkit.NewWebViewWithFrameConfiguration(foundation.Rect{}, configuration)
		webkit.AddScriptMessageHandler(view, "wdttVkToken", func(message objc.Object) {
			done(strings.TrimSpace(message.Description()))
			closeWindow()
		})
		webkit.AddScriptMessageHandler(view, "wdttVkError", func(message objc.Object) {
			done("error:" + message.Description())
			closeWindow()
		})

		w.SetContentView(view)
		w.MakeKeyAndOrderFront(nil)
		webkit.LoadURL(view, "https://m.vk.ru/login")
	})

	select {
	case result := <-resultCh:
		if strings.HasPrefix(result, "error:") {
			return "", errors.New(strings.TrimPrefix(result, "error:"))
		}
		if result == "" {
			return "", errors.New("VK login cancelled")
		}
		return result, nil
	case <-time.After(10 * time.Minute):
		return "", errors.New("VK login timeout")
	}
}
