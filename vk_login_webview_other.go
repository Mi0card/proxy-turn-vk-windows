//go:build !windows && !darwin

package main

import "errors"

func openVkLoginWebView(baseDir string) (string, error) {
	return "", errors.New("VK login is supported on Windows and macOS only")
}
