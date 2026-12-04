package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestVKOKEndpoint(t *testing.T) {
	cases := []struct {
		raw, want string
	}{
		{"https://calls.okcdn.ru/", "https://calls.okcdn.ru/fb.do"},
		{"https://api.ok.ru", "https://api.ok.ru/fb.do"},
		{"https://calls.okcdn.ru.evil.example/", "https://calls.okcdn.ru/fb.do"},
		{"http://calls.okcdn.ru/", "https://calls.okcdn.ru/fb.do"},
		{"", "https://calls.okcdn.ru/fb.do"},
	}
	for _, c := range cases {
		if got := vkOKEndpoint(c.raw); got != c.want {
			t.Errorf("vkOKEndpoint(%q) = %q, want %q", c.raw, got, c.want)
		}
	}
}

func TestParseVkTurnServer(t *testing.T) {
	raw := `{"username":"u","credential":"p","urls":["turn:1.2.3.4:3478?transport=udp"]}`
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	creds, ok := parseVkTurnServer(m)
	if !ok || creds.User != "u" || creds.Pass != "p" || len(creds.URLs) != 1 {
		t.Fatalf("parseVkTurnServer = %+v, %v", creds, ok)
	}
	if _, ok := parseVkTurnServer(map[string]interface{}{"username": "u"}); ok {
		t.Fatal("incomplete turn_server accepted")
	}
}

func TestVKAPIError(t *testing.T) {
	raw := `{"error":{"error_code":5,"error_msg":"token expired"}}`
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	if got := vkAPIError(m); got != "5 token expired" {
		t.Errorf("vkAPIError = %q", got)
	}
	if got := vkAPIError(map[string]interface{}{}); got != "" {
		t.Errorf("vkAPIError empty = %q", got)
	}
}

func TestStripVKCallLink(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"https://vk.com/call/join/abc?x=1", "abc"},
		{"m.vk.ru/call/join/def#frag", "def"},
		{"  <abc123>  ", "abc123"},
	}
	for _, c := range cases {
		if got := stripVKCallLink(c.in); got != c.want {
			t.Errorf("stripVKCallLink(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestVKCallHashFromStartResponse(t *testing.T) {
	hash, err := vkCallHashFromStartResponse(map[string]interface{}{
		"response": map[string]interface{}{"join_link": "https://vk.com/call/join/abcdefghijklmnop"},
	})
	if err != nil || hash != "abcdefghijklmnop" {
		t.Fatalf("hash=%q err=%v", hash, err)
	}
	if _, err := vkCallHashFromStartResponse(map[string]interface{}{
		"response": map[string]interface{}{"join_link": "https://vk.com/call/join/short"},
	}); err == nil {
		t.Fatal("short join link accepted")
	}
	if _, err := vkCallHashFromStartResponse(map[string]interface{}{
		"error": map[string]interface{}{"error_code": 10, "error_msg": "Internal server error"},
	}); err == nil {
		t.Fatal("API error accepted")
	}
}

func TestClassifyVkCallPreview(t *testing.T) {
	cases := []struct {
		resp map[string]interface{}
		err  error
		want vkCallState
	}{
		{map[string]interface{}{"response": map[string]interface{}{}}, nil, vkCallAlive},
		{map[string]interface{}{"error": map[string]interface{}{"error_code": 951, "error_msg": "not found"}}, nil, vkCallEnded},
		{map[string]interface{}{"error": map[string]interface{}{"error_code": 9005, "error_msg": "ended"}}, nil, vkCallEnded},
		{map[string]interface{}{"error": map[string]interface{}{"error_code": 5, "error_msg": "auth"}}, nil, vkCallUnknown},
		{map[string]interface{}{"error": map[string]interface{}{"error_code": 1, "error_msg": "finished"}}, nil, vkCallEnded},
		{nil, errors.New("network"), vkCallUnknown},
	}
	for _, c := range cases {
		if got := classifyVkCallPreview(c.resp, c.err); got != c.want {
			t.Errorf("classifyVkCallPreview(%v,%v)=%v, want %v", c.resp, c.err, got, c.want)
		}
	}
}

func TestVKInternalServerError(t *testing.T) {
	if !vkInternalServerError(errors.New("calls.start: 10 Internal server error")) {
		t.Fatal("internal error not detected")
	}
	if vkInternalServerError(errors.New("calls.start: 5 auth")) {
		t.Fatal("auth error treated as retryable")
	}
}

func TestVKHashList(t *testing.T) {
	got := vkHashList("abc12345, https://vk.com/call/join/def67890\nabc12345")
	if len(got) != 2 || got[0] != "abc12345" || got[1] != "def67890" {
		t.Fatalf("vkHashList = %v", got)
	}
}

func TestScrubVKSecrets(t *testing.T) {
	token := "uumk4Qa9pmeRw72Bo4hzvloCFFknnv6UZ8XZW2YlEuHNu4t6Q9izt41pdbtJfP"
	got := scrubVKSecrets(`100 PARAM session_data [{"auth_token":"` + token + `"}]`)
	if got == "" || strings.Contains(got, token) {
		t.Fatalf("token not scrubbed: %s", got)
	}
}

func TestAccountDeviceIDDeterministic(t *testing.T) {
	a := &App{}
	a.cfg.DeviceID = "dev-1"
	first := a.accountDeviceID("abc")
	second := a.accountDeviceID("abc")
	if first != second {
		t.Fatalf("accountDeviceID not deterministic: %q != %q", first, second)
	}
	if first == a.accountDeviceID("def") {
		t.Fatal("accountDeviceID ignores the call link")
	}
}
