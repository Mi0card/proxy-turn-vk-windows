package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	vkTokenTTL     = 30 * time.Minute
	vkCredsTTL     = 9 * time.Minute
	vkAPIVersion   = "5.275"
	vkOKAppKey     = "CGMMEJLGDIHBABABA"
	vkOKDefaultURL = "https://calls.okcdn.ru/"
)

type vkTurnCreds struct {
	User      string
	Pass      string
	URLs      []string
	ExpiresAt time.Time
}

type vkAuthState struct {
	mu       sync.Mutex
	baseDir  string
	token    string
	tokenAt  time.Time
	loginCh  chan struct{}
	creds    map[string]vkTurnCreds
	inflight map[string]chan struct{}
	client   *http.Client
}

type vkTurnCredsPayload struct {
	User string   `json:"u"`
	Pass string   `json:"p"`
	URLs []string `json:"urls"`
}

type vkCallState int

const (
	vkCallUnknown vkCallState = iota
	vkCallAlive
	vkCallEnded
)

type vkCredsPrep struct {
	File  string
	Live  []string
	Ended []string
}

type VkGenerateResult struct {
	OK      bool     `json:"ok"`
	Hashes  []string `json:"hashes"`
	Error   string   `json:"error,omitempty"`
	Warning string   `json:"warning,omitempty"`
}

func newVkAuthState(baseDir string) *vkAuthState {
	return &vkAuthState{
		baseDir:  baseDir,
		creds:    make(map[string]vkTurnCreds),
		inflight: make(map[string]chan struct{}),
		client: &http.Client{
			Timeout: 12 * time.Second,
		},
	}
}

func (a *App) vkState() *vkAuthState {
	a.vkInitMu.Lock()
	defer a.vkInitMu.Unlock()
	if a.vkAuth == nil {
		a.vkAuth = newVkAuthState(a.baseDir)
	}
	return a.vkAuth
}

// VkEnsureLogin opens the VK login window only when there is no valid token.
// The frontend calls it before starting an account-mode tunnel.
func (a *App) VkEnsureLogin() string {
	if _, err := a.ensureVkToken(context.Background()); err != nil {
		return err.Error()
	}
	return ""
}

// VkAuthStatus reports whether a token is currently cached and whether the
// user has ever completed a login (the cookie itself lives in the WebView).
func (a *App) VkAuthStatus() map[string]interface{} {
	st := a.vkState()
	st.mu.Lock()
	loggedIn := st.token != "" && time.Since(st.tokenAt) < vkTokenTTL
	st.mu.Unlock()
	cfg := a.getCfg()
	return map[string]interface{}{
		"logged_in":        loggedIn,
		"ever_logged_in":   cfg.VKLoggedIn,
		"account_per_hash": normalizeAccountPerHash(cfg.AccountPerHash),
	}
}

func (a *App) ensureVkToken(ctx context.Context) (string, error) {
	st := a.vkState()
	st.mu.Lock()
	if st.token != "" && time.Since(st.tokenAt) < vkTokenTTL {
		token := st.token
		st.mu.Unlock()
		return token, nil
	}
	if ch := st.loginCh; ch != nil {
		st.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return "", ctx.Err()
		}
		st.mu.Lock()
		token := st.token
		valid := token != "" && time.Since(st.tokenAt) < vkTokenTTL
		st.mu.Unlock()
		if valid {
			return token, nil
		}
		return "", fmt.Errorf("VK login did not complete")
	}
	ch := make(chan struct{})
	st.loginCh = ch
	st.mu.Unlock()

	token, err := openVkLoginWebView(st.baseDir)

	st.mu.Lock()
	if err == nil && strings.TrimSpace(token) != "" {
		st.token = strings.TrimSpace(token)
		st.tokenAt = time.Now()
	}
	st.loginCh = nil
	close(ch)
	st.mu.Unlock()

	if err != nil {
		return "", err
	}
	if strings.TrimSpace(token) == "" {
		return "", fmt.Errorf("VK login returned an empty token")
	}
	a.cfgMu.Lock()
	a.cfg.VKLoggedIn = true
	a.cfgMu.Unlock()
	a.persistConfig()
	return st.token, nil
}

type vkCredsFilePayload struct {
	Hashes map[string]vkTurnCredsPayload `json:"hashes"`
}

// prepareVkCreds fetches TURN credentials for every call link and separates
// confirmed-ended calls from live ones. Live links get a creds file for
// go_client; transient failures stay in Live and are retried at runtime.
func (a *App) prepareVkCreds(rawHashes string) (vkCredsPrep, error) {
	hashes := vkHashList(rawHashes)
	prep := vkCredsPrep{}
	if len(hashes) == 0 {
		return prep, nil
	}
	token, tokenErr := a.ensureVkToken(context.Background())
	if tokenErr != nil {
		return prep, tokenErr
	}
	type result struct {
		hash  string
		creds vkTurnCreds
		state vkCallState
		err   error
	}
	results := make(chan result, len(hashes))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, h := range hashes {
		h := h
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			creds, err := a.fetchVkTurnCreds(context.Background(), h)
			if err == nil {
				results <- result{hash: h, creds: creds, state: vkCallAlive}
				return
			}
			state := a.vkCheckCall(context.Background(), token, h)
			if state == vkCallAlive {
				// One immediate retry for a transient join/API failure.
				creds, retryErr := a.fetchVkTurnCreds(context.Background(), h)
				if retryErr == nil {
					results <- result{hash: h, creds: creds, state: vkCallAlive}
					return
				}
				err = retryErr
			}
			results <- result{hash: h, state: state, err: err}
		}()
	}
	wg.Wait()
	close(results)

	byHash := make(map[string]result, len(hashes))
	for r := range results {
		byHash[r.hash] = r
	}
	payload := vkCredsFilePayload{Hashes: make(map[string]vkTurnCredsPayload)}
	firstErr := error(nil)
	for _, h := range hashes {
		r, ok := byHash[h]
		if !ok {
			continue
		}
		if r.state == vkCallEnded {
			prep.Ended = append(prep.Ended, h)
			continue
		}
		prep.Live = append(prep.Live, h)
		if r.err != nil {
			if firstErr == nil {
				firstErr = r.err
			}
			a.log("   [VK Auth] "+shortVKHash(r.hash)+": "+r.err.Error(), "warn")
			continue
		}
		payload.Hashes[h] = vkTurnCredsPayload{User: r.creds.User, Pass: r.creds.Pass, URLs: r.creds.URLs}
	}
	if len(prep.Ended) > 0 {
		a.log(fmt.Sprintf("   [VK] завершённых звонков: %d", len(prep.Ended)), "warn")
	}
	if len(prep.Live) == 0 && len(prep.Ended) > 0 {
		return prep, fmt.Errorf("все звонки VK завершены — создайте новые")
	}
	if len(payload.Hashes) == 0 {
		if firstErr != nil {
			return prep, firstErr
		}
		return prep, fmt.Errorf("не удалось получить TURN-креды VK")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return prep, fmt.Errorf("creds file: %w", err)
	}
	path := "vk-creds.json"
	if a.baseDir != "" {
		path = filepath.Join(a.baseDir, "vk-creds.json")
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		return prep, fmt.Errorf("creds file: %w", err)
	}
	prep.File = path
	a.log(fmt.Sprintf("   [VK Auth] TURN заранее получен для %d ссылок", len(payload.Hashes)), "info")
	return prep, nil
}

func (a *App) removeVkCredsFile() {
	if a.baseDir == "" {
		return
	}
	_ = os.Remove(filepath.Join(a.baseDir, "vk-creds.json"))
}

// VkGenerateHashes creates new VK calls for the active account and returns
// their join hashes. Count is clamped to 1..10; callers also cap it by the
// free profile slots.
func (a *App) VkGenerateHashes(count int) VkGenerateResult {
	cfg := a.getCfg()
	// VKTeams игнорирует VKAuth (в конфиге он остаётся account), поэтому одной
	// проверки VKAuth недостаточно: в режиме Teams звонки создаёт движок.
	if cfg.VKTeams || normalizeVKAuth(cfg.VKAuth) != "account" {
		return VkGenerateResult{Error: "сначала включите вход через аккаунт VK"}
	}
	if count < 1 {
		count = 1
	}
	if count > 10 {
		count = 10
	}
	token, err := a.ensureVkToken(context.Background())
	if err != nil {
		return VkGenerateResult{Error: err.Error()}
	}
	ctx := context.Background()
	out := make([]string, 0, count)
	var lastErr error
	for i := 0; i < count; i++ {
		if i > 0 {
			time.Sleep(3 * time.Second)
		}
		hash, err := a.vkStartCallWithRetry(ctx, token)
		if err != nil {
			lastErr = err
			break
		}
		out = append(out, hash)
		a.log(fmt.Sprintf("   [VK] создан звонок %d/%d: %s", i+1, count, shortVKHash(hash)), "success")
	}
	if len(out) == 0 {
		msg := "не удалось создать звонки VK"
		if lastErr != nil {
			msg += ": " + lastErr.Error()
		}
		return VkGenerateResult{Error: msg}
	}
	res := VkGenerateResult{OK: true, Hashes: out}
	if lastErr != nil {
		res.Warning = fmt.Sprintf("создано %d из %d: %s", len(out), count, lastErr.Error())
	}
	return res
}

func (a *App) vkStartCallWithRetry(ctx context.Context, token string) (string, error) {
	pauses := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second}
	var lastErr error
	for attempt := 0; ; attempt++ {
		hash, err := a.vkStartCall(ctx, token)
		if err == nil {
			return hash, nil
		}
		lastErr = err
		if !vkInternalServerError(err) || attempt >= len(pauses) {
			return "", lastErr
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(pauses[attempt]):
		}
	}
}

func (a *App) vkStartCall(ctx context.Context, token string) (string, error) {
	endpoint := "https://api.vk.ru/method/calls.start?v=5.199&access_token=" + url.QueryEscape(token)
	resp, err := a.vkGetJSON(ctx, endpoint)
	if err != nil {
		return "", err
	}
	return vkCallHashFromStartResponse(resp)
}

func vkCallHashFromStartResponse(resp map[string]interface{}) (string, error) {
	if e := vkAPIError(resp); e != "" {
		return "", fmt.Errorf("calls.start: %s", e)
	}
	response, _ := resp["response"].(map[string]interface{})
	join, _ := response["join_link"].(string)
	hash := stripVKCallLink(join)
	if len(hash) < 16 {
		return "", fmt.Errorf("calls.start: некорректная ссылка на звонок")
	}
	return hash, nil
}

func vkInternalServerError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "internal server error") || strings.Contains(s, "10 internal")
}

func (a *App) vkCheckCall(ctx context.Context, token, hash string) vkCallState {
	link := "https://vk.com/call/join/" + stripVKCallLink(hash)
	endpoint := "https://api.vk.ru/method/messages.getCallPreview?v=5.199&access_token=" +
		url.QueryEscape(token) + "&link=" + url.QueryEscape(link)
	resp, err := a.vkGetJSON(ctx, endpoint)
	return classifyVkCallPreview(resp, err)
}

func classifyVkCallPreview(resp map[string]interface{}, err error) vkCallState {
	if err != nil {
		return vkCallUnknown
	}
	if e := vkAPIError(resp); e != "" {
		code, hasCode := vkAPIErrorCode(resp)
		if hasCode {
			switch {
			case code == 951 || code == 954 || (code >= 9000 && code <= 9004):
				return vkCallEnded
			case code == 5:
				return vkCallUnknown
			}
		}
		low := strings.ToLower(e)
		if strings.Contains(low, "not found") || strings.Contains(low, "finished") || strings.Contains(low, "ended") {
			return vkCallEnded
		}
		return vkCallUnknown
	}
	if _, ok := resp["response"]; ok {
		return vkCallAlive
	}
	return vkCallUnknown
}

func (a *App) vkGetJSON(ctx context.Context, endpoint string) (map[string]interface{}, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.vkState().client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var out map[string]interface{}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("не JSON (%d байт)", len(body))
	}
	return out, nil
}

func vkAPIErrorCode(obj map[string]interface{}) (int, bool) {
	if obj == nil {
		return 0, false
	}
	if e, ok := obj["error"].(map[string]interface{}); ok {
		if _, ok := e["error_code"]; ok {
			return int(vkNumber(e["error_code"])), true
		}
	}
	if _, ok := obj["error_code"]; ok {
		return int(vkNumber(obj["error_code"])), true
	}
	return 0, false
}

func vkHashList(raw string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	}) {
		h := stripVKCallLink(part)
		if len(h) < 8 || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}

func (a *App) handleVkAuthRequired(gen uint64, hash string) {
	if !a.tunnelGenCurrent(gen) {
		return
	}
	creds, err := a.fetchVkTurnCreds(context.Background(), hash)
	if err != nil {
		a.log("   [VK Auth] не удалось получить TURN для "+shortVKHash(hash)+": "+err.Error(), "warn")
		a.sendTunnelCommandGen(gen, "TURN_CREDS|error:"+sanitizeVKLine(err.Error()))
		return
	}
	payload := vkTurnCredsPayload{User: creds.User, Pass: creds.Pass, URLs: creds.URLs}
	raw, err := json.Marshal(payload)
	if err != nil {
		a.sendTunnelCommandGen(gen, "TURN_CREDS|error:"+sanitizeVKLine(err.Error()))
		return
	}
	a.log("   [VK Auth] TURN получен для "+shortVKHash(hash)+" (urls="+fmt.Sprint(len(creds.URLs))+")", "info")
	a.sendTunnelCommandGen(gen, "TURN_CREDS|"+hash+"|"+base64.StdEncoding.EncodeToString(raw))
}

func (a *App) fetchVkTurnCreds(ctx context.Context, hash string) (vkTurnCreds, error) {
	st := a.vkState()
	hash = strings.TrimSpace(hash)
	st.mu.Lock()
	if c, ok := st.creds[hash]; ok && time.Now().Before(c.ExpiresAt) {
		st.mu.Unlock()
		return c, nil
	}
	if ch, ok := st.inflight[hash]; ok {
		st.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return vkTurnCreds{}, ctx.Err()
		}
		st.mu.Lock()
		c, ok := st.creds[hash]
		st.mu.Unlock()
		if ok && time.Now().Before(c.ExpiresAt) {
			return c, nil
		}
		return vkTurnCreds{}, fmt.Errorf("VK auth did not return TURN credentials")
	}
	ch := make(chan struct{})
	st.inflight[hash] = ch
	st.mu.Unlock()

	creds, err := a.fetchVkTurnCredsUncached(ctx, hash)

	st.mu.Lock()
	if err == nil {
		creds.ExpiresAt = time.Now().Add(vkCredsTTL)
		st.creds[hash] = creds
	}
	delete(st.inflight, hash)
	close(ch)
	st.mu.Unlock()
	return creds, err
}

func (a *App) fetchVkTurnCredsUncached(ctx context.Context, hash string) (vkTurnCreds, error) {
	token, err := a.ensureVkToken(ctx)
	if err != nil {
		return vkTurnCreds{}, err
	}
	clean := stripVKCallLink(hash)
	if len(clean) < 8 {
		return vkTurnCreds{}, fmt.Errorf("некорректная ссылка VK")
	}

	callTokenResp, err := a.vkPostForm(ctx, "https://api.vk.ru/method/messages.getCallToken?v="+vkAPIVersion, url.Values{
		"access_token": {token},
	})
	if err != nil {
		return vkTurnCreds{}, fmt.Errorf("getCallToken: %w", err)
	}
	if e := vkAPIError(callTokenResp); e != "" {
		return vkTurnCreds{}, fmt.Errorf("getCallToken: %s", e)
	}
	callResp, _ := callTokenResp["response"].(map[string]interface{})
	if callResp == nil {
		return vkTurnCreds{}, fmt.Errorf("getCallToken: нет response")
	}
	callToken, _ := callResp["token"].(string)
	if callToken == "" {
		return vkTurnCreds{}, fmt.Errorf("getCallToken: нет token")
	}
	apiBase, _ := callResp["api_base_url"].(string)
	endpoint := vkOKEndpoint(apiBase)
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"

	deviceID := a.accountDeviceID(clean)
	sessionData, _ := json.Marshal(map[string]interface{}{
		"version":        3,
		"device_id":      deviceID,
		"client_version": 1.1,
		"client_type":    "SDK_JS",
		"auth_token":     callToken,
	})
	loginResp, err := a.vkPostFormHeaders(ctx, endpoint, url.Values{
		"session_data":    {string(sessionData)},
		"method":          {"auth.anonymLogin"},
		"format":          {"JSON"},
		"application_key": {vkOKAppKey},
	}, ua)
	if err != nil {
		return vkTurnCreds{}, fmt.Errorf("anonymLogin: %w", err)
	}
	if e := vkAPIError(loginResp); e != "" {
		return vkTurnCreds{}, fmt.Errorf("anonymLogin: %s", e)
	}
	sessionKey, _ := loginResp["session_key"].(string)
	if sessionKey == "" {
		return vkTurnCreds{}, fmt.Errorf("anonymLogin: нет session_key")
	}

	joinResp, err := a.vkPostFormHeaders(ctx, endpoint, url.Values{
		"joinLink":        {clean},
		"isVideo":         {"false"},
		"protocolVersion": {"5"},
		"capabilities":    {"2F7F"},
		"method":          {"vchat.joinConversationByLink"},
		"format":          {"JSON"},
		"application_key": {vkOKAppKey},
		"session_key":     {sessionKey},
	}, ua)
	if err != nil {
		return vkTurnCreds{}, fmt.Errorf("join: %w", err)
	}
	if e := vkAPIError(joinResp); e != "" {
		return vkTurnCreds{}, fmt.Errorf("join: %s", e)
	}
	turn, _ := joinResp["turn_server"].(map[string]interface{})
	creds, ok := parseVkTurnServer(turn)
	if !ok {
		return vkTurnCreds{}, fmt.Errorf("join: нет turn_server")
	}
	return creds, nil
}

func (a *App) vkPostForm(ctx context.Context, endpoint string, form url.Values) (map[string]interface{}, error) {
	return a.vkPostFormHeaders(ctx, endpoint, form, "")
}

func (a *App) vkPostFormHeaders(ctx context.Context, endpoint string, form url.Values, ua string) (map[string]interface{}, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://vk.ru")
	req.Header.Set("Referer", "https://vk.ru/")
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	resp, err := a.vkState().client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var out map[string]interface{}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("не JSON (%d байт)", len(body))
	}
	return out, nil
}

func vkAPIError(obj map[string]interface{}) string {
	if obj == nil {
		return ""
	}
	if e, ok := obj["error"].(map[string]interface{}); ok {
		code := int(vkNumber(e["error_code"]))
		msg, _ := e["error_msg"].(string)
		return scrubVKSecrets(fmt.Sprintf("%d %s", code, msg))
	}
	if _, ok := obj["error_code"]; ok {
		code := int(vkNumber(obj["error_code"]))
		msg, _ := obj["error_msg"].(string)
		return scrubVKSecrets(fmt.Sprintf("%d %s", code, msg))
	}
	return ""
}

func vkNumber(v interface{}) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case json.Number:
		f, _ := n.Float64()
		return f
	}
	return 0
}

func vkOKEndpoint(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err == nil && u.Scheme == "https" {
		host := strings.ToLower(u.Hostname())
		if host == "ok.ru" || strings.HasSuffix(host, ".ok.ru") || strings.HasSuffix(host, ".okcdn.ru") {
			return strings.TrimRight(raw, "/") + "/fb.do"
		}
	}
	return strings.TrimRight(vkOKDefaultURL, "/") + "/fb.do"
}

func parseVkTurnServer(ts map[string]interface{}) (vkTurnCreds, bool) {
	if ts == nil {
		return vkTurnCreds{}, false
	}
	user, _ := ts["username"].(string)
	pass, _ := ts["credential"].(string)
	if pass == "" {
		pass, _ = ts["password"].(string)
	}
	var urls []string
	if arr, ok := ts["urls"].([]interface{}); ok {
		for _, v := range arr {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				urls = append(urls, strings.TrimSpace(s))
			}
		}
	}
	if s, ok := ts["url"].(string); ok && strings.TrimSpace(s) != "" {
		urls = append(urls, strings.TrimSpace(s))
	}
	if user == "" || pass == "" || len(urls) == 0 {
		return vkTurnCreds{}, false
	}
	return vkTurnCreds{User: user, Pass: pass, URLs: urls}, true
}

func (a *App) accountDeviceID(hash string) string {
	base := a.getCfg().DeviceID
	if strings.TrimSpace(base) == "" {
		base = "unknown"
	}
	sum := sha256.Sum256([]byte("qwdtt:" + base + ":" + hash))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x50 // UUID v5
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

var vkLongSecretRe = regexp.MustCompile(`[A-Za-z0-9_$+\-/=]{32,}`)

func scrubVKSecrets(s string) string {
	return vkLongSecretRe.ReplaceAllString(s, "<...>")
}

func stripVKCallLink(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "<>\"'")
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"https://vk.com/call/join/", "http://vk.com/call/join/",
		"https://m.vk.com/call/join/", "http://m.vk.com/call/join/",
		"https://vk.ru/call/join/", "http://vk.ru/call/join/",
		"https://m.vk.ru/call/join/", "http://m.vk.ru/call/join/",
		"vk.com/call/join/", "m.vk.com/call/join/",
		"vk.ru/call/join/", "m.vk.ru/call/join/",
	} {
		if strings.HasPrefix(lower, prefix) {
			s = s[len(prefix):]
			break
		}
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	return strings.Trim(s, "/ ")
}

func shortVKHash(hash string) string {
	h := stripVKCallLink(hash)
	if len(h) <= 8 {
		return h
	}
	return h[:8]
}

func sanitizeVKLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "/")
	if len(s) > 180 {
		s = s[:180]
	}
	return s
}
