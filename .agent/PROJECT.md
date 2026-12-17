# Project — stable facts beyond CLAUDE.md. Read before feature work or when confused. Cap: 80 lines.

## Architecture (≤10 lines — how the pieces talk; MAP.md owns the directory list)
Wails v2 desktop app (`main.go`) embeds `frontend/` (vanilla JS), `wdtt-client.exe` (tunnel engine,
go:embed), `assets/server/wdtt-server` (Linux binary) and `assets/deploy.sh`. The Go backend (`app.go`)
spawns `wdtt-client.exe` as a child process (WireGuard-over-VK-TURN or desktop RAW, pion TURN), reads
its stdout for events, and wraps it with SOCKS5/HTTP proxies (`proxy.go`, gvisor netstack, no admin).
RAW (`raw.go`) pumps raw IP between that netstack and the engine's local UDP socket; the engine side
is a local layer extension (`-mode raw`). Rule-based routing (`ruleset_manager.go`) filters traffic;
Windows system proxy (`system_proxy.go` + `syscall_windows.go`) redirects WinINET traffic.
Deploy/remove push the embedded `wdtt-server` to a VPS over SSH (`golang.org/x/crypto/ssh`) with
fingerprint verification. VK captcha/login are solved in native WebView2 (Windows) / WKWebView (macOS)
windows; VK account TURN credentials are fetched with the VK API and injected through engine stdin.
`go_client/` and `server_src/` are two separate Go modules auto-synced from the upstream Android repo.

## Constraints & non-goals (hard requirements; things deliberately unsupported)
- NO proxy/feature requires admin rights - deliberate architecture; do not break in proxy.go/system_proxy.go.
  Desktop RAW also uses userspace netstack + local UDP, never a TUN driver.
- System proxy settings must auto-restore on app close/crash (WinINET HKCU) — defer/recover is load-bearing.
- `go_client/` and `server_src/` are auto-synced: NEVER edit locally; bugs there are upstream fixes
  (SpaceNeuroX/proxy-turn-vk-android), not local patches.
- Frontend stays vanilla JS/HTML/CSS — no bundlers/frameworks without an explicit request.
- Educational project; no production guarantees. License GPL-3.0 — check compat before adding deps.
- macOS system proxy IS supported (syscall_darwin.go, networksetup web/secure proxy for all services);
  SOCKS5 127.0.0.1:1080 / HTTP 127.0.0.1:1081 also available. GPU-accel toggle is Windows-only (gpuSupported false on darwin).
- server_src compiles for linux/amd64 only; its `go test` cannot run on a Windows host.

## Glossary (domain terms with exact meanings — misreading one produces wrong code)
- wdtt:// link — deeplink carrying connection params (vk/srv/sec/n) for the tunnel.
- TURN - relay protocol (pion/turn) used to bridge to VK; "WireGuard over VK TURN" = the tunnel.
- RAW - no-WireGuard mode: raw IPv4 packets over the same TURN/obfs path; server needs `-listen-raw`.
- VK Teams mode - default auth since v0.3.7: engine registers a guest and creates its own call
  (`-vk-auth teams`, `-teams-cache teams_creds.json`); no VK login or call links. Config flag
  `VKTeams` defaults to true when the key is absent. VK account mode remains selectable: web login
  -> web_token -> API join -> TURN creds (`VK_AUTH_REQUIRED`/`TURN_CREDS`) plus `calls.start`
  generation, `messages.getCallPreview` liveness and replace-ended-calls UI.
- netstack - gvisor userspace TCP/IP stack; lets proxies run without OS admin/privileges.
- WinINET — Windows internet settings store (registry HKCU) that browsers/Office honor.
- ruleset — routing rule set: `domain:`, `domain-suffix:`, `keyword:`, `regex:`, `cidr:`, `ip:` and
  `ruleset:geosite-<g>`/`geoip-<g>` from v2ray protobuf dat files; policies block/direct/proxy, first match wins.
- AppVersion - version const in app.go (`0.3.8.1`); bumping it triggers the CI build.
- CaptchaMode / ObfsMode — per-profile tunnel options (obfs: audio/video/unified). `unified` needs a
  v1.5.1+ server for the video stream; older servers negotiate down to audio.

## Landmines (cross-cutting gotchas, ≤15; area-specific ones belong in .agent/areas/)
<!-- format: symptom → actual cause → what to do instead -->
- go:embed requires wdtt-client.exe & assets/server/wdtt-server to exist → they're byte-stub
  (MZ/ELF magic) placeholders in the repo; build.ps1/CI overwrite with real binaries before wails build.
- server_src `go build ./...` fails on Windows host (`ipc.UAPIOpen` undefined) → it's Linux-only;
  always cross-compile with GOOS=linux GOARCH=amd64 CGO_ENABLED=0.
- Dependency downloads are slow on this box (default proxy) → build.ps1 sets GOPROXY=goproxy.io,direct;
  use the same for engine modules to make builds finish.
- `AppVersion` is read by both build.ps1 and build.yml (git diff on app.go) → bumping version is how
  you trigger a CI build; a commit that touches app.go without a bump won't build.
- Deploy flow depends on the embedded wdtt-server binary & deploy.sh being fresh → they are refreshed
  by sync.yml only when upstream files change; stale engine = stale embedded server.
- `.agent/`, `CLAUDE.md`, `AGENTS.md` are git-tracked (verified `git ls-files`) → agent state
  persists through git; crash-recovery across clones works (journal + STATE are committed).
- Rules dat-files are cached on disk (v2ray protobuf format, parsed without deps) → cache staleness
  shows up as wrong routing until "Обновить правила"; parsers live in ruleset_manager.go.
- Cross-platform build tags matter: syscall_/captcha_/tray_ files are per-OS — keep all buildable
  (syscall_unix.go & captcha_webview_other.go & tray_stub.go are the non-Win/mac fallbacks).
- Manual captcha on macOS goes through darwinkit (WKWebView) — heavier dep; Windows uses go-webview2.
- Slow first connect (~10s) → gvisor netstack DNS (wireguard tun/netstack tun.go `tryOneName`) walks
  Config.DNS SEQUENTIALLY, 5s each, twice; a dead server in the `dns` list costs ~5s on EVERY fresh
  hostname (tcp itself is fine). proxy.go bypasses it with a parallel resolver+cache — keep that path.
- Tunnel is IPv4-only end to end (server `Address x/32`, `AllowedIPs 0.0.0.0/0`, listens on 0.0.0.0;
  RAW assigns IPv4): IPv6 targets and IPv6 DNS servers cannot work. IPv6 is handled only as an
  *address*: normalised in startTunnelLocked (default :56000), deploy via net.JoinHostPort, IPv6 DNS
  entries dropped with a warning (dnsOverride).