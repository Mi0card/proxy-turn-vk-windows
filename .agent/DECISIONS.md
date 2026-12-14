# Decisions — binding choices, one line each, newest first. Scan before designing anything;
# do not relitigate a decision without new information — build on it or surface the conflict.
# Cap 50 active lines; maintain.md moves superseded/expired ones to the Archive section.
# Format: `D<n> <YYYY-MM-DD> [scope] decision — why. (Supersedes D<m>.)`

- D35 2026-12-14 [logs] exported IP aliases are keyed by host, not role: one address → one
  placeholder across the file regardless of port/role, and a final catch-all redacts every
  remaining public IPv4/IPv6 (loopback/private/link-local kept). At the export boundary 0x1A maps
  to `→` (legacy «Подключение») and other C0/DEL/C1 controls are stripped into valid UTF-8.
  (S33; supersedes the role-scoped part of D34.)

- D34 2026-12-14 [logs, security] the live GUI log never receives WireGuard config content:
  `readStream` consumes the ╔…╚ block (decorated or frame-less lines recognized by WG key/section
  shape), logs only a status, and stops suppressing at the next ordinary diagnostic line or after
  64 lines. The launch command displays credential flags masked (`-password`, `-vk`, tokens/keys,
  both `-flag value` and `-flag=value`). Saved logs pass `sanitizeLogExport` in Go inside
  `writeLogExport` only: field names stay searchable, secrets → `***`, links → `<link>`, local
  paths → `<path>`, device IDs → `<device-id>`, endpoints → role-scoped `<vps-N>`/`<relay-N>`/
  `<dest-N>` with ports kept; WireGuard and settings exports stay verbatim. (S32, design 008.)

- D33 2026-12-09 [routing, ui] the Routing tab's text mode is a generated view of
  `[]RulesetConfig`, never a second storage format: formatting/parsing live in Go
  (`ruleset_text.go`, reusing `normalizeRule`/`validateRule`/`validPolicy`) behind
  `App.RulesetsToText`/`RulesetsFromText`, so the grammar cannot drift and errors carry
  line numbers. `#` = disabled rule, `//` = comment (dropped on parse). Separator = the
  last `=` (canonical, one unshifted key) or `->`, recognized only when a policy word
  follows it, so `=` inside regex/keyword stays in the rule; default proxy. One toggle
  button, no separate apply/cancel. (S31, design 007.)

- D32 2026-12-09 [peer, dns] VPS addresses are normalised once in `startTunnelLocked` (and by
  qwdtt links): an explicit port wins, a bare host/IPv4/IPv6 gets 56000, IPv6 is bracketed by
  `net.JoinHostPort`; deploy rejects an embedded `:port` (the SSH port has its own field) and dials
  via the same helper. IPv6 DNS entries are dropped with a warning and fall back to the server DNS —
  the tunnel is IPv4-only, so they could only time out. (S30, design 006.)

- D31 2026-12-07 [stack] Wails runtime and CI CLI are pinned together at v2.16.0 (root Go 1.25.0);
  CI no longer installs `@latest` and its cache keys include the CLI version. v2.17+ needs Go 1.26
  and a Windows/macOS retest before upgrading. (S29; supersedes the Wails/Go line in CLAUDE facts.)
- D30 2026-12-07 [vk, engine] VK Teams is the default auth (upstream v1.5.1): `Config.VKTeams` is a
  separate bool, true when the key is absent, so old configs migrate like upstream. Engine runs
  `-vk-auth teams -teams-cache` and creates its own call; login/creds/liveness/call lifecycle are
  skipped. Account/anonymous stay selectable with `VKTeams=false`; Teams workers are 9..54 in steps
  of 9. `unified` obfs is opt-in (audio stays default) and needs a v1.5.1+ server for video.
  (Supersedes the "account is default" part of D28; D29 still applies to account mode.)
- D29 2026-12-04 [vk] account mode owns VK call lifecycle too: `calls.start` generation (explicit
  count 1..10, 3 s spacing, retry only error_code=10 / Internal server error), `messages.getCallPreview`
  liveness, live-only engine start, and replace-ended-calls UI. Ended links stay in the profile so
  the user can replace them; the engine only receives live ones. (S28, upstream 56a8e5b.)
- D28 2026-12-03 [api] VK account is the default auth mode: native WebView login -> web_token ->
  messages.getCallToken -> OK auth.anonymLogin -> vchat.joinConversationByLink; creds are written to
  `vk-creds.json` for startup and refreshed through `VK_AUTH_REQUIRED`/`TURN_CREDS` stdin. Anonymous
  remains selectable but is deprecated (VK disabled anonymous calls on 2026-12-02). (S28, upstream 1.4.6.)
- D27 2026-12-03 [raw, stack] desktop RAW does not use a TUN driver: `RAWCONF` from the local engine
  layer builds a gvisor netstack, and raw IP packets are pumped over a connected local UDP socket to
  `go_client -mode raw`; server must run `-listen-raw` (default 56003, deploy passes WDTT_RAW_PORT).
  (S28.)
- D26 2026-12-03 [sync] engine synced to upstream v1.4.6; sync.yml now also copies upstream
  `app/src/main/assets/deploy.sh` -> `assets/deploy.sh` so RAW/direct server flags stop drifting.
  (S28.)
- D25 2026-12-02 [tunnel, recovery] manual Stop has absolute priority over every auto-restart:
  `TunnelStop` sets `stopRequested` (hard gate) before touching the process; auto-starts go only
  through `startTunnelIfAllowed` (gen + gate + spawn in ONE `tunnelMu` section); `intentionalExitGen`
  marks the killed generation only. A failed manual start RESTORES the previous gate (it must not
  silently unblock recovery); only a successful manual start clears it. `TunnelStop` returns an
  error and leaves state untouched unless the finalize channel closed (⇒ `cmd.Wait` ran), looping
  over ≤3 sessions to also stop an auto-start that won the race. App exit shares one tail,
  `stopTunnelAndProxy()` (`tunnelStop` always, even idle, then SOCKS/HTTP): `stopServices()` adds the
  conditional proxy restore, `shutdown` adds the unconditional one + global `StopWGTunnel` and is
  `sync.Once`-guarded; `quitApp` keeps `runtime.Quit` outside. (S27, I23.)
- D24 2026-12-01 [recovery, user] an unexpected engine exit while the tunnel was running auto-restarts:
  `finalizeTunnel` decides via `shouldRestartAfterExit(running, paused, intentional, shuttingDown)`,
  then `restartAfterExit` uses the SAME single-flight/budget/backoff as `ensureRestart` and aborts if
  the generation moved or the user stopped meanwhile. Deliberate exits (STOP, restart kill, app quit)
  and fatal engine lines (`reFatal`, D5) never restart; the watchdog's crash branch stays as a fallback
  only. (I22, S26.)
- D23 2026-12-01 [tunnel, recovery] tunnel state is owned by a monotonic generation:
  `App.tunnelGen` under `tunnelMu`, `wgTun.gen` under `wgTun.mu`; check+mutate is always ONE
  critical section (`withTunnelGen`), `finalizeDone` is passed per generation (a stale finalize
  closes only its own channel), and netstack install/stop is generation-scoped. A late
  finalize/stream/ping/watchdog/captcha callback must never touch the next process; a failed
  netstack build must not leave `active=true`. Lock order `tunnelMu → wgTun.mu` only. (S26, design 004.)
- D22 2026-10-16 [proxy, user] DNS for tunnelled connections is resolved by our OWN parallel
  resolver over the netstack (proxy.go dnsQueryA/parseDNSAnswers/resolveViaNetstack) + a TTL cache
  (5m / negative 30s), then dials by IP — NOT by the gvisor resolver: its `tryOneName` walks the
  configured servers sequentially (5s each, whole list twice), so a dead server in the user's `dns`
  list added ~5s to EVERY fresh hostname. Keeps DNS in-tunnel (no ISP leak); falls back to the
  gvisor resolver on no definitive answer; NXDOMAIN is final only when no parallel server returned
  an A record — one server must not mask another (amended S24). (S23.)
- D21 2026-10-09 [perf, user] GPU-ускорение WebView2 переключается из настроек
  (`Config.DisableGpu *bool` `disable_gpu`; указатель отличает «не задано» от явного false).
  Приоритет: конфиг → env `WDTT_DISABLE_GPU` → дефолт (включено). Читается в `main.go` до
  `wails.Run`, т.к. WebView2 фиксирует флаг при создании окна → применяется после перезапуска
  (live-переключения нет). Карточка скрыта вне Windows (`GpuSupported`). (S21.)
- D20 2026-10-09 [perf, user] WebView2 GPU acceleration re-enabled by default (main.go
  `WebviewGpuIsDisabled=false`; `WDTT_DISABLE_GPU=1` reverts) and proxy UI events coalesced —
  `socks:log` batched (200ms / 500 cap), `socks:stats` latest-only via `proxyEventFlusher`,
  frontend DOM cap 2000 / history 5000 — because overheating with the system proxy ON (CPU in
  msedgewebview2.exe) is software rendering + per-connection event/DOM churn, not the netstack. (S21.)
- D19 2026-09-21 [sync, user] sync.yml seeds server_src/go.mod+go.sum from upstream ROOT (server/
  ships no go.mod — it IS the root module) then `go mod tidy`s both engine modules before the
  diff/build gate; gate uses `git add -A` + `git diff --cached` to catch new upstream files.
  Needed because upstream's .gitignore drops go.sum. (Extends D12/D13.)
- D18 2026-09-17 [frontend, user] header ping is a display-only probe: `wgDialFallbackTimeout`
  (netstack when active, else direct) with a 30s timeout, and `updateStatusBadge` is the sole
  status-badge writer — the strict tunnel-only 4s probe (44a36aa) hid the ping until the netstack
  came up and status events wiped it; 30s matches the old wgDial and clears real TURN dials of
  10-15s (4s/10s did not). No restart logic depends on ping since b2be86d.
- D17 2026-09-15 [proxy, user] connection-log format `→ host:port - app - [Nms, proxy|direct]`
  (block → `[block]`, error → `: ошибка: …`); app = local-port→PID→process basename, UA fallback,
  `—` if unknown; `→ ` prefix preserved (it routes lines to the «Подключения» tab, app.go:899). (S16, design 003.)
- D16 2026-09-15 [proxy, user] WinINET system proxy now applies routing rules and follows the global
  «Трафик по умолчанию» like SOCKS5/HTTP (was: unconditional strict tunnel); stock default `proxy`, so no
  leak out of the box, but a user-set `direct`/`block` applies too. (S16, design 003.)
- D15 2026-09-10 [frontend] UI field defaults live in HTML as the single source; JS captures them
  into `DEFAULTS` at load (main.js) instead of duplicating literals — prevents HTML↔JS drift (I19, S15).
- D14 2026-09-09 [engine, user] fingerprint feature dropped (GUI + app.go + go_client): upstream
  has no TLS-fingerprint switching (fixed Chrome_146), so the local layer shrank to GOOS=windows
  build fixes only — fewer patch anchors, sync drifts less. (Supersedes the fingerprint half of D13.)
- D13 2026-09-08 [engine, user] local go_client layer is the ONLY carved-out delta over upstream
  go_client/ — fingerprint switching (-fingerprint) + GOOS=windows build fixes; source of truth in
  `.agent/local/go-client-local/` (patch + apply.sh), re-applied by sync/build via `git apply`
  (fail-loud on drift). All other engine edits remain upstream fixes. (Relaxes D2.)
- D12 2026-09-08 [upstream, user] upstream = SpaceNeuroX/proxy-turn-vk-android (active, GPLv3);
  amurcanov archived; amurcanov/csqtt NOT viable (Rust rewrite + PolyForm Noncommercial). (Supersedes D2 "amurcanov".)
- D11 2026-09-08 [upstream, user] fingerprint-layer lands INSIDE the sync PR: apply.sh runs in sync.yml
  before diff/PR so the reapplied feature is visible for review in the same PR.

- D1 2026-09-01 [stack, observed] Wails v2 + vanilla JS/HTML/CSS frontend, WireGuard userspace over
  gvisor netstack, no admin rights anywhere — engine (go_client/server_src) auto-synced from upstream.
- D3 2026-09-01 [build, observed] engine/CI builds pin GOPROXY=goproxy.io,direct (slow default proxy
  on this box); build.ps1 and build.yml share the same 3-stage build (client → server → wails).

- D4 2026-09-01 [recovery, user] sleep/relay recovery = app-side auto-restart of the engine process (not
  `TunnelStop`); full process restart is required because the WG netstack is built once per engine lifetime.
- D5 2026-09-01 [recovery, user] bounded retries: stop after ~8 consecutive failed restarts with no fresh
  worker activity; fatal (wrong password / WRAP mismatch) keeps the hard stop.
- D6 2026-09-01 [recovery, user] wake detection = wall-clock polling (2s tick, 15s jump threshold),
  cross-platform; native WM_POWERBROADCAST deferred as follow-up.

- D7 2026-09-01 [recovery, user] add a dedicated network-change detector: poll `net.Interfaces()` every 5s,
  signature of non-loopback interfaces (name + up/running + sorted addrs), restart via `ensureRestart`.
- D8 2026-09-01 [recovery, user] network change = interface up/down OR IP change (not just IP); loopback filtered;
  deterministic sorted signature (no false triggers from OS slice order).
- D9 2026-09-01 [recovery, user] 30s cooldown between network-triggered restarts (anti-storm); budget NOT reset
  on network change (flapping must burn the 8-attempt budget).
- D10 2026-09-01 [recovery, user] wake & network-change auto-restore are optional (settings checkboxes), but
  default ENABLED — missing config keys / missing file keep current behavior (defaults set pre-unmarshal).

- (none yet)

## Archive (dead decisions — kept greppable, never loaded into working context)
