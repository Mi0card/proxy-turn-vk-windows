# State — the single source of "now". Rewritten IN FULL at every session END. Cap: 40 lines.
<!-- History belongs in journal/. Contradicts git log/journal? Trust git, note the crash there. -->

Session: 28
Focus: WinDTT — Wails GUI client for a WireGuard/RAW-over-VK-TURN tunnel (proxies, routing, VPS deploy)
Active: none. S28: engine synced to upstream v1.4.6 (account auth, VK_ANON_DISABLED,
        -account-per-hash); desktop RAW added (gvisor netstack + local UDP bridge to
        go_client -mode raw); VK account login/API join/TURN injection added (default account);
        deploy passes WDTT_RAW_PORT; build.ps1 full build green. VK login starts at m.vk.ru/login
        with OAuth fallback (no reload loop); VK call generation (calls.start, explicit count),
        getCallPreview liveness and the replace-ended-calls UI are in; UI help/deploy text audited and
        config/export-import tests cover all new fields. All changes uncommitted.
Next: (1) live Windows smoke test with a VK account: login -> generate calls -> connect -> replace
      an ended call, and RAW against a VPS redeployed with -listen-raw;
      (2) commit the diff and trigger/review the upstream v1.4.6 sync PR;
      (3) macOS run-check (login WebView + RAW) on a real Mac; CI macOS build.
Blocked: none (live VK/VPS and macOS checks unavailable on this host)

## Watch-outs (≤5 — things the next session must know; prune ruthlessly)
- RAW is NOT TUN on desktop: `raw.go` creates a gvisor netstack and pumps raw IP over UDP to
  go_client `-mode raw` (local layer patch). Server must run `-listen-raw` (deploy uses
  WDTT_RAW_PORT=56003). A stale VPS silently fails until redeployed. RAW is selectable; WG is
  still the default for new profiles.
- VK account is now the default (`Config.VKAuth`, `account_per_hash` default 8, cap 10). Login is
  a native WebView: `VkEnsureLogin`; token → VK API join → `vk-creds.json` (9 min) + stdin
  `TURN_CREDS` refresh. No password/token fields in the main UI; cookies live in webview2_vk /
  WKWebsiteDataStore. `VK_ANON_DISABLED` stops and emits `vk:anon-disabled`.
- `vk-creds.json` is written next to the executable (0600 on Unix), ignored by git; `prepareVkCredsFile`
  pre-fetches links in parallel 4. Runtime per-link `VK_AUTH_REQUIRED` is the fallback.
- `App.TunnelStart` / `startTunnelLocked` / `startTunnelIfAllowed` carry connMode, rawPort, vkAuth,
  accountPerHash, vkCredsFile — update all restart paths together (restartTunnel, restartAfterExit).
- Tunnel async tails still MUST use withTunnelGen; do not revert D23/D25. Lock order tunnelMu → wgTun.mu.

## Recently shipped (≤3 one-liners; anything older lives in the journal)
- S28: upstream v1.4.6 + RAW desktop mode + VK account auth + VK call generation/liveness/replace;
  deploy.sh synced; AppVersion 0.3.6.
- S27: v0.3.4 stop-priority gate + unified app shutdown (D25, I23).
- S26: generation-guarded tunnel lifecycle + crash auto-restart (D24, design 004).

## Recently audited (cleared — stop re-litigating)
- S26/S27 recovery findings fixed and covered by stop_test.go/tunnel_gen_test.go; don't re-audit.
- S14 audit cleared proxy transport pool, system-proxy backups, ruleset XSS/concurrency.
