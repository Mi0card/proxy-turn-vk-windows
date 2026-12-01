# State — the single source of "now". Rewritten IN FULL at every session END. Cap: 40 lines.
<!-- History belongs in journal/. Contradicts git log/journal? Trust git, note the crash there. -->

Session: 26
Focus: WinDTT — Wails GUI client for a WireGuard-over-VK-TURN tunnel (proxies, routing, VPS deploy)
Active: none. S26: 5 tunnel/UI audit findings fixed (design 004) + I22 (crash auto-restart, D24),
        v0.3.4 — changes are in the working tree, NOT committed yet.
Next: review/commit the v0.3.4 batch (app.go, proxy.go, wake.go, proxy_test.go, wake_test.go,
      tunnel_gen_test.go, frontend/main.js, wails.json, .agent/*) → CI build. Then smoke-test
      connect, auto-restart on crash/network change, and hide-to-tray log replay.
Blocked: none

## Watch-outs (≤5 — things the next session must know; prune ruthlessly)
- Tunnel async tails (readStream, pingLoop, watchdog, captcha callback, netstack start) MUST mutate
  state through withTunnelGen / the wgTun.gen check. A separate `gen == a.tunnelGen` check followed
  by a later lock is TOCTOU — that was the S26 bug. Lock order: tunnelMu → wgTun.mu only (D23).
- DNS in the netstack: gvisor's resolver walks Config.DNS SEQUENTIALLY (5s each ×2 passes) — a dead
  server in the `dns` list = +5s on EVERY fresh hostname. proxy.go resolves in parallel + caches
  (5m/neg30s, D22) — keep that path; don't revert dialNetstack to plain tnet.DialContext.
  A positive answer must always win; NXDOMAIN is final only after all servers reply (S24).
- Build toolchain present on this box: wails v2.16.0 (~/go/bin) + MSYS2 gcc 16.2.0
  (C:\msys64\mingw64\bin); pacman mirror pinned to repo.msys2.org. build.ps1's Rename fails if the
  target version exe already exists.
- macOS system proxy IS implemented (syscall_darwin.go, sysProxySupported=true) — do NOT re-document
  as unavailable. macOS code still NOT build/run-verified locally (no Mac). GPU toggle Windows-only.
- Config top-level `fingerprint` = SSH host-key of VPS (deploy MITM guard) — NOT browser fingerprint.

## Recently shipped (≤3 one-liners; anything older lives in the journal)
- S26: v0.3.4 — generation-guarded tunnel lifecycle (atomic check+mutate, per-gen finalizeDone,
  bounded restart wait); netstack gen + active reset; cancelable ping dial; adaptive minimize
  polling; hidden-window log batching; crash auto-restart (I22/D24). Design 004.
- S25: engine synced to upstream v1.4.5 (PR #12) + layer patch rebased; macOS universal sidecar; v0.3.3.
- S24/S23: NXDOMAIN masking fix + parallel DNS resolver, v0.3.2.1 (dd44ff2).

## Recently audited (cleared — stop re-litigating)
- S26 audit verified all 5 findings real (global finalizeDone, stale wgTun.active, 300ms polling,
  hidden-WebView DOM churn, uncancellable 30s ping dial) — all fixed in 004; don't re-audit.
- S14 audit cleared: proxy transport pool (I6), system-proxy backup tests (I5), renderRuleSuggest XSS
  (I4), ruleset map concurrency, protobuf parsers, local go_client layer.
