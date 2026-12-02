# State — the single source of "now". Rewritten IN FULL at every session END. Cap: 40 lines.
<!-- History belongs in journal/. Contradicts git log/journal? Trust git, note the crash there. -->

Session: 27
Focus: WinDTT — Wails GUI client for a WireGuard-over-VK-TURN tunnel (proxies, routing, VPS deploy)
Active: none. S27: (1) manual Stop wins over every auto-restart (atomic start gate, TunnelStop error
        contract, D25); (2) app shutdown unified on stopServices()/tunnelStop + Once-guarded
        shutdown; (3) P3: shared `stopTunnelAndProxy()` tail used by stopServices and OnShutdown.
        v0.3.4; only the shutdown diffs are uncommitted.
Next: review/commit the shutdown-unification diff (app.go, system_proxy.go, stop_test.go, .agent/*),
      then CI build. Smoke-test: Stop on a live tunnel, Stop during an auto-restart, quit while a
      crash-restart is pending (no orphan wdtt-client.exe).
Blocked: none

## Watch-outs (≤5 — things the next session must know; prune ruthlessly)
- Tunnel async tails (readStream, pingLoop, watchdog, captcha callback, netstack start) MUST mutate
  state through withTunnelGen / the wgTun.gen check; auto-STARTS go only through startTunnelIfAllowed
  (gen + stopRequested + spawn in one tunnelMu section). `stopRequested` is the hard STOP gate —
  only a successful manual TunnelStart clears it; `intentionalExitGen` is per-generation. Lock
  order: tunnelMu → wgTun.mu only (D23/D25).
- DNS in the netstack: gvisor's resolver walks Config.DNS SEQUENTIALLY (5s each ×2 passes) — a dead
  server in the `dns` list = +5s on EVERY fresh hostname. proxy.go resolves in parallel + caches
  (5m/neg30s, D22) — keep that path; don't revert dialNetstack to plain tnet.DialContext.
  A positive answer must always win; NXDOMAIN is final only after all servers reply (S24).
- Build toolchain present on this box: wails v2.16.0 (~/go/bin) + MSYS2 gcc 16.2.0
  (C:\msys64\mingw64\bin); pacman mirror pinned to repo.msys2.org. build.ps1's Rename fails if the
  target version exe already exists. For `-race`: prepend that bin to PATH + CGO_ENABLED=1.
- macOS system proxy IS implemented (syscall_darwin.go, sysProxySupported=true) — do NOT re-document
  as unavailable. macOS code still NOT build/run-verified locally (no Mac). GPU toggle Windows-only.
- Config top-level `fingerprint` = SSH host-key of VPS (deploy MITM guard) — NOT browser fingerprint.

## Recently shipped (≤3 one-liners; anything older lives in the journal)
- S27: v0.3.4 (cont) — stop-priority gate (atomic auto-start, per-gen intentionalExitGen, TunnelStop
  error contract) + unified app shutdown (`stopServices` → shared `stopTunnelAndProxy` tail, also
  used by OnShutdown; `shutdown` Once-guarded) (D25, I23).
- S26: generation-guarded tunnel lifecycle (atomic check+mutate, per-gen finalizeDone, bounded
  restart wait); netstack gen + active reset; ping ctx; adaptive window polling; hidden-log batching;
  crash auto-restart (I22/D24). Design 004.
- S25: engine synced to upstream v1.4.5 (PR #12) + layer patch rebased; macOS universal sidecar; v0.3.3.

## Recently audited (cleared — stop re-litigating)
- S27: user review found the restartAfterExit check→TunnelStart TOCTOU and the TunnelStop-vs-restart
  leak — fixed, covered by stop_test.go; don't re-audit.
- S26 audit verified all 5 findings real (global finalizeDone, stale wgTun.active, 300ms polling,
  hidden-WebView DOM churn, uncancellable 30s ping dial) — all fixed in 004; don't re-audit.
- S14 audit cleared: proxy transport pool (I6), system-proxy backup tests (I5), renderRuleSuggest XSS
  (I4), ruleset map concurrency, protobuf parsers, local go_client layer.
