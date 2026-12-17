# State — the single source of "now". Rewritten IN FULL at every session END. Cap: 40 lines.
<!-- History belongs in journal/. Contradicts git log/journal? Trust git, note the crash there. -->

Session: 35
Focus: WinDTT — Wails GUI client for a WireGuard/RAW-over-VK-TURN tunnel (proxies, routing, VPS deploy)
Active: none. S35 fixed stale handleCritical race (v0.3.8.2): generation-aware stop atomically
        rejects old generations; regression test; root test/vet/build + focused race green.
Next: (1) push `dev`; (2) live VPS smoke for issue #13 with mixed healthy/failed workers;
      (3) fresh-export smoke:
      connect, save General + Connections, check no raw VPS/TURN IPs and DTLS/READY/first WG reply;
      (3) macOS run-check + CI; (4) maintenance due: archive stale DECISIONS.
Blocked: live VK/VPS and macOS unavailable on this host; native dialog automation not run here

## Watch-outs (≤5 — things the next session must know; prune ruthlessly)
- VK Teams is default (`Config.VKTeams` true when the key is absent): engine gets `-vk-auth teams
  -teams-cache <baseDir>/teams_creds.json` and makes the call; no VK login/liveness/`vk:ended`.
  Account/anonymous only when `vk_teams=false`; Teams `-n` clamped 9..54 step 9 (9 = one call).
- `unified` obfs is opt-in (audio stays default) and needs a v1.5.1+ VPS for video; older servers
  negotiate audio-only. RAW MTU is 1280 (upstream v1.5.1).
- go_client/server_src are v1.5.1; `.agent/local/go-client-local/` re-applies `-mode raw`, RAWCONF +
  bound localPort, Windows listen/tun_fd fallbacks. Upstream does not compile on Windows — never
  drop the layer.
- RAW is NOT TUN on desktop: `raw.go` pumps raw IP over UDP to go_client `-mode raw`; VPS needs
  `-listen-raw` (deploy WDTT_RAW_PORT=56003). IPv6 is address-only (`peeraddr.go` normalizes VPS
  addresses, IPv6 DNS dropped); tunnel/server stay IPv4 (I29).
- `TunnelStart`/`startTunnelLocked`/`startTunnelIfAllowed` carry connMode, rawPort, vkAuth,
  accountPerHash, vkCredsFile — update all restart paths together (restartTunnel, restartAfterExit,
  wake); async tails need withTunnelGen.

## Recently shipped (≤3 one-liners; anything older lives in the journal)
- S35: v0.3.8.2 — `handleCritical` passes `gen`; `tunnelStopGeneration` checks generation and sets
  the stop gate under one `tunnelMu` section so stale goroutines cannot stop a new connection.
- S34: issue #13 / v0.3.8.1 — `setActiveWorkers` updates `lastActiveAt`/`authConfirmed` on positive
  counts; WRAP_AUTH_TIMEOUT stops only unauthenticated generations; state resets per generation.
- S33: host-keyed IP aliases + catch-all redaction, control-char cleanup at export, 0x1A→→ in
  `frontend/main.js`; 0.3.8 fixture. Sanitizer still ONLY in `writeLogExport`.
- S32: log privacy (design 008) — `readStreamWithLog` suppresses the WG box, `maskLaunchArgs`
  masks credentials; WG/settings saves stay verbatim.

## Recently audited (cleared — stop re-litigating)
- S31: hostile review of the routing-text diff; 2 real issues fixed (stale textarea after config
  import, suggestion click after the blur timer) + 5 nits; build/vet/test re-verified.
