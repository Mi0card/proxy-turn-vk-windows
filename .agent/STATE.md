# State — the single source of "now". Rewritten IN FULL at every session END. Cap: 40 lines.
<!-- History belongs in journal/. Contradicts git log/journal? Trust git, note the crash there. -->

Session: 29
Focus: WinDTT — Wails GUI client for a WireGuard/RAW-over-VK-TURN tunnel (proxies, routing, VPS deploy)
Active: none. S29: engine synced to upstream v1.5.1; local go_client layer rebased (raw mode,
        Windows listen/tun_fd, RAWCONF); VK Teams auth added as default (no login/call links,
        teams_creds.json cache, workers 9..54); VK account/anonymous remain selectable; unified
        audio+video obfs option added; AppVersion 0.3.7; build.ps1 green; -n hint moved under input.
Next: (1) live Windows smoke: VK Teams connect on a VPS redeployed with the v1.5.1 server, then
      unified video; (2) verify the scheduled sync PR stays clean (pushed d8e158c);
      (3) macOS run-check + CI build.
Blocked: live VK/VPS and macOS checks unavailable on this host

## Watch-outs (≤5 — things the next session must know; prune ruthlessly)
- VK Teams is the default: `Config.VKTeams` is true when the JSON key is absent (upstream
  `vk_teams_creds` behavior). Engine gets `-vk-auth teams -teams-cache <baseDir>/teams_creds.json`
  and creates the call itself; no VK login, creds prep, liveness or `vk:ended`. Account/anonymous
  only run when `vk_teams=false`; Teams `-n` is clamped to 9..54 in steps of 9 (9 = one call).
- `unified` obfs is opt-in (audio stays default). It needs a VPS redeployed with the v1.5.1 server
  for the video stream; old servers negotiate audio-only. RAW MTU is now 1280 (upstream v1.5.1).
- go_client/server_src are v1.5.1; the local layer in `.agent/local/go-client-local/` was rebased and
  still carries `-mode raw`, RAWCONF + bound localPort, and Windows listen/tun_fd fallbacks.
  Upstream still does not compile on Windows — never drop the layer.
- RAW is NOT TUN on desktop: `raw.go` builds a gvisor netstack and pumps raw IP over UDP to
  go_client `-mode raw`; VPS must run `-listen-raw` (deploy uses WDTT_RAW_PORT=56003).
- `App.TunnelStart` / `startTunnelLocked` / `startTunnelIfAllowed` still carry connMode, rawPort,
  vkAuth, accountPerHash, vkCredsFile — update all restart paths together (restartTunnel,
  restartAfterExit, wake). Async tails must use withTunnelGen.

## Recently shipped (≤3 one-liners; anything older lives in the journal)
- S29: upstream v1.5.1 + VK Teams default + unified obfs option + rebased local layer; AppVersion
  0.3.7; Wails/CLI v2.16.0 + root Go 1.25.0; committed/pushed as d8e158c.
- S28: upstream v1.4.6 + RAW desktop mode + VK account auth + VK call generation/liveness/replace.
- S27: v0.3.4 stop-priority gate + unified app shutdown (D25, I23).

## Recently audited (cleared — stop re-litigating)
- S29: independent hostile review of the Teams/unified diff (findings fixed same session).
- S26/S27 recovery findings fixed and covered by stop_test.go/tunnel_gen_test.go; don't re-audit.
