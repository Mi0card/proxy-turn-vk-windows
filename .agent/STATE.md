# State — the single source of "now". Rewritten IN FULL at every session END. Cap: 40 lines.
<!-- History belongs in journal/. Contradicts git log/journal? Trust git, note the crash there. -->

Session: 30
Focus: WinDTT — Wails GUI client for a WireGuard/RAW-over-VK-TURN tunnel (proxies, routing, VPS deploy)
Active: none. S30: design 006 shipped — IPv6 handling for VPS addresses (connect + deploy) and
        IPv6 DNS entries dropped with a warning; tests/vet/build green; changes uncommitted.
Next: (1) commit S30, then a live dual-stack smoke ([v6] deploy, hostname connect, mixed DNS);
      (2) live Windows smoke: VK Teams on a v1.5.1 VPS + unified video; (3) macOS run-check + CI;
      (4) maintenance due: archive stale DECISIONS (active section is over the 50-line cap).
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
  go_client `-mode raw`; VPS must run `-listen-raw` (deploy uses WDTT_RAW_PORT=56003). IPv6 stays
  address-only: `peeraddr.go` normalizes VPS addresses, IPv6 DNS entries are dropped, the
  tunnel/server remain IPv4 (I29).
- `App.TunnelStart` / `startTunnelLocked` / `startTunnelIfAllowed` still carry connMode, rawPort,
  vkAuth, accountPerHash, vkCredsFile — update all restart paths together (restartTunnel,
  restartAfterExit, wake). Async tails must use withTunnelGen.

## Recently shipped (≤3 one-liners; anything older lives in the journal)
- S30: design 006 IPv6 addressing + DNS safety — `peeraddr.go` (connect/deploy, default :56000),
  deploy via `net.JoinHostPort`, IPv6 DNS dropped with a warning; I29 tracks real IPv6 traffic.
- S29: upstream v1.5.1 + VK Teams default + unified obfs option + rebased local layer; AppVersion
  0.3.7; Wails/CLI v2.16.0 + root Go 1.25.0; committed/pushed as d8e158c.

## Recently audited (cleared — stop re-litigating)
- S30: hostile subagent review of the IPv6/DNS diff; P2s fixed (`::`/unspecified accepted, host
  validation bypass in the SplitHostPort branch); re-verified tests/vet/build.
- S26/S27 recovery findings fixed and covered by stop_test.go/tunnel_gen_test.go; don't re-audit.
