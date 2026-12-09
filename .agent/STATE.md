# State — the single source of "now". Rewritten IN FULL at every session END. Cap: 40 lines.
<!-- History belongs in journal/. Contradicts git log/journal? Trust git, note the crash there. -->

Session: 31
Focus: WinDTT — Wails GUI client for a WireGuard/RAW-over-VK-TURN tunnel (proxies, routing, VPS deploy)
Active: none. S31: design 007 shipped — Routing tab "edit as text" (toggle + caret autocomplete) with
        a Go parser/formatter (ruleset_text.go) + tests; AppVersion 0.3.8; build/vet/test + wails
        build green; changes uncommitted.
Next: (1) commit S31, manual GUI click-through of the text mode (apply/save, invalid line, import
      while it is open); (2) live Windows smoke: VK Teams on a v1.5.1 VPS + unified video; (3) macOS
      run-check + CI; (4) maintenance due: archive stale DECISIONS (active section over the 50 cap).
Blocked: live VK/VPS and macOS checks unavailable on this host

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
- S31: routing text mode (design 007) — `ruleset_text.go` + `App.RulesetsToText/FromText`; UI toggle,
  apply/cancel, save-parses-first, caret autocomplete; v0.3.8.
- S30: design 006 IPv6 addressing + DNS safety (`peeraddr.go`); I29 tracks real IPv6 traffic.
- S29: upstream v1.5.1, VK Teams default, unified obfs, rebased local layer; v0.3.7; committed d8e158c.

## Recently audited (cleared — stop re-litigating)
- S31: hostile review of the routing-text diff; 2 real issues fixed (stale textarea after config
  import, suggestion click after the blur timer) + 5 nits; build/vet/test re-verified.
- S30: hostile review of the IPv6/DNS diff; P2s fixed; tests/vet/build re-verified. S26/S27 recovery
  findings are covered by stop_test.go/tunnel_gen_test.go — don't re-audit.
