# State — the single source of "now". Rewritten IN FULL at every session END. Cap: 40 lines.
<!-- History belongs in journal/. Contradicts git log/journal? Trust git, note the crash there. -->

Session: 32
Focus: WinDTT — Wails GUI client for a WireGuard/RAW-over-VK-TURN tunnel (proxies, routing, VPS deploy)
Active: none. S32 shipped design 008: WG block never reaches the live log (normal, malformed,
        undecorated, capped, EOF), launch command masks credential flags, Go export sanitizer
        (`log_sanitize.go`) redacts secrets/links/paths/device IDs + role-numbered endpoints only in
        `writeLogExport`; tests + synthetic fixture; test/vet/build + node --check green; uncommitted.
Next: (1) commit S32 (user); (2) Windows GUI smoke with native dialogs: save General + Connections,
      WireGuard → Save .conf, normal tunnel start; (3) live VK Teams/VPS + unified video smoke;
      (4) macOS run-check + CI; (5) maintenance due: archive stale DECISIONS.
Blocked: live VK/VPS, macOS, and native-dialog automation unavailable on this host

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
- S32: log privacy (design 008) — `readStreamWithLog` suppresses the WG box, `maskLaunchArgs`
  masks credentials; sanitizer ONLY in `writeLogExport`, WG/settings saves stay verbatim.
- S31: routing text mode (design 007) — `ruleset_text.go`, single toggle, `=`/`->` separator; committed ffb3e1f.

## Recently audited (cleared — stop re-litigating)
- S31: hostile review of the routing-text diff; 2 real issues fixed (stale textarea after config
  import, suggestion click after the blur timer) + 5 nits; build/vet/test re-verified.
- S30: hostile review of the IPv6/DNS diff; P2s fixed; tests/vet/build re-verified. S26/S27 recovery
  findings are covered by stop_test.go/tunnel_gen_test.go — don't re-audit.
