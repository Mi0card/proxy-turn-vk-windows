# 006: IPv6 addressing & DNS safety
Status: shipped
Date: 2026-12-09 · Session: S30

## Problem
Users with a dual-stack VPS or IPv6 DNS cannot use them: a bare IPv6 address dies in the engine with
a cryptic `too many colons`, deploy builds SSH addresses as `"%s:%d"` (only `[v6]` works), and IPv6
DNS servers are accepted silently and then break every in-tunnel lookup. The tunnel itself stays
IPv4-only (upstream server/engine), so the goal is correct addressing and honest DNS, not IPv6
traffic.

## Constraints
- Root app only: `go_client/`, `server_src/`, `assets/deploy.sh` are auto-synced and must not be
  edited (D2/D13/D26). IPv6 inside the tunnel is upstream work.
- No admin rights anywhere (PROJECT); proxy/netstack architecture untouched.
- D22 resolver semantics (parallel A-only queries + cache, fallback to gvisor) unchanged.
- D23 tunnel-generation ownership unchanged; no new shared state.
- Config compatibility: `srv`/`dns` strings stay as typed; no schema change, no migration.
- Vanilla JS frontend; no new dependencies.
- Every behavior change ships with a test that fails without it.

## Current state
- `startTunnelLocked` (app.go:1439) receives `srv` raw; VPN mode passes it straight to `-peer`,
  RAW calls `rawPeerAddr` (raw.go:59) which keeps the host and forces the raw port.
- `ensurePeerPort` (app.go:1097, default 56000) is used only by `qwdtt://` links; `wdtt://` links
  are colon-split (app.go:997) and cannot carry IPv6 at all.
- `DeployGetFingerprint` (app.go:2796), `DeployRun` (app.go:2850), `UndeployRun` (app.go:2997)
  dial with `fmt.Sprintf("%s:%d", ip, port)`.
- Engine resolves `-peer` with `net.ResolveUDPAddr` (go_client/main.go:257) — brackets required —
  and derives the TURN relay family from the peer IP (go_client/session.go:170).
- DNS: `ParseDNSOverride` (proxy.go:599) accepts v4 and v6; `StartWGTunnel` (proxy.go:450) and
  `StartRawTunnel` (raw.go:87) replace the server DNS with it; `dnsQueryA` dials the server through
  the IPv4-only netstack (proxy.go:182). The server pushes `Address = x/32`,
  `AllowedIPs = 0.0.0.0/0` (server_src/wireguard.go:161).
- UI: `srv` placeholder `168.x.x.x:56000` (frontend/index.html:164), deploy field `d-ip` (439),
  DNS hint (376).

## Options
1. **Where to normalize.** (A) `startTunnelLocked` — one choke point used by manual start and every
   restart path; (B) `TunnelStart`/UI — errors earlier but restart paths bypass it; (C) engine —
   forbidden (synced). Pick A: all restarts re-normalize the stored raw value; display stays raw.
2. **Port policy for a bare address.** (A) append 56000 like Android/`qwdtt://` links; (B) reject
   with "port required"; (C) append only for IPv6 (inconsistent). Pick A: only inputs that fail
   today change; the normalized peer is logged so an ambiguous v6 literal is visible. Brackets stay
   the documented form for explicit v6+port because `2001:db8::1:56000` is itself a valid v6.
3. **Deploy host syntax.** (A) accept `[v6]`, bare v6, v4, hostname, and reject an embedded `:port`
   with a clear message; (B) also accept `host:port` and let it override the SSH-port field.
   Pick A: no silent precedence; the SSH port has its own field.
4. **IPv6 DNS entries.** (A) drop at apply time + one warning, all-v6 falls back to the server DNS;
   (B) reject in the UI; (C) status quo. Pick A: mixed lists keep working, all-v6 no longer kills
   lookups, and `ParseDNSOverride` semantics/tests stay untouched.
5. **IPv6 VPS peer.** (A) allow + warn once; (B) block. Pick A: the limitation is upstream (VK IPv6
   relay / server IPv4 listen), and a hard block would outlive it.

## Design
New file `peeraddr.go`:
- `peerHost(srv string) (string, error)` — trim; empty → error; `[v6]` → trim brackets, require v6;
  a valid `netip.Addr` (v4/v6, optional zone) → as is; `host:port` → host; any other embedded `:`
  → error; otherwise a hostname (non-empty, no spaces) → as is.
- `normalizePeerAddr(srv, defaultPort string) (string, error)` — if `net.SplitHostPort` succeeds,
  validate the port (1..65535) and return `net.JoinHostPort`; else `peerHost` + defaultPort.
- `rawPeerAddr` keeps "force the raw port": `net.JoinHostPort(peerHost(srv), normalizeRawPort(rawPort))`.
- `ensurePeerPort` becomes `normalizePeerAddr(srv, "56000")` at its single call site in
  `parseQwdttLink`, then is deleted (no duplicate policy).
- `deployHostPort(ip, port string) (string, error)` — host via the same `peerHost` logic (brackets
  stripped, embedded port rejected) + validated SSH port; used by all three deploy call sites.
  `DeployGetFingerprint` returns the error in `FingerprintResult`; `DeployRun`/`UndeployRun` log it.

`startTunnelLocked`: VPN path normalizes with default `56000`; RAW keeps `rawPeerAddr`; on error
return a user-facing message before spawning. Log `peer <normalized>` once; if the host is IPv6, log
one warning that VK must supply an IPv6 TURN relay and that the IPv4 address is the safe choice.

DNS in `app.go` (both the `RAWCONF:` and `[КОНФИГ]` branches):
- `effectiveDNSOverride(raw string) (v4 []netip.Addr, dropped []netip.Addr)` — parse with
  `ParseDNSOverride`, split by `Unmap().Is4()`.
- Pass `v4` to `StartWGTunnel`/`StartRawTunnel`; if `dropped` is non-empty, log one warning listing
  them; if input was non-empty but `v4` is empty, warn that the server DNS is used.
- `ParseDNSOverride` and the resolver stay as they are.

UI (frontend only, no parsing): `srv` placeholder/hint includes `[2001:db8::1]:56000` and the
hostname form; deploy hint says `IPv4 / [IPv6] / hostname`; DNS hint says IPv6 entries are ignored.

## Edge cases & failure modes — the completeness contract; Builder ticks every row
| # | Case | Expected behavior | Covered by |
|---|---|---|---|
| 1 | empty / whitespace address | error "пустой адрес" before spawn/dial | [x] TestPeerHost, TestNormalizePeerAddr, TestDeployHostPort |
| 2 | junk, `::`, `host:bad`, `1.2.3.4:0`, `:65536` | readable error, no dial | [x] TestPeerHost, TestNormalizePeerAddr, TestDeployHostPort |
| 3 | port boundaries 1 / 65535 / 65536 | accepted / accepted / rejected | [x] TestNormalizePeerAddr, TestDeployHostPort |
| 4 | repeated/restart path | pure normalization; same output for the same input; raw params re-normalized each start | [x] reasoning: pure function + TestNormalizePeerAddr table; restart re-runs startTunnelLocked |
| 5 | bare v6 that also looks like host:port (`2001:db8::1:56000`) | valid v6 → host + default port; logged; brackets documented | [x] TestNormalizePeerAddr (`2001:db8::1:5000`) |
| 6 | deploy field gets `[v6]:22` | error: port belongs in the SSH field | [x] TestDeployHostPort |
| 7 | deploy hostname (incl. trailing dot) | accepted, `net.JoinHostPort` used | [x] TestDeployHostPort |
| 8 | DNS list is all IPv6 | v4 override empty → server DNS used + warning | [x] TestDNSOverrideDropsIPv6 |
| 9 | DNS mixed v4+v6 | v4 kept, v6 listed in one warning, lookups work | [x] TestEffectiveDNSOverride, TestDNSOverrideDropsIPv6 |
| 10 | DNS empty / invalid-only | nil override (server DNS), no new warning | [x] TestEffectiveDNSOverride, TestDNSOverrideDropsIPv6 |
| 11 | IPv6 zone (`fe80::1%12`) | accepted and bracketed by `JoinHostPort` | [x] TestPeerHost, TestNormalizePeerAddr |
| 12 | `qwdtt://` peer without port | still becomes `[host]:56000` (existing behavior) | [x] TestParseQwdttDefaultsAndVariants |
| 13 | `wdtt://` link with IPv6 | still unsupported; UI hint says use qwdtt/manual | [x] reasoning: parser untouched; hint added to the srv field title |

## Test plan
- Unit table tests in `peeraddr_test.go`: `peerHost`, `normalizePeerAddr`, `rawPeerAddr`,
  `deployHostPort`; `effectiveDNSOverride` tests in `app_test.go` (or `peeraddr_test.go`).
- Existing `TestRawPeerAddr`, `TestParseRawConfigLine`, `TestParseDNSOverride` stay green.
- `go vet ./...`, `go test .`, `go build ./...`; engine modules untouched.
- Manual: deploy to a dual-stack VPS with `[v6]` (SSH), connect by hostname, mixed DNS list,
  IPv6-only DNS list (expect warning + working tunnel via server DNS).

## Migration / rollout
n/a — no persisted-format change; `srv`/`dns` keep the user's text and are normalized at use time.
Revert = revert the diff; no data or server state touched.

## Work plan — slices ≤1 session, each leaving the repo green
| Slice | Delivers | Green when |
|---|---|---|
| 1 | `peeraddr.go` + tests; VPN/RAW/qwdtt wiring; peer log + IPv6 warning; srv hint | `go test .` passes |
| 2 | `deployHostPort` + three deploy call sites + tests; deploy hint | `go test .` passes |
| 3 | `effectiveDNSOverride` + wiring + warning + tests; DNS hint | `go test .` passes |
| 4 | docs/STATE/DECISIONS/journal, design shipped | full suite + vet + build |

## Deviations (Builder appends here during build)
- Review fixes: unspecified addresses (`::`, `0.0.0.0`, `[::]`) are rejected; the `SplitHostPort`
  branch validates the host (spaces/brackets/unspecified), so `"my vps:56000"` no longer reaches
  `-peer`; brackets are IPv6-only (`[1.2.3.4]` rejected); the deploy success line builds the DTLS
  endpoint with `net.JoinHostPort`; the IPv6 warning uses `Unmap().Is6()`; `dnsOverrideWith(logf)`
  is the test seam for the drop warning (a.log is a no-op without the Wails ctx).
- Tests cover the accepted port boundaries (1/65535), `::`, `host:bad`, `[zzzz]`, and both DNS
  fallbacks; the warning text/order is asserted through `dnsOverrideWith`.
