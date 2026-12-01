# 004: Tunnel generation — atomic state ownership across restarts

Status: approved (user)
Date: 2026-12-01 · Session: S26

## Problem
Five audit findings (S26) all share one root cause: async tails of a tunnel process
(readStream, pingLoop, watchdog, captcha callback, netstack install) mutate shared
state through a generation check that is separate from the mutation. `finalizeDone`
is a single global channel, so a late finalization closes the *next* generation's
channel. `wgTun.active` is not reset when the old device is closed, so a failed
restart leaves `WGTunnelActive() == true` with no device. Plus two low-priority
resource issues: 300 ms window polling while hidden, and DOM churn in a hidden
WebView. Release: v0.3.4.

## Constraints
- D4: full process restart is the only recovery; the netstack is rebuilt per
  engine lifetime, so a device from generation N must never serve generation N+1.
- D18: the header ping stays a display-only fallback probe with a 30 s timeout.
- D22: the custom DNS resolver/cache and its clear-on-restart stay in place.
- Wails v2 emits no minimize event (keep polling), `runtime.EventsEmit` is safe
  from any goroutine, `trayUpdateStatus` takes `tunnelMu` (never call under it).
- No new dependencies. go_client/ and server_src/ untouched.

## Current state
- `app.go` — `App` owns tunnel state under `tunnelMu`: proc/stdin/running/paused,
  `finalizeDone` (global channel), `pingStop`/`watchdogStop` channels, circuit
  breaker counters, `activeWorkers`.
- `finalizeTunnel` (`app.go:1432`) guards on `a.tunnelProc != proc`, then a `defer`
  closes the *global* `a.finalizeDone` — check and act in different scopes.
- `restartTunnel` (`app.go:1704`) kills, sleeps 1 s, force-clears, starts a new
  process; `TunnelStart` (`app.go:1111`) allocates a new `finalizeDone` per launch.
- `proxy.go` — package-level `wgTun` with `dev/tnet/dns/active`; `StartWGTunnel`
  closes the old device but leaves `active` untouched until success.
- Recovery triggers: `ensureRestart` (single-flight) ← wake/netwatch/watchdog/
  circuit breaker. `pingLoop` dials with a background context (uncancellable).
- `frontend/main.js` appends every log event to the DOM regardless of window
  visibility (capped at `LOG_DOM_MAX`); history is already kept in
  `state.logEntries` / `state.connEntries`.

## Options
1. **Generation token** vs **per-session struct swap**.
   - Token: smallest diff, keeps the flat App fields; correctness demands a
     helper that fuses check+mutate.
   - Struct: cleaner ownership, but rewrites every field access in a 2k-line file.
   Pick: token + `withTunnelGen` helper (atomic), because the invariant is the
   problem, not the field layout.
2. **Per-generation `done` channel passed by value** vs **global channel +
   generation compare**. Pass-by-value eliminates the lookup entirely: a stale
   finalization can only close its own channel. Pick: pass by value.
3. **Netstack generation owned by `wgTun.mu`** vs **App generation read under
   `tunnelMu`**. Reading the App token inside `StartWGTunnel` would leave a gap
   between the check (tunnelMu) and the install (wgTun.mu). Pick: `wgTun.gen`,
   set under `wgTun.mu`; lock order `tunnelMu → wgTun.mu` only.
4. **Restart wait: fixed 1 s sleep** vs **wait for the old `done`, 3 s cap**.
   Pick: bounded wait — normally faster than 1 s, and the cap is deterministic.
5. **Hidden-window logs: stop emitting backend events** vs **keep history, skip
   DOM, re-render on show**. Pick: the latter; history already lives in the
   frontend and the audit asks exactly for this. Backend adds one visibility event.
6. **Minimize polling: native events** (unavailable in Wails v2) vs **adaptive
   interval**. Pick: 300 ms visible/enabled, 2 s otherwise.

## Design
### Generation lifecycle (`app.go`)
- `App.tunnelGen uint64` — under `tunnelMu`; bumped by `invalidateTunnelLocked`.
- `invalidateTunnelLocked()` — `tunnelGen++`, clears running/paused/proc/stdin/
  traffic, takes `pingCancel` and `watchdogStop` out of the state, resets
  `captchaOpen`; returns them for stopping outside the lock.
- `withTunnelGen(gen, fn) bool` — one `tunnelMu` section: compare and mutate.
  All state writes from async tails go through it; `tunnelGenCurrent(gen)` is
  advisory only (early-out in the stream loop).
- `signalFinalize(done)` — closes the caller's own channel; nils `finalizeDone`
  only when it still points at that channel.
- `TunnelStart` bumps the generation, calls `SetWGTunnelGeneration(gen)` (drops the
  previous netstack atomically), starts `pingLoop(ctx, gen)` and
  `watchdog(stop, gen)`, and passes `gen` + its own `done` into `readStream` and
  the finalize goroutine.
- `finalizeTunnel(proc, startTs, gen, done)` — always closes its own `done`; only
  if `gen`/`proc` still match does it invalidate and emit status.
- `restartTunnel(gen)` — refuses a stale generation; kills the old process, waits
  for its `done` ≤ 3 s, then invalidates *before* `TunnelStart` so a timed-out
  finalization cannot leak into the new generation.
- `TunnelStop` — after the 5 s wait, force-invalidates if finalization lagged.
- `readStream(r, startTs, gen)` — stale output is drained (pipes must reach EOF)
  but ignored: loop-top early-out + atomic `withTunnelGen` at every mutation
  (`setActiveWorkers`, `publishTraffic`, `checkCircuitBreaker(line, gen)`,
  `sendTunnelCommandGen`). The WG-config goroutine passes `gen` to the netstack.
- Captcha callback goes through `sendTunnelCommandGen(gen, ...)`, so a captcha
  solved after a restart never writes to the new process's stdin.

### Netstack (`proxy.go`)
- `wgTunnel.gen uint64` under `wgTun.mu`; 0 = no session.
- `SetWGTunnelGeneration(gen)` — atomically closes the old device, clears
  tnet/dns, sets `active=false`, stores the new gen.
- `StartWGTunnel(conf, dns, gen)` — under `wgTun.mu`: reject `gen == 0 ||
  gen != wgTun.gen` with `errWGTunnelStale`; close the old device and reset
  `active` *before* parsing; set `active=true` only after `Up()` succeeds.
- `StopWGTunnel` — clears the device and sets `gen = 0`, so a netstack start that
  is still in flight for the stopped generation is rejected.
- `wgDialFallbackContext(ctx, ...)` replaces `wgDialFallbackTimeout`; the direct
  branch uses `net.Dialer.DialContext`, so restart cancels a 30 s dial instantly.

### Window & UI
- `watchMinimize` picks `minimizePollInterval(visible, enabled, trayOK)` →
  300 ms or 2 s; `hideWindowToTray`/`showWindowFromTray` emit `window:visibility`.
- `main.js` keeps `state.uiVisible`; `log()`/`connLog()` always push history but
  touch the DOM only when visible; on show, both boxes are re-rendered from the
  tail of history in one pass (general log honours the active filter).

## Edge cases & failure modes — the completeness contract; Builder ticks every row
| # | Case | Expected behavior | Covered by |
|---|---|---|---|
| 1 | stale gen writes after restart | mutation rejected under `tunnelMu`, no state change | [x] TestWithTunnelGenIsAtomicOnStaleGeneration, TestSetActiveWorkersIgnoresStaleGen, TestCheckCircuitBreakerIgnoresStaleGen |
| 2 | old finalize finishes after a new start | closes only its own `done`; new `finalizeDone` untouched | [x] TestSignalFinalizeClosesOnlyOwnChannel |
| 3 | finalization exceeds the restart wait | generation invalidated before the new start; late goroutines are stale | [x] TestRestartTunnelIgnoresStaleGeneration + reasoning (timeout path is the same lock section) |
| 4 | netstack start wins the race with a restart | `SetWGTunnelGeneration` waits on `wgTun.mu`, then closes that device | [x] TestSetWGTunnelGenerationDropsOldDeviceState (gen/active semantics) + lock-order audit |
| 5 | netstack start after Stop | rejected via `errWGTunnelStale`, `active` stays false | [x] TestStopDuringNetstackStartRejectsStaleInstall |
| 6 | malformed WG config | `active=false` before parsing; error returned | [x] TestStartWGTunnelClearsActiveOnParseError |
| 7 | late captcha callback | token not written to the new process | [x] TestSendTunnelCommandGenDoesNotWriteToNewStdin |
| 8 | late process output | drained, no counters/workers/restart effects | [x] TestLateStreamOutputOfOldProcessDoesNotMutateState |
| 9 | restart cancelled by ping dial | dial returns on `ctx` cancel, not 30 s | [x] TestWgDialFallbackContextCancel |
| 10 | rapid consecutive restarts (gen wrap/reuse) | every mutation from an older gen rejected | [x] TestFastRestartsRejectEveryStaleGeneration |
| 11 | window hidden, logs keep arriving | history capped, no DOM writes; one batch on show | [x] reasoning + `node --check` (no JS test harness in repo) |
| 12 | minimize polling when tray disabled/hidden | 2 s interval, no `WindowIsMinimised` calls while hidden | [x] TestMinimizePollInterval |
| 13 | zero/unknown generation | `gen == 0` is never a valid start token | [x] TestStartWGTunnelClearsActiveOnParseError (gen 0 branch) |
| 14 | lock order `tunnelMu → wgTun.mu` | no reverse path: no `wgTun.mu` holder touches App/tunnelMu | [x] audit of proxy.go: Start/Stop/Set/dial/DNS only touch `wgTun` |

## Test plan
- Unit: new `tunnel_gen_test.go` (state helpers, finalize signal, netstack gen,
  cancelled dial, late stream, circuits), `TestMinimizePollInterval`.
- Existing: update `proxy_test.go` to `wgDialFallbackContext`; keep all others.
- Full: `go build ./...`, `go vet ./...`, `go test ./...`; `node --check frontend/main.js`.
- Manual/e2e: reconnect + restart while the proxy is active (502 during the gap,
  netstack replaced on the new config), hide to tray during system-proxy traffic
  and confirm logs are complete after reopening.

## Migration / rollout
n/a — no data, schema or config changes. Revert path = `git revert`; a stale
`wgTun.gen` cannot survive a process restart because it is in-memory only.

## Work plan — slices ≤1 session, each leaving the repo green
| Slice | Delivers | Green when |
|---|---|---|
| 1 | generation core: fields, helpers, finalize/restart/stop/TunnelStart | `go build` + helper tests |
| 2 | readStream + watchdog + captcha + circuit breaker guards; ping ctx | `go test ./...` |
| 3 | proxy.go netstack generation + context dial | `go test ./...` |
| 4 | watchMinimize + frontend visibility + version bump | build/vet/test + `node --check` |

## Deviations (Builder appends here during build)
- Added `stopWGTunnelForGeneration(gen)` (proxy.go) and used it in `TunnelStop`:
  the reverse direction of edge case 5 — a stop initiated by the old generation
  must not tear down a netstack that a newer generation already installed.
  Covered by `TestStopWGTunnelForGenerationSkipsNewerSession`.
- `watchdog` now snapshots `restartAttempts` under `tunnelMu` for its backoff
  log (previously an unsynchronized read).
- The captcha callback clears `captchaOpen` through `withTunnelGen` too, so an
  old window closing cannot unlock a captcha request of the new generation.
