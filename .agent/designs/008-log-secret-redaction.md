# 008: Log secret redaction — live log and sanitized export

Status: shipped
Date: 2026-12-14 · Session: S32

## Problem
The engine prints the whole WireGuard config (PrivateKey, PresharedKey) to stdout; `readStream`
buffers it and writes every line to the GUI log. The launch command log line includes
`-password <value>`. Saved logs therefore copy the tunnel config, VK invite link/credentials,
device ID, VPS addresses and local paths into a file users share for support. The export must
keep diagnostic value (timestamps, levels, error codes, worker IDs, ports) without the secrets.

## Constraints
- The WireGuard tab must keep working unchanged: `wg-turn.conf` loading, `tunnel:wgconfig`,
  netstack startup, and Open/Copy/Save of the *complete* config.
- The live log must never receive config content, including malformed/truncated blocks; ordinary
  diagnostic lines after a broken block must still be logged.
- Masking applies to the *displayed* launch command only; `exec.Command` keeps real args.
- Sanitizer runs in Go inside the existing log-save path only; WireGuard and settings exports
  must stay byte-identical.
- Engine modules (`go_client/`, `server_src/`) are untouched.

## Current state
- `app.go:1612 readStream` buffers from the `WireGuard Конфиг` box header to the `╚` footer and
  logs the joined contents; after 64 lines it logs the buffer anyway.
- `app.go:1557-1565` copies args and masks only the token after `-password`.
- `app.go:3162 SaveFileDialog` opens the picker, then `os.WriteFile(content)` raw. The frontend
  `saveLog()` (`frontend/main.js:2353`) sends the selected tab's formatted entries; both tabs
  use it. `index.html:599` holds the button tooltip.
- `tunnel:wgconfig` is emitted from the `[КОНФИГ] Сохранён в wg-turn.conf` line by reading the
  file (`app.go:1810`), so it is independent of the stdout box.

## Options
- **Live log block handling**: (A) keep buffering and log a redacted copy — still risks leaking
  unknown config keys; (B) drop the block entirely, log a one-line status, abort suppression on
  the first non-`║`/non-`╚` line and on a 64-line cap — the engine always decorates content, so
  this cannot leak decorated lines and cannot swallow plain diagnostics. **Pick B.**
- **Where to sanitize the export**: (A) frontend JS — easy to bypass and duplicated; (B) Go in
  `SaveFileDialog` right before `WriteFile` — single choke point, testable, both tabs covered.
  **Pick B.**
- **Endpoint placeholders**: (A) `[REDACTED]` for every endpoint — loses "which endpoint" and
  duplicates; (B) role-scoped numbered placeholders (`<vps-1>`, `<relay-2>`, `<dest-1>`), same
  host+role → same placeholder, port kept. **Pick B** (meets "distinguishable" and "consistent").
- **Launch masking scope**: mask `-password` only vs. all credential flags (`-password`,
  `-token`, `-bot-token`, `-secret`, `-*-key`, `-psk`, `-vk`, incl. `-flag=value`). **Pick all**,
  since `-vk` carries the join/invite identifier; non-secret flags stay visible.
- **Path policy**: redact Windows drive/UNC paths and the common user-profile POSIX roots
  (`/home`, `/Users`, `/root`, `/var/folders`, `/private/var`); leave generic remote paths such
  as `/tmp/deploy.sh` for diagnostics. Loopback endpoints stay visible.

## Design
New `log_sanitize.go`:
- `sanitizeLogExport(text string) string` — per-export `logSanitizer` (placeholder maps reset per
  file).
- Field redaction keeps names: `PrivateKey = ***`, `password=***`, `device-id <device-id>`,
  `-password ***` (flag name kept), `Bearer ***`.
- Bare 44-char WireGuard keys (base64) and device UUIDs are redacted; VK short hash prefixes
  logged as `(хеш abcd1234…)` become `(хеш <hash>…)`.
- Links (`http(s)://`, `tg://`, `vk://`, bare `vk.me/join`, `t.me/joinchat`) → `<link>`.
- Paths: quoted and bare Windows drive paths, UNC, user-profile POSIX paths → `<path>`.
- Endpoints via context patterns only: `-peer`, `сервер/server/VPS`, `Endpoint =`, SSH deploy
  target, `TURN`/`relay`/`turn:` URIs and `TURN-адреса:` lists (role relay), `→` destinations
  (role dest). IPv4, `[IPv6]:port`, bare IPv6, hostnames; ports preserved; loopback skipped.
- `writeLogExport(path, content)` = `WriteFile(sanitizeLogExport(content))`; only
  `SaveFileDialog` calls it. `SaveWgConfig`/`SaveConfigDialog` keep their own verbatim helpers
  (`writeWgConfigFile`, `writeConfigFile`) so a regression is test-visible.
- Dialog title becomes "Сохранить лог (без секретов)"; the button tooltip and success message say
  the export is sanitized.

`app.go`:
- `readStreamWithLog(reader, startTs, gen, logf)` holds the loop; `readStream` delegates with
  `a.log`. Tests call the former and capture entries — no Wails context needed.
- Box state: header starts suppression; `║` lines and undecorated config-shaped lines are
  suppressed and counted; `╚` ends it with a success status; another line, or line 65, aborts
  suppression, logs one warning, and (for that line) falls through to normal handling. A
  `wgBoxDiscard` flag keeps dropping the rest of a capped frame. EOF while suppressed logs a
  warning.
- `maskLaunchArgs(args)` replaces values of credential flags; the logged `$ …` line uses it.

## Edge cases & failure modes
| # | Case | Expected behavior | Covered by |
|---|---|---|---|
| 1 | empty stream / no box | nothing buffered; no status lines | [x] `TestReadStreamWithoutWgBox` |
| 2 | box without footer (truncated) then `[READY]` | warn once; `[READY]` logged; no key | [x] `TestReadStreamMalformedWgBlockKeepsDiagnostics` |
| 3 | box with >64 decorated lines | warn; suppression stops; no content logged | [x] `TestReadStreamWgBoxLineCap` |
| 4 | box ends at EOF mid-block | warn at EOF; no content logged | [x] `TestReadStreamTruncatedWgBoxAtEOF` |
| 5 | repeated endpoint same role | identical placeholder, port kept | [x] `TestSanitizeLogExportFixture`, `TestRedactEndpointFormats` |
| 6 | distinct endpoints | different placeholders | [x] `TestRedactEndpointFormats` |
| 7 | IPv4 / bracketed IPv6 / hostname | host replaced, port preserved | [x] `TestRedactEndpointFormats`, `TestSanitizeEndpointErrorContexts` |
| 8 | loopback / localhost endpoint | preserved (not identifying) | [x] `TestRedactEndpointFormats` |
| 9 | empty export content | `""` → `""` | [x] `TestSanitizeLogExportEmpty` |
| 10 | secret outside a block (`token=`, bare key) | redacted, field name kept | [x] `TestSanitizeLogExportOutsideBlock`, fixture |
| 11 | WG / settings export | byte-identical, never sanitized | [x] `TestWgAndConfigExportsStayVerbatim` |
| 12 | log line with `WRAP_AUTH_TIMEOUT`, timestamps, version, worker id, ports | preserved verbatim | [x] `TestSanitizeLogExportFixture`, `TestWriteLogExportBothTabsKeepContext` |
| 13 | config lines lost the frame (undecorated) | still suppressed by key/section shape; next diagnostic logged | [x] `TestReadStreamWgBlockWithoutDecoration` |
| 14 | both log tabs | selected tab content exported with context | [x] `TestWriteLogExportBothTabsKeepContext` |

## Test plan
- Fixture `testdata/log_export_037_synthetic.txt` (synthetic, no real user log) with boxed
  config, standalone key, launch command + Windows profile path, device ID, repeated IPv4/IPv6/
  hostname endpoints, invite URL, TURN relay, connection lines, error/retry/shutdown context.
  Assert every original sensitive value is absent and all diagnostic context remains.
- `readStreamWithLog` tests for normal, malformed, undecorated, capped and EOF-truncated blocks,
  using `[READY]` and `WRAP_AUTH_TIMEOUT`.
- `maskLaunchArgs` test incl. `-flag=value`, `-vk`, and a non-secret flag.
- `writeLogExport` writes sanitized content; WG/config helpers write verbatim; both log-tab
  content shapes keep their context.
- Manual Windows smoke (native dialogs cannot be automated here): save from both tabs, then
  WireGuard → Save .conf and a normal tunnel start.

## Migration / rollout
n/a: no persisted data or schema. Sanitization is a pure function on the save path; revert = drop
the `sanitizeLogExport` call (hidden content is already gone from new logs).

## Work plan
| Slice | Delivers | Green when |
|---|---|---|
| 1 | `readStreamWithLog`, block suppression, `maskLaunchArgs` + tests | `go test ./...` |
| 2 | `log_sanitize.go` + fixture + tests | `go test ./...` |
| 3 | save-path wiring + verbatim helpers + UI text | tests, `node --check` |
| 4 | full verify, review, harness close | build/vet/test/node green |

## Deviations (Builder appends here during build)
- Undecorated config lines are recognized by key/section shape (`looksLikeWgConfigLine`), so a
  frame lost mid-block cannot leak `PrivateKey = …`; the next non-config line ends suppression.
- Endpoint contexts grew beyond the draft: `SSH: dial tcp <vps>:22`, generic `dial tcp`
  (destination), `dial udp` (relay), `turn:`/`turns:` URIs, and a trailing `:` after `host:port`
  in Go error text is treated as punctuation, not part of the address.
- Placeholder vocabulary: `***` secrets, `<link>`, `<path>`, `<device-id>`, `<hash>`,
  `<vps-N>` / `<relay-N>` / `<dest-N>` endpoints.
- The native save dialogs could not be clicked under this session's file sandbox (headless
  Chromium needs named pipes the sandbox denies); `TestWriteLogExportBothTabsKeepContext` covers
  the export bytes, and `.agent/scratch/ui-repro/log-save-check.mjs` holds the CDP harness for a
  future full-access smoke. The hostile-review subagent died before returning findings; I
  completed the review pass myself.

## Follow-up S33 — consistent IP redaction + export cleanup (shipped)
Supersedes the role-scoped placeholder rule above.
- Aliases are keyed by **host**, not role: one address gets one placeholder across the whole
  export, with any port and with no port. Counters seed from placeholders already present in the
  text, so a partially redacted line cannot reuse a taken alias.
- A final catch-all pass redacts every remaining **public** IPv4/IPv6 in every line (contexts:
  GUI `Подключение →`, `TURN`/`TURN UDP`, `Relay:`, `[СЕССИЯ]`, DTLS `через`, READY, IPv6
  endpoint). Ports are preserved; loopback, private, link-local and unspecified addresses remain
  (tunnel internals/diagnostics). Bracketed IPv6, bare IPv6 and IPv4 are covered; timestamps are
  rejected by `netip.ParseAddr`.
- `writeLogExport` now calls `cleanLogText` first: `0x1A` from legacy «Подключение» messages
  becomes `→`; other C0 (except `\n\t\r`), DEL and C1 are stripped; output is valid UTF-8.
  `frontend/main.js` no longer contains `0x1A`.
- Regression: `testdata/log_export_038_synthetic.txt` (documentation IP ranges, dummy secrets,
  a line with both a placeholder and a raw endpoint, DTLS/READY/first-WG-reply lines) +
  `TestSanitizeCapturedLogFixture`, `TestCleanLogText`, `TestRedactPublicIPs*`. The real captured
  `wdtt_log.txt` was used read-only as the format reference; no user data entered the repo.
