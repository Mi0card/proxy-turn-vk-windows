# 005: VK Teams auth and unified audio+video obfuscation

Status: shipped
Date: 2026-12-07 · Session: S29

## Problem
VK disabled anonymous calls and upstream v1.5.1 made VK Teams the primary connection:
the engine registers a guest and creates its own OK Calls conversation, so the desktop
app no longer needs VK login or call links. Upstream also added `unified` RTP
obfuscation (separate Opus + H.264 streams, header extensions, realistic timing) so
the tunnel looks like a real audio/video call to DPI. The desktop client is on v1.4.6
and only supports VK-account + audio/video (single-stream) modes.

## Constraints
- `go_client/` and `server_src/` are auto-synced; local changes only in
  `.agent/local/go-client-local/` (D13). sync.yml must keep working.
- Windows/RAW layer is load-bearing: `-mode raw`, `RAWCONF:<ip>|<dns>|<mtu>|<listen>`,
  bound local port, Windows `listenUDP` retry, no `unix.*` build on Windows (D27).
- No new root dependencies; frontend stays vanilla JS/HTML/CSS.
- VK account mode (login + calls.start + liveness + replace, D28/D29) remains usable.
- `unified` video needs a v1.5.1+ server; old servers negotiate down to audio.
- Live VK/VPS and macOS checks are unavailable on this host.

## Current state
- `app.go` — `Config.VKAuth` is `account|anonymous`; `TunnelStart` pre-fetches per-link
  creds for account, computes workers as `per-hash × hash-count`, and builds client args.
  `restartTunnel`/`wake.go ensureRestart` repeat the account prep. `Config` is
  load/save/export/imported as one JSON blob.
- `frontend/main.js` — `connect()` requires a VK hash, logs in for account mode, passes
  `vkAuth` to `TunnelStart`; `index.html` only offers account/anonymous and
  audio/video.
- `go_client` v1.5.1 adds `-vk-auth teams`, `-teams-cache`, `creds_teams*.go`, and
  `-obfs unified` (`rtp_streams.go`); the v1.4.6 local patch no longer applies.

## Options
- Auth state: (A) third `VKAuth="teams"` value — simple, but an old `"account"` value
  would keep account, unlike upstream; (B) separate `VKTeams bool` with missing-key
  default true — mirrors upstream `vk_teams_creds`, lets existing configs migrate and
  an explicit `false` persist. Pick B.
- Account fallback: keep it selectable vs remove it. Pick keep (upstream keeps it;
  Teams may be blocked).
- Unified default: audio vs unified. Pick audio (upstream default; unified needs a
  redeployed VPS and adds overhead). Unified stays per-profile opt-in.
- Engine sync: wait for the scheduled PR vs sync locally. Pick local sync in this
  branch because the current local patch fails against v1.5.1 and sync.yml would fail
  before opening a PR.

## Design
- `Config.VKTeams bool json:"vk_teams"` (no omitempty so `false` persists). `loadConfig`
  pre-sets it to true before unmarshal; `ImportConfig` does the same. `VKAuth` keeps
  `account|anonymous`, used only when `VKTeams` is false. Runtime `TunnelStart` accepts
  `teams` too via `normalizeVKAuth`.
- `normalizeTeamsWorkers`: 9..54, rounded down to a multiple of 9 (9 workers = one
  guest/call). `startTunnelLocked` uses it for `-n` and `totalWorkers`.
- `buildClientArgs` is a pure helper: teams adds `-vk-auth teams -teams-cache
  <baseDir>/teams_creds.json` and never account flags; account keeps
  `-account-per-hash`/`-vk-creds-file`; `-obfs` is passed for video/unified.
- Teams skips `prepareVkCreds`, `VkEnsureLogin`, liveness and `vk:ended`. Restart/wake
  see `params.vkAuth == "teams"` and therefore skip account prep; the cache path is
  derived from `baseDir`, so no new tunnelParams field.
- Frontend: `#vk-auth` becomes a 3-way selector (Teams default). `collectConfig` maps
  Teams to `{vk_teams:true, vk_auth:"account"}`; account/anonymous map to
  `{vk_teams:false, vk_auth:<mode>}`. `updateVkModeControls` hides hash/call-generation
  rows, the VK login card and the account-per-hash row unless needed. `connect()` skips
  the hash requirement and login in Teams mode. `unified` is added to `#obfs-mode`.
- Engine: replace `go_client`/`server_src`/`deploy.sh` with v1.5.1, regenerate go.sums,
  and rebase the local patch anchors (main.go imports, flags/help, RAWCONF, localPort,
  raw early return; Windows listen/tun_fd split). `teams_creds.json` is gitignored.

## Edge cases & failure modes
| # | Case | Expected behavior | Covered by |
|---|---|---|---|
| 1 | Old config without `vk_teams` | Teams enabled (upstream behavior) | [x] TestOldConfigDefaultsToTeams |
| 2 | Explicit `vk_teams:false` saved/reloaded/imported | Account/anonymous survives | [x] TestExplicitAccountKeepsTeamsDisabled, TestConfigNewFieldsDefaultsAndRoundTrip, TestExportImportNewFields |
| 3 | Workers 0/17/44/162 in Teams | 9/9/36/54 | [x] TestNormalizeTunnelOptions |
| 4 | Teams start while account creds cache exists | account prep/ended-call logic skipped; stale ended-calls UI ignored and `VkGenerateHashes` refuses | [x] TestResolveTunnelStart, TestBuildClientArgsTeams, TestVkGenerateHashesRejectsTeams |
| 5 | Teams guest/API rate limit or network failure | engine retries 3×, then reports error; app needs no special handling | [ ] upstream teams tests (not live) |
| 6 | VPS still on v1.4.6 with `unified` | server negotiates audio-only; tunnel still works | [ ] upstream negotiation; manual note |
| 7 | Windows port still held on restart | local layer retries then dynamic port; RAWCONF carries real addr | [x] build.ps1 + engine build; live restart manual |
| 8 | sync.yml runs on a fresh clone | patch applies to pristine v1.5.1 | [x] git apply --check against v1.5.1 |

## Test plan
Unit: teams config migration, worker clamp, teams/account arg construction. Root:
`go test ./...`. Engine: `go build ./...`, upstream tests with the Windows-only
`TestTeamsDiskCacheSurvivesRestartAndDrop` skipped (its 0600 mode assertion is POSIX-only;
it is upstream code). Server cross-compile. `node --check frontend/main.js`.
Manual (not available here): Teams connect to a redeployed VPS, unified video.

## Migration / rollout
- Existing configs migrate to Teams on first load (missing key = true); the account
  selector turns it off and writes `false`.
- Users must redeploy the VPS with the v1.5.1 server to get the unified video stream;
  audio still works against an old server. `teams_creds.json` is a cache, safe to
  delete; account mode rollback needs no data migration.
- Revert path: restore v1.4.6 engine files + old patch and drop the `VKTeams` field
  (unknown JSON keys are ignored by older builds).

## Work plan
| Slice | Delivers | Green when |
|---|---|---|
| 1 | v1.5.1 sync + rebased local layer | patch apply check + both engine builds |
| 2 | Backend Teams mode + config migration | root tests + build |
| 3 | Frontend Teams/account/anonymous UI | node syntax check + manual UI |
| 4 | Unified obfs option + docs/version | full build.ps1 |

## Deviations (Builder appends here during build)
- Upstream `TestTeamsDiskCacheSurvivesRestartAndDrop` fails on Windows only on the POSIX
  `0600` permission assertion; all other go_client tests pass with it skipped. No local
  patch to upstream test code (hard rule).
- Windows live smoke of Teams/unified not possible here (needs a redeployed VPS/VK reachability).
- Independent review found one P2: `VkGenerateHashes` only checked `VKAuth` while Teams
  keeps `vk_auth:"account"`. Fixed with a `VKTeams` guard plus frontend early-outs in
  `onVkEnded`/`replaceEndedVkHashes`/`onVkAnonDisabled`. Also fixed: persist mode on
  change, restore the ended-calls card when leaving Teams, round Teams workers in the UI,
  non-vacuous args tests, explicit-false save/import tests, `wails.json` version, help
  text. Kept the 54-worker cap: upstream Android `SettingsStore.TEAMS_MAX_WORKERS = 54`.
