# 007: Routing rules — edit as text (Throne-style) with live autocomplete
Status: shipped
Date: 2026-12-09 · Session: S31

## Problem
The routing tab only offers a row-per-rule editor: adding 30 pasted rules means 30
clicks, and there is no way to copy rules out or paste a Throne-style block. Users
who migrate from Throne expect to edit the whole list as plain text
(`keyword:example.com`, `ruleset:geosite-example`) with the same rule-name hints
they get in the single-rule input.

## Constraints
- Frontend stays vanilla JS/HTML/CSS (PROJECT.md) — no bundler, no new dependency.
- Text is a view of the existing `[]RulesetConfig`, not a second storage format:
  order, policy and enable state must survive list → text → list unchanged
  (routing semantics: first match wins, order is load-bearing).
- Rule grammar and validation stay in one place: `parseRule` / `normalizeRule` /
  `validateRule` / `validPolicy` in `ruleset_manager.go` already define it.
- No JS test harness exists in the repo (MAP.md); Go has one (`go test ./...`).
- Wails bindings are generated into `frontend/wailsjs/` — new App methods must
  regenerate them (D31: pinned Wails v2.16.0).

## Current state
- `frontend/index.html:353-426` — routing panel: status row, default policy, DNS,
  help `<details>`, the single-rule input `#rr-new` + `#ruleset-options` datalist +
  `#rr-suggest` popup, `#ruleset-list`, and the Save row.
- `frontend/main.js:1229-1389` — `routingDraft` (in-memory list), `splitRule`,
  `renderRoutingList` (per-row checkbox/policy/order/delete), `loadRoutingTab`,
  `updateRoutingStatus`, `addRoutingRule` (normalizes a bare value to `ruleset:`),
  `saveRoutingRules` → `App.SetRulesets` + `EnsureRulesetsLoaded` + `saveConfig`.
- `frontend/main.js:1391-1620` — suggestion machinery for `#rr-new`: datalist
  population, `#rr-suggest` popup (geosite/geoip groups from `state.rulesetGroups`
  plus `INLINE_RULE_EXAMPLES`), keyboard handling, filtering.
- `app.go:2607-2700` — `GetRulesets`, `SetRulesets` (normalizes, validates, persists),
  `GetRulesetStatus`, `GetRulesetGroups`.
- `ruleset_manager.go` — `RulesetConfig`, `parseRule`, `normalizeRule`,
  `validateRule`, `validPolicy`; tested in `ruleset_manager_test.go`.

## Options

**1. Where parsing/formatting lives**
- A. Go pure functions + two App bindings (chosen): reuses the exact grammar and
  validators that `SetRulesets` uses, is unit-testable with the existing suite, and
  can report "строка N". Cost: an async round trip and regenerated bindings.
- B. JS-only parser: instant, no bindings, but duplicates the grammar in a second
  language (drift the moment a rule type is added) and is untestable here.
- C. Route text through `SetRulesets` only (no parse method): the error names the
  invalid rule but not its line, and the draft list cannot be rebuilt for the row
  UI. Rejected.
Pick A.

**2. How the text carries policy** (user-approved option)
- A. One line = `rule -> policy`, policy optional and defaulting to `proxy`
  (chosen): exact order/policy/enable round-trip, arbitrary interleaving stays
  possible.
- B. Throne's three boxes (Proxy/Direct/Block): visually identical to Throne, but
  the order between boxes is fixed, so `direct` exceptions above a broader `proxy`
  rule silently stop matching. Rejected: silent semantic change.
- C. `rule policy` (space-separated): breaks `regex:` rules containing spaces.
Pick A.

**3. Disabled rules and comments** (user-approved option text)
- A. `#` at line start = disabled rule; `//` = comment (chosen). A disabled rule
  looks like a commented-out line, which is what users already expect; comments are
  dropped on parse because the list is the storage.
- B. Drop disabled rules from the text: they would be silently re-enabled or deleted
  on save. Rejected.
Pick A.

**4. Autocomplete popup anchoring**
- A. Caret-anchored popup computed from the monospace grid (chosen): the textarea is
  forced monospace with `wrap="off"`, so caret pixel position = f(line, column) and
  needs no mirror element; the popup sits under the caret like the input field's.
- B. Fixed popup under the textarea: simpler, but uselessly far from the caret in a
  long list.
- C. `<datalist>`: not supported on `<textarea>`. Rejected.
Pick A.

**5. Suggestion content**
- A. Reuse `state.rulesetGroups` + `INLINE_RULE_EXAMPLES`, capped at 40 groups;
  group items insert the canonical `ruleset:geosite-…` / `ruleset:geoip-…` (chosen).
  Keeps text canonical and the popup DOM small on a 2000-group list.
- B. Uncapped, as `#rr-new` does today: thousands of nodes when a single letter is
  typed. Rejected.
Pick A.

## Design

### Text grammar (authoritative)
```
# комментарий-выключка? нет: '#' = правило выключено
// комментарий (не сохраняется)
ruleset:geosite-youtube -> proxy
keyword:example.com
# ruleset:geosite-category-ads-all -> block      ← disabled
```
Parse rules, in order per line (1-based line numbers in errors):
1. Strip a leading UTF-8 BOM from the whole text, `\r` and surrounding whitespace per line.
2. Empty line → skip. Line starting with `//` → comment, skip.
3. Line starting with `#` → disabled (`Enable=false`), then strip `#` and trim;
   a `#` with nothing after it is skipped like an empty line.
4. Last occurrence of `->` in the line = policy separator (accepted with or without
   surrounding spaces). Right side trimmed and lower-cased; must pass `validPolicy`,
   otherwise error `строка N: после "->" ожидается политика proxy/direct/block,
   получено "…"`. Lines without `->` default to `policy = proxy`.
5. Left side (the rule) is `normalizeRule`d (bare `geosite-x` → `ruleset:geosite-x`)
   and must pass `validateRule`; otherwise error `строка N: не удалось разобрать
   правило "…"` plus the list of accepted prefixes.
6. A `->` with an empty left side is an error (empty rule).
Duplicates are kept as typed (the row editor allows them too). No inline comments.

Format is the inverse, `fmt.Fprintf(b, "%s%s -> %s\n", prefix, rule, policy)` with
`# ` for disabled rules; an empty or invalid policy is written as `proxy`
(defensive, for drafts built by older code), an empty `rule` is skipped.

### Backend API (new file `ruleset_text.go`, wrappers in `app.go`)
```go
// ruleset_text.go
func rulesetsToText(configs []RulesetConfig) string
func parseRulesetsText(text string) ([]RulesetConfig, string) // rules, user-facing error ("" = ok)

// app.go
type RulesetTextResult struct {
    Rules []RulesetConfig `json:"rules"`
    Error string          `json:"error"`
}
func (a *App) RulesetsToText(configs []RulesetConfig) string
func (a *App) RulesetsFromText(text string) RulesetTextResult
```
`GetRulesets/SetRulesets` are untouched; Save keeps its single path.

### Frontend
State (module-scope, next to `routingDraft`):
`let routingTextMode = false; let routingTextBusy = false;`
`ruleTextSuggest = { open, selectedIndex, items }` (own state; `#rr-suggest` state
stays for the single-rule input).

DOM (routing card): wrap the title in `.card-head` and add the toggle button
`#btn-rules-text` (`aria-pressed`); inside the card add
`#rr-text-wrap` (hidden by default) containing:
- `#rr-text` `<textarea class="rr-textarea mono" wrap="off" spellcheck="false" aria-label="Правила маршрутизации текстом">`
- `#rr-text-hint` one-line format hint,
- `#rr-text-suggest` (reuses `.rr-suggest` styling, absolute, caret-positioned),
- `#rr-text-error` error box.
`#rr-input-row` (existing input row) and `#ruleset-list` are hidden in text mode;
the Save row and the `<details>` help stay visible.

Flow:
- **Enter text mode** (`toggleRoutingTextMode`): `text = await App.RulesetsToText(routingDraft)`
  (formats the *draft*, unsaved rows included) → fill `#rr-text`, hide
  `#rr-input-row` + `#ruleset-list`, show `#rr-text-wrap`; toggle label becomes
  «Применить», secondary `#btn-rules-text-cancel` («Отменить правку») appears.
  Toggle is disabled while `routingTextBusy` (double-click guard).
- **Apply / back to list**: `res = await App.RulesetsFromText(value)`.
  `res.error` → show `#rr-text-error`, stay in text mode, keep the text untouched.
  Success → `routingDraft = res.rules`, `renderRoutingList()`, refresh
  `GetRulesetStatus()` → `updateRoutingStatus`, hide text wrap, show list.
  Cancelling instead of applying discards the text with no draft change — this is
  the escape hatch when the text does not parse.
- **Save** (`saveRoutingRules`): if `routingTextMode`, run the same parse first and
  abort with the error box + toast on failure; otherwise unchanged. Save stays in
  text mode and does not rewrite the textarea.
- Backend call throws (binding missing/host error) → caught, shown in
  `#rr-text-error` as «Не удалось обработать текст: …», text kept.
- Tab switch: `state.routingLoaded` already prevents a reload, so the textarea keeps
  its content; `updateRoutingStatus` keeps using `routingDraft`.

Autocomplete in `#rr-text`:
- `tokenAtCaret()` = text from the caret back to the previous whitespace/newline
  (empty token = caret right after whitespace/newline).
- On `input`/`click`/`keyup`/`scroll`: build items — token after `->` on the current
  line → only `proxy`/`direct`/`block` (a rule cannot follow `->`); token empty →
  popup closes while typing (focus/click shows inline examples, like `#rr-new`);
  token matching `^ruleset:` (any case) → groups filtered by the part after the
  prefix, insert `ruleset:<group>`; token starting `geosite-`/`geoip-` → groups
  filtered by the token, insert `ruleset:<group>`; otherwise groups whose name
  contains the token, plus inline examples (cap: 40 groups + all inline examples).
- Insert replaces from token start to caret, caret placed after the inserted text.
- Keys: ArrowDown/ArrowUp move selection, Enter accepts only when an item is
  selected (otherwise a newline), Tab accepts when selected, Escape closes.
- Position: `x = padLeft + col*charW - scrollLeft`,
  `y = padTop + (line+1)*lineH - scrollTop`, clamped to the wrap width; `charW`
  measured once from a hidden span using the textarea's computed font, `lineH` is
  the explicit CSS `line-height: 18px`. Popup is `max-height: 240px; overflow-y: auto`
  and may overflow the textarea (parent has no clipping).
- Focus/blur mirror `#rr-new`'s behaviour (delayed close so clicks land).

CSS additions in `style.css` (routing section): `.rr-textarea` (mono 12.5px,
line-height 18px, min-height 220px, padding 10px 12px, inset background/border like
`.inp`, `white-space: pre`, `resize: vertical`, `tab-size: 4`), `.rr-text-hint`,
`.rr-text-error` (error-colored hint box), `.rr-text-suggest` (`position:absolute;
right:auto; min-width:260px; max-width:480px`). The existing `.card-head` flex +
gap handles the title/toggle row.

## Edge cases & failure modes — the completeness contract
| # | Case | Expected behavior | Covered by |
|---|---|---|---|
| 1 | empty text / only blank lines | 0 rules, no error | [x] covered: `TestParseRulesetsText` / пустой текст, / только пустые строки |
| 2 | invalid rule or policy | error with 1-based line number, text untouched | [x] covered: `TestParseRulesetsTextErrors` (7 cases incl. line-number case) |
| 3 | `->` with empty left side / dangling `#` | empty left = error; dangling `#` skipped | [x] covered: `…Errors`/ пустое правило перед стрелкой; `…` / одинокая решётка |
| 4 | CRLF, BOM, NBSP-indented, trailing spaces | parsed identically | [x] covered: `/BOM и CRLF`, `/неразрывный пробел по краям`, `/отступы и пробелы` |
| 5 | bare `geosite-x` / `geoip-x` | normalized to `ruleset:…` | [x] covered: `/голая группа нормализуется в ruleset:` |
| 6 | policy in upper case (`-> PROXY`) | accepted, stored lower-case | [x] covered: `/политика в верхнем регистре` |
| 7 | no `->` on a line | policy = proxy | [x] covered: `/встроенное правило без политики` |
| 8 | `#` disabled rule | round-trips as disabled (`# …` on format) | [x] covered: `TestRulesetsTextRoundTrip` |
| 9 | `//` comment / inline note | comment dropped, rule lines unaffected | [x] covered: `/комментарии пропускаются` |
| 10 | `->` inside a regex rule | last `->` is always the separator: a non-policy tail is rejected with the policy-hint error; a policy-word tail (`regex:a->block`) is absorbed as the policy (documented contract, `TestParseRulesetsTextPolicyTailIsAbsorbed`) | [x] covered: `/-> внутри правила перед политикой` + `Test…PolicyTailIsAbsorbed` |
| 11 | duplicate rules | kept in order, no dedupe | [x] covered: `/дубликаты сохраняются в порядке` |
| 12 | rapid double toggle / double Apply | `routingTextBusy` guard, one round trip | [x] reason: both entry points return early while busy and disable the toggle button; no automated JS harness |
| 13 | binding call rejects | error box, text and draft unchanged | [x] reason: `parseRoutingText` try/catch writes the box and returns `{ok:false}` before any draft assignment |
| 14 | Save in text mode with invalid text | parse first, no `SetRulesets` call | [x] reason: `saveRoutingRules` returns before building `configs` |
| 15 | Cancel with unparseable text | draft untouched, back to list | [x] reason: `cancelRoutingTextMode` only clears the textarea then calls `setRoutingTextMode(false)` |
| 16 | autocomplete: no matches / huge match set | popup hidden / capped at 40 items | [x] reason: `items.length === 0` closes; `MAX_GROUPS = 40` stops group collection |
| 17 | autocomplete insert mid-line | only the token before the caret replaced | [x] reason: `applyRoutingTextSuggestion` splices `[tokenStart, caret)` only |
| 18 | policy `""` in an existing config | formatted as `proxy` (no invalid text) | [x] covered: `TestRulesetsToTextDefensive` |
| 19 | very large paste (1000+ lines) | parses, list renders; no cap introduced (documented) | [x] covered: `TestRulesetsTextLargeList` (1500 rules) |

## Test plan
- New `ruleset_text_test.go`: format/parse round-trip (all rule kinds, policies,
  enabled/disabled), defaults, normalization, CRLF/BOM/comment handling, every error
  case with its line number, empty input, case-insensitive policy, defensive format.
- `go test ./...`, `go vet ./...`, `go build ./...`; `node --check frontend/main.js`.
- Manual: list → text → edit → apply → save → reopen tab (and the same with an
  invalid line) — **cannot be automated on this host**; recorded in the journal and
  handed to the user.

## Migration / rollout
n/a — no persisted format changes: `Config.Rulesets` stays `[]RulesetConfig`, the
text is generated on demand. Revert path: `git revert` of the feature commit; the
only persisted state is the normal rules list.

## Work plan — slices ≤1 session, each leaving the repo green
| Slice | Delivers | Green when |
|---|---|---|
| 1 | `ruleset_text.go` + `ruleset_text_test.go` + App bindings + regenerated `frontend/wailsjs` | `go test ./...`, `go vet ./...`, `go build ./...` |
| 2 | HTML/CSS: card head, toggle, cancel, textarea, hint, error box | build passes, `node --check` |
| 3 | JS: mode toggle, apply/cancel, save-path parse, status refresh | build passes; manual UX review |
| 4 | Autocomplete popup (token, caret position, keyboard, insertion) | `node --check` + manual review |
| 5 | Full suite, diff review (fresh-eyes subagent), docs/state | all checks green |

## Deviations (Builder appends here during build)
- Autocomplete on a policy token offers only `proxy`/`direct`/`block` instead of group
  names (review: inserting a group after `->` always produced a parse error).
- Popup on an empty token: closes while typing, shows inline examples on focus/click
  (`#rr-new`-like discovery). The design's "empty → inline examples" is the focus path.
- Suggestion clicks `preventDefault()` the `mousedown` and read `data-value` from the
  element, so a slow click cannot no-op after the 150 ms blur timer (review).
- `loadRoutingTab` re-formats `#rr-text` when it reloads a draft (config import), so
  «Применить» cannot overwrite imported rules with stale text (review).
- Save disables its button before the async parse, closing the double-click window.
- Policy-word tails are absorbed as policy (`regex:a->block` → rule `regex:a`); covered
  by an explicit contract test rather than left implicit.
- `TestParseRulesetsText` gained NBSP, `->`-inside-rule and 1500-rule round-trip cases.
