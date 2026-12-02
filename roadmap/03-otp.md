# Make live codes cheaper

## T1 — Prioritize viewport and selected-item OTPs

**Priority:** P1 · **Depends on:** [M1](01-measurement.md) and coordination with the scrolling branch

**Start at:** `Panel.qml` (`syncCodes`, `codeFetchLimit`, `listView`), and
`security.py` (`run_otp_batch`). The 24-item limit bounds each request, but
successive requests can cover the entire result set.

1. Derive a bounded candidate set from visible rows plus a small look-ahead
   buffer. Prioritize a current, selected OTP item even when it falls outside
   that range; do not schedule arbitrary off-screen items on idle.
2. Use the existing vault-qualified `Model.itemKey` and `hasOtp` checks.
   Coalesce transient viewport moves while scrolling, cap each batch, and
   de-duplicate by item and window. Keep request and reply scope/generation
   checks. Test the first viewport even before the list has settled.
3. Keep explicit copy responsive: if no verified current code is available,
   use the existing fresh-fetch path rather than waiting on prefetch. Do not
   add background fetching of passwords, notes, or private keys.

**Accept when:** on a stationary large result list, requested items in one
window are limited to the viewport plus buffer/selection; a fast scroll doesn't
query every row passed; a settled new viewport and the selected item get codes
without delaying first visible codes. Compare *items requested* as well as `op`
call counts, so smaller but more numerous requests don't hide a regression.

## T2 — Batch OTP publication

**Priority:** P1 · **Depends on:** M1; coordinate with T1

**Start at:** `Panel.qml` (`applyBatchLine`, `applyCode`, batch process handlers).
The bridge already validates successful batch output before emitting it, but the
panel clones two maps and invalidates bindings for each code.

1. Accumulate validated code lines in bounded batch-local state. Apply a single
   update at completion, scoped to the batch's generation, scope, and window.
   Preserve failure handling; never publish partial failed or stale batches.
2. Drop pending state on close, detected lock, scope change, or rollover, just
   like displayed code state. Do not make pending codes eligible for fast copy.

**Accept when:** a successful multi-code batch publishes at most once in QML;
old replies and failed batches never repopulate state. Measure first visible
code latency and map publication count before and after.

### T2 implementation note

- **Status:** Implemented in `Panel.qml` (`applyBatchLine`, `finishBatch`,
  `clearPendingBatch`, `applyIndex`, `batchProc`) with regression coverage in
  `tests/panel.test.cjs` exercising the actual `SplitParser.onRead`,
  `batchProc.onExited`, and `indexProc.onExited` handlers from source. Bridge
  protocol, request selection/cap, polling, and copy paths are unchanged;
  production `1.0.1` is untouched.
- **Behavior:** Valid requested `vaultId:itemId` code lines are buffered in
  bounded batch-local state on `batchProc` (never eligible for fast copy) and
  published once on normal exit (`exitCode === 0 && exitStatus === 0`, with
  missing/non-zero `exitStatus` rejected) after a valid terminal
  `{"ok":true,"count":N}` summary (where `N` is requested count and returned
  items may be a valid subset). Publication rechecks current generation, scope,
  configured account, and actual clock OTP window. Pending and displayed code
  state are both cleared on close, lock/auth failure, scope change (including
  `applyIndex` adopting a different nonempty scope), account change, or
  rollover; non-auth batch errors, malformed/unsolicited lines,
  missing/malformed summaries, and non-zero/missing exit statuses discard only
  pending batch state while retaining already-displayed current-window codes.
- **Deterministic map publication counts (verified in `tests/panel.test.cjs`):**
  - 24/24 cold batch: `48` → `2` map assignments (`24` → `1` logical
    publication), `552` → `0` cloned existing map entries.
  - 24/24 merging into 24 same-window codes: `48` → `2` map assignments,
    `1704` → `48` cloned existing entries.
  - 12/24 valid subset (cold): `24` → `2` map assignments, `132` → `0` cloned
    existing entries.
- **Exploratory synthetic Node timing comparison (not publicly reproducible
  from this repository — run via an uncommitted local Node script comparing the
  pre-T2 per-code map-cloning logic against the extracted `Panel.qml` batch
  handlers in identical `vm.createContext` realms, `200` warmup + `2000` timed
  runs/scenario; pure Node JS reply-to-publication timing only, NOT Qt/QML
  delegate binding invalidation, layout/frame time, or live `op`
  first-visible-code latency):**
  - 24/24 cold batch: median `162.96 µs` → `127.91 µs`.
  - 24/24 merging into 24 same-window codes: median `420.64 µs` → `141.51 µs`.
  - 12/24 valid subset (cold): median `59.59 µs` → `64.40 µs` (`+4.81 µs`
    slower in pure JS due to per-line validation overhead when QML binding
    invalidation is absent — not a universal pure-JS speedup).

## T3 — Separate countdown and fetch scheduling

**Priority:** P1 · **Depends on:** T1 and T2

**Start at:** `tickOtp`, `syncCodes`, batch completion, and filter/selection
change handlers in `Panel.qml`.

1. Let periodic countdown updates handle visual time and detect window roll.
   Schedule fetches on first authorized data, an actual window roll, settled
   viewport changes, and filter, selection, or probe changes that affect
   candidates. Run a coalesced follow-up when a batch finishes if needed.
2. Prevent idle scans, post-close work, duplicate requests per window, and
   retry loops. A batch that crosses a rollover must not show stale results.

**Accept when:** there is no repeated candidate scan in a stable window with
no outstanding work, and no regression in initial, rollover, or selection
latency. Extend `tests/panel.test.cjs` with clock-controlled cases for rollover,
filter/viewport changes, close, lock, and in-flight batches. Run QML lint and
`node --test tests/panel.test.cjs`. Keep copy deadlines tied to the actual clock.
