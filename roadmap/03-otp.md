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
