# Make panel reopening fast

## O1 — Diagnose warm reopen

**Priority:** P1 · **Depends on:** [M1](01-measurement.md)

**Start at:** `Panel.qml` (`onOpenedChanged`, `loadIndex`, `applyIndex`,
`forgetVault`), `op-bridge` (`cmd_index`), and `security.py`
(`cache_read_index`, `resolve_auth_scope`).

1. Reproduce cold open, immediate close/reopen, reopen after TTL, `Ctrl+R`,
   auth failure, and account/vault changes. Distinguish the loading UI from an
   actual `op item list` call. Track cache miss reasons without item metadata
   and confirm that successful opens use the expected runtime directory.
2. Fix a repeated miss only if the same authorized scope, in-date TTL, and
   valid cache should hit. Check the generation, verified selector, and
   cache envelope before considering a TTL or cache-policy change.
3. Document that **1Password account** can explicitly pin a known account and
   avoid repeat identity lookups on a warm hit. Keep automatic mode resolving
   the active identity on reopen. If a necessary live check still dominates,
   consider accurate loading text in a separate small patch; show no cached
   rows while waiting.

**Accept when:** warm reopen within the default 15-minute TTL uses zero
item-list calls and never shows rows before live authorization. An eligible
warm pinned path uses one live vault-list call before cache use. Cold, expired,
and forced loads still refresh as appropriate. Reproduce lock, scope change,
revoked vault access, and close/reopen while a request is in flight; no old
rows or late replies may surface.

### O1 implementation evidence

- **Status:** Complete for synthetic/offline verification plus a bounded live
  bridge-only check (below); no false cache miss reproduced in `Panel.qml`,
  `op-bridge`, or `security.py`, so no production code changes (UI rename, TTL
  extension, auth change, or instrumentation) were made. Production `1.0.1` and
  user settings remain unchanged, and O2 remains conditional.
- **Why warm opens still show "Indexing":** `Panel.qml` clears rows on close
  (`forgetVault()`) and sets `indexing = true` when a new `loadIndex(false)`
  request starts while `op-bridge index` performs its mandatory live
  authorization check before returning cached items. (If reopened while an older
  in-flight `indexProc` is still running, `loadIndex(false)` returns early and
  waits for the old request to exit and queue a deferred `Qt.callLater` retry
  rather than immediately setting `indexing = true`.) On a valid warm hit,
  `cached` is `true` and `op item list` is not called; in the injected-delay
  synthetic experiment below, live authorization delay dominates the wait before
  rows appear, while any real-world 2–3s live-vault delay remains unexplained.
- **M1 synthetic smoke check (`python3 -B tests/bench_otp_copy.py --startup --smoke`):**
  18 cells × 3 samples/cell (`wallTimeSeconds: 70.863`, `p95Reliable: false`).
  All `warm-auto` cells (`0`, `1000`, `10000` items) hit cache (`cache-hit: 3/3`,
  `item_list: 0`, 2 index-only calls: `account list` + `vault list`; median
  `indexReadyMs`: `274.8 ms`, `295.8 ms`, `536.5 ms`). All
  `warm-explicit-pinned` cells hit cache (`cache-hit: 3/3`, `item_list: 0`,
  1 index-only call: `vault list`; median `indexReadyMs`: `262.0 ms`,
  `267.1 ms`, `516.8 ms`). `expired-index` (`cache-expired: 3/3`) and
  `manual-refresh` (`manual-refresh: 3/3`) each ran `item_list: 1` (4 index-only
  calls).
- **Focused delayed warm attribution proof:**

  ```bash
  python3 -B tests/bench_otp_copy.py --startup --samples 3 \
    --scenarios warm-auto,warm-explicit-pinned --item-counts 1000 \
    --identity-delay .25 --vault-delay 2 --item-list-delay .5
  ```

  2 cells × 3 samples/cell (`wallTimeSeconds: 20.221`, `p95Reliable: false`):
  - `warm-auto` (`1000` items): `cache-hit: 3/3`, `item_list: 0`, `identity: 1`
    (median `250.129 ms`), `vault: 1` (median `2000.136 ms`),
    `indexReadyMs` / `cacheBackedIndexLatencyMs` median `2550.704 ms`
    (min `2547.533 ms`, max `2555.21 ms`).
  - `warm-explicit-pinned` (`1000` items): `cache-hit: 3/3`, `item_list: 0`,
    `identity: 0`, `vault: 1` (median `2000.155 ms`),
    `indexReadyMs` / `cacheBackedIndexLatencyMs` median `2305.717 ms`
    (min `2282.407 ms`, max `2307.221 ms`).
- **Cited 20-sample synthetic baseline (base `b948221`, reported separately by Luna, not rerun here):**
  - `warm-explicit-pinned` cached index (`item_list: 0`, zero synthetic delays):
    `1000` items median `234.7 ms`, p95 `238.6 ms`; `10000` items median
    `476.0 ms`, p95 `479.6 ms`; `10000` items index + first synthetic code
    median `691.7 ms`, p95 `696.3 ms`.
  - Direct `cache_read_index` remains unmeasured; synthetic nearest-rank p95 is
    not real-world or live QML/vault p95.
- **Regression tests added:**
  - `tests/test_security.py` (`BridgeTests.test_warm_reopen_call_budgets_and_fail_closed_invalidation`):
    primed private runtime with repeated warm reopens for automatic unambiguous
    (`account list` + `vault list`, 0 `item list`) and explicit verified account
    (`vault list` only, 0 `item list`), live auth timeout fail-closed
    invalidation (no rows, no `item list`, cache files removed), removed vault
    (no old rows survive, refreshes under new scope), and generation/envelope
    mismatch deliberate misses.
  - `tests/panel.test.cjs`: exercises the actual `indexProc` `onExited` handler
    from `Panel.qml` with controlled `Qt.callLater` for close/reopen in flight
    and account change in flight (stale success/error replies ignored, no rows
    until current verified reply, exactly one non-forced `loadIndex(false)`
    replacement after exit, no retry if closed).
- **Redacted diagnostic command (manual local check; offline synthetic preferred):**
  Prefer the offline synthetic benchmark (`python3 -B tests/bench_otp_copy.py --startup ...`,
  see [M1](01-measurement.md)) for local verification. If running a manual live
  bridge check, note that it is a **separate new bridge request** (not a passive
  observation of an earlier panel open) and can itself refresh or invalidate the
  cache. Match the plugin's configured `indexTtlMinutes` (in seconds; default
  `900`) and pass global `--account SELECTOR` **before** `index` when an account
  is configured (leaving the plugin setting empty while `OP_ACCOUNT` is
  non-empty still acts as an explicit selector to `op-bridge` and can use the
  pinned verified path; only no selector always re-resolves identity):

  ```bash
  ./op-bridge [--account SELECTOR] index <ttlSeconds> | jq '{ok, cached, code, needsSweep, itemCount: ((.items // []) | length)}'
  ```

  **Warning:** Do not share raw `op-bridge` stdout or private runtime files
  (`$XDG_RUNTIME_DIR/io.github.hferreira23.1passchy/index.json`, `probes.json`,
  `auth.ctx`, `cache.gen`) in logs, screenshots, or bug reports.
- **Live bridge-only evidence (`2026-12-01`, prompt-affected; separate from synthetic results):**
  An isolated temporary dev bridge-only run (`1` cold dev-cache open + `5`
  sequential warm opens; automatic account mode, `900s` TTL, normal fresh live
  vault authorization preserved) completed with all 6 requests exiting `0` and
  no failed validation predicates; temporary dev RAM state was cleaned after the
  run and the redacted report is retained privately.
  - **Call counts & cold dev-cache open:** Cold open ran `item_list: 1` with
    successful initial and post-fetch live `op vault list` checks (end-to-end
    process wall span `10.18 s`; `op item list` `1.72 s`). All 5 warm opens hit
    cache (`cached: true`, `item_list: 0`) with successful initial
    `op account list` + live `op vault list`, no auth reuse, and no post-fetch
    check.
  - **Prompt-affected caveat:** The user approved **6 interactive prompts**
    during the run and individual prompts could not be mapped to specific
    request IDs. **All timings below are prompt-affected**, do **not** represent
    a normal or prompt-free baseline, and do **not** establish the root cause of
    the originally reported 2–3s reopen latency.
  - **Warm bridge timings (`n = 5`, median and min–max range; no p95 claimed):**
    - End-to-end process wall span: median `3418.5 ms` (`3018.4–4871.4 ms`)
      *(includes ~60 ms dev telemetry writer outside timed bridge total; no
      constant subtracted)*
    - Timed bridge total: median `3293.3 ms` (`2890.3–4734.7 ms`)
    - Auth helper: median `3220.0 ms` (`2818.2–4662.0 ms`; `97.5–98.5%` of timed
      warm bridge work)
    - Live `op vault list`: median `3137.8 ms` (`2736.9–4581.8 ms`; `94.7–96.8%`
      of timed warm bridge work)
    - Local `op account list`: median `11.6 ms` (`11.3–11.7 ms`)
    - Cache read helper (`cacheReadHelper`): median `58.1 ms` (`57.2–59.2 ms`)
      *(helper subprocess span including Python startup/observer, not pure
      `cache_read_index` function time)*
    - Reply formatting: median `7.1 ms` (`6.8–7.3 ms`)
  - **Conclusion:** No false warm cache miss was reproduced. Even in this
    prompt-affected live bridge check, warm opens did zero `op item list` calls
    and spent nearly all timed work in the mandatory live authorization check;
    this provides no justification for a bridge rewrite, TTL extension, or
    weaker authorization checks, so **O2 remains conditional**.
- **Explicit limits:**
  - No prompt-free real-world 2–3s reopen cause is proved: synthetic runs inject
    artificial delays, and the `2026-12-01` live bridge-only run was affected by
    6 unmapped interactive prompts.
  - Cold dev-cache testing is **not** a cold 1Password desktop app state.
  - Synthetic results and live bridge-only results remain separate; 3-sample
    synthetic checks and 5-sample live checks do not support p95 claims.
  - Direct `cache_read_index` function time remains unmeasured (no production
    timing seam added; `cacheReadHelper` includes Python startup/observer
    overhead), and end-to-end live wall spans include ~60 ms of dev telemetry
    writer overhead without subtracting a constant.
  - Live QML panel open, `Model.prepare`, delegate layout, compositor frame
    measurement, and O2 remain deferred/unmeasured.

## O2 — Shorten the cache-hit bridge path

**Priority:** P1, conditional · **Depends on:** M1 and O1

**Start at:** `cmd_index` and `cmd_status` in `op-bridge`; reuse
`resolve_auth_scope` and `cache_read_index` in `security.py`.
The shell bridge currently uses separate Python and `jq` invocations for
authorization, cache lookup, and result formatting. Moving the orchestration
into Python reduces local process launches and JSON round trips. It does not
speed up `op` itself or depend on Python 3.14-specific features.

1. **Baseline.** Separate local subprocess and JSON time from time waiting on
   `op`. Compare warm opens with automatic and pinned accounts, plus status
   polling, using the same interpreter and small and large fixtures. If local
   overhead is negligible and the current code has no concrete maintainability
   problem, record the result and stop.
2. **Pilot.** Keep the `op-bridge` executable and preserve arguments, JSON
   output, and exit codes. Route warm `index` and `status` through short-lived
   Python code that calls the existing authorization and cache functions
   directly. Carry verified scope as structured data and serialize the reply
   once. Keep cold and forced refresh behavior, and avoid redoing live checks
   on cache misses during the transition.
3. **Expand only after review.** Compare local process count, `op` call count,
   and median/tail latency before and after. If the pilot materially improves
   latency or demonstrably simplifies security-critical code without slowing
   it down, consider porting other commands one at a time. Leave `copy` and
   `sweep` outside the pilot. Keep the clipboard helper separately executed so
   it receives only the selected bytes and never inherits the full revealed
   item response. Do not introduce a daemon or retain an extra metadata copy.

**Accept when:** the pilot meets the latency or maintainability criterion
above, preserves existing `op` call budgets, and does not move CLI waits under
a cache lock. Keep live authorization before returning cached rows, current
account resolution, post-fetch scope and generation checks, atomic writes,
and fail-closed behavior.

**Regression checks:** `tests/test_security.py` already covers warm/cold call
budgets, failed refreshes, stale generation and post-fetch revocation. Compare
old and new `index`/`status` responses and exit statuses for warm, cold, locked,
scope-changed, and missing-CLI cases. Run
`python3 -B -m unittest discover -s tests -v` and
`node --test tests/panel.test.cjs`.
