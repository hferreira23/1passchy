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
