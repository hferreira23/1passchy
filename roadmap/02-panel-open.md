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

**Start at:** `cmd_index`, `_cli_cache_command`, and `cache_read_index`.
The shell bridge currently uses separate Python and `jq` invocations for
authorization, cache lookup, and result formatting.

1. Compare local subprocess and JSON time with the live CLI wait on a warm
   cache. If this local overhead is not material, record the result and stop.
2. Prototype consolidating authorization and validated cache lookup/reply
   formatting in one short-lived helper; reuse the existing scope/cache logic.
   Preserve `op-bridge index` arguments and response shape. Keep cold-refresh
   flow intact unless the same measured hotspot warrants changing it.
3. Compare before/after command calls and latency at both small and large
   fixture sizes. Avoid a daemon or a second retained copy of vault metadata
   just to eliminate process startup.

**Accept when:** the cache-hit median and tail improve beyond measurement
noise, existing CLI call budgets are preserved or better, and no wait moves
under a cache lock that previously avoided it. Keep post-fetch scope and
generation validation, atomic writes, and safe failure behavior.

**Regression checks:** `tests/test_security.py` already covers warm/cold call
budgets, failed refreshes, stale generation and post-fetch revocation. Run it
with `python3 -B -m unittest discover -s tests -v`; run the panel tests when
the UI contract changes.
