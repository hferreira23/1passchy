# M1 — Establish baselines

**Priority:** P0 · **Scope:** benchmark and diagnostic tooling · **Blocks:** performance claims

## Entry points

- `tests/bench_otp_copy.py` already uses synthetic CLI and clipboard processes.
  Its `cacheHitPanelOpenDesktop` result combines bridge `index` and `otp-batch`,
  so it does not measure first visible rows or display frame time.
- `Panel.qml`: `loadIndex`, `applyIndex`, `syncCodes`, and the list delegate.
- `op-bridge`: `cmd_index`; `security.py`: `resolve_auth_scope`,
  `cache_read_index`, `cache_publish_index`, and `run_otp_batch`.

## Work package

1. Extend the existing harness, keeping authorization and item-fetch delays
   independently adjustable. Time fresh index and immediate warm reopen
   separately for an automatic account and an explicit account. Include an
   expired cache and a manual `--refresh`. Record call counts by command family
   rather than command line.
2. Measure the live QML path against a synthetic vault fixture: panel open to
   first visible row, first visible row to first visible code, and selection to
   successful copy where relevant. Include empty, ~1,000-item, and ~10,000-item
   cases; use fixed vault shapes and known 2FA distributions. Report frame
   timing or dropped frames separately from input scroll distance.
3. Keep measurements opt-in or in test tooling. Emit only durations, counts,
   phase names, and coarse outcomes such as `cache-hit` or `scope-changed`.
   Do not log stdout payloads, queries, command arguments, identities, paths to
   private runtime data, or secret values. If an actual-vault measurement is
   later authorized, use these same redacted counters.

## Acceptance

- Report median and p95 with sample counts for interactive paths, CLI calls
  and item count per OTP window, and the synthetic latency settings. Gather
  enough repeats for the reported percentile; distinguish first run from
  warmed repetitions.
- `index` time is attributable to identity lookup, live vault check, cache read
  or item list, then model preparation/render. Note any phases that could not
  be measured separately.
- Save a reproducible baseline and a procedure for comparison after each task.
  Do not treat synthetic wait times, call counts, or Node timing as live
  compositor evidence.

Existing smoke command:

```bash
python3 -B tests/bench_otp_copy.py --delay 0.1 --runs 3
```

Three runs are a smoke check, not a p95 baseline.
