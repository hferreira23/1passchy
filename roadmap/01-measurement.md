# M1 — Establish baselines

**Priority:** P0 · **Status:** Partial (bridge/index + first-OTP readiness baseline slice implemented; live QML/compositor frame measurement deferred) · **Scope:** benchmark and diagnostic tooling · **Blocks:** performance claims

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

Existing legacy smoke command (preserved default behavior):

```bash
python3 -B tests/bench_otp_copy.py --delay 0.1 --runs 3
```

## Implemented baseline slice (`--startup` mode)

The first bounded M1 slice is implemented in `tests/bench_otp_copy.py` (opt-in `--startup` mode) with helper module `tests/bench_startup.py` and unit tests in `tests/test_bench_startup.py`.

### Reproducible commands

Smoke check (18 cells, 3 samples/cell, zero synthetic delays; smoke verification only, **not** a p95 baseline):

```bash
python3 -B tests/bench_otp_copy.py --startup --smoke
```

Full nearest-rank p95 baseline (18 cells, 20 samples/cell, zero synthetic delays):

```bash
python3 -B tests/bench_otp_copy.py --startup --samples 20
```

Delayed-latency attribution proof (independent identity, live vault, item list, and OTP delays; optional `--scenarios` / `--item-counts` subsets):

```bash
python3 -B tests/bench_otp_copy.py --startup --samples 3 \
  --identity-delay 0.01 --vault-delay 0.04 --item-list-delay 0.08 --otp-delay 0.05 \
  --scenarios cold-auto,warm-auto,warm-explicit-pinned,expired-index,manual-refresh \
  --item-counts 0,1000
```

### Matrix, fixture shape, and timing boundary

- **18 cells:** 6 scenarios (`cold-auto`, `warm-auto`, `cold-explicit-pinned`, `warm-explicit-pinned`, `expired-index`, `manual-refresh`) × 3 synthetic item counts (`0`, `1000`, `10000`).
- **Fresh per-sample state:** each sample uses a private temporary `XDG_RUNTIME_DIR` (`0700`), fake `stat` (`tmpfs`), and scrubs **all** inherited `OP_*` environment variables (`OP_ACCOUNT`, `OP_SERVICE_ACCOUNT_TOKEN`, `OP_SESSION*`, `OP_CONNECT_*`, `OP_VAULT`, `OP_ITEM`, etc.) so explicit synthetic account selection is driven strictly via CLI argv. Fixture generation and warm priming (real `op-bridge index` only, never `sweep`) run outside the timed region.
- **Synthetic fixture shape:** 3 fixed vaults (`vault_personal`, `vault_work`, `vault_shared`), canonical 1Password categories (`70% LOGIN`, `10% SECURE_NOTE`, `10% API_CREDENTIAL`, `5% SSH_KEY`, `5% PASSWORD`), deterministic `25%` 2FA distribution.
- **Expiry vs manual refresh distinction:**
  - `expired-index` leaves the primed `index.json` in place and ages only its validated `createdAt` envelope timestamp past the `900s` TTL (`now - 960`) per `security.cache_read_index`, then runs `op-bridge index 900` (without `--refresh`), confirming re-listing (`item_list == 1`, `cached == false`) while preserving `cache.gen` generation.
  - `manual-refresh` starts from a valid non-expired warm `index.json` and runs `op-bridge index 900 --refresh`, confirming re-listing (`item_list == 1`, `cached == false`) and cache generation rotation.
- **Index-only vs total (index + OTP) call budgets:**
  - Reports emit `cliCallCounts.indexPhase` (index-only, captured before `otp-batch`), `cliCallCounts.otpPhase` (`0` for empty fixtures, `1` for non-empty fixtures), and `cliCallCounts.total` (`indexPhase + otpPhase`).
  - Under desktop integration (`op whoami` fails and falls back to `op account list`), cold index requires **5 index-only calls** (`whoami` fail + `account list` + `vault list` + `item list` + post-fetch `vault list` verify; **6 total** with 1 OTP call on non-empty fixtures). This differs from `tests/test_security.py`'s initial `<= 4` budget check only because that test fixture lets `op whoami` succeed (skipping `account list`); real live authorization checks are preserved unchanged.
  - Warm budgets under desktop integration: `warm-auto` = **2 index-only** (`account list` + `vault list`, **3 total** with OTP); `warm-explicit-pinned` = **1 index-only** (`vault list`, **2 total** with OTP); `expired-index` and `manual-refresh` = **4 index-only** (`account list` + `vault list` + `item list` + `vault list`, **5 total** with OTP).
- **Measured endpoints (bridge subprocess readiness only):**
  - `indexReadyMs`: wall time of real `op-bridge index` subprocess (index CLI budgets captured and verified before `otp-batch` runs).
  - `cacheBackedIndexLatencyMs`: reported explicitly on verified cache-hit cells (`warm-auto`, `warm-explicit-pinned`) as the end-to-end cache-backed `op-bridge index` latency while `cache_read_index` remains labeled `unmeasured`.
  - `firstSyntheticCodeAvailableMs`: trigger-to-first-usable-result elapsed time from start of `index` through **observed completion of one ordinary `op-bridge otp-batch` subprocess** for one deterministic authorized synthetic 2FA item from the returned index (measures full `otp-batch` subprocess completion, **not** streaming mid-process first-code emission; skipped explicitly with `not-applicable-empty-fixture` / `skipped-empty` and `null` durations for `0`-item fixtures; no secrets copied and no duplicate OTP calls).
  - Full discovery sweeps are intentionally excluded from this startup slice.
- **Sanitized CLI attribution & fail-closed errors:** fake `op` logs fixed JSON event records (`family`, `outcome`, `durationMs`) only — never argv, payloads, identities, runtime paths, or secrets — rejects `> 1` batch item and non-finite durations/delays, and validates exact `(family, outcome)` counters per phase (allowing only the intentional desktop `whoami` `nonzero` failure on cold runs; all other expected calls must succeed). Unexpected failures fail fast with empty `stdout`, non-zero exit, and sanitized JSON on `stderr` including failed `scenario`, `itemCount`, and `completedSamples`/`failedSamples`/`unattemptedSamples` (no partial timings or raw input echo).
- **Statistics:** reports sample count, `firstRunMs` vs warmed repetition median/p95, overall median, and nearest-rank p95 (`ceil(0.95 * N)`). Runs with `< 20` samples are explicitly flagged as smoke/proof checks rather than reliable p95 baselines.

### Explicit limitations (M1 remaining work)

- `cache_read_index` is reported as **unmeasured** (not inferred by subtraction) because production `op-bridge`/`security.py` has no dedicated timing seam and remains unchanged in this slice.
- Live QML `Panel.qml` model preparation, panel-open to first visible row, first visible row to first visible code, and compositor frame/dropped-frame timing are **not** measured here and remain deferred to the live QML M1 follow-up.
- Synthetic CLI waits and subprocess timings do not substitute for live 1Password desktop IPC or compositor evidence.

Three runs are a smoke check, not a p95 baseline.
