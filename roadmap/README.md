# 1Passchy performance roadmap

Make reopening the panel, scrolling, and getting the next code feel fast while
preserving the vault authorization and secret-handling guarantees.

## What we know

Baseline source: `5cc1525` (1Passchy 1.0.0). Reconfirm the named entry points
before implementation; the scrolling branch was separate at this baseline.

- **Reported on a real vault:** the panel takes 2–3 seconds to show its list on
  open. We do not yet know whether those opens rebuild the index or wait on
  authorization for a cache hit.
- **Confirmed in code:** opening requests `index`; the bridge checks live access
  before returning a cached snapshot. It lists items only on a cache miss or
  forced refresh. A verified, explicitly pinned account can use one live
  vault-list call on a warm reopen.
- **Confirmed in code:** the TOTP limit of 24 is per batch, not per 30-second
  window. The panel can request successive batches beyond the viewport. It also
  scans on a 200 ms timer and replaces two maps for each returned code.
- **Synthetic Node measurements on this machine:** combined 2FA filter and broad
  search median was about 0.6 ms at 1,000 items and 5.5 ms at 10,000; preparing
  10,000 records was about 56 ms. These are not QML or live-vault timings.
- **Scrolling branch:** `feat-panel-improve-secret-list-scrolling` uses Omarchy's
  wheel handler and suppresses hover selection changes caused by scrolling
  under a stationary pointer. QML lint and panel tests passed; physical-input
  feel has yet to be verified. Don't duplicate that implementation here.

## Work order

| Priority | Task | Outcome / decision |
|---|---|---|
| P0 | [M1 — Establish baselines](01-measurement.md) | Separate cache, authorization, UI, and OTP latency using repeatable workloads. |
| P1 | [O1 — Diagnose warm reopen](02-panel-open.md) | Confirm zero item-list calls on a warm hit; fix a repeatable false miss if one exists. |
| P1 | [O2 — Shorten the cache-hit bridge path](02-panel-open.md#o2--shorten-the-cache-hit-bridge-path) | Only if local bridge overhead is material; keep live authorization on the critical path. |
| P1 | [T1 — Prioritize viewport and selected-item OTPs](03-otp.md) | Spend CLI calls on rows the user can see or act on. |
| P1 | [T2 — Batch OTP publication](03-otp.md#t2--batch-otp-publication) | Update the UI once per verified batch instead of once per code. |
| P1 | [T3 — Separate countdown and fetch scheduling](03-otp.md#t3--separate-countdown-and-fetch-scheduling) | Stop scanning rows on every countdown tick. |
| P2 | [U1 — Validate scrolling and profile rings](04-ui-and-background.md) | Confirm the existing scrolling patch on hardware; simplify ring rendering only if it pays off. |
| P2 | [B1 — Reduce sweep contention and probe churn](04-ui-and-background.md#b1--reduce-sweep-contention-and-probe-churn) | Keep discovery from slowing first interaction in large or changed vaults. |
| P2 | [R1 — Adopt Python 3.14 as the supported runtime](05-python-314.md#r1--test-and-enforce-the-supported-runtime) | Pin CI to 3.14 and fail clearly on older versions before accessing the vault. |
| P2 | [R2 — Harden Python helper startup](05-python-314.md#r2--harden-helper-startup-and-recheck-process-isolation) | After R1, evaluate disabling remote debugging and verify the existing clipboard process boundaries. |
| P3 | [U2 — Optimize model preparation or search](04-ui-and-background.md#u2--optimize-model-preparation-or-search) | Work here only if the real QML measurements point to it. |

M1 comes first. O-series bridge work and UI measurements can then proceed in
parallel. Coordinate T1–T3 and U1 before editing `Panel.qml`: T1 depends on a
settled viewport signal, and T3 follows T1/T2. Keep B1 and U2 separate so their
effects can be measured. Don't land an optimization that only moves time from
first rows to first usable interaction.

## Security boundaries for every task

- Require fresh authorization and matching vault scope before displaying
  cached metadata on reopen. Preserve automatic account resolution when the
  account setting is unset, and retain fail-closed handling.
- Keep cache scope, generation, TTL, and RAM-backed storage protections. Clear
  panel data on close, detected lock, or scope change; reject stale replies.
  Keep the live status polling cadence and existing reuse bounds.
- Keep passwords, note bodies, private keys, and TOTP seeds out of QML and
  diagnostic output. Keep live codes in memory only, owned by the current
  scope/window; do not extend their lifetime or prefetch other secret values.
- Preserve on-demand copy validation, the displayed-code freshness check and
  fresh-fetch fallback, and sensitive clipboard handling. Never optimize by
  serving a secret after an authorization or generation failure.

## How to hand off a task

Assign one task ID plus its linked file and the current base revision. Ask the
agent to record baseline and after metrics, test and security results, files
changed, and any unmeasured limitation. If the task is conditional and its
threshold is not met, return the evidence instead of making a speculative
change. Agree on any live testing separately; use synthetic data for routine
development and CI.
