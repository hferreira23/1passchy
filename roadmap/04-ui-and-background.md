# Profile the remaining UI and background work

## U1 — Validate scrolling and profile rings

**Priority:** P2 · **Depends on:** [M1](01-measurement.md) and the existing scrolling change

1. On a synthetic panel, check physical wheel and touchpad movement, horizontal
   input, clamping, keyboard selection, clicking the row after scrolling, and
   Ctrl+O confirmation tied to the selected item. Check that stationary-pointer
   scroll does not churn selection, probes, or confirmation.
2. Profile `Panel.qml`'s per-row `Shape` layer (four samples) and the periodic
   countdown updates. Compare 2FA-heavy scrolling and an equivalent list
   without rings; confirm whether rendering, JS bindings, or input distance
   is actually limiting the experience.
3. If rings are costly, try one change at a time: fewer visual updates or
   cheaper drawing. Keep expiry checks bound to wall-clock time, not the
   presentation cadence. Do not change the animation and scroll feel together
   when trying to isolate the cause.

**Accept when:** wheel and touchpad still behave naturally, click/keyboard
targets remain correct, and any ring change improves frame-time tails on the
same workload. Capture live results separately from unit tests and QML lint.

## B1 — Reduce sweep contention and probe churn

**Priority:** P2, conditional · **Depends on:** M1 and T1

**Start at:** `op-bridge` (`cmd_sweep`, `SWEEP_CHUNK`, `SWEEP_WORKERS`),
`security.py` (`cache_prepare_sweep`, `cache_merge_probes`), and `Panel.qml`
(`applyIndex`, `probeCurrent`, `flushProbes`). Complete warm caches already
skip the sweep. The current sweep uses chunks of 25, up to four workers, and
publishes incrementally.

1. Measure first rows, first code, and explicit copy while a cold sweep runs,
   then compare with a complete warm cache. Count concurrent CLI calls and
   result-model replacements. Check close/reopen while discovery is still
   running before altering worker counts.
2. If CLI contention dominates, compare smaller concurrency or prioritizing
   selected/visible unknown items within the existing scheduler. If QML churn
   dominates, skip no-op probe publications or coalesce them while preserving
   incremental discovery. Start with one change; do not introduce a second
   independent sweep or copy queue.

**Accept when:** first visible code or explicit copy improves materially during
discovery, sweep completion remains acceptable, and a complete warm cache
still does no discovery work. Retain stale/edited-item rules, scoped locking,
checks before publication, and rejection of partial failed output. Test
both `onlyOtp` and the full list, including items discovered late.

## U2 — Optimize model preparation or search

**Priority:** P3, conditional · **Depends on:** M1; revisit after T1–T3

**Start at:** `Model.js` (`prepare`, `search`, `filterOtp`) and the `results`
binding in `Panel.qml`. Search runs over pre-folded metadata, but nonempty
queries still score and sort all matches; updating probes can recalculate the
2FA filter.

1. Benchmark QML with realistic query sequences and result limits at both
   vault sizes. Separate initial record preparation, query CPU, probe-driven
   filtering, and delegate rendering. Use the existing Node numbers only as a
   comparison point.
2. If measured, reduce unchanged work first: prepare once per verified
   snapshot, avoid re-filtering on irrelevant probe updates, or split large
   preparations into cancellable work after authorization. Consider bounded
   top-results selection only if the full sort is demonstrably costly.

**Accept when:** improve the measured phase without slowing keystrokes or
changing visible order. Test equivalent AND-token scoring, diacritics,
tie-breaks, limits, and 2FA availability. Do not persist a new search cache or
retain prepared data across close/lock simply to speed up reopen.
