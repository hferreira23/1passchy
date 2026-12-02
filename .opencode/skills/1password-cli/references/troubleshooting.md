# 1Password CLI Troubleshooting And Wrapper Verification

Use this reference alongside `SKILL.md` when troubleshooting desktop-integration
diagnostics, interpreting wrapper cache/timing behavior, or running an approved
bounded live test of an `op` wrapper.

## Diagnostic boundaries

- **Desktop fallback vs. `op whoami`**: When `op whoami` fails under desktop
  integration, do not assume the user is signed out if a documented
  `op account list` fallback and fresh `op vault list` path applies.
- **Environment & service-account isolation**: Verify `OP_ACCOUNT` alignment
  with the graphical session and check service-account token presence (set vs.
  unset) separately, without dumping environment tables or token values.
- **No unapproved restarts or captures**: Do not restart 1Password, desktop
  shells, or session services unless explicitly allowed by the user. Never
  capture auth data or take screenshots that may expose credentials or prompts.

## Wrapper cache contracts and measurement rules

- **Wrapper-specific, not universal `op` behavior**: Enforcing a live
  `--cache=false` vault check on warm cache hits and distinguishing cold item
  listing (`1` item list) from warm hits (`0` item lists) with no unauthorized
  auth reuse are verified properties of specific wrapper index contracts (such
  as 1Passchy's `index` path) — do not assume every `op` CLI command shares that
  contract.
- **Fresh prompts on warm hits**: A warm-cache authorization prompt is not
  evidence of a false warm miss and never justifies removing `--cache=false`,
  extending TTLs, or weakening live authorization checks.
- **Measurement hygiene**:
  - Keep prompt-affected runs separate from unattended steady-state baselines;
    manually approved wall-clock timings are neither a normal baseline nor proof
    of an underlying delay cause.
  - Never retroactively assign or fabricate run IDs (RIDs) for interactive
    prompts that cannot be matched to a specific invocation.
  - Do not report or over-interpret tail percentiles (such as `p95`) when sample
    size `n` is too small to support stable quantiles.
  - Do not conflate CLI/bridge wall time with unmeasured layers (UI panel,
    model, frame/rendering), and do not blindly subtract fixed observer or
    instrumentation overhead from end-to-end wall readings.

## Bounded live testing for `op` wrappers

Apply these rules **only** when running an approved test against a wrapper or
harness that implements those mechanisms — do not build a new harness, RID
scheme, or report pipeline just to run ordinary standalone `op` queries:

1. **Small, reviewed call plan**: Agree on the exact bounded call count and
   purpose upfront. Avoid hidden extra auth calls (such as an implicit
   auth-scope resolver) inside a controlled comparison pair, and handle expected
   `op whoami` fallback cleanly without retry loops.
2. **Verify actual wrapper CLI flags first**: Check `--help` before invoking any
   wrapper or test runner. Do not invent CLI flags (for example, passing
   `--warm-runs` when a runner reads structured config such as `warmRuns` from
   stdin).
3. **Validate wrapper-contract predicates, not counts alone**: When a wrapper or
   harness defines run IDs, reports, or cache invariants, check all applicable
   predicates:
   - Run ID (`RID`) matches the current run.
   - Report fields match the schema and are typed, finite, and non-negative.
   - Expected outcomes match each test case.
   - Live vault authorization proof is present with no unauthorized auth reuse.
   - Wrapper index invariants hold (for example, cold `1` item list / warm `0`
     item lists on 1Passchy's `index` contract).
4. **Preserve truthful failure evidence**:
   - Record sanitized failed predicates **before** cleanup.
   - Never emit a fabricated generic fallback (such as `"guard ok"`).
   - Treat any output report file as expected-absent until created by the
     current run; never read stale artifacts.
5. **Process-group timeouts only**:
   - Timeout and cancel only your own process group (using
     `timeout --foreground` for nested invocations where appropriate).
   - Never signal or kill foreign or user-owned processes.
6. **Platform-specific lock guards**:
   - Lock-state checks are not universal across platforms.
   - On Omarchy Linux specifically, a conditional unlocked-session guard checks
     both native `omarchy-shell lock isLocked` (`false`) **and** `loginctl`
     `LockedHint` (`no`) for the same graphical session, failing closed whenever
     either value is unknown.
7. **Private RAM cache and scoped cleanup (when used by the wrapper)**:
   - Never write plaintext secrets to `/tmp`; verify the user-owned private
     tmpfs/runtime parent required by the tool.
   - Scope run state under a unique, validated run ID, never delete unknown or
     pre-existing caches/state, and clean up only your own scoped state after
     child processes drain while retaining only allowlisted reports and
     non-secret staging artifacts.
