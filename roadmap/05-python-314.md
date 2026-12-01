# Python 3.14 on Omarchy

**Recommendation:** target regular CPython 3.14 for the Omarchy-only plugin.
Treat the minimum-version change as a support and CI decision. The system already
runs Python 3.14.10; declaring that minimum does not make the current helper run
any faster. Measure bridge changes separately.

## What actually helps

| Candidate | Assessment |
|---|---|
| `-X disable-remote-debug` | New in 3.14. Evaluate disabling CPython's remote execution/debugger interface in the bridge and its freshly exec'd clipboard helper. It removes one interface in these processes, not the underlying OS memory-access capabilities. |
| `Path.exists(follow_symlinks=False)`, `os.waitid(os.P_PIDFD, ...)`, and pidfd signaling | Useful candidates where they simplify specific code, but all predate 3.14. A no-follow existence check is not a secure open. Keep descriptor-based opening, owner/mode validation, and child ownership/reaping invariants. |
| 3.14 `SyntaxWarning` for control flow leaving `finally` | Useful CI guard for cleanup code. It does not change runtime isolation. |
| Free threading, subinterpreters, experimental JIT, compressed caches | No measured case for these. This path waits on subprocesses, not sustained Python compute, and subinterpreters are not an OS process boundary. Keep short-lived helpers and avoid widening the secret lifetime. |

[CPython 3.14 release notes](https://docs.python.org/3.14/whatsnew/3.14.html) ·
[Remote debugging controls](https://docs.python.org/3.14/using/cmdline.html#cmdoption-X) ·
[PEP 768 security model](https://peps.python.org/pep-0768/#security-implications)

## R1 — Test and enforce the supported runtime

**Priority:** P2 · **Scope:** runtime requirement, CI and documentation

1. Make the validation job explicitly use Python 3.14 rather than inheriting
   the GitHub runner's default. Run Python tests and the `op-bridge` entry
   point with the same interpreter selected by `PATH`.
2. Update the requirements and provide a clear unsupported-version error
   before reading vault data. If a Python version guard is used, keep its
   entry point parseable by the older versions it is supposed to reject.
3. Keep the existing Linux/pidfd and private runtime directory requirements;
   Python version alone does not guarantee kernel support. Treat dropping
   the documented 3.9–3.13 support as a compatibility change in release notes.

**Accept when:** the full test suite runs on 3.14, the launcher selects that
interpreter in CI, and an older interpreter gives a clear diagnostic without
calling `op` or touching the clipboard. Do not mix in syntax-only churn.

## R2 — Harden helper startup and recheck process isolation

**Priority:** P2 · **Depends on:** R1 · **Scope:** Python launch and clipboard lifecycle

1. Check both direct bridge invocations and the fresh `sys.executable`
   invocation in `spawn_clipboard_helper`. Prototype disabling the 3.14 remote
   debugging interface at interpreter startup for both; passing a flag to
   one interpreter does not automatically pass it to a new `exec`.
2. As a separate change, evaluate Linux process hardening (e.g. dumpability
   for processes handling secrets) with synthetic data. Test actual helper
   boundaries: a setting inherited across fork may reset on exec, and
   hardening Python does not automatically harden `op`, `wl-copy`, or QML.
3. Do not replace the fresh clipboard helper with a shared interpreter or
   inherited full CLI response. Keep clipboard ownership, expiry, process
   identity validation, and failure cleanup intact. Do not promise memory
   zeroization or protection against privileged inspection or clipboard reads.

**Accept when:** the interpreter control is verified using harmless synthetic
processes, fixture copies still transfer exact bytes only through stdin, and
startup failure, expiry, and replacement tests pass. No system-wide debug,
swap, or dump policy changes are part of this package.

## Performance follow-up

An alternating local smoke comparison on `5cc1525` used the existing synthetic
benchmark three times per interpreter (`--delay 0.1 --runs 3`), with each
interpreter also selected by the bridge's `python3` on `PATH`. Median of the
three reported values, in milliseconds:

| Synthetic path | CPython 3.11.17 | CPython 3.14.10 |
|---|---:|---:|
| Displayed TOTP fast copy | 119.2 | 138.7 |
| Pinned status poll | 472.7 | 502.3 |
| Warm index plus OTP fetch | 961.3 | 1,016.0 |

This compares two installed builds and includes synthetic CLI/clipboard helper
startup; it does not isolate interpreter versions or measure a live vault. The
3.14 build did not speed up these paths. There is no 3.9 benchmark in this run.

The useful lever is [O2](02-panel-open.md#o2--shorten-the-cache-hit-bridge-path):
consolidate measured local process and JSON overhead without weakening the
live vault check. Use [M1](01-measurement.md) to compare the same synthetic
workload under the actual Omarchy interpreter before and after the refactor.
