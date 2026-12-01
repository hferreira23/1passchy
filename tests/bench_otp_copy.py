#!/usr/bin/env python3
"""Deterministic mocked benchmark comparing op call counts and latency across key flows."""

import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]


def write_tool(directory, name, content):
    path = directory / name
    path.write_text(content, encoding="utf-8")
    path.chmod(0o700)


def count_lines(path):
    if not path.exists():
        return 0
    return len([line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()])


def run_benchmark(op_delay, runs):
    with tempfile.TemporaryDirectory(prefix="1passchy-bench-") as tmp:
        base = Path(tmp)
        bin_dir = base / "bin"
        bin_dir.mkdir()
        xdg = base / "xdg"
        xdg.mkdir(mode=0o700)
        copied = base / "copied"
        op_log = base / "op.log"
        real_stat = shutil.which("stat") or "/usr/bin/stat"

        write_tool(bin_dir, "stat", f"""#!/bin/bash
if [[ "${{1:-}}" == "-f" ]]; then
  printf 'tmpfs\\n'
else
  exec {real_stat!r} "$@"
fi
""")
        write_tool(bin_dir, "wl-copy", f"""#!{sys.executable}
import os, signal, sys, time
data = sys.stdin.buffer.read()
with open(os.environ["BENCH_COPY"], "wb") as stream:
    stream.write(data)
ready, notify = os.pipe()
pid = os.fork()
if pid:
    os.close(notify)
    os.read(ready, 1)
    os._exit(0)
os.close(ready)
os.write(notify, b"1")
os.close(notify)
signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
time.sleep(5)
""")
        write_tool(bin_dir, "op", f"""#!{sys.executable}
import os, sys, time
args = sys.argv[1:]
with open(os.environ["BENCH_OP_LOG"], "a", encoding="utf-8") as stream:
    stream.write(" ".join(args) + "\\n")
delay = float(os.environ.get("BENCH_DELAY", {op_delay!r}))
if args[:1] == ["whoami"]:
    # Desktop integration: whoami fails quickly (~10ms).
    time.sleep(min(delay, 0.01))
    sys.exit(1)
elif args[:2] == ["account", "list"]:
    # Local account list (~10ms).
    time.sleep(min(delay, 0.01))
    print('[{{"account_uuid":"ACCT1","user_uuid":"USER1","url":"my.1password.com","shorthand":"my"}}]')
elif args[:2] == ["vault", "list"]:
    time.sleep(delay)
    print('[{{"id":"vault","name":"Private"}}]')
elif args[:2] == ["item", "list"]:
    time.sleep(delay)
    print('[{{"id":"test","title":"Example","vault":{{"id":"vault","name":"Private"}}}}]')
elif args[:2] == ["item", "get"] and "--otp" in args:
    time.sleep(delay)
    print("654321")
elif args[:2] == ["item", "get"]:
    time.sleep(delay)
    print('{{"id":"test","vault":{{"id":"vault"}},"fields":[{{"id":"otp","type":"OTP","value":"SEED","totp":"654321"}}]}}')
else:
    sys.exit(1)
""")

        env = dict(
            os.environ,
            PATH=f"{bin_dir}:{os.environ['PATH']}",
            XDG_RUNTIME_DIR=str(xdg),
            BENCH_COPY=str(copied),
            BENCH_OP_LOG=str(op_log),
            BENCH_DELAY=str(op_delay),
        )
        env.pop("OP_ACCOUNT", None)
        env.pop("OP_SERVICE_ACCOUNT_TOKEN", None)

        # Warm index + sweep so cache-hit and pinned-status scenarios match steady-state usage.
        warm_env = dict(env, BENCH_DELAY="0.01")
        idx = json.loads(subprocess.run(
            [str(ROOT / "op-bridge"), "index"], env=warm_env, capture_output=True, text=True, check=True
        ).stdout)
        subprocess.run(
            [str(ROOT / "op-bridge"), "--account", idx["accountRef"], "--expected-scope", idx["scope"], "sweep"],
            env=warm_env, capture_output=True, text=True, check=True,
        )

        # 1. Displayed TOTP copy: fresh op vs stdin fast path.
        copy_before_ms, copy_after_ms = [], []
        if op_log.exists():
            op_log.unlink()
        for _ in range(runs):
            t0 = time.perf_counter()
            res = subprocess.run(
                [str(ROOT / "op-bridge"), "--account", "USER1", "--vault", "vault", "copy", "test", "otp", "", "1"],
                env=env, capture_output=True, text=True, timeout=30, check=True,
            )
            copy_before_ms.append((time.perf_counter() - t0) * 1000.0)
            assert json.loads(res.stdout)["ok"] is True
        copy_before_calls = count_lines(op_log)

        op_log.unlink()
        for _ in range(runs):
            now_ms = int(time.time() * 1000)
            body = json.dumps({"code": "654321", "expiresAtMs": now_ms + 15_000}) + "\n"
            t0 = time.perf_counter()
            res = subprocess.run(
                [str(ROOT / "op-bridge"), "copy-otp-stdin", "1"],
                input=body, env=env, capture_output=True, text=True, timeout=15, check=True,
            )
            copy_after_ms.append((time.perf_counter() - t0) * 1000.0)
            assert json.loads(res.stdout)["ok"] is True
        copy_after_calls = count_lines(op_log)

        # 2. 5s status poll (desktop integration): unpinned vs pinned-session.
        status_env = dict(env, BENCH_DELAY="0.3")
        if op_log.exists():
            op_log.unlink()
        # Clear auth.ctx to simulate unpinned legacy behavior (whoami + account list + vault list).
        auth_ctx = xdg / "io.github.hferreira23.1passchy" / "auth.ctx"
        if auth_ctx.exists():
            auth_ctx.unlink()
        t0 = time.perf_counter()
        subprocess.run([str(ROOT / "op-bridge"), "status"], env=status_env, capture_output=True, text=True, check=True)
        status_unpinned_ms = (time.perf_counter() - t0) * 1000.0
        status_unpinned_calls = count_lines(op_log)

        op_log.unlink()
        t0 = time.perf_counter()
        subprocess.run(
            [str(ROOT / "op-bridge"), "--pinned-session", "status"],
            env=status_env, capture_output=True, text=True, check=True,
        )
        status_pinned_ms = (time.perf_counter() - t0) * 1000.0
        status_pinned_calls = count_lines(op_log)

        # 3. Cache-hit panel open (index + skipped sweep + coalesced otp-batch).
        op_log.unlink()
        t0 = time.perf_counter()
        open_idx = json.loads(subprocess.run(
            [str(ROOT / "op-bridge"), "index"], env=status_env, capture_output=True, text=True, check=True
        ).stdout)
        assert open_idx["cached"] is True and open_idx["needsSweep"] is False
        subprocess.run(
            [str(ROOT / "op-bridge"), "--account", open_idx["accountRef"], "--expected-scope", open_idx["scope"], "otp-batch", "vault:test"],
            env=status_env, capture_output=True, text=True, check=True,
        )
        open_after_ms = (time.perf_counter() - t0) * 1000.0
        open_after_calls = count_lines(op_log)

        summary = {
            "displayedTotpCopy": {
                "simulatedOpDelaySeconds": op_delay,
                "runs": runs,
                "beforeFreshOp": {
                    "opCallsPerCopy": copy_before_calls // runs,
                    "medianMs": round(statistics.median(copy_before_ms), 1),
                    "runsMs": [round(x, 1) for x in copy_before_ms],
                },
                "afterStdinFastPath": {
                    "opCallsPerCopy": copy_after_calls,
                    "medianMs": round(statistics.median(copy_after_ms), 1),
                    "runsMs": [round(x, 1) for x in copy_after_ms],
                },
                "medianSpeedup": round(statistics.median(copy_before_ms) / statistics.median(copy_after_ms), 1),
            },
            "statusPoll5sDesktop": {
                "simulatedOpDelaySeconds": 0.3,
                "unpinnedOpCalls": status_unpinned_calls,
                "unpinnedMs": round(status_unpinned_ms, 1),
                "pinnedOpCalls": status_pinned_calls,
                "pinnedMs": round(status_pinned_ms, 1),
            },
            "cacheHitPanelOpenDesktop": {
                "simulatedOpDelaySeconds": 0.3,
                "afterTotalOpCalls": open_after_calls,
                "afterMs": round(open_after_ms, 1),
                "notes": "index(account list + vault list) + needsSweep=false(0) + coalesced otp-batch(item get -) = 3 total (2 authenticated IPC); 2 total when account setting pinned",
            },
        }
        print(json.dumps(summary, indent=2))


class _SanitizedStartupParser(argparse.ArgumentParser):
    """Fail closed with fixed sanitized JSON on stderr without echoing raw CLI input."""

    def error(self, message):
        del message
        print(
            json.dumps(
                {"ok": False, "code": "invalid-args", "error": "invalid startup benchmark arguments"},
                allow_nan=False,
            ),
            file=sys.stderr,
        )
        sys.exit(2)


def _parse_csv(raw, transform=str):
    parts = [part.strip() for part in raw.split(",") if part.strip()]
    if not parts:
        raise ValueError("empty comma-separated argument")
    return tuple(transform(part) for part in parts)


def _is_startup_invocation(argv):
    """Detect --startup or any unambiguous --startup prefix (e.g. --start) before '--'."""
    for token in argv:
        if token == "--":
            break
        if token.startswith("--st") and "--startup".startswith(token):
            return True
    return False


def main():
    startup_requested = _is_startup_invocation(sys.argv[1:])
    if startup_requested:
        parser = _SanitizedStartupParser(
            description="Benchmark mocked op call budgets and latency.",
            allow_abbrev=False,
        )
    else:
        parser = argparse.ArgumentParser(description="Benchmark mocked op call budgets and latency.")
    parser.add_argument("--delay", type=float, default=3.0, help="Simulated op latency for copy test in seconds (default: 3.0)")
    parser.add_argument("--runs", type=int, default=3, help="Copy iterations per mode (default: 3)")
    parser.add_argument(
        "--startup",
        action="store_true",
        help="Run the opt-in 18-cell startup baseline benchmark (bridge index + first synthetic OTP readiness)",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="With --startup, default to 3 samples/cell and zero synthetic delays (smoke check, not a p95 baseline)",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=None,
        help="With --startup, samples per cell (default: 3 with --smoke, 20 otherwise)",
    )
    parser.add_argument("--identity-delay", type=float, default=0.0, help="With --startup, simulated identity CLI delay in seconds")
    parser.add_argument("--vault-delay", type=float, default=0.0, help="With --startup, simulated vault list CLI delay in seconds")
    parser.add_argument("--item-list-delay", type=float, default=0.0, help="With --startup, simulated item list CLI delay in seconds")
    parser.add_argument("--otp-delay", type=float, default=0.0, help="With --startup, simulated otp-batch CLI delay in seconds")
    parser.add_argument(
        "--scenarios",
        type=str,
        default=None,
        help="With --startup, optional comma-separated subset of scenarios",
    )
    parser.add_argument(
        "--item-counts",
        type=str,
        default=None,
        help="With --startup, optional comma-separated subset of synthetic item counts (default: 0,1000,10000)",
    )
    args = parser.parse_args()

    if args.startup:
        try:
            import bench_startup
        except ImportError:
            from tests import bench_startup

        try:
            samples = args.samples if args.samples is not None else (3 if args.smoke else 20)
            scenarios = _parse_csv(args.scenarios) if args.scenarios is not None else bench_startup.SCENARIOS
            item_counts = (
                _parse_csv(args.item_counts, int)
                if args.item_counts is not None
                else bench_startup.DEFAULT_ITEM_COUNTS
            )
            delays = {
                "identity": args.identity_delay,
                "vault": args.vault_delay,
                "itemList": args.item_list_delay,
                "otp": args.otp_delay,
            }
            has_delays = any(v > 0.0 for v in delays.values())
            if (
                args.smoke
                and samples == 3
                and not has_delays
                and scenarios == bench_startup.SCENARIOS
                and item_counts == bench_startup.DEFAULT_ITEM_COUNTS
            ):
                profile = "smoke"
            elif (
                samples >= 20
                and scenarios == bench_startup.SCENARIOS
                and item_counts == bench_startup.DEFAULT_ITEM_COUNTS
            ):
                profile = "full"
            else:
                profile = "custom"
            report = bench_startup.run_startup_benchmark(
                samples=samples,
                delays=delays,
                scenarios=scenarios,
                item_counts=item_counts,
                profile=profile,
            )
        except bench_startup.StartupBenchError as exc:
            err_payload = {"ok": False, "code": exc.code, "error": str(exc)}
            if exc.context is not None:
                err_payload["failure"] = exc.context
            print(json.dumps(err_payload, allow_nan=False), file=sys.stderr)
            sys.exit(1)
        except ValueError:
            print(
                json.dumps(
                    {"ok": False, "code": "invalid-args", "error": "invalid startup benchmark arguments"},
                    allow_nan=False,
                ),
                file=sys.stderr,
            )
            sys.exit(2)
        except Exception:
            print(
                json.dumps(
                    {"ok": False, "code": "unexpected-error", "error": "unexpected startup benchmark failure"},
                    allow_nan=False,
                ),
                file=sys.stderr,
            )
            sys.exit(1)
        print(json.dumps(report, indent=2, allow_nan=False))
        return

    run_benchmark(args.delay, args.runs)


if __name__ == "__main__":
    main()
