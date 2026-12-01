#!/usr/bin/env python3
"""Opt-in startup baseline benchmark harness for op-bridge index + first-OTP readiness.

Measures real `op-bridge` subprocesses against a private temporary XDG runtime
directory and sanitized synthetic `op` CLI (no installed state, no live vault,
no QML/compositor frame timing).
"""

from collections import Counter
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
BRIDGE_BIN = ROOT / "op-bridge"
PLUGIN_STATE_SUBDIR = "io.github.hferreira23.1passchy"

INDEX_TTL_SECONDS = 900
EXPIRED_INDEX_AGE_SECONDS = INDEX_TTL_SECONDS + 60
EXPLICIT_ACCOUNT_SELECTOR = "my.1password.com"

SCENARIOS = (
    "cold-auto",
    "warm-auto",
    "cold-explicit-pinned",
    "warm-explicit-pinned",
    "expired-index",
    "manual-refresh",
)

DEFAULT_ITEM_COUNTS = (0, 1000, 10000)

CLI_FAMILIES = ("identity", "vault", "item_list", "otp", "unsupported")
MEASURED_FAMILIES = ("identity", "vault", "item_list", "otp")
ALLOWED_EVENT_OUTCOMES = frozenset({"ok", "nonzero", "unsupported"})

SYNTHETIC_VAULTS = (
    {"id": "vault_personal", "name": "Personal"},
    {"id": "vault_work", "name": "Work"},
    {"id": "vault_shared", "name": "Shared"},
)
SYNTHETIC_VAULT_IDS = frozenset(v["id"] for v in SYNTHETIC_VAULTS)

# Expected index-phase `(family, outcome)` call budgets per scenario under
# desktop integration (`op whoami` fails; `op account list` resolves unambiguous
# local account). Every non-listed `(family, outcome)` pair must be 0.
EXPECTED_INDEX_BUDGETS = {
    "cold-auto": {
        "cached": False,
        "outcome": "cache-miss",
        "events": {
            ("identity", "nonzero"): 1,
            ("identity", "ok"): 1,
            ("vault", "ok"): 2,
            ("item_list", "ok"): 1,
        },
    },
    "warm-auto": {
        "cached": True,
        "outcome": "cache-hit",
        "events": {
            ("identity", "ok"): 1,
            ("vault", "ok"): 1,
        },
    },
    "cold-explicit-pinned": {
        "cached": False,
        "outcome": "cache-miss",
        "events": {
            ("identity", "nonzero"): 1,
            ("identity", "ok"): 1,
            ("vault", "ok"): 2,
            ("item_list", "ok"): 1,
        },
    },
    "warm-explicit-pinned": {
        "cached": True,
        "outcome": "cache-hit",
        "events": {
            ("vault", "ok"): 1,
        },
    },
    "expired-index": {
        "cached": False,
        "outcome": "cache-expired",
        "events": {
            ("identity", "ok"): 1,
            ("vault", "ok"): 2,
            ("item_list", "ok"): 1,
        },
    },
    "manual-refresh": {
        "cached": False,
        "outcome": "manual-refresh",
        "events": {
            ("identity", "ok"): 1,
            ("vault", "ok"): 2,
            ("item_list", "ok"): 1,
        },
    },
}


class StartupBenchError(RuntimeError):
    """Sanitized benchmark harness error (never embeds raw CLI output, paths, or secrets)."""

    def __init__(self, message, code="startup-bench-error", context=None):
        super().__init__(message)
        self.code = code
        self.context = context


def nearest_rank_percentile(values, percentile):
    """Return the nearest-rank percentile (1-indexed ceil(p/100 * N)) of a non-empty sequence."""
    if not values:
        raise ValueError("cannot compute percentile of empty sample list")
    if not (0 < percentile <= 100):
        raise ValueError("percentile must be in (0, 100]")
    ordered = sorted(float(v) for v in values)
    rank = math.ceil((percentile / 100.0) * len(ordered))
    idx = max(0, min(len(ordered) - 1, rank - 1))
    return ordered[idx]


def summarize_durations(values):
    """Summarize millisecond durations with first-run vs warmed distinction and nearest-rank p95."""
    if not values:
        return None
    floats = [float(v) for v in values]
    warmed = floats[1:]
    return {
        "samples": len(floats),
        "firstRunMs": round(floats[0], 3),
        "warmedSamples": len(warmed),
        "warmedMedianMs": round(statistics.median(warmed), 3) if warmed else None,
        "warmedP95Ms": round(nearest_rank_percentile(warmed, 95), 3) if warmed else None,
        "medianMs": round(statistics.median(floats), 3),
        "p95Ms": round(nearest_rank_percentile(floats, 95), 3),
        "minMs": round(min(floats), 3),
        "maxMs": round(max(floats), 3),
    }


def synthetic_category_for_index(index):
    """Deterministic canonical 1Password category distribution (70/10/10/5/5%)."""
    slot = index % 20
    if slot < 14:
        return "LOGIN"
    if slot < 16:
        return "SECURE_NOTE"
    if slot < 18:
        return "API_CREDENTIAL"
    if slot == 18:
        return "SSH_KEY"
    return "PASSWORD"


def synthetic_item_has_otp(index):
    """Deterministic 25% 2FA distribution; index 0 is always a LOGIN with 2FA."""
    return (index % 4) == 0


def synthetic_item_id(index):
    return f"item_{index + 1:06d}"


def synthetic_vault_for_index(index):
    return SYNTHETIC_VAULTS[index % len(SYNTHETIC_VAULTS)]


def generate_synthetic_items(count):
    """Generate deterministic `op item list --format=json` entries matching canonical shapes."""
    items = []
    for i in range(count):
        vault = synthetic_vault_for_index(i)
        cat = synthetic_category_for_index(i)
        item_id = synthetic_item_id(i)
        entry = {
            "id": item_id,
            "title": f"Synthetic Service {i + 1:06d}",
            "vault": {"id": vault["id"], "name": vault["name"]},
            "additional_information": f"user{i + 1:06d}@example.test",
            "category": cat,
            "updated_at": "2026-01-01T00:00:00Z",
        }
        if cat == "LOGIN":
            entry["urls"] = [{"primary": True, "href": f"https://svc-{i + 1:06d}.example.test/login"}]
        items.append(entry)
    return items


def _write_executable(directory, name, content):
    path = directory / name
    path.write_text(content, encoding="utf-8")
    path.chmod(0o700)
    return path


def install_fake_tools(bin_dir):
    """Install fake `stat` (tmpfs) and sanitized fail-closed fake `op` into bin_dir."""
    real_stat = shutil.which("stat") or "/usr/bin/stat"
    _write_executable(
        bin_dir,
        "stat",
        f"""#!/bin/bash
if [[ "${{1:-}}" == "-f" ]]; then
  printf 'tmpfs\\n'
else
  exec {real_stat!r} "$@"
fi
""",
    )

    fake_op_source = f"""#!{sys.executable}
import json
import os
import shutil
import sys
import time

VAULTS = {list(SYNTHETIC_VAULTS)!r}
VAULT_IDS = {{v["id"] for v in VAULTS}}


def log_event(family, outcome, started):
    log_path = os.environ.get("BENCH_EVENT_LOG", "")
    if not log_path:
        return
    duration_ms = round((time.perf_counter() - started) * 1000.0, 3)
    record = {{"family": family, "outcome": outcome, "durationMs": duration_ms}}
    with open(log_path, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(record, separators=(",", ":")) + "\\n")


def fail_unsupported(started):
    log_event("unsupported", "unsupported", started)
    sys.stderr.write("unsupported synthetic op call\\n")
    sys.exit(2)


def delay_for(env_key):
    raw = os.environ.get(env_key, "0")
    try:
        val = float(raw)
    except ValueError:
        return 0.0
    return val if val > 0.0 else 0.0


def parse_item_index(item_id):
    if not isinstance(item_id, str) or not item_id.startswith("item_") or len(item_id) != 11:
        return None
    suffix = item_id[5:]
    if not suffix.isdigit():
        return None
    return int(suffix) - 1


def has_required_flags(rest):
    has_json = False
    has_nocache = False
    for flag in rest:
        if flag == "--format=json":
            has_json = True
        elif flag == "--cache=false":
            has_nocache = True
        elif flag.startswith("--account="):
            continue
        else:
            return False
    return has_json and has_nocache


def main():
    started = time.perf_counter()
    args = sys.argv[1:]
    item_count = int(os.environ.get("BENCH_ITEM_COUNT", "0"))

    if len(args) >= 1 and args[0] == "whoami" and has_required_flags(args[1:]):
        time.sleep(delay_for("BENCH_IDENTITY_DELAY"))
        log_event("identity", "nonzero", started)
        sys.exit(1)

    if len(args) >= 2 and args[:2] == ["account", "list"] and has_required_flags(args[2:]):
        time.sleep(delay_for("BENCH_IDENTITY_DELAY"))
        payload = [{{
            "account_uuid": "ACCT1",
            "user_uuid": "USER1",
            "url": {EXPLICIT_ACCOUNT_SELECTOR!r},
            "shorthand": "my",
        }}]
        sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\\n")
        sys.stdout.flush()
        log_event("identity", "ok", started)
        return

    if len(args) >= 2 and args[:2] == ["vault", "list"] and has_required_flags(args[2:]):
        time.sleep(delay_for("BENCH_VAULT_DELAY"))
        counts = [0] * len(VAULTS)
        if item_count > 0:
            base_q, rem = divmod(item_count, len(VAULTS))
            for idx in range(len(VAULTS)):
                counts[idx] = base_q + (1 if idx < rem else 0)
        payload = [
            {{"id": v["id"], "name": v["name"], "items": counts[idx]}}
            for idx, v in enumerate(VAULTS)
        ]
        sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\\n")
        sys.stdout.flush()
        log_event("vault", "ok", started)
        return

    if len(args) >= 2 and args[:2] == ["item", "list"] and has_required_flags(args[2:]):
        time.sleep(delay_for("BENCH_ITEM_LIST_DELAY"))
        list_file = os.environ.get("BENCH_ITEM_LIST_FILE", "")
        if not list_file or not os.path.isfile(list_file):
            fail_unsupported(started)
        with open(list_file, "rb") as src:
            shutil.copyfileobj(src, sys.stdout.buffer)
        sys.stdout.buffer.flush()
        log_event("item_list", "ok", started)
        return

    if len(args) >= 3 and args[:3] == ["item", "get", "-"] and has_required_flags(args[3:]):
        raw_stdin = sys.stdin.read()
        try:
            stubs = json.loads(raw_stdin)
        except json.JSONDecodeError:
            fail_unsupported(started)
        if not isinstance(stubs, list) or len(stubs) != 1:
            fail_unsupported(started)
        responses = []
        for stub in stubs:
            if not isinstance(stub, dict):
                fail_unsupported(started)
            item_id = stub.get("id")
            vault = stub.get("vault")
            vault_id = vault.get("id") if isinstance(vault, dict) else None
            idx = parse_item_index(item_id)
            if idx is None or not (0 <= idx < item_count):
                fail_unsupported(started)
            expected_vault = VAULTS[idx % len(VAULTS)]["id"]
            if vault_id not in VAULT_IDS or vault_id != expected_vault:
                fail_unsupported(started)
            fields = []
            if (idx % 4) == 0:
                fields.append({{
                    "id": "otp",
                    "type": "OTP",
                    "value": "SYNTHETIC_SEED",
                    "totp": "654321",
                }})
            responses.append({{
                "id": item_id,
                "vault": {{"id": vault_id}},
                "fields": fields,
            }})
        time.sleep(delay_for("BENCH_OTP_DELAY"))
        for obj in responses:
            sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\\n")
        sys.stdout.flush()
        log_event("otp", "ok", started)
        return

    fail_unsupported(started)


if __name__ == "__main__":
    main()
"""
    _write_executable(bin_dir, "op", fake_op_source)


def build_sanitized_env(bin_dir, xdg_dir, item_list_file, item_count, event_log, delays):
    """Build subprocess env with private XDG/PATH and all inherited OP_* variables scrubbed."""
    env = {key: val for key, val in os.environ.items() if not key.startswith("OP_")}
    env["PATH"] = f"{bin_dir}:{os.environ.get('PATH', '')}"
    env["XDG_RUNTIME_DIR"] = str(xdg_dir)
    env["BENCH_ITEM_LIST_FILE"] = str(item_list_file)
    env["BENCH_ITEM_COUNT"] = str(item_count)
    env["BENCH_EVENT_LOG"] = str(event_log) if event_log is not None else ""
    env["BENCH_IDENTITY_DELAY"] = str(delays["identity"])
    env["BENCH_VAULT_DELAY"] = str(delays["vault"])
    env["BENCH_ITEM_LIST_DELAY"] = str(delays["itemList"])
    env["BENCH_OTP_DELAY"] = str(delays["otp"])
    return env


def _reject_nonfinite_json(_token):
    raise StartupBenchError("non-finite JSON constant in synthetic CLI event log")


def read_sanitized_events(event_log):
    """Read and validate sanitized CLI events from the fake `op` log."""
    if not event_log.exists():
        return []
    events = []
    for raw_line in event_log.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip():
            continue
        try:
            event = json.loads(raw_line, parse_constant=_reject_nonfinite_json)
        except json.JSONDecodeError as exc:
            raise StartupBenchError("malformed synthetic CLI event log") from exc
        if not isinstance(event, dict) or set(event.keys()) != {"family", "outcome", "durationMs"}:
            raise StartupBenchError("unexpected synthetic CLI event schema")
        family = event["family"]
        outcome = event["outcome"]
        duration = event["durationMs"]
        if family not in CLI_FAMILIES or outcome not in ALLOWED_EVENT_OUTCOMES:
            raise StartupBenchError("invalid synthetic CLI event category or outcome")
        if (
            isinstance(duration, bool)
            or not isinstance(duration, (int, float))
            or not math.isfinite(duration)
            or duration < 0
        ):
            raise StartupBenchError("invalid synthetic CLI event duration")
        events.append({"family": family, "outcome": outcome, "durationMs": float(duration)})
    return events


def validate_phase_events(events, expected_pair_counts, phase_name):
    """Validate exact `(family, outcome)` event counters for a benchmark phase."""
    actual = Counter((event["family"], event["outcome"]) for event in events)
    expected = Counter({pair: count for pair, count in expected_pair_counts.items() if count > 0})
    if actual != expected:
        raise StartupBenchError(
            f"unexpected synthetic CLI (family, outcome) counts during {phase_name}"
        )


def aggregate_events_by_family(events):
    """Return per-family call counts and summed fake-CLI durations for one event slice."""
    counts = {family: 0 for family in CLI_FAMILIES}
    durations = {family: 0.0 for family in MEASURED_FAMILIES}
    for event in events:
        family = event["family"]
        counts[family] += 1
        if family in durations:
            durations[family] += event["durationMs"]
    return counts, durations


def expire_cached_index(xdg_dir, ttl_seconds=INDEX_TTL_SECONDS):
    """Age `index.json` envelope `createdAt` per `security.cache_read_index` validation."""
    index_path = xdg_dir / PLUGIN_STATE_SUBDIR / "index.json"
    if not index_path.is_file():
        raise StartupBenchError("missing primed index cache before expiry setup")
    raw = json.loads(index_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or type(raw.get("createdAt")) is not int:
        raise StartupBenchError("invalid primed index envelope before expiry setup")
    raw["createdAt"] = int(time.time()) - (int(ttl_seconds) + 60)
    tmp_path = index_path.with_name(".index.json.expire")
    fd = os.open(tmp_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(raw, stream, separators=(",", ":"))
            stream.flush()
        os.replace(tmp_path, index_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _run_bridge(cmd, env, timeout=120):
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise StartupBenchError("op-bridge command timed out") from exc
    except OSError as exc:
        raise StartupBenchError("op-bridge command failed to execute") from exc
    if proc.returncode != 0:
        raise StartupBenchError(f"op-bridge command failed with exit code {proc.returncode}")
    return proc.stdout


def _read_cache_generation(xdg_dir):
    gen_path = xdg_dir / PLUGIN_STATE_SUBDIR / "cache.gen"
    if not gen_path.is_file():
        return None
    try:
        data = json.loads(gen_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise StartupBenchError("could not inspect cache generation") from exc
    gen = data.get("generation") if isinstance(data, dict) else None
    return gen if type(gen) is int else None


def _verify_index_file_state(xdg_dir, expect_expired):
    """Verify primed index.json remains in place with either aged or fresh createdAt."""
    index_path = xdg_dir / PLUGIN_STATE_SUBDIR / "index.json"
    if not index_path.is_file():
        raise StartupBenchError("expected primed index.json to remain in place")
    try:
        raw = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise StartupBenchError("primed index.json could not be parsed") from exc
    created_at = raw.get("createdAt") if isinstance(raw, dict) else None
    if type(created_at) is not int or created_at <= 0:
        raise StartupBenchError("primed index.json missing valid createdAt timestamp")
    age = int(time.time()) - created_at
    if expect_expired and age < INDEX_TTL_SECONDS:
        raise StartupBenchError("expired-index fixture timestamp was not aged past TTL")
    if not expect_expired and not (0 <= age < INDEX_TTL_SECONDS):
        raise StartupBenchError("warm/manual-refresh fixture did not start from valid non-expired cache")


def _select_otp_target(index_payload):
    """Pick the first authorized synthetic 2FA item returned by `op-bridge index`."""
    items = index_payload.get("items")
    if not isinstance(items, list):
        raise StartupBenchError("index payload missing items list")
    for item in items:
        if not isinstance(item, dict):
            continue
        item_id = item.get("id", "")
        vault_id = item.get("vaultId", "")
        if not isinstance(item_id, str) or not item_id.startswith("item_") or len(item_id) != 11:
            continue
        suffix = item_id[5:]
        if not suffix.isdigit():
            continue
        idx = int(suffix) - 1
        if synthetic_item_has_otp(idx) and vault_id in SYNTHETIC_VAULT_IDS:
            return vault_id, item_id
    raise StartupBenchError("no authorized synthetic 2FA item found in non-empty index")


def _verify_otp_batch_output(stdout_text, expected_vault_id, expected_item_id):
    """Verify otp-batch emitted one matching synthetic code and final ok line; discard code value."""
    lines = [line for line in stdout_text.splitlines() if line.strip()]
    matched_code = False
    saw_ok_summary = False
    for line in lines:
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise StartupBenchError("malformed otp-batch output") from exc
        if not isinstance(obj, dict):
            raise StartupBenchError("unexpected otp-batch JSON record")
        if obj.get("ok") is True and obj.get("count") == 1:
            saw_ok_summary = True
        elif (
            obj.get("id") == expected_item_id
            and obj.get("vaultId") == expected_vault_id
            and isinstance(obj.get("code"), str)
            and len(obj["code"]) > 0
        ):
            matched_code = True
    if not (matched_code and saw_ok_summary):
        raise StartupBenchError("otp-batch did not return expected synthetic code readiness")


def _prime_scenario(scenario, bin_dir, xdg_dir, item_list_file, item_count):
    """Prime cache state outside the timed region using real op-bridge index only (no sweep)."""
    if scenario in ("cold-auto", "cold-explicit-pinned"):
        return
    zero_delays = {"identity": 0.0, "vault": 0.0, "itemList": 0.0, "otp": 0.0}
    prime_env = build_sanitized_env(bin_dir, xdg_dir, item_list_file, item_count, event_log=None, delays=zero_delays)
    cmd = [str(BRIDGE_BIN)]
    if scenario == "warm-explicit-pinned":
        cmd.extend(["--account", EXPLICIT_ACCOUNT_SELECTOR])
    cmd.extend(["index", str(INDEX_TTL_SECONDS)])
    out = _run_bridge(cmd, prime_env)
    payload = json.loads(out)
    if payload.get("ok") is not True or len(payload.get("items", [])) != item_count:
        raise StartupBenchError("scenario priming failed to publish expected index")
    if scenario == "expired-index":
        expire_cached_index(xdg_dir, ttl_seconds=INDEX_TTL_SECONDS)
        _verify_index_file_state(xdg_dir, expect_expired=True)
    else:
        _verify_index_file_state(xdg_dir, expect_expired=False)


def _index_command_for_scenario(scenario):
    cmd = [str(BRIDGE_BIN)]
    if scenario in ("cold-explicit-pinned", "warm-explicit-pinned"):
        cmd.extend(["--account", EXPLICIT_ACCOUNT_SELECTOR])
    cmd.extend(["index", str(INDEX_TTL_SECONDS)])
    if scenario == "manual-refresh":
        cmd.append("--refresh")
    return cmd


def run_startup_sample(scenario, item_count, bin_dir, item_list_file, delays):
    """Run one fresh-state sample for `(scenario, item_count)` and return sanitized metrics."""
    expected = EXPECTED_INDEX_BUDGETS[scenario]
    with tempfile.TemporaryDirectory(prefix="1passchy-sample-") as tmp:
        sample_root = Path(tmp)
        xdg_dir = sample_root / "xdg"
        xdg_dir.mkdir(mode=0o700)
        event_log = sample_root / "events.jsonl"

        _prime_scenario(scenario, bin_dir, xdg_dir, item_list_file, item_count)
        pre_gen = _read_cache_generation(xdg_dir)

        env = build_sanitized_env(bin_dir, xdg_dir, item_list_file, item_count, event_log=event_log, delays=delays)
        index_cmd = _index_command_for_scenario(scenario)

        t0 = time.perf_counter()
        index_stdout = _run_bridge(index_cmd, env)
        t_index_done = time.perf_counter()

        post_gen = _read_cache_generation(xdg_dir)
        if scenario == "expired-index" and (pre_gen is None or post_gen != pre_gen):
            raise StartupBenchError("expired-index unexpectedly rotated cache generation instead of expiring in place")
        if scenario == "manual-refresh" and (pre_gen is None or post_gen != pre_gen + 1):
            raise StartupBenchError("manual-refresh did not rotate cache generation from valid warm cache")

        try:
            idx_payload = json.loads(index_stdout)
        except json.JSONDecodeError as exc:
            raise StartupBenchError("malformed index JSON output") from exc

        if idx_payload.get("ok") is not True:
            raise StartupBenchError("index command returned non-ok status")
        if idx_payload.get("cached") is not expected["cached"]:
            raise StartupBenchError(
                f"scenario {scenario} cached flag mismatch: expected {expected['cached']}"
            )
        if len(idx_payload.get("items", [])) != item_count:
            raise StartupBenchError("index item count did not match synthetic fixture")

        index_events = read_sanitized_events(event_log)
        validate_phase_events(index_events, expected["events"], "index")
        idx_counts, idx_stage_ms = aggregate_events_by_family(index_events)

        index_ready_ms = (t_index_done - t0) * 1000.0

        if item_count == 0:
            otp_events = []
            validate_phase_events(otp_events, {}, "otp-batch")
            otp_counts, otp_stage_ms = aggregate_events_by_family(otp_events)
            otp_outcome = "skipped-empty"
            otp_batch_only_ms = None
            first_code_available_ms = None
        else:
            vault_id, item_id = _select_otp_target(idx_payload)
            account_ref = idx_payload.get("accountRef", "")
            scope = idx_payload.get("scope", "")
            otp_cmd = [str(BRIDGE_BIN)]
            if account_ref:
                otp_cmd.extend(["--account", account_ref])
            if scope:
                otp_cmd.extend(["--expected-scope", scope])
            otp_cmd.extend(["otp-batch", f"{vault_id}:{item_id}"])

            t_otp_start = time.perf_counter()
            otp_stdout = _run_bridge(otp_cmd, env)
            t_otp_done = time.perf_counter()

            _verify_otp_batch_output(otp_stdout, vault_id, item_id)

            all_events = read_sanitized_events(event_log)
            otp_events = all_events[len(index_events):]
            validate_phase_events(otp_events, {("otp", "ok"): 1}, "otp-batch")
            otp_counts, otp_stage_ms = aggregate_events_by_family(otp_events)
            otp_outcome = "code-ready"
            otp_batch_only_ms = (t_otp_done - t_otp_start) * 1000.0
            first_code_available_ms = (t_otp_done - t0) * 1000.0

        total_counts = {f: idx_counts[f] + otp_counts[f] for f in CLI_FAMILIES}
        total_stage_ms = {f: idx_stage_ms[f] + otp_stage_ms[f] for f in MEASURED_FAMILIES}

        return {
            "indexOutcome": expected["outcome"],
            "otpOutcome": otp_outcome,
            "indexReadyMs": index_ready_ms,
            "otpBatchOnlyMs": otp_batch_only_ms,
            "firstSyntheticCodeAvailableMs": first_code_available_ms,
            "indexCounts": idx_counts,
            "otpCounts": otp_counts,
            "totalCounts": total_counts,
            "stageTimingsMs": total_stage_ms,
        }


def _summarize_call_counts(sample_counts_list):
    out = {}
    for family in CLI_FAMILIES:
        vals = [c[family] for c in sample_counts_list]
        out[family] = {
            "min": min(vals),
            "median": statistics.median(vals),
            "max": max(vals),
        }
    totals = [sum(c.values()) for c in sample_counts_list]
    out["total"] = {
        "min": min(totals),
        "median": statistics.median(totals),
        "max": max(totals),
    }
    return out


def _summarize_stage(sample_results, family, empty_status="not-called"):
    active_durations = [
        r["stageTimingsMs"][family]
        for r in sample_results
        if r["totalCounts"][family] > 0
    ]
    if not active_durations:
        return {
            "status": empty_status,
            "callsPerSample": 0,
            "durationMs": None,
        }
    call_vals = [r["totalCounts"][family] for r in sample_results]
    return {
        "status": "measured-synthetic-cli",
        "callsPerSample": statistics.median(call_vals),
        "durationMs": summarize_durations(active_durations),
    }


def summarize_cell(scenario, item_count, sample_results):
    """Aggregate sample results for one `(scenario, item_count)` cell."""
    index_outcomes = dict(Counter(r["indexOutcome"] for r in sample_results))
    otp_outcomes = dict(Counter(r["otpOutcome"] for r in sample_results))
    index_ready_vals = [r["indexReadyMs"] for r in sample_results]
    code_ready_vals = [
        r["firstSyntheticCodeAvailableMs"]
        for r in sample_results
        if r["firstSyntheticCodeAvailableMs"] is not None
    ]
    otp_only_vals = [
        r["otpBatchOnlyMs"]
        for r in sample_results
        if r["otpBatchOnlyMs"] is not None
    ]

    if EXPECTED_INDEX_BUDGETS[scenario]["cached"]:
        cache_backed_endpoint = {
            "status": "measured-cache-backed-index",
            "note": (
                "end-to-end op-bridge index latency on verified cache hit "
                "(includes live auth check and cache read; no direct cache_read_index seam)"
            ),
            "summary": summarize_durations(index_ready_vals),
        }
    else:
        cache_backed_endpoint = {
            "status": "not-applicable-cache-miss",
            "summary": None,
        }

    if item_count == 0:
        first_code_endpoint = {
            "status": "not-applicable-empty-fixture",
            "summary": None,
        }
        otp_only_endpoint = {
            "status": "not-applicable-empty-fixture",
            "summary": None,
        }
    else:
        first_code_endpoint = {
            "status": "measured-bridge-plus-otp-batch",
            "summary": summarize_durations(code_ready_vals),
        }
        otp_only_endpoint = {
            "status": "measured-otp-batch",
            "summary": summarize_durations(otp_only_vals),
        }

    return {
        "scenario": scenario,
        "itemCount": item_count,
        "samples": len(sample_results),
        "outcomes": {
            "index": index_outcomes,
            "otp": otp_outcomes,
        },
        "cliCallCounts": {
            "indexPhase": _summarize_call_counts([r["indexCounts"] for r in sample_results]),
            "otpPhase": _summarize_call_counts([r["otpCounts"] for r in sample_results]),
            "total": _summarize_call_counts([r["totalCounts"] for r in sample_results]),
        },
        "endpoints": {
            "indexReadyMs": {
                "status": "measured-bridge-index",
                "summary": summarize_durations(index_ready_vals),
            },
            "cacheBackedIndexLatencyMs": cache_backed_endpoint,
            "firstSyntheticCodeAvailableMs": first_code_endpoint,
            "otpBatchOnlyMs": otp_only_endpoint,
        },
        "stageTimingsMs": {
            "identity": _summarize_stage(sample_results, "identity"),
            "vault": _summarize_stage(sample_results, "vault"),
            "item_list": _summarize_stage(sample_results, "item_list"),
            "otp": _summarize_stage(
                sample_results,
                "otp",
                empty_status="skipped-empty" if item_count == 0 else "not-called",
            ),
            "cache_read_index": {
                "status": "unmeasured",
                "reason": "no production timing seam in op-bridge/security.py; not inferred by subtraction; see endpoints.cacheBackedIndexLatencyMs on cache-hit cells",
                "durationMs": None,
            },
            "qml_render": {
                "status": "unmeasured",
                "reason": "bridge subprocess readiness only; live QML/compositor frame measurement deferred",
                "durationMs": None,
            },
        },
    }


def run_startup_benchmark(
    samples=20,
    delays=None,
    scenarios=SCENARIOS,
    item_counts=DEFAULT_ITEM_COUNTS,
    profile="full",
):
    """Execute the startup benchmark matrix and return a redacted JSON-serializable report."""
    if isinstance(samples, bool) or not isinstance(samples, int) or samples < 1:
        raise ValueError("samples must be a positive integer")
    delay_cfg = {}
    for key in ("identity", "vault", "itemList", "otp"):
        raw_val = (delays or {}).get(key, 0.0)
        if isinstance(raw_val, bool):
            raise ValueError("delay must be a finite non-negative number")
        try:
            val = float(raw_val)
        except (TypeError, ValueError) as exc:
            raise ValueError("delay must be a finite non-negative number") from exc
        if not math.isfinite(val) or val < 0.0:
            raise ValueError("delay must be a finite non-negative number")
        delay_cfg[key] = val

    selected_scenarios = tuple(scenarios)
    if not selected_scenarios:
        raise ValueError("scenarios must not be empty")
    for sc in selected_scenarios:
        if sc not in SCENARIOS:
            raise ValueError("unknown scenario")
    selected_counts = tuple(item_counts)
    if not selected_counts:
        raise ValueError("item counts must not be empty")
    validated_counts = []
    for raw_count in selected_counts:
        if isinstance(raw_count, bool) or not isinstance(raw_count, int) or raw_count < 0:
            raise ValueError("item count must be a non-negative integer")
        validated_counts.append(raw_count)
    selected_counts = tuple(validated_counts)

    wall_start = time.perf_counter()
    cells = []
    with tempfile.TemporaryDirectory(prefix="1passchy-startup-bench-") as tmp:
        root_tmp = Path(tmp)
        bin_dir = root_tmp / "bin"
        bin_dir.mkdir(mode=0o700)
        install_fake_tools(bin_dir)

        fixtures_dir = root_tmp / "fixtures"
        fixtures_dir.mkdir(mode=0o700)
        fixture_files = {}
        for count in selected_counts:
            fixture_path = fixtures_dir / f"items_{count}.json"
            fixture_path.write_text(
                json.dumps(generate_synthetic_items(count), separators=(",", ":")),
                encoding="utf-8",
            )
            fixture_files[count] = fixture_path

        for scenario in selected_scenarios:
            for count in selected_counts:
                sample_results = []
                for sample_idx in range(samples):
                    failure_context = {
                        "scenario": scenario,
                        "itemCount": count,
                        "samplesPerCell": samples,
                        "completedSamples": sample_idx,
                        "failedSamples": 1,
                        "unattemptedSamples": samples - sample_idx - 1,
                    }
                    try:
                        sample_results.append(
                            run_startup_sample(
                                scenario=scenario,
                                item_count=count,
                                bin_dir=bin_dir,
                                item_list_file=fixture_files[count],
                                delays=delay_cfg,
                            )
                        )
                    except StartupBenchError as exc:
                        raise StartupBenchError(
                            str(exc),
                            code=exc.code,
                            context=failure_context,
                        ) from exc
                    except Exception as exc:
                        raise StartupBenchError(
                            "unexpected startup benchmark sample failure",
                            code="unexpected-error",
                            context=failure_context,
                        ) from exc
                cells.append(summarize_cell(scenario, count, sample_results))

    wall_seconds = round(time.perf_counter() - wall_start, 3)
    return {
        "schemaVersion": 1,
        "mode": "startup",
        "profile": profile,
        "samplesPerCell": samples,
        "p95Method": "nearest-rank",
        "p95Reliable": samples >= 20,
        "p95Advisory": (
            "full sample size (>=20) suitable for nearest-rank p95"
            if samples >= 20
            else "smoke/proof sample count (<20); not a statistically reliable p95 baseline"
        ),
        "wallTimeSeconds": wall_seconds,
        "cellCount": len(cells),
        "delaysSeconds": delay_cfg,
        "fixtureShape": {
            "vaultCount": len(SYNTHETIC_VAULTS),
            "itemCounts": list(selected_counts),
            "categoryDistribution": {
                "LOGIN": 0.70,
                "SECURE_NOTE": 0.10,
                "API_CREDENTIAL": 0.10,
                "SSH_KEY": 0.05,
                "PASSWORD": 0.05,
            },
            "twoFactorRatio": 0.25,
            "indexTtlSeconds": INDEX_TTL_SECONDS,
            "expiredIndexAgeSeconds": EXPIRED_INDEX_AGE_SECONDS,
            "otpRequestsPerNonEmptySample": 1,
            "fullSweepIncluded": False,
        },
        "measurementBoundary": (
            "Bridge subprocess readiness only (op-bridge index + observed completion of one "
            "ordinary op-bridge otp-batch subprocess for a chosen authorized synthetic 2FA item; "
            "not streaming mid-process first-code emission) using synthetic op CLI. "
            "NOT first visible QML rows, NOT compositor display frames, and NOT live 1Password IPC."
        ),
        "callCountScope": {
            "indexPhase": "index-only synthetic op calls during op-bridge index (captured before otp-batch)",
            "otpPhase": "otp-only synthetic op calls during single op-bridge otp-batch (0 on empty fixtures)",
            "total": "indexPhase + otpPhase combined",
            "desktopColdBudgetNote": (
                "Cold desktop integration uses 5 index-only calls (failing whoami + account list + "
                "vault list + item list + post-fetch vault list verify) vs <=4 in non-desktop "
                "whoami-success fixtures; warm-auto uses 2 index-only calls and warm-explicit-pinned uses 1."
            ),
        },
        "unmeasuredPhases": [
            "cache_read_index (no production timing seam; not inferred by subtraction)",
            "qml_model_prepare (deferred to live QML measurement)",
            "qml_first_visible_row (deferred to live QML measurement)",
            "compositor_frame_render (deferred to live compositor measurement)",
        ],
        "cells": cells,
    }
