import importlib.util
import io
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("bench_startup", ROOT / "tests" / "bench_startup.py")
bench_startup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bench_startup)

CLI_SPEC = importlib.util.spec_from_file_location("bench_otp_copy", ROOT / "tests" / "bench_otp_copy.py")
bench_otp_copy = importlib.util.module_from_spec(CLI_SPEC)
CLI_SPEC.loader.exec_module(bench_otp_copy)


class PercentileAndSummaryTests(unittest.TestCase):
    def test_nearest_rank_percentile_exact_ranks(self):
        self.assertEqual(bench_startup.nearest_rank_percentile([42.0], 95), 42.0)
        self.assertEqual(bench_startup.nearest_rank_percentile([30.0, 10.0, 20.0], 95), 30.0)
        self.assertEqual(bench_startup.nearest_rank_percentile([5, 1, 4, 2, 3], 50), 3.0)
        twenty = list(range(1, 21))
        # ceil(0.95 * 20) == 19 -> 19th value (19.0)
        self.assertEqual(bench_startup.nearest_rank_percentile(list(reversed(twenty)), 95), 19.0)
        hundred = list(range(1, 101))
        self.assertEqual(bench_startup.nearest_rank_percentile(hundred, 95), 95.0)

    def test_nearest_rank_percentile_rejects_invalid_inputs(self):
        with self.assertRaises(ValueError):
            bench_startup.nearest_rank_percentile([], 95)
        with self.assertRaises(ValueError):
            bench_startup.nearest_rank_percentile([1.0], 0)
        with self.assertRaises(ValueError):
            bench_startup.nearest_rank_percentile([1.0], 101)

    def test_summarize_durations_distinguishes_first_run_and_warmed(self):
        self.assertIsNone(bench_startup.summarize_durations([]))

        single = bench_startup.summarize_durations([12.3456])
        self.assertEqual(single["samples"], 1)
        self.assertEqual(single["firstRunMs"], 12.346)
        self.assertEqual(single["warmedSamples"], 0)
        self.assertIsNone(single["warmedMedianMs"])
        self.assertIsNone(single["warmedP95Ms"])

        multi = bench_startup.summarize_durations([100.0, 10.0, 20.0, 30.0])
        self.assertEqual(multi["samples"], 4)
        self.assertEqual(multi["firstRunMs"], 100.0)
        self.assertEqual(multi["warmedSamples"], 3)
        self.assertEqual(multi["warmedMedianMs"], 20.0)
        self.assertEqual(multi["warmedP95Ms"], 30.0)
        self.assertEqual(multi["medianMs"], 25.0)
        self.assertEqual(multi["p95Ms"], 100.0)


class FixtureAndRedactionTests(unittest.TestCase):
    def test_synthetic_fixture_shape_and_distributions(self):
        items = bench_startup.generate_synthetic_items(20)
        self.assertEqual(len(items), 20)
        self.assertEqual(items[0]["id"], "item_000001")
        self.assertEqual(items[0]["category"], "LOGIN")
        self.assertTrue(bench_startup.synthetic_item_has_otp(0))
        cats = [item["category"] for item in items]
        self.assertEqual(cats.count("LOGIN"), 14)
        self.assertEqual(cats.count("SECURE_NOTE"), 2)
        self.assertEqual(cats.count("API_CREDENTIAL"), 2)
        self.assertEqual(cats.count("SSH_KEY"), 1)
        self.assertEqual(cats.count("PASSWORD"), 1)
        otp_count = sum(1 for idx in range(20) if bench_startup.synthetic_item_has_otp(idx))
        self.assertEqual(otp_count, 5)

    def test_build_sanitized_env_scrubs_all_inherited_op_vars(self):
        poisoned = {
            "OP_ACCOUNT": "leaked-acct",
            "OP_SERVICE_ACCOUNT_TOKEN": "ops_secret_token",
            "OP_SESSION": "sess_root_token",
            "OP_SESSION_my": "sess_my_token",
            "OP_CONNECT_HOST": "https://connect.example.test",
            "OP_CONNECT_TOKEN": "connect_secret_token",
            "OP_VAULT": "leaked_vault",
            "OP_ITEM": "leaked_item",
            "OP_AUTH_TIMEOUT": "1",
        }
        with patch.dict(os.environ, poisoned, clear=False):
            env = bench_startup.build_sanitized_env(
                bin_dir=Path("/tmp/fake-bin"),
                xdg_dir=Path("/tmp/fake-xdg"),
                item_list_file=Path("/tmp/items.json"),
                item_count=0,
                event_log=None,
                delays={"identity": 0.0, "vault": 0.0, "itemList": 0.0, "otp": 0.0},
            )
            for key in poisoned:
                self.assertNotIn(key, env)
            self.assertFalse(any(k.startswith("OP_") for k in env))

    def test_startup_sample_ignores_poisoned_op_environment(self):
        poisoned = {
            "OP_ACCOUNT": "poisoned.1password.com",
            "OP_SERVICE_ACCOUNT_TOKEN": "ops_poisoned_token",
            "OP_SESSION": "sess_poisoned",
            "OP_SESSION_my": "sess_my_poisoned",
            "OP_CONNECT_HOST": "https://connect.poisoned.test",
            "OP_CONNECT_TOKEN": "connect_poisoned",
            "OP_VAULT": "vault_poisoned",
            "OP_ITEM": "item_poisoned",
            "OP_CANARY": "canary_secret_value",
        }
        with patch.dict(os.environ, poisoned, clear=False):
            report = bench_startup.run_startup_benchmark(
                samples=1,
                delays={"identity": 0.0, "vault": 0.0, "itemList": 0.0, "otp": 0.0},
                scenarios=("cold-auto", "warm-explicit-pinned"),
                item_counts=(4,),
                profile="custom",
            )
        cells = {c["scenario"]: c for c in report["cells"]}
        self.assertEqual(cells["cold-auto"]["cliCallCounts"]["indexPhase"]["total"]["median"], 5)
        self.assertEqual(cells["cold-auto"]["cliCallCounts"]["total"]["total"]["median"], 6)
        self.assertEqual(cells["warm-explicit-pinned"]["cliCallCounts"]["indexPhase"]["total"]["median"], 1)
        self.assertEqual(cells["warm-explicit-pinned"]["cliCallCounts"]["total"]["total"]["median"], 2)
        serialized = json.dumps(report)
        for val in poisoned.values():
            self.assertNotIn(val, serialized)

    def test_read_sanitized_events_rejects_extra_or_invalid_fields(self):
        with tempfile.TemporaryDirectory(prefix="1passchy-unit-") as tmp:
            log = Path(tmp) / "events.jsonl"
            log.write_text('{"family":"vault","outcome":"ok","durationMs":1.5,"argv":"vault list"}\n', encoding="utf-8")
            with self.assertRaises(bench_startup.StartupBenchError):
                bench_startup.read_sanitized_events(log)

            log.write_text('{"family":"unknown","outcome":"ok","durationMs":1.5}\n', encoding="utf-8")
            with self.assertRaises(bench_startup.StartupBenchError):
                bench_startup.read_sanitized_events(log)

            for bad_duration in ("NaN", "Infinity", "-Infinity", "-0.1"):
                log.write_text(f'{{"family":"vault","outcome":"ok","durationMs":{bad_duration}}}\n', encoding="utf-8")
                with self.assertRaises(bench_startup.StartupBenchError):
                    bench_startup.read_sanitized_events(log)

    def test_validate_phase_events_rejects_wrong_outcome_for_matching_family_count(self):
        # Cold-auto expects 1 ("identity","nonzero") + 1 ("identity","ok");
        # 2 ("identity","nonzero") has the same family count (2) but wrong outcomes.
        wrong_cold = [
            {"family": "identity", "outcome": "nonzero", "durationMs": 1.0},
            {"family": "identity", "outcome": "nonzero", "durationMs": 1.0},
            {"family": "vault", "outcome": "ok", "durationMs": 1.0},
            {"family": "vault", "outcome": "ok", "durationMs": 1.0},
            {"family": "item_list", "outcome": "ok", "durationMs": 1.0},
        ]
        with self.assertRaises(bench_startup.StartupBenchError):
            bench_startup.validate_phase_events(
                wrong_cold,
                bench_startup.EXPECTED_INDEX_BUDGETS["cold-auto"]["events"],
                "index",
            )

        # Warm-auto expects ("identity","ok"), not ("identity","nonzero").
        wrong_warm = [
            {"family": "identity", "outcome": "nonzero", "durationMs": 1.0},
            {"family": "vault", "outcome": "ok", "durationMs": 1.0},
        ]
        with self.assertRaises(bench_startup.StartupBenchError):
            bench_startup.validate_phase_events(
                wrong_warm,
                bench_startup.EXPECTED_INDEX_BUDGETS["warm-auto"]["events"],
                "index",
            )

        # OTP phase expects exactly 1 ("otp","ok") and no other calls.
        with self.assertRaises(bench_startup.StartupBenchError):
            bench_startup.validate_phase_events(
                [{"family": "otp", "outcome": "nonzero", "durationMs": 1.0}],
                {("otp", "ok"): 1},
                "otp-batch",
            )
        with self.assertRaises(bench_startup.StartupBenchError):
            bench_startup.validate_phase_events(
                [
                    {"family": "vault", "outcome": "ok", "durationMs": 1.0},
                    {"family": "otp", "outcome": "ok", "durationMs": 1.0},
                ],
                {("otp", "ok"): 1},
                "otp-batch",
            )

    def test_rejects_nonfinite_delays(self):
        for bad in (float("nan"), float("inf"), float("-inf"), -0.01):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bench_startup.run_startup_benchmark(
                    samples=1,
                    delays={"identity": bad, "vault": 0.0, "itemList": 0.0, "otp": 0.0},
                    scenarios=("cold-auto",),
                    item_counts=(0,),
                )

    def test_fake_op_rejects_multi_item_otp_batch(self):
        with tempfile.TemporaryDirectory(prefix="1passchy-unit-") as tmp:
            base = Path(tmp)
            bin_dir = base / "bin"
            bin_dir.mkdir(mode=0o700)
            bench_startup.install_fake_tools(bin_dir)
            items_file = base / "items.json"
            items_file.write_text(json.dumps(bench_startup.generate_synthetic_items(8)), encoding="utf-8")
            event_log = base / "events.jsonl"
            env = bench_startup.build_sanitized_env(
                bin_dir=bin_dir,
                xdg_dir=base,
                item_list_file=items_file,
                item_count=8,
                event_log=event_log,
                delays={"identity": 0.0, "vault": 0.0, "itemList": 0.0, "otp": 0.0},
            )
            two_stubs = [
                {"id": "item_000001", "vault": {"id": "vault_personal"}},
                {"id": "item_000005", "vault": {"id": "vault_work"}},
            ]
            proc = subprocess.run(
                [str(bin_dir / "op"), "item", "get", "-", "--format=json", "--cache=false"],
                input=json.dumps(two_stubs),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(proc.stderr.strip(), "unsupported synthetic op call")
            events = bench_startup.read_sanitized_events(event_log)
            self.assertEqual(len(events), 1)
            self.assertEqual((events[0]["family"], events[0]["outcome"]), ("unsupported", "unsupported"))

    def test_fake_op_fails_closed_on_unsupported_calls_with_sanitized_log(self):
        with tempfile.TemporaryDirectory(prefix="1passchy-unit-") as tmp:
            base = Path(tmp)
            bin_dir = base / "bin"
            bin_dir.mkdir(mode=0o700)
            bench_startup.install_fake_tools(bin_dir)
            items_file = base / "items.json"
            items_file.write_text("[]", encoding="utf-8")
            event_log = base / "events.jsonl"
            env = bench_startup.build_sanitized_env(
                bin_dir=bin_dir,
                xdg_dir=base,
                item_list_file=items_file,
                item_count=0,
                event_log=event_log,
                delays={"identity": 0.0, "vault": 0.0, "itemList": 0.0, "otp": 0.0},
            )
            secret_arg = "super_secret_arg_12345"
            proc = subprocess.run(
                [str(bin_dir / "op"), "item", "get", secret_arg, "--reveal"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(proc.stderr.strip(), "unsupported synthetic op call")
            self.assertNotIn(secret_arg, proc.stdout + proc.stderr)
            raw_log = event_log.read_text(encoding="utf-8")
            self.assertNotIn(secret_arg, raw_log)
            events = bench_startup.read_sanitized_events(event_log)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["family"], "unsupported")
            self.assertEqual(events[0]["outcome"], "unsupported")


class DelayRoutingAndScenarioTests(unittest.TestCase):
    def test_independent_delay_routing_per_cli_family(self):
        with tempfile.TemporaryDirectory(prefix="1passchy-unit-") as tmp:
            base = Path(tmp)
            bin_dir = base / "bin"
            bin_dir.mkdir(mode=0o700)
            bench_startup.install_fake_tools(bin_dir)
            items = bench_startup.generate_synthetic_items(4)
            items_file = base / "items.json"
            items_file.write_text(json.dumps(items), encoding="utf-8")
            event_log = base / "events.jsonl"
            env = bench_startup.build_sanitized_env(
                bin_dir=bin_dir,
                xdg_dir=base,
                item_list_file=items_file,
                item_count=4,
                event_log=event_log,
                delays={"identity": 0.0, "vault": 0.05, "itemList": 0.0, "otp": 0.06},
            )

            # Call each family once directly through fake op.
            subprocess.run(
                [str(bin_dir / "op"), "account", "list", "--format=json", "--cache=false"],
                env=env, capture_output=True, text=True, check=True,
            )
            subprocess.run(
                [str(bin_dir / "op"), "vault", "list", "--format=json", "--cache=false"],
                env=env, capture_output=True, text=True, check=True,
            )
            subprocess.run(
                [str(bin_dir / "op"), "item", "list", "--format=json", "--cache=false"],
                env=env, capture_output=True, text=True, check=True,
            )
            subprocess.run(
                [str(bin_dir / "op"), "item", "get", "-", "--format=json", "--cache=false"],
                input=json.dumps([{"id": "item_000001", "vault": {"id": "vault_personal"}}]),
                env=env, capture_output=True, text=True, check=True,
            )

            events = bench_startup.read_sanitized_events(event_log)
            by_family = {e["family"]: e["durationMs"] for e in events}
            self.assertEqual(set(by_family.keys()), {"identity", "vault", "item_list", "otp"})
            self.assertGreaterEqual(by_family["vault"], 45.0)
            self.assertGreaterEqual(by_family["otp"], 55.0)
            self.assertLess(by_family["identity"], 35.0)
            self.assertLess(by_family["item_list"], 35.0)

    def test_minimal_end_to_end_scenarios_contracts_and_redaction(self):
        report = bench_startup.run_startup_benchmark(
            samples=2,
            delays={"identity": 0.0, "vault": 0.0, "itemList": 0.0, "otp": 0.0},
            scenarios=bench_startup.SCENARIOS,
            item_counts=(0, 4),
            profile="custom",
        )
        self.assertEqual(report["cellCount"], 12)
        self.assertFalse(report["p95Reliable"])
        self.assertEqual(report["p95Method"], "nearest-rank")

        cells_by_key = {(c["scenario"], c["itemCount"]): c for c in report["cells"]}

        # Warm auto avoids listing (1 identity + 1 vault, 0 item_list) and reports cache-backed index latency.
        warm_auto_4 = cells_by_key[("warm-auto", 4)]
        self.assertEqual(warm_auto_4["outcomes"]["index"], {"cache-hit": 2})
        self.assertEqual(warm_auto_4["cliCallCounts"]["indexPhase"]["identity"]["median"], 1)
        self.assertEqual(warm_auto_4["cliCallCounts"]["indexPhase"]["vault"]["median"], 1)
        self.assertEqual(warm_auto_4["cliCallCounts"]["indexPhase"]["item_list"]["median"], 0)
        self.assertEqual(warm_auto_4["cliCallCounts"]["otpPhase"]["otp"]["median"], 1)
        self.assertEqual(warm_auto_4["stageTimingsMs"]["item_list"]["status"], "not-called")
        self.assertIsNone(warm_auto_4["stageTimingsMs"]["item_list"]["durationMs"])
        self.assertEqual(
            warm_auto_4["endpoints"]["cacheBackedIndexLatencyMs"]["status"],
            "measured-cache-backed-index",
        )
        self.assertIsNotNone(warm_auto_4["endpoints"]["cacheBackedIndexLatencyMs"]["summary"])

        # Warm explicit-pinned uses 1 live vault call only (0 identity, 0 item_list).
        warm_pin_4 = cells_by_key[("warm-explicit-pinned", 4)]
        self.assertEqual(warm_pin_4["outcomes"]["index"], {"cache-hit": 2})
        self.assertEqual(warm_pin_4["cliCallCounts"]["indexPhase"]["identity"]["median"], 0)
        self.assertEqual(warm_pin_4["cliCallCounts"]["indexPhase"]["vault"]["median"], 1)
        self.assertEqual(warm_pin_4["cliCallCounts"]["indexPhase"]["item_list"]["median"], 0)
        self.assertEqual(warm_pin_4["stageTimingsMs"]["identity"]["status"], "not-called")
        self.assertEqual(
            warm_pin_4["endpoints"]["cacheBackedIndexLatencyMs"]["status"],
            "measured-cache-backed-index",
        )

        # Expired index and manual refresh both re-list items and are not cache-backed hits.
        expired_4 = cells_by_key[("expired-index", 4)]
        self.assertEqual(expired_4["outcomes"]["index"], {"cache-expired": 2})
        self.assertEqual(expired_4["cliCallCounts"]["indexPhase"]["item_list"]["median"], 1)
        self.assertEqual(
            expired_4["endpoints"]["cacheBackedIndexLatencyMs"]["status"],
            "not-applicable-cache-miss",
        )
        self.assertIsNone(expired_4["endpoints"]["cacheBackedIndexLatencyMs"]["summary"])

        refresh_4 = cells_by_key[("manual-refresh", 4)]
        self.assertEqual(refresh_4["outcomes"]["index"], {"manual-refresh": 2})
        self.assertEqual(refresh_4["cliCallCounts"]["indexPhase"]["item_list"]["median"], 1)
        self.assertEqual(
            refresh_4["endpoints"]["cacheBackedIndexLatencyMs"]["status"],
            "not-applicable-cache-miss",
        )
        self.assertIsNone(refresh_4["endpoints"]["cacheBackedIndexLatencyMs"]["summary"])

        # Empty fixture: no OTP call, explicit skip status, no misleading zero code duration.
        cold_empty = cells_by_key[("cold-auto", 0)]
        self.assertEqual(cold_empty["outcomes"]["otp"], {"skipped-empty": 2})
        self.assertEqual(cold_empty["cliCallCounts"]["otpPhase"]["otp"]["median"], 0)
        self.assertEqual(
            cold_empty["endpoints"]["firstSyntheticCodeAvailableMs"]["status"],
            "not-applicable-empty-fixture",
        )
        self.assertIsNone(cold_empty["endpoints"]["firstSyntheticCodeAvailableMs"]["summary"])
        self.assertEqual(cold_empty["stageTimingsMs"]["otp"]["status"], "skipped-empty")
        self.assertIsNone(cold_empty["stageTimingsMs"]["otp"]["durationMs"])
        self.assertEqual(cold_empty["stageTimingsMs"]["cache_read_index"]["status"], "unmeasured")
        self.assertEqual(cold_empty["stageTimingsMs"]["qml_render"]["status"], "unmeasured")

        # Strict redaction check over the entire serialized report.
        serialized = json.dumps(report)
        for forbidden in (
            "ACCT1",
            "USER1",
            "my.1password.com",
            "654321",
            "SYNTHETIC_SEED",
            "item_000001",
            "vault_personal",
            "--format=json",
            "--cache=false",
            "--account=",
            "1passchy-sample-",
            "1passchy-startup-bench-",
            "/tmp/",
        ):
            self.assertNotIn(forbidden, serialized)

    def test_expired_index_and_manual_refresh_are_distinct(self):
        with tempfile.TemporaryDirectory(prefix="1passchy-distinct-") as tmp:
            base = Path(tmp)
            bin_dir = base / "bin"
            bin_dir.mkdir(mode=0o700)
            bench_startup.install_fake_tools(bin_dir)
            items_file = base / "items.json"
            items_file.write_text(json.dumps(bench_startup.generate_synthetic_items(4)), encoding="utf-8")
            zero_delays = {"identity": 0.0, "vault": 0.0, "itemList": 0.0, "otp": 0.0}

            # 1. Expired index: file stays in place with only createdAt aged; no --refresh; generation unchanged.
            xdg_exp = base / "xdg_exp"
            xdg_exp.mkdir(mode=0o700)
            bench_startup._prime_scenario("expired-index", bin_dir, xdg_exp, items_file, 4)
            state_exp = xdg_exp / bench_startup.PLUGIN_STATE_SUBDIR
            self.assertTrue((state_exp / "index.json").is_file())
            self.assertFalse((state_exp / "probes.json").exists())
            gen_before_exp = bench_startup._read_cache_generation(xdg_exp)
            self.assertEqual(gen_before_exp, 1)
            exp_log = base / "exp.jsonl"
            exp_env = bench_startup.build_sanitized_env(bin_dir, xdg_exp, items_file, 4, exp_log, zero_delays)
            exp_cmd = bench_startup._index_command_for_scenario("expired-index")
            self.assertNotIn("--refresh", exp_cmd)
            exp_out = json.loads(bench_startup._run_bridge(exp_cmd, exp_env))
            self.assertFalse(exp_out["cached"])
            self.assertEqual(bench_startup._read_cache_generation(xdg_exp), gen_before_exp)
            exp_counts, _ = bench_startup.aggregate_events_by_family(bench_startup.read_sanitized_events(exp_log))
            self.assertEqual(exp_counts["item_list"], 1)

            # 2. Manual refresh: starts from a VALID warm cache; explicit --refresh rotates generation.
            xdg_man = base / "xdg_man"
            xdg_man.mkdir(mode=0o700)
            bench_startup._prime_scenario("manual-refresh", bin_dir, xdg_man, items_file, 4)
            state_man = xdg_man / bench_startup.PLUGIN_STATE_SUBDIR
            self.assertTrue((state_man / "index.json").is_file())
            self.assertFalse((state_man / "probes.json").exists())
            gen_before_man = bench_startup._read_cache_generation(xdg_man)
            self.assertEqual(gen_before_man, 1)
            man_log = base / "man.jsonl"
            man_env = bench_startup.build_sanitized_env(bin_dir, xdg_man, items_file, 4, man_log, zero_delays)
            man_cmd = bench_startup._index_command_for_scenario("manual-refresh")
            self.assertIn("--refresh", man_cmd)
            man_out = json.loads(bench_startup._run_bridge(man_cmd, man_env))
            self.assertFalse(man_out["cached"])
            self.assertEqual(bench_startup._read_cache_generation(xdg_man), gen_before_man + 1)
            man_counts, _ = bench_startup.aggregate_events_by_family(bench_startup.read_sanitized_events(man_log))
            self.assertEqual(man_counts["item_list"], 1)

    def test_cli_malformed_args_never_echo_raw_sentinel_input(self):
        sentinel = "SENTINEL_RAW_INPUT_999"
        bad_invocations = [
            ["--startup", "--scenarios", sentinel],
            ["--startup", "--item-counts", sentinel],
            ["--startup", "--item-counts", ""],
            ["--startup", "--samples", sentinel],
            ["--startup", "--vault-delay", "nan"],
            ["--startup", "--otp-delay", "inf"],
            ["--startup", f"--unknown-{sentinel}"],
            ["--start", "--samples", sentinel],
        ]
        for extra_args in bad_invocations:
            with self.subTest(args=extra_args):
                proc = subprocess.run(
                    ["python3", "-B", str(ROOT / "tests" / "bench_otp_copy.py"), *extra_args],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(proc.stdout.strip(), "")
                err_obj = json.loads(proc.stderr)
                self.assertFalse(err_obj["ok"])
                self.assertEqual(err_obj["code"], "invalid-args")
                self.assertNotIn(sentinel, proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)
                self.assertNotIn(str(ROOT), proc.stderr)

    def test_cli_forced_failure_emits_sanitized_cell_counts_no_partial_timings(self):
        real_run_sample = bench_startup.run_startup_sample
        calls = {"n": 0}

        def failing_second_sample(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                raise bench_startup.StartupBenchError("forced synthetic failure")
            return real_run_sample(*args, **kwargs)

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        argv = [
            "bench_otp_copy.py",
            "--startup",
            "--samples",
            "3",
            "--scenarios",
            "cold-auto",
            "--item-counts",
            "4",
        ]
        with patch.dict(sys.modules, {"bench_startup": bench_startup}), \
             patch.object(bench_startup, "run_startup_sample", side_effect=failing_second_sample), \
             patch.object(sys, "argv", argv), \
             patch.object(sys, "stdout", stdout_buf), \
             patch.object(sys, "stderr", stderr_buf):
            with self.assertRaises(SystemExit) as exit_ctx:
                bench_otp_copy.main()

        self.assertEqual(exit_ctx.exception.code, 1)
        self.assertEqual(stdout_buf.getvalue(), "")
        err_text = stderr_buf.getvalue()
        err_obj = json.loads(err_text)
        self.assertFalse(err_obj["ok"])
        self.assertEqual(err_obj["code"], "startup-bench-error")
        self.assertEqual(
            err_obj["failure"],
            {
                "scenario": "cold-auto",
                "itemCount": 4,
                "samplesPerCell": 3,
                "completedSamples": 1,
                "failedSamples": 1,
                "unattemptedSamples": 1,
            },
        )
        for forbidden in ("indexReadyMs", "medianMs", "p95Ms", "Traceback", str(ROOT)):
            self.assertNotIn(forbidden, err_text)


if __name__ == "__main__":
    unittest.main()
