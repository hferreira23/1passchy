import base64
import importlib.util
import io
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("security", ROOT / "security.py")
security = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(security)


class WebUrlTests(unittest.TestCase):
    def test_allowed_urls(self):
        for value, host in [
            ("https://EXAMPLE.com/a?token=secret#fragment", "https://example.com"),
            ("http://example.com:8080/", "http://example.com:8080"),
            ("https://[::1]:443/", "https://[::1]:443"),
            ("https://münich.example/", "https://xn--mnich-kva.example"),
        ]:
            with self.subTest(value=value):
                result = security.web_url(value)
                self.assertEqual(result["host"], host)
                self.assertTrue(result["ok"])

    def test_reject_unsafe_destinations(self):
        for value in [
            "file:///etc/passwd", "javascript:alert(1)", "data:text/html,test",
            "ssh://example.com", "//example.com", "/tmp/file", "--help",
            "https://user:password@example.com", "https://example.com\\@evil.test",
            "https://example.com\n", " https://example.com", "https://example.com/\t",
            "https://example.com:99999", "https://%65xample.com", "https://",
            "https://[garbage]", None,
        ]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                security.web_url(value)

    def test_index_drops_url_secrets(self):
        items = security.scrub_index([
            {"id": "test", "vaultId": "v1", "url": "https://example.com/private?token=secret#fragment"},
            {"id": "bad", "vaultId": "v1", "url": "https://user:password@example.com"},
        ], allowed_vault_ids=["v1"])
        self.assertEqual(items[0], {"id": "test", "vaultId": "v1", "host": "example.com"})
        self.assertEqual(items[1], {"id": "bad", "vaultId": "v1", "host": ""})
        self.assertNotIn("secret", json.dumps(items))

    def test_index_rejects_unauthorized_vault(self):
        with self.assertRaises(security.BridgeError) as ctx:
            security.scrub_index(
                [{"id": "test", "vaultId": "other", "url": "https://example.com"}],
                allowed_vault_ids=["v1"],
            )
        self.assertEqual(ctx.exception.code, "stale-scope")


class FieldSelectionTests(unittest.TestCase):
    def test_ordinary_login_password_and_username_preserve_exact_bytes(self):
        item = {
            "id": "login1",
            "vault": {"id": "v1", "name": "Private"},
            "fields": [
                {"id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username", "value": " alice@example.com "},
                {"id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password", "value": "s3cr3t \n"},
                {"id": "extra", "type": "CONCEALED", "label": "Recovery", "value": "not-primary"},
                {"id": "otp1", "type": "OTP", "label": "one-time password", "value": "otpauth://totp/seed", "totp": "654321"},
            ],
        }
        self.assertEqual(
            security.select_item_field(item, "password", expected_vault_id="v1", expected_item_id="login1"),
            b"s3cr3t \n",
        )
        self.assertEqual(
            security.select_item_field(item, "username", expected_vault_id="v1", expected_item_id="login1"),
            b" alice@example.com ",
        )
        self.assertEqual(
            security.select_item_field(item, "otp", expected_vault_id="v1", expected_item_id="login1"),
            b"654321",
        )

    def test_rejects_mismatched_item_id(self):
        item = {
            "id": "other-item",
            "vault": {"id": "v1"},
            "fields": [{"id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "value": "pw"}],
        }
        with self.assertRaises(security.BridgeError) as ctx:
            security.select_item_field(item, "password", expected_item_id="login1")
        self.assertEqual(ctx.exception.code, "wrong-item")

    def test_username_allows_email_type(self):
        item = {
            "id": "mail1",
            "fields": [{"id": "u1", "type": "EMAIL", "purpose": "USERNAME", "value": "bob@example.com"}],
        }
        self.assertEqual(security.select_item_field(item, "username"), b"bob@example.com")

    def test_unambiguous_concealed_only_fallback_for_password(self):
        item = {
            "id": "api1",
            "fields": [
                {"id": "tok", "type": "CONCEALED", "label": "API Token", "value": "tok_only"},
                {"id": "note", "type": "STRING", "purpose": "NOTES", "value": "notes"},
            ],
        }
        self.assertEqual(security.select_item_field(item, "password"), b"tok_only")

    def test_ambiguous_concealed_fallback_fails_closed(self):
        item = {
            "id": "api2",
            "fields": [
                {"id": "tok1", "type": "CONCEALED", "label": "Primary", "value": "a"},
                {"id": "tok2", "type": "CONCEALED", "label": "Secondary", "value": "b"},
            ],
        }
        with self.assertRaises(security.BridgeError) as ctx:
            security.select_item_field(item, "password")
        self.assertEqual(ctx.exception.code, "ambiguous")

    def test_rejects_wrong_purpose_type_and_label_spoofing(self):
        spoofed = {
            "id": "spoof",
            "fields": [{"id": "password", "type": "STRING", "label": "password", "value": "not-concealed"}],
        }
        with self.assertRaises(security.BridgeError) as ctx:
            security.select_item_field(spoofed, "password")
        self.assertEqual(ctx.exception.code, "absent")
        with self.assertRaises(security.BridgeError) as ctx:
            security.select_item_field(spoofed, "password", field_id="password")
        self.assertEqual(ctx.exception.code, "wrong-field")

        bad_pw_type = {
            "id": "badpw",
            "fields": [{"id": "pw", "type": "STRING", "purpose": "PASSWORD", "value": "oops"}],
        }
        with self.assertRaises(security.BridgeError) as ctx:
            security.select_item_field(bad_pw_type, "password")
        self.assertEqual(ctx.exception.code, "wrong-field")

        bad_user = {
            "id": "badu",
            "fields": [{"id": "u", "type": "CONCEALED", "purpose": "USERNAME", "value": "secret"}],
        }
        with self.assertRaises(security.BridgeError) as ctx:
            security.select_item_field(bad_user, "username")
        self.assertEqual(ctx.exception.code, "wrong-field")
        with self.assertRaises(security.BridgeError) as ctx:
            security.select_item_field(bad_user, "password")
        self.assertEqual(ctx.exception.code, "absent")

        otp_only = {
            "id": "otponly",
            "fields": [
                {"id": "otp_id", "type": "OTP", "label": "password", "value": "otpauth://seed", "totp": "111222"},
            ],
        }
        with self.assertRaises(security.BridgeError) as ctx:
            security.select_item_field(otp_only, "password")
        self.assertEqual(ctx.exception.code, "absent")
        with self.assertRaises(security.BridgeError) as ctx:
            security.select_item_field(otp_only, "otp", field_id="password")
        self.assertEqual(ctx.exception.code, "absent")

    def test_exact_id_and_section_disambiguation(self):
        item = {
            "id": "secitem",
            "vault": {"id": "v1"},
            "fields": [
                {"id": "dup", "section": {"id": "sec1", "label": "S1"}, "type": "CONCEALED", "value": "val1"},
                {"id": "dup", "section": {"id": "sec2", "label": "S2"}, "type": "CONCEALED", "value": "val2"},
                {"id": "other", "label": "dup", "type": "CONCEALED", "value": "label-match-ignored"},
            ],
        }
        with self.assertRaises(security.BridgeError) as ctx:
            security.select_item_field(item, "password", field_id="dup")
        self.assertEqual(ctx.exception.code, "ambiguous")

        self.assertEqual(
            security.select_item_field(
                item, "password", field_id="dup", section_id="sec2",
                expected_vault_id="v1", expected_item_id="secitem",
            ),
            b"val2",
        )
        with self.assertRaises(security.BridgeError) as ctx:
            security.select_item_field(item, "password", field_id="dup", section_id="")
        self.assertEqual(ctx.exception.code, "absent")

        with self.assertRaises(security.BridgeError) as ctx:
            security.select_item_field(item, "password", field_id="dup", section_id="sec2", expected_vault_id="v2")
        self.assertEqual(ctx.exception.code, "wrong-vault")

    def test_copy_from_op_execs_clean_clipboard_helper_with_only_selected_bytes(self):
        full_item = json.dumps({
            "id": "login1",
            "vault": {"id": "v1"},
            "fields": [
                {"id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "value": "SELECTED-PW"},
                {"id": "recovery", "type": "CONCEALED", "value": "OTHER-FIELD-CANARY"},
                {"id": "otp", "type": "OTP", "value": "SEED-CANARY", "totp": "123456"},
            ],
        }).encode("utf-8")
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            if cmd[0] == "op":
                return subprocess.CompletedProcess(cmd, 0, stdout=full_item, stderr=b"STDERR-CANARY")
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        with patch.object(security.shutil, "which", return_value="/usr/bin/fake"), \
                patch.object(security.subprocess, "run", side_effect=fake_run), \
                patch.object(security, "copy_clipboard", side_effect=AssertionError("must not fork directly")):
            res = security.copy_from_op("login1", "password", 30, vault="v1")

        self.assertEqual(res, {"ok": True, "kind": "password", "wipe": 30})
        self.assertEqual(len(calls), 2)
        helper_cmd, helper_kwargs = calls[1]
        self.assertEqual(helper_cmd, [sys.executable, str((ROOT / "security.py").resolve()), "copy", "30"])
        self.assertEqual(helper_kwargs["input"], b"SELECTED-PW")
        serialized = repr(helper_cmd) + repr(helper_kwargs)
        for canary in ("OTHER-FIELD-CANARY", "SEED-CANARY", "STDERR-CANARY"):
            self.assertNotIn(canary, serialized)

    def test_validate_otp_stdin_payload_boundaries(self):
        now_ms = 1_700_000_000_000
        self.assertEqual(
            security.validate_otp_stdin_payload(
                json.dumps({"code": "654321", "expiresAtMs": now_ms + 15_000}).encode("utf-8"),
                now_ms=now_ms,
            ),
            b"654321",
        )
        self.assertEqual(
            security.validate_otp_stdin_payload(
                json.dumps({"code": "AB12CD", "expiresAtMs": now_ms + 5_000}).encode("utf-8"),
                now_ms=now_ms,
            ),
            b"AB12CD",
        )
        for label, payload, expected_code in [
            ("empty", b"", "empty"),
            ("oversized", b"x" * 513, "usage"),
            ("non-json", b"123456", "parse"),
            ("extra-key", json.dumps({"code": "123456", "expiresAtMs": now_ms + 5000, "extra": 1}).encode(), "parse"),
            ("bad-code", json.dumps({"code": "12 34", "expiresAtMs": now_ms + 5000}).encode(), "wrong-field"),
            ("short-code", json.dumps({"code": "12", "expiresAtMs": now_ms + 5000}).encode(), "wrong-field"),
            ("expired", json.dumps({"code": "123456", "expiresAtMs": now_ms - 1}).encode(), "expired"),
            ("near-expiry", json.dumps({"code": "123456", "expiresAtMs": now_ms + 500}).encode(), "expired"),
            ("far-future", json.dumps({"code": "123456", "expiresAtMs": now_ms + 120_000}).encode(), "usage"),
            ("bool-deadline", json.dumps({"code": "123456", "expiresAtMs": True}).encode(), "usage"),
        ]:
            with self.subTest(case=label), self.assertRaises(security.BridgeError) as ctx:
                security.validate_otp_stdin_payload(payload, now_ms=now_ms)
            self.assertEqual(ctx.exception.code, expected_code)
            self.assertNotIn("123456", ctx.exception.message)


class ScopeAndCacheTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="1passchy-cache-")
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)
        os.chmod(self.state, 0o700)

    def test_identity_parsing_local_selection_and_scope_sensitivity(self):
        w = security.parse_whoami({"account_uuid": "ACCT1", "user_uuid": "USER1"})
        self.assertEqual((w["accountId"], w["userId"], w["isServiceAccount"]), ("ACCT1", "USER1", False))

        sa = security.parse_whoami({"account_uuid": "ACCT1", "id": "SA1", "type": "SERVICE_ACCOUNT"})
        self.assertEqual((sa["accountId"], sa["userId"], sa["isServiceAccount"]), ("ACCT1", "SA1", True))

        for bad in ({}, {"account_uuid": "ACCT1"}, {"account_uuid": "-flag", "user_uuid": "USER1"}, []):
            with self.subTest(bad=bad), self.assertRaises(security.BridgeError) as ctx:
                security.parse_whoami(bad)
            self.assertEqual(ctx.exception.code, "identity")

        entries = security.parse_account_list([
            {"account_uuid": "A1", "user_uuid": "U1", "url": "https://personal.1password.com", "shorthand": "personal", "email": "a@example.com"},
            {"account_uuid": "A2", "user_uuid": "U2", "url": "https://work.1password.com", "shorthand": "work", "email": "a@example.com"},
        ])
        self.assertIsNone(security.select_local_account(entries, ""))
        self.assertIsNone(security.select_local_account(entries, "a@example.com"))  # ambiguous
        self.assertEqual(security.select_local_account(entries, "work.1password.com")["userId"], "U2")
        self.assertEqual(security.select_local_account([entries[0]], "")["userId"], "U1")

        s1 = security.compute_scope("ACCT1", "USER1", ["v2", "v1"])
        s2 = security.compute_scope("ACCT1", "USER1", ["v1", "v2"])
        self.assertEqual(s1, s2)
        self.assertNotEqual(s1, security.compute_scope("ACCT2", "USER1", ["v1", "v2"]))
        self.assertNotEqual(s1, security.compute_scope("ACCT1", "USER2", ["v1", "v2"]))
        self.assertNotEqual(s1, security.compute_scope("ACCT1", "USER1", ["v1"]))

    def test_auth_scope_enforces_single_total_monotonic_deadline(self):
        timeouts_seen = []

        def fake_run(cmd, **kwargs):
            timeouts_seen.append(kwargs["timeout"])
            if cmd[1] == "whoami":
                time.sleep(0.15)
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=b'{"account_uuid":"A1","user_uuid":"U1"}', stderr=b""
                )
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

        with patch.object(security.shutil, "which", return_value="/usr/bin/op"), \
                patch.object(security.subprocess, "run", side_effect=fake_run):
            start = time.monotonic()
            with self.assertRaises(security.BridgeError) as ctx:
                security.resolve_auth_scope(timeout=0.35)
            elapsed = time.monotonic() - start

        self.assertEqual(ctx.exception.code, "locked")
        self.assertEqual(len(timeouts_seen), 2)
        self.assertLess(timeouts_seen[1], timeouts_seen[0] - 0.1)
        self.assertLess(elapsed, 0.5)

    def test_old_cache_formats_discarded_without_returning_data(self):
        scope = security.compute_scope("ACCT1", "USER1", ["v1"])
        (self.state / "index.json").write_text(json.dumps([{"id": "legacy", "title": "Secret", "vaultId": "v1"}]))
        (self.state / "probes.json").write_text(json.dumps({
            "legacy": {"ok": True, "at": 100, "title": "Secret", "passwordRef": "pw", "hasOtp": True}
        }))
        os.chmod(self.state / "index.json", 0o600)
        os.chmod(self.state / "probes.json", 0o600)

        self.assertIsNone(security.cache_read_index(self.state, scope, 900, ["v1"]))
        self.assertFalse((self.state / "index.json").exists())
        self.assertFalse((self.state / "probes.json").exists())

        # Bare item-id probe key (without vault prefix) or extra fields is rejected and unlinked.
        gen = security.cache_begin_index(self.state, scope, force_refresh=True)
        (self.state / "probes.json").write_text(json.dumps({
            "version": 2, "scope": scope, "generation": gen,
            "probes": {"legacy": {"at": 100, "hasOtp": True}},
        }))
        os.chmod(self.state / "probes.json", 0o600)
        probe_state = security.cache_begin_probe(self.state, scope, "legacy", ["v1"], vault_id="v1")
        self.assertIsNone(probe_state["hit"])
        self.assertFalse((self.state / "probes.json").exists())

    def test_invalidation_blocks_inflight_writes_and_conditional_invalidate_preserves_newer_scope(self):
        scope_a = security.compute_scope("ACCT_A", "USER_A", ["v1"])
        scope_b = security.compute_scope("ACCT_B", "USER_B", ["v2"])
        raw_items = [{"id": "item1", "title": "Example", "vault": {"id": "v1", "name": "Private"}}]

        gen_a = security.cache_begin_index(self.state, scope_a, force_refresh=True)
        security.cache_invalidate(self.state)
        with self.assertRaises(security.BridgeError) as ctx:
            security.cache_publish_index(self.state, scope_a, gen_a, raw_items, ["v1"])
        self.assertEqual(ctx.exception.code, "stale-scope")
        self.assertFalse((self.state / "index.json").exists())

        # Conditional invalidate for Scope A never clobbers Scope B.
        gen_a = security.cache_begin_index(self.state, scope_a, force_refresh=True)
        security.cache_publish_index(self.state, scope_a, gen_a, raw_items, ["v1"])
        prep_a = security.cache_prepare_sweep(self.state, scope_a, ["v1"])
        gen_b = security.cache_begin_index(self.state, scope_b, force_refresh=True)
        security.cache_publish_index(
            self.state, scope_b, gen_b,
            [{"id": "itemB", "title": "Work", "vault": {"id": "v2", "name": "Work"}}],
            ["v2"],
        )
        self.assertFalse(security.cache_invalidate_if(self.state, scope_a, gen_a))
        self.assertIsNone(security.cache_merge_probes(
            self.state, scope_a, prep_a["generation"],
            [{"id": "item1", "vaultId": "v1", "at": 123, "hasOtp": True}],
            ["v1"], require_index=True,
        ))
        hit_b = security.cache_read_index(self.state, scope_b, 900, ["v2"])
        self.assertEqual([i["id"] for i in hit_b["items"]], ["itemB"])
        self.assertEqual(hit_b["probes"], {})

    def test_auth_ctx_race_invalidation_scope_switch_and_digest_consistency(self):
        scope_a = security.compute_scope("ACCT_A", "USER_A", ["v1"])
        scope_b = security.compute_scope("ACCT_B", "USER_B", ["v2"])

        def make_fake_op(acct, user, vault_id, on_vault_list=None):
            def fake_run(cmd, **kwargs):
                if cmd[1] == "whoami":
                    body = json.dumps({"account_uuid": acct, "user_uuid": user}).encode("utf-8")
                    return subprocess.CompletedProcess(cmd, 0, stdout=body, stderr=b"")
                if cmd[1:3] == ["vault", "list"]:
                    if on_vault_list is not None:
                        on_vault_list()
                    body = json.dumps([{"id": vault_id, "name": "Vault"}]).encode("utf-8")
                    return subprocess.CompletedProcess(cmd, 0, stdout=body, stderr=b"")
                return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"")
            return fake_run

        # 1. Normal cold flow (gen 0, inactive scope "") saves auth.ctx and supports <=3s reuse.
        with patch.object(security.shutil, "which", return_value="/usr/bin/op"), \
                patch.object(security.subprocess, "run", side_effect=make_fake_op("ACCT_A", "USER_A", "v1")):
            r0 = security.resolve_auth_scope(state_dir=self.state)
            self.assertEqual(r0["scope"], scope_a)
            self.assertFalse(r0["reusedAuth"])
            self.assertTrue((self.state / "auth.ctx").exists())
            reused = security.resolve_auth_scope(
                state_dir=self.state, reuse_seconds=3.0, expected_scope=scope_a
            )
            self.assertTrue(reused["reusedAuth"])
            self.assertEqual(reused["scope"], scope_a)

        # 2. Invalidation during in-flight vault list must NOT recreate auth.ctx or allow 3s reuse.
        security.cache_begin_index(self.state, scope_a, force_refresh=True)
        with patch.object(security.shutil, "which", return_value="/usr/bin/op"), \
                patch.object(security.subprocess, "run", side_effect=make_fake_op(
                    "ACCT_A", "USER_A", "v1",
                    on_vault_list=lambda: security.cache_invalidate(self.state),
                )):
            r_inv = security.resolve_auth_scope(state_dir=self.state)
            self.assertEqual(r_inv["scope"], scope_a)
        self.assertFalse((self.state / "auth.ctx").exists())

        calls = []

        def count_op(cmd, **kwargs):
            calls.append(cmd)
            return make_fake_op("ACCT_A", "USER_A", "v1")(cmd, **kwargs)

        with patch.object(security.shutil, "which", return_value="/usr/bin/op"), \
                patch.object(security.subprocess, "run", side_effect=count_op):
            r_after = security.resolve_auth_scope(
                state_dir=self.state, reuse_seconds=3.0, expected_scope=scope_a
            )
            self.assertFalse(r_after["reusedAuth"])
            self.assertGreaterEqual(len(calls), 2)

        # 3. Scope switch during in-flight vault list for A must NOT clobber B's newer auth.ctx.
        security.cache_begin_index(self.state, scope_a, force_refresh=True)

        def switch_to_b():
            gen_b = security.cache_begin_index(self.state, scope_b, force_refresh=True)
            ok = security._save_auth_ctx(
                self.state, gen_b, "", "ACCT_B", "USER_B", False, "whoami",
                scope_b, {"vaultIds": ["v2"], "vaults": [{"id": "v2", "name": "Work"}]},
            )
            self.assertTrue(ok)

        with patch.object(security.shutil, "which", return_value="/usr/bin/op"), \
                patch.object(security.subprocess, "run", side_effect=make_fake_op(
                    "ACCT_A", "USER_A", "v1", on_vault_list=switch_to_b
                )):
            security.resolve_auth_scope(state_dir=self.state)

        saved = json.loads((self.state / "auth.ctx").read_text())
        self.assertEqual(saved["scope"], scope_b)
        self.assertEqual(saved["userId"], "USER_B")

        # 4. Tampered digest, mismatched vaults list, or mismatched active cache scope is rejected & unlinked.
        for tamper in (
            lambda d: d.update({"scope": scope_a}),
            lambda d: d.update({"vaults": [{"id": "v999", "name": "Tampered"}]}),
            lambda d: d.update({"accountId": "OTHER_ACCT"}),
        ):
            gen_b = security.cache_begin_index(self.state, scope_b, force_refresh=True)
            security._save_auth_ctx(
                self.state, gen_b, "", "ACCT_B", "USER_B", False, "whoami",
                scope_b, {"vaultIds": ["v2"], "vaults": [{"id": "v2", "name": "Work"}]},
            )
            doc = json.loads((self.state / "auth.ctx").read_text())
            tamper(doc)
            (self.state / "auth.ctx").write_text(json.dumps(doc))
            os.chmod(self.state / "auth.ctx", 0o600)
            ctx, _ = security._load_auth_snapshot(self.state, "")
            self.assertIsNone(ctx)
            self.assertFalse((self.state / "auth.ctx").exists())


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="1passchy-test-")
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        os.chmod(self.directory, 0o700)
        self.environment = patch.dict(os.environ, XDG_RUNTIME_DIR=self.temp.name)
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def test_private_ram_runtime(self):
        legacy = self.directory / "omarchy-1passchy"
        legacy.mkdir(mode=0o700)
        legacy_index = legacy / "index.json"
        legacy_index.write_text("legacy metadata")
        with patch.object(security.subprocess, "check_output", return_value="tmpfs\n"):
            result = security.runtime_dir()
        self.assertEqual(result, self.directory / "io.github.hferreira23.1passchy")
        self.assertEqual(result.stat().st_mode & 0o777, 0o700)
        self.assertFalse((result / "index.json").exists())
        self.assertEqual(legacy_index.read_text(), "legacy metadata")

    def test_disk_backed_runtime_rejected(self):
        with patch.object(security.subprocess, "check_output", return_value="ext2/ext3\n"):
            with self.assertRaises(ValueError):
                security.runtime_dir()

    def test_shared_runtime_rejected(self):
        os.chmod(self.directory, 0o755)
        with self.assertRaises(ValueError):
            security.runtime_dir()

    def test_symlink_cache_rejected(self):
        (self.directory / "io.github.hferreira23.1passchy").symlink_to(self.directory, target_is_directory=True)
        with patch.object(security.subprocess, "check_output", return_value="tmpfs\n"):
            with self.assertRaises(ValueError):
                security.runtime_dir()


class BridgeTests(unittest.TestCase):
    """Run the real op-bridge and real security.py with fake op/wl-copy boundaries."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="1passchy-bridge-")
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        self.xdg = self.directory / "xdg"
        self.xdg.mkdir(mode=0o700)
        self.state = self.xdg / "io.github.hferreira23.1passchy"
        real_stat = shutil.which("stat") or "/usr/bin/stat"

        self.write_tool("stat", f"""#!/bin/bash
if [[ "${{1:-}}" == "-f" ]]; then
  printf 'tmpfs\\n'
else
  exec {real_stat!r} "$@"
fi
""")

        self.write_tool("wl-copy", f"""#!{os.sys.executable}
import os, signal, sys, time
data = sys.stdin.buffer.read()
with open(os.environ["TEST_COPY"], "wb") as stream:
    stream.write(data)
with open(os.environ["TEST_WL_ARGS"], "w", encoding="utf-8") as stream:
    stream.write("\\n".join(sys.argv[1:]) + "\\n")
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
time.sleep(30)
""")

        self.write_tool("op", """#!/bin/bash
printf '%s\\n' "$*" >> "$TEST_OP_LOG"
ACCT="${TEST_ACCOUNT:-ACCT1}"
USER="${TEST_USER:-USER1}"
VAULT="${TEST_VAULT:-vault}"
VAULT2="${TEST_VAULT2:-}"
LOCKED="${TEST_LOCKED:-0}"
if [[ -n "${TEST_LOCK_FILE:-}" && -f "$TEST_LOCK_FILE" ]]; then
  LOCKED=1
fi

if [[ "$1" == "whoami" ]]; then
  [[ "$LOCKED" == 0 ]] || { echo "[ERROR] 2026/01/01 00:00:00 locked" >&2; exit 1; }
  [[ "${TEST_WHOAMI_FAIL:-0}" == 0 ]] || { echo "[ERROR] 2026/01/01 00:00:00 account is not signed in" >&2; exit 1; }
  if [[ "${TEST_BAD_IDENTITY:-0}" == 1 ]]; then
    printf '{"email":"nobody@example.com"}'
    exit 0
  fi
  printf '{"account_uuid":"%s","user_uuid":"%s","url":"my.1password.com"}' "$ACCT" "$USER"
elif [[ "$1 $2" == "account list" ]]; then
  if [[ "${TEST_ACCOUNT_LIST_MULTI:-0}" == 1 ]]; then
    printf '[{"account_uuid":"ACCT1","user_uuid":"USER1","url":"personal.1password.com","shorthand":"personal"},{"account_uuid":"ACCT2","user_uuid":"USER2","url":"work.1password.com","shorthand":"work"}]'
  elif [[ "${TEST_ACCOUNT_LIST_EMPTY:-0}" == 1 ]]; then
    printf '[]'
  else
    printf '[{"account_uuid":"%s","user_uuid":"%s","url":"my.1password.com","shorthand":"my"}]' "$ACCT" "$USER"
  fi
elif [[ "$1 $2" == "account get" ]]; then
  [[ "$LOCKED" == 0 ]] || { echo "[ERROR] 2026/01/01 00:00:00 locked" >&2; exit 1; }
  [[ "${TEST_ACCOUNT_GET_FAIL:-0}" == 0 ]] || exit 1
  if [[ "${TEST_BAD_IDENTITY:-0}" == 1 ]]; then
    printf '{}'
    exit 0
  fi
  printf '{"id":"%s","domain":"my","type":"INDIVIDUAL"}' "$ACCT"
elif [[ "$1 $2" == "user get" ]]; then
  [[ "$LOCKED" == 0 ]] || exit 1
  [[ "${TEST_USER_GET_FAIL:-0}" == 0 ]] || exit 1
  printf '{"id":"%s","email":"user@example.com"}' "$USER"
elif [[ "$1 $2" == "vault list" ]]; then
  [[ -z "${TEST_VAULT_SLEEP:-}" ]] || sleep "$TEST_VAULT_SLEEP"
  [[ "$LOCKED" == 0 ]] || exit 1
  if [[ -n "$VAULT2" ]]; then
    printf '[{"id":"%s","name":"Private"},{"id":"%s","name":"Shared"}]' "$VAULT" "$VAULT2"
  else
    printf '[{"id":"%s","name":"Private"}]' "$VAULT"
  fi
elif [[ "$1 $2" == "item list" ]]; then
  [[ -z "${TEST_LIST_MARKER:-}" ]] || touch "$TEST_LIST_MARKER"
  [[ -z "${TEST_LIST_WAIT:-}" ]] || { while [[ ! -f "$TEST_LIST_WAIT" ]]; do sleep 0.02; done; }
  [[ "${TEST_LIST_FAIL:-0}" == 0 ]] || exit 1
  [[ -z "${TEST_LOCK_AFTER_LIST:-}" ]] || touch "$TEST_LOCK_AFTER_LIST"
  if [[ "${TEST_VAULT2_ITEM:-0}" == 1 && -n "$VAULT2" ]]; then
    printf '[{"id":"test","title":"Example","vault":{"id":"%s","name":"Private"},"urls":[{"primary":true,"href":"https://example.com/path?token=secret"}]},{"id":"test2","title":"SharedItem","vault":{"id":"%s","name":"Shared"},"urls":[{"primary":true,"href":"https://shared.example/path"}]}]' "$VAULT" "$VAULT2"
  else
    printf '[{"id":"test","title":"Example","vault":{"id":"%s","name":"Private"},"urls":[{"primary":true,"href":"https://example.com/path?token=secret"}]}]' "$VAULT"
  fi
elif [[ "$1 $2" == "item get" ]]; then
  if [[ "$3" == "-" ]]; then
    cat > "$TEST_OP_STDIN"
  fi
  [[ -z "${TEST_GET_MARKER:-}" ]] || touch "$TEST_GET_MARKER"
  [[ -z "${TEST_GET_WAIT:-}" ]] || { while [[ ! -f "$TEST_GET_WAIT" ]]; do sleep 0.02; done; }
  [[ -z "${TEST_LOCK_AFTER_GET:-}" ]] || touch "$TEST_LOCK_AFTER_GET"
  if [[ -n "${TEST_STDERR_CANARY:-}" ]]; then
    printf '%s\\n' "$TEST_STDERR_CANARY" >&2
  fi
  if [[ "$*" == *--otp* ]]; then
    [[ "${TEST_OP_NONZERO:-0}" == 0 ]] || { printf '123456'; exit 1; }
    printf '123456\\n'
    exit 0
  fi
  if [[ "${TEST_PARTIAL_JSON:-0}" == 1 ]]; then
    printf '{"id":"test","fields":[{"id":"password","type":"CONCEALED","purpose":"PASSWORD","value":"partial'
    exit 0
  fi
  if [[ "${TEST_AMBIGUOUS_PW:-0}" == 1 ]]; then
    printf '{"id":"test","vault":{"id":"%s"},"fields":[{"id":"c1","type":"CONCEALED","value":"one"},{"id":"c2","type":"CONCEALED","value":"two"}]}' "$VAULT"
    exit 0
  fi
  if [[ "${TEST_DUP_SECTION:-0}" == 1 ]]; then
    printf '{"id":"test","vault":{"id":"%s"},"fields":[{"id":"dup","section":{"id":"s1"},"type":"CONCEALED","value":"sec-one"},{"id":"dup","section":{"id":"s2"},"type":"CONCEALED","value":"sec-two"}]}' "$VAULT"
    exit 0
  fi
  if [[ "${TEST_WRONG_TYPE:-0}" == 1 ]]; then
    printf '{"id":"test","vault":{"id":"%s"},"fields":[{"id":"password","type":"STRING","label":"password","value":"plain-not-secret"}]}' "$VAULT"
    exit 0
  fi
  RET_ID="${TEST_RETURN_ID:-test}"
  if [[ "${TEST_EXTRA_BATCH_ITEMS:-0}" == 1 ]]; then
    printf '{"id":"test","vault":{"id":"%s"},"fields":[{"id":"otp","type":"OTP","value":"SEED","totp":"123456"}]}\\n' "$VAULT"
    printf '{"id":"unsolicited","vault":{"id":"%s"},"fields":[{"id":"otp","type":"OTP","value":"SEED2","totp":"999999"}]}\\n' "$VAULT"
    printf '{"id":"test","vault":{"id":"evil-vault"},"fields":[{"id":"otp","type":"OTP","value":"SEED3","totp":"888888"}]}\\n'
    exit 0
  fi
  printf '{"id":"%s","title":"Example","vault":{"id":"%s","name":"Private"},"urls":[{"href":"https://example.com/path?token=secret"}],"fields":[{"id":"username","type":"STRING","purpose":"USERNAME","label":"username","value":"alice@example.com"},{"id":"password","type":"CONCEALED","purpose":"PASSWORD","label":"password","value":"DO-NOT-LEAK\\\\n"},{"id":"otp","type":"OTP","value":"SECRET-SEED","totp":"123456"}]}\\n' "$RET_ID" "$VAULT"
  [[ "${TEST_OP_NONZERO:-0}" == 0 ]] || exit 1
else
  exit 1
fi
""")
        self.env = dict(
            os.environ,
            PATH=f"{self.bin}:{os.environ['PATH']}",
            XDG_RUNTIME_DIR=str(self.xdg),
            TEST_COPY=str(self.directory / "copied"),
            TEST_WL_ARGS=str(self.directory / "wl_args"),
            TEST_OP_LOG=str(self.directory / "op.log"),
            TEST_OP_STDIN=str(self.directory / "op.stdin"),
        )
        self.env.pop("OP_ACCOUNT", None)
        self.env.pop("OP_SERVICE_ACCOUNT_TOKEN", None)

    def write_tool(self, name, content):
        path = self.bin / name
        path.write_text(content)
        path.chmod(0o700)

    def bridge(self, *args, **env):
        result = subprocess.run(
            [str(ROOT / "op-bridge"), *args], env=dict(self.env, **env),
            capture_output=True, text=True, timeout=15,
        )
        return result, json.loads(result.stdout)

    def test_index_authenticates_scrubs_and_pins_account(self):
        result, payload = self.bridge("index")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(payload["cached"])
        self.assertEqual(payload["items"][0]["host"], "example.com")
        self.assertEqual(payload["accountRef"], "USER1")
        self.assertEqual(len(payload["scope"]), 64)
        self.assertNotIn("token", (self.state / "index.json").read_text())
        self.assertNotIn("url", payload["items"][0])
        self.assertEqual((self.state / "index.json").stat().st_mode & 0o777, 0o600)
        self.assertIn("--account=USER1", (self.directory / "op.log").read_text())

        result2, payload2 = self.bridge("index")
        self.assertEqual(result2.returncode, 0)
        self.assertTrue(payload2["cached"])
        self.assertEqual(payload2["scope"], payload["scope"])

    def test_desktop_integration_local_account_list_and_multi_account_fallback(self):
        # Single configured account resolves via op account list + live vault list without account/user get.
        res, pay = self.bridge(
            "index", TEST_WHOAMI_FAIL="1", TEST_ACCOUNT_GET_FAIL="1", TEST_USER_GET_FAIL="1"
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(pay["accountRef"], "USER1")
        log = (self.directory / "op.log").read_text()
        self.assertIn("account list --format=json --cache=false", log)
        self.assertIn("vault list --format=json --cache=false --account=USER1", log)

        # Multiple local accounts with explicit selector pins that unique user.
        res2, pay2 = self.bridge(
            "--account", "work.1password.com", "status",
            TEST_WHOAMI_FAIL="1", TEST_ACCOUNT_LIST_MULTI="1",
            TEST_ACCOUNT_GET_FAIL="1", TEST_USER_GET_FAIL="1",
        )
        self.assertEqual(res2.returncode, 0)
        self.assertEqual(pay2["state"], "unlocked")
        self.assertEqual(pay2["accountRef"], "USER2")

        # Multiple local accounts with unknown selector fails closed.
        res3, pay3 = self.bridge(
            "--account", "unknown.1password.com", "status",
            TEST_WHOAMI_FAIL="1", TEST_ACCOUNT_LIST_MULTI="1",
        )
        self.assertEqual(res3.returncode, 0)
        self.assertEqual(pay3["state"], "unverified")

        # Multiple local accounts with no selector falls back to account get + user get --me.
        res4, pay4 = self.bridge(
            "status", TEST_WHOAMI_FAIL="1", TEST_ACCOUNT_LIST_MULTI="1",
        )
        self.assertEqual(res4.returncode, 0)
        self.assertEqual(pay4["state"], "unlocked")
        self.assertEqual(pay4["accountRef"], "USER1")

    def test_unverified_identity_fails_closed_on_cache_reuse(self):
        self.bridge("index")
        self.assertTrue((self.state / "index.json").exists())
        result, payload = self.bridge("index", TEST_BAD_IDENTITY="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(payload["code"], "identity")
        self.assertNotIn("items", payload)
        self.assertFalse((self.state / "index.json").exists())

        status_res, status_payload = self.bridge("status", TEST_BAD_IDENTITY="1")
        self.assertEqual(status_res.returncode, 0)
        self.assertEqual(status_payload["state"], "unverified")

    def test_account_or_vault_change_invalidates_cache_reuse(self):
        _, p1 = self.bridge("index")
        self.assertFalse(p1["cached"])

        _, p2 = self.bridge("index", TEST_ACCOUNT="ACCT2", TEST_USER="USER2")
        self.assertFalse(p2["cached"])
        self.assertNotEqual(p2["scope"], p1["scope"])

        _, p3 = self.bridge("index", TEST_ACCOUNT="ACCT2", TEST_USER="USER2", TEST_VAULT2="vault2")
        self.assertFalse(p3["cached"])
        self.assertNotEqual(p3["scope"], p2["scope"])

    def test_old_cache_format_is_never_returned(self):
        self.state.mkdir(mode=0o700, exist_ok=True)
        (self.state / "index.json").write_text('[{"id":"old","title":"OldSecret","vaultId":"vault"}]')
        (self.state / "probes.json").write_text('{"old":{"hasOtp":true,"passwordRef":"pw","title":"OldSecret"}}')
        os.chmod(self.state / "index.json", 0o600)
        os.chmod(self.state / "probes.json", 0o600)

        result, payload = self.bridge("index")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(payload["cached"])
        self.assertEqual([i["id"] for i in payload["items"]], ["test"])
        self.assertEqual(payload["probes"], {})

    def test_locked_fresh_cache_is_not_returned(self):
        self.bridge("index")
        result, payload = self.bridge("index", TEST_LOCKED="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(payload["code"], "locked")
        self.assertNotIn("items", payload)
        self.assertFalse((self.state / "index.json").exists())

    def test_failed_refresh_never_returns_stale_metadata(self):
        self.bridge("index")
        result, payload = self.bridge("index", "0", TEST_LIST_FAIL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("items", payload)
        self.assertFalse((self.state / "index.json").exists())

    def test_cached_probe_requires_auth(self):
        self.bridge("--vault", "vault", "probe", "test")
        result, payload = self.bridge("--vault", "vault", "probe", "test", TEST_LOCKED="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(payload["code"], "locked")

    def test_probe_minimizes_metadata_keys_by_vault_and_rejects_wrong_item(self):
        result, payload = self.bridge("--vault", "vault", "probe", "test")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(payload["hasOtp"])
        self.assertEqual(payload["vaultId"], "vault")
        stored_raw = (self.state / "probes.json").read_text()
        for forbidden in ("DO-NOT-LEAK", "SECRET-SEED", "passwordRef", "usernameRef", "Example"):
            self.assertNotIn(forbidden, stored_raw)
        stored = json.loads(stored_raw)
        self.assertEqual(stored["version"], 2)
        self.assertEqual(set(stored["probes"].keys()), {"vault:test"})
        self.assertEqual(set(stored["probes"]["vault:test"].keys()), {"at", "hasOtp"})

        bad_res, bad_pay = self.bridge("--vault", "vault", "probe", "test", "--refresh", TEST_RETURN_ID="wrong-id")
        self.assertNotEqual(bad_res.returncode, 0)
        self.assertEqual(bad_pay["code"], "wrong-item")

    def test_copy_uses_structured_json_preserves_bytes_and_hides_secrets_and_stderr(self):
        result, payload = self.bridge("--vault", "vault", "copy", "test", "password", "", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(payload["ok"])
        self.assertEqual((self.directory / "copied").read_bytes(), b"DO-NOT-LEAK\n")
        wl_args = (self.directory / "wl_args").read_text()
        self.assertNotIn("DO-NOT-LEAK", wl_args)
        self.assertNotIn("DO-NOT-LEAK", result.stdout + result.stderr)
        op_log = (self.directory / "op.log").read_text()
        self.assertNotIn("--fields", op_log)
        self.assertIn("--format=json --cache=false --reveal", op_log)

        res_u, pay_u = self.bridge("--vault", "vault", "copy", "test", "username", "", "1")
        self.assertEqual(res_u.returncode, 0, res_u.stderr)
        self.assertTrue(pay_u["ok"])
        self.assertEqual((self.directory / "copied").read_bytes(), b"alice@example.com")

        res_o, pay_o = self.bridge("--vault", "vault", "copy", "test", "otp", "", "1")
        self.assertEqual(res_o.returncode, 0, res_o.stderr)
        self.assertTrue(pay_o["ok"])
        self.assertEqual((self.directory / "copied").read_bytes(), b"123456")

        # Raw op stderr canary must never leak through copy or otp failure channels.
        canary = "SECRET-STDERR-CANARY-999"
        for args in (
            ("copy", "test", "password", "", "1"),
            ("copy", "test", "otp", "", "1"),
            ("otp", "test"),
        ):
            with self.subTest(args=args):
                fail_res, fail_pay = self.bridge(
                    *args, TEST_OP_NONZERO="1", TEST_STDERR_CANARY=canary
                )
                self.assertNotEqual(fail_res.returncode, 0)
                self.assertEqual(fail_pay["code"], "op-failed")
                self.assertNotIn(canary, fail_res.stdout + fail_res.stderr)

    def test_copy_exact_section_and_mismatched_item_id_fail_closed(self):
        res, pay = self.bridge("copy", "test", "password", "dup", "1", TEST_DUP_SECTION="1")
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(pay["code"], "ambiguous")
        self.assertFalse((self.directory / "copied").exists())

        res2, pay2 = self.bridge("--section", "s2", "copy", "test", "password", "dup", "1", TEST_DUP_SECTION="1")
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertTrue(pay2["ok"])
        self.assertEqual((self.directory / "copied").read_bytes(), b"sec-two")

        copied = self.directory / "copied"
        copied.unlink()
        res3, pay3 = self.bridge("copy", "test", "password", "", "1", TEST_RETURN_ID="other-item")
        self.assertNotEqual(res3.returncode, 0)
        self.assertEqual(pay3["code"], "wrong-item")
        self.assertFalse(copied.exists())

    def test_copy_no_clipboard_write_on_partial_nonzero_or_wrong_field(self):
        for label, extra_env, expected_code in [
            ("nonzero-pw", {"TEST_OP_NONZERO": "1"}, "op-failed"),
            ("partial-json", {"TEST_PARTIAL_JSON": "1"}, "parse"),
            ("ambiguous-pw", {"TEST_AMBIGUOUS_PW": "1"}, "ambiguous"),
            ("wrong-type", {"TEST_WRONG_TYPE": "1"}, "absent"),
        ]:
            with self.subTest(case=label):
                copied = self.directory / "copied"
                if copied.exists():
                    copied.unlink()
                res, pay = self.bridge("copy", "test", "password", "", "1", **extra_env)
                self.assertNotEqual(res.returncode, 0)
                self.assertEqual(pay["code"], expected_code)
                self.assertFalse(copied.exists())
                self.assertNotIn("DO-NOT-LEAK", res.stdout + res.stderr)

    def test_copy_validates_timeout_before_reading_secret(self):
        for timeout in ("-1", "601", "999999999999999999999", "1;echo bad"):
            with self.subTest(timeout=timeout):
                result, payload = self.bridge("copy", "test", "otp", "", timeout)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(payload["code"], "usage")
        self.assertFalse((self.directory / "copied").exists())

    def test_post_fetch_revocation_without_concurrent_status_blocks_index_and_probe_publish(self):
        lock_file = self.directory / "lock_now"
        res_idx, pay_idx = self.bridge(
            "index", TEST_LOCK_FILE=str(lock_file), TEST_LOCK_AFTER_LIST=str(lock_file)
        )
        self.assertNotEqual(res_idx.returncode, 0)
        self.assertEqual(pay_idx["code"], "locked")
        self.assertFalse((self.state / "index.json").exists())

        lock_file.unlink()
        res_prb, pay_prb = self.bridge(
            "--vault", "vault", "probe", "test",
            TEST_LOCK_FILE=str(lock_file), TEST_LOCK_AFTER_GET=str(lock_file),
        )
        self.assertNotEqual(res_prb.returncode, 0)
        self.assertEqual(pay_prb["code"], "locked")
        self.assertFalse((self.state / "probes.json").exists())

    def test_inflight_index_cannot_revive_invalidated_or_clobber_newer_scope(self):
        marker = self.directory / "list_started"
        gate = self.directory / "list_release"
        proc = subprocess.Popen(
            [str(ROOT / "op-bridge"), "index"],
            env=dict(self.env, TEST_LIST_MARKER=str(marker), TEST_LIST_WAIT=str(gate)),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            deadline = time.monotonic() + 5
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(marker.exists(), "op item list did not start")

            # Newer scope B indexes while scope A is still in flight.
            res_b, pay_b = self.bridge("index", TEST_ACCOUNT="ACCT2", TEST_USER="USER2", TEST_VAULT="vaultB")
            self.assertEqual(res_b.returncode, 0)
            self.assertEqual(pay_b["items"][0]["vaultId"], "vaultB")

            gate.write_text("go")
            stdout, _ = proc.communicate(timeout=10)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(json.loads(stdout)["code"], "stale-scope")

            # Scope B's cache must remain intact and reusable.
            res_b2, pay_b2 = self.bridge("index", TEST_ACCOUNT="ACCT2", TEST_USER="USER2", TEST_VAULT="vaultB")
            self.assertEqual(res_b2.returncode, 0)
            self.assertTrue(pay_b2["cached"])
        finally:
            gate.write_text("go")
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_sweep_buffers_until_verified_merge_and_discards_failed_chunks(self):
        self.bridge("index")
        # 1. Invalidated in-flight sweep emits NO probe lines and does NOT revive probes.json.
        marker = self.directory / "get_started"
        gate = self.directory / "get_release"
        proc = subprocess.Popen(
            [str(ROOT / "op-bridge"), "sweep"],
            env=dict(self.env, TEST_GET_MARKER=str(marker), TEST_GET_WAIT=str(gate)),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            deadline = time.monotonic() + 5
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(marker.exists(), "op item get did not start")

            self.bridge("status", TEST_LOCKED="1")
            gate.write_text("go")
            stdout, _ = proc.communicate(timeout=10)
            self.assertNotEqual(proc.returncode, 0)
            lines = [json.loads(line) for line in stdout.strip().splitlines()]
            self.assertFalse(any("probe" in line for line in lines))
            self.assertEqual(lines[-1]["code"], "stale-scope")
            self.assertFalse((self.state / "probes.json").exists())
        finally:
            gate.write_text("go")
            if proc.poll() is None:
                proc.kill()
                proc.wait()

        # 2. Failed/partial op chunk is discarded cleanly with zero emitted probe lines.
        self.bridge("index")
        res_fail = subprocess.run(
            [str(ROOT / "op-bridge"), "sweep"],
            env=dict(self.env, TEST_OP_NONZERO="1"),
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res_fail.returncode, 0, res_fail.stderr)
        lines = [json.loads(line) for line in res_fail.stdout.strip().splitlines()]
        self.assertFalse(any("probe" in line for line in lines))
        self.assertEqual(lines[-1], {"ok": True, "done": 0, "failed": 1})
        self.assertEqual(json.loads((self.state / "probes.json").read_text())["probes"], {})

        # 3. Successful sweep sends vault-scoped stubs and emits verified probe lines.
        res_ok = subprocess.run(
            [str(ROOT / "op-bridge"), "sweep"],
            env=self.env, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        ok_lines = [json.loads(line) for line in res_ok.stdout.strip().splitlines()]
        probe_lines = [line["probe"] for line in ok_lines if "probe" in line]
        self.assertEqual(len(probe_lines), 1)
        self.assertEqual((probe_lines[0]["id"], probe_lines[0]["vaultId"], probe_lines[0]["hasOtp"]), ("test", "vault", True))
        stubs = json.loads((self.directory / "op.stdin").read_text())
        self.assertEqual(stubs, [{"id": "test", "vault": {"id": "vault"}}])

    def test_otp_batch_uses_vault_stubs_and_filters_unsolicited_or_cross_vault_outputs(self):
        _, idx = self.bridge("index")
        res = subprocess.run(
            [str(ROOT / "op-bridge"), "--expected-scope", idx["scope"], "otp-batch", "vault:test"],
            env=dict(self.env, TEST_EXTRA_BATCH_ITEMS="1"),
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = [json.loads(line) for line in res.stdout.strip().splitlines()]
        self.assertEqual(lines[0], {"id": "test", "vaultId": "vault", "code": "123456"})
        self.assertEqual(lines[1], {"ok": True, "count": 1})
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads((self.directory / "op.stdin").read_text()), [{"id": "test", "vault": {"id": "vault"}}])

        # Unauthorized vault prefix fails closed.
        bad_v = subprocess.run(
            [str(ROOT / "op-bridge"), "otp-batch", "evil-vault:test"],
            env=self.env, capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(bad_v.returncode, 0)
        self.assertEqual(json.loads(bad_v.stdout)["code"], "wrong-vault")

        # Stale expected scope fails closed.
        bad_s = subprocess.run(
            [str(ROOT / "op-bridge"), "--expected-scope", "0" * 64, "otp-batch", "vault:test"],
            env=self.env, capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(bad_s.returncode, 0)
        self.assertEqual(json.loads(bad_s.stdout)["code"], "stale-scope")

    def test_url_is_fetched_on_demand_and_verifies_vault_and_item_id(self):
        result, payload = self.bridge("--vault", "vault", "url", "test")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(payload["host"], "https://example.com")
        self.assertIn("?token=secret", payload["url"])
        self.assertEqual(len(payload["scope"]), 64)

        bad_res, bad_pay = self.bridge("--vault", "other-vault", "url", "test")
        self.assertNotEqual(bad_res.returncode, 0)
        self.assertEqual(bad_pay["code"], "wrong-vault")

        bad_id, bad_id_pay = self.bridge("--vault", "vault", "url", "test", TEST_RETURN_ID="wrong-id")
        self.assertNotEqual(bad_id.returncode, 0)
        self.assertEqual(bad_id_pay["code"], "wrong-item")

    def test_op_commands_disable_cli_cache(self):
        self.bridge("status")
        _, idx = self.bridge("index")
        self.bridge("--vault", "vault", "probe", "test")
        subprocess.run(
            [str(ROOT / "op-bridge"), "sweep"], env=self.env, capture_output=True, text=True, timeout=15, check=True,
        )
        self.bridge("--vault", "vault", "url", "test")
        self.bridge("--vault", "vault", "copy", "test", "password", "", "1")
        self.bridge("--vault", "vault", "copy", "test", "otp", "", "1")
        self.bridge("--vault", "vault", "otp", "test")
        subprocess.run(
            [str(ROOT / "op-bridge"), "--expected-scope", idx["scope"], "otp-batch", "vault:test"],
            env=self.env, capture_output=True, text=True, timeout=15, check=True,
        )
        lines = [line.strip() for line in (self.directory / "op.log").read_text().splitlines() if line.strip()]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            self.assertIn("--cache=false", line)

    def test_copy_otp_stdin_fast_path_skips_op_preserves_timeout_and_hides_secret(self):
        op_log = self.directory / "op.log"
        if op_log.exists():
            op_log.unlink()
        now_ms = int(time.time() * 1000)
        stdin_payload = json.dumps({"code": "654321", "expiresAtMs": now_ms + 15_000}) + "\n"
        res = subprocess.run(
            [str(ROOT / "op-bridge"), "copy-otp-stdin", "2"],
            input=stdin_payload, env=self.env, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout), {"ok": True, "kind": "otp", "wipe": 2})
        self.assertFalse(op_log.exists(), "fast OTP copy must not invoke op")
        self.assertEqual((self.directory / "copied").read_bytes(), b"654321")
        self.assertNotIn("654321", (self.directory / "wl_args").read_text())
        self.assertNotIn("654321", res.stdout + res.stderr)

        # Expired, empty (cancelled), and invalid-timeout inputs fail closed without writing clipboard.
        for label, wipe_arg, body, expected_code in [
            ("expired", "2", json.dumps({"code": "998877", "expiresAtMs": now_ms - 500}) + "\n", "expired"),
            ("empty-cancel", "2", "", "empty"),
            ("bad-wipe", "601", stdin_payload, "usage"),
        ]:
            with self.subTest(case=label):
                copied = self.directory / "copied"
                if copied.exists():
                    copied.unlink()
                bad = subprocess.run(
                    [str(ROOT / "op-bridge"), "copy-otp-stdin", wipe_arg],
                    input=body, env=self.env, capture_output=True, text=True, timeout=15,
                )
                self.assertNotEqual(bad.returncode, 0)
                self.assertEqual(json.loads(bad.stdout)["code"], expected_code)
                self.assertFalse(copied.exists())
                self.assertFalse(op_log.exists())
                self.assertNotIn("998877", bad.stdout + bad.stderr)

    def test_call_budgets_cold_cache_hit_pinned_status_noop_sweep_and_displayed_copy(self):
        op_log = self.directory / "op.log"

        def reset_log():
            if op_log.exists():
                op_log.unlink()

        def logged_calls():
            if not op_log.exists():
                return []
            return [line.strip() for line in op_log.read_text().splitlines() if line.strip()]

        # 1. Cold open (whoami path): index <= 4 calls, sweep <= 2 calls, otp-batch == 1 call.
        reset_log()
        res_idx, idx = self.bridge("index")
        self.assertEqual(res_idx.returncode, 0, res_idx.stderr)
        self.assertTrue(idx["needsSweep"])
        self.assertLessEqual(len(logged_calls()), 4, logged_calls())

        reset_log()
        sw = subprocess.run(
            [str(ROOT / "op-bridge"), "--account", idx["accountRef"], "--expected-scope", idx["scope"], "sweep"],
            env=self.env, capture_output=True, text=True, timeout=15, check=True,
        )
        self.assertIn('"done":1', sw.stdout)
        self.assertLessEqual(len(logged_calls()), 2, logged_calls())

        reset_log()
        otp = subprocess.run(
            [str(ROOT / "op-bridge"), "--account", idx["accountRef"], "--expected-scope", idx["scope"], "otp-batch", "vault:test"],
            env=self.env, capture_output=True, text=True, timeout=15, check=True,
        )
        self.assertIn('"code":"123456"', otp.stdout)
        self.assertEqual(len(logged_calls()), 1, logged_calls())

        # 2. Pinned 5s status poll: EXACTLY 1 live `op vault list --cache=false` call (even when whoami fails!).
        reset_log()
        st_res, st = self.bridge("--pinned-session", "status", TEST_WHOAMI_FAIL="1", TEST_ACCOUNT_LIST_MULTI="1")
        self.assertEqual(st_res.returncode, 0)
        self.assertEqual(st["state"], "unlocked")
        self.assertEqual(st["scope"], idx["scope"])
        st_calls = logged_calls()
        self.assertEqual(len(st_calls), 1, st_calls)
        self.assertTrue(st_calls[0].startswith("vault list --format=json --cache=false --account=USER1"))

        # Vault change during pinned status is still caught in 1 call.
        reset_log()
        st_v_res, st_v = self.bridge("--pinned-session", "status", TEST_WHOAMI_FAIL="1", TEST_VAULT2="vault2")
        self.assertEqual(st_v_res.returncode, 0)
        self.assertNotEqual(st_v["scope"], idx["scope"])
        self.assertEqual(len(logged_calls()), 1)

        # Re-establish clean index+probe for cache-hit and no-op sweep checks.
        _, idx2 = self.bridge("index", TEST_WHOAMI_FAIL="1")
        subprocess.run(
            [str(ROOT / "op-bridge"), "--account", idx2["accountRef"], "--expected-scope", idx2["scope"], "sweep"],
            env=dict(self.env, TEST_WHOAMI_FAIL="1"), capture_output=True, text=True, timeout=15, check=True,
        )

        # 3. Cache-hit open (desktop integration, default account): index == 2 calls (account list + vault list, no doomed whoami), needsSweep == False.
        reset_log()
        hit_res, hit = self.bridge("index", TEST_WHOAMI_FAIL="1")
        self.assertEqual(hit_res.returncode, 0)
        self.assertTrue(hit["cached"])
        self.assertFalse(hit["needsSweep"])
        hit_calls = logged_calls()
        self.assertEqual(len(hit_calls), 2, hit_calls)
        self.assertTrue(hit_calls[0].startswith("account list"))
        self.assertTrue(hit_calls[1].startswith("vault list"))

        # 4. No-op sweep right after index: 0 op calls.
        reset_log()
        noop = subprocess.run(
            [str(ROOT / "op-bridge"), "--account", hit["accountRef"], "--expected-scope", hit["scope"], "sweep"],
            env=dict(self.env, TEST_WHOAMI_FAIL="1"), capture_output=True, text=True, timeout=15, check=True,
        )
        self.assertIn('"done":0', noop.stdout)
        self.assertEqual(len(logged_calls()), 0, logged_calls())

        # 5. Cache-hit open with explicitly configured account: 1 op call (`vault list`).
        _, pinned_idx = self.bridge("--account", "work.1password.com", "index", TEST_WHOAMI_FAIL="1", TEST_ACCOUNT_LIST_MULTI="1")
        reset_log()
        p_hit_res, p_hit = self.bridge("--account", "work.1password.com", "index", TEST_WHOAMI_FAIL="1", TEST_ACCOUNT_LIST_MULTI="1")
        self.assertEqual(p_hit_res.returncode, 0)
        self.assertTrue(p_hit["cached"])
        self.assertEqual(p_hit["scope"], pinned_idx["scope"])
        self.assertEqual(len(logged_calls()), 1, logged_calls())

        # 6. Displayed OTP fast copy: 0 op calls.
        reset_log()
        now_ms = int(time.time() * 1000)
        subprocess.run(
            [str(ROOT / "op-bridge"), "copy-otp-stdin", "1"],
            input=json.dumps({"code": "654321", "expiresAtMs": now_ms + 15_000}) + "\n",
            env=self.env, capture_output=True, text=True, timeout=15, check=True,
        )
        self.assertEqual(len(logged_calls()), 0)

        # 7. Authenticated op failure clears auth.ctx so the next check cannot reuse stale auth.
        fail_otp = subprocess.run(
            [str(ROOT / "op-bridge"), "--account", p_hit["accountRef"], "--expected-scope", p_hit["scope"], "otp-batch", "vault:test"],
            env=dict(self.env, TEST_OP_NONZERO="1"), capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(fail_otp.returncode, 0)
        self.assertFalse((self.state / "auth.ctx").exists())

        # 8. Lock during pinned status clears index.json, probes.json and auth.ctx.
        self.bridge("index")
        self.assertTrue((self.state / "auth.ctx").exists())
        lk_res, lk = self.bridge("--pinned-session", "status", TEST_LOCKED="1")
        self.assertEqual(lk_res.returncode, 0)
        self.assertEqual(lk["state"], "locked")
        self.assertFalse((self.state / "index.json").exists())
        self.assertFalse((self.state / "probes.json").exists())
        self.assertFalse((self.state / "auth.ctx").exists())

    def test_warm_reopen_call_budgets_and_fail_closed_invalidation(self):
        op_log = self.directory / "op.log"

        def reset_log():
            if op_log.exists():
                op_log.unlink()

        def logged_calls():
            if not op_log.exists():
                return []
            return [line.strip() for line in op_log.read_text().splitlines() if line.strip()]

        # 1. Automatic unambiguous desktop integration: prime once, then repeated
        # warm reopens hit cache with account list + vault list only (no item list).
        res_cold, cold = self.bridge("index", TEST_WHOAMI_FAIL="1")
        self.assertEqual(res_cold.returncode, 0, res_cold.stderr)
        self.assertFalse(cold["cached"])
        self.assertTrue((self.state / "index.json").exists())
        self.assertTrue((self.state / "auth.ctx").exists())

        for _ in range(2):
            reset_log()
            res_warm, warm = self.bridge("index", TEST_WHOAMI_FAIL="1")
            self.assertEqual(res_warm.returncode, 0, res_warm.stderr)
            self.assertTrue(warm["cached"])
            self.assertEqual(warm["scope"], cold["scope"])
            self.assertEqual(warm["items"], cold["items"])
            calls = logged_calls()
            self.assertEqual(len(calls), 2, calls)
            self.assertTrue(calls[0].startswith("account list "))
            self.assertTrue(calls[1].startswith("vault list "))
            self.assertFalse(any(c.startswith("item list ") for c in calls), calls)

        # 2. Explicit verified account: prime once, then repeated warm reopens
        # hit cache with vault list only (no account list, no item list).
        res_pin_cold, pin_cold = self.bridge(
            "--account", "work.1password.com", "index",
            TEST_WHOAMI_FAIL="1", TEST_ACCOUNT_LIST_MULTI="1",
        )
        self.assertEqual(res_pin_cold.returncode, 0, res_pin_cold.stderr)
        self.assertFalse(pin_cold["cached"])
        self.assertEqual(pin_cold["accountRef"], "USER2")

        for _ in range(2):
            reset_log()
            res_pin_warm, pin_warm = self.bridge(
                "--account", "work.1password.com", "index",
                TEST_WHOAMI_FAIL="1", TEST_ACCOUNT_LIST_MULTI="1",
            )
            self.assertEqual(res_pin_warm.returncode, 0, res_pin_warm.stderr)
            self.assertTrue(pin_warm["cached"])
            self.assertEqual(pin_warm["scope"], pin_cold["scope"])
            self.assertEqual(pin_warm["accountRef"], "USER2")
            calls = logged_calls()
            self.assertEqual(len(calls), 1, calls)
            self.assertTrue(calls[0].startswith("vault list --format=json --cache=false --account=USER2"))
            self.assertFalse(any(c.startswith("item list ") for c in calls), calls)

        # 3. Live auth timeout fails closed: sole pinned vault-list call times out,
        # no rows, no item list, and seeded index/probes/auth.ctx are all invalidated.
        res_probe, _ = self.bridge(
            "--account", "work.1password.com", "--vault", "vault", "probe", "test",
            TEST_WHOAMI_FAIL="1", TEST_ACCOUNT_LIST_MULTI="1",
        )
        self.assertEqual(res_probe.returncode, 0, res_probe.stderr)
        self.assertTrue((self.state / "index.json").exists())
        self.assertTrue((self.state / "probes.json").exists())
        self.assertTrue((self.state / "auth.ctx").exists())

        reset_log()
        res_to, pay_to = self.bridge(
            "--account", "work.1password.com", "index",
            TEST_WHOAMI_FAIL="1", TEST_ACCOUNT_LIST_MULTI="1",
            OP_AUTH_TIMEOUT="0.15", TEST_VAULT_SLEEP="0.6",
        )
        self.assertNotEqual(res_to.returncode, 0)
        self.assertFalse(pay_to["ok"])
        self.assertEqual(pay_to["code"], "locked")
        self.assertEqual(pay_to["error"], "1Password CLI timed out")
        self.assertNotIn("items", pay_to)
        calls = logged_calls()
        self.assertEqual(len(calls), 1, calls)
        self.assertTrue(calls[0].startswith("vault list --format=json --cache=false --account=USER2"))
        self.assertFalse((self.state / "index.json").exists())
        self.assertFalse((self.state / "probes.json").exists())
        self.assertFalse((self.state / "auth.ctx").exists())

        # 4. Removed vault: no old rows survive; refreshes under new scope and then hits cache.
        res_two, two = self.bridge(
            "index", TEST_VAULT="vault", TEST_VAULT2="vault2", TEST_VAULT2_ITEM="1",
        )
        self.assertEqual(res_two.returncode, 0, res_two.stderr)
        self.assertFalse(two["cached"])
        self.assertEqual({item["id"] for item in two["items"]}, {"test", "test2"})

        reset_log()
        res_one, one = self.bridge("index", TEST_VAULT="vault", TEST_VAULT2_ITEM="1")
        self.assertEqual(res_one.returncode, 0, res_one.stderr)
        self.assertFalse(one["cached"])
        self.assertNotEqual(one["scope"], two["scope"])
        self.assertEqual([item["id"] for item in one["items"]], ["test"])
        self.assertEqual(sum(1 for c in logged_calls() if c.startswith("item list ")), 1)

        reset_log()
        res_one_warm, one_warm = self.bridge("index", TEST_VAULT="vault", TEST_VAULT2_ITEM="1")
        self.assertEqual(res_one_warm.returncode, 0, res_one_warm.stderr)
        self.assertTrue(one_warm["cached"])
        self.assertEqual(one_warm["scope"], one["scope"])
        self.assertEqual(sum(1 for c in logged_calls() if c.startswith("item list ")), 0)

        # 5. Generation mismatch and invalid v2 envelope cause deliberate miss and clean refresh.
        index_path = self.state / "index.json"
        envelope = json.loads(index_path.read_text())
        envelope["generation"] = int(envelope["generation"]) + 99
        index_path.write_text(json.dumps(envelope))
        os.chmod(index_path, 0o600)

        reset_log()
        res_gen, pay_gen = self.bridge("index", TEST_VAULT="vault")
        self.assertEqual(res_gen.returncode, 0, res_gen.stderr)
        self.assertFalse(pay_gen["cached"])
        self.assertEqual([item["id"] for item in pay_gen["items"]], ["test"])
        self.assertEqual(sum(1 for c in logged_calls() if c.startswith("item list ")), 1)

        bad_env = json.loads(index_path.read_text())
        bad_env["version"] = 999
        index_path.write_text(json.dumps(bad_env))
        os.chmod(index_path, 0o600)

        reset_log()
        res_env, pay_env = self.bridge("index", TEST_VAULT="vault")
        self.assertEqual(res_env.returncode, 0, res_env.stderr)
        self.assertFalse(pay_env["cached"])
        self.assertEqual([item["id"] for item in pay_env["items"]], ["test"])
        self.assertEqual(sum(1 for c in logged_calls() if c.startswith("item list ")), 1)

    def test_updater_commands_removed(self):
        for command in ("update-apply", "update-check"):
            result = subprocess.run(
                [str(ROOT / "op-bridge"), command], env=self.env, capture_output=True,
            )
            self.assertNotEqual(result.returncode, 0)


class ClipboardLifecycleTests(unittest.TestCase):
    """Use a fork-behaving fake wl-copy to exercise real Linux supervision."""

    def test_startup_failure_is_not_reported_as_success(self):
        with tempfile.TemporaryDirectory(prefix="1passchy-failure-") as directory:
            root = Path(directory)
            fake = root / "wl-copy"
            fake.write_text("#!/bin/sh\nexit 1\n")
            fake.chmod(0o700)
            with patch.dict(os.environ, PATH=f"{root}:{os.environ['PATH']}"), \
                    patch.object(security, "runtime_dir", return_value=root), \
                    patch.object(security.sys, "stdin") as stdin:
                stdin.buffer = io.BytesIO(b"test-secret")
                with self.assertRaises(ValueError):
                    security.copy_clipboard(30)
            self.assertFalse(any(child.is_dir() for child in root.iterdir()))

    def test_expiry_and_replacement(self):
        with tempfile.TemporaryDirectory(prefix="1passchy-clipboard-") as directory:
            root = Path(directory)
            fake = root / "wl-copy"
            fake.write_text(f"""#!{os.sys.executable}
import os, signal, sys
secret = sys.stdin.buffer.read()
ready, notify = os.pipe()
pid = os.fork()
if pid:
    os.close(notify)
    os.read(ready, 1)
    os._exit(0)
os.close(ready)
with open(os.environ["TEST_SOURCE_PID"], "w") as stream:
    stream.write(str(os.getpid()))
os.write(notify, b"1")
os.close(notify)
signal.pause()
""")
            fake.chmod(0o700)
            for replaced in (False, True):
                with self.subTest(replaced=replaced):
                    parent, worker = socket.socketpair(type=socket.SOCK_SEQPACKET)
                    pid = os.fork()
                    if pid == 0:
                        parent.close()
                        os.environ["PATH"] = f"{root}:{os.environ['PATH']}"
                        os.environ["TEST_SOURCE_PID"] = str(root / "source.pid")
                        security.clipboard_worker(worker, b"test-secret", 0 if replaced else 1, root)
                        os._exit(0)
                    worker.close()
                    reaped = False
                    try:
                        parent.settimeout(5)
                        self.assertEqual(parent.recv(16), b"ok")
                        source = int((root / "source.pid").read_text())
                        args = Path(f"/proc/{source}/cmdline").read_bytes()
                        self.assertNotIn(b"test-secret", args)
                        self.assertEqual(args.split(b"\0")[2:-1],
                                         [b"--sensitive", b"--type", b"text/plain;charset=utf-8"])
                        with open(f"/proc/{source}/environ", "rb") as stream:
                            environment = stream.read()
                        self.assertIn(b"TMPDIR=" + os.fsencode(root / next(
                            child.name for child in root.iterdir() if child.is_dir()
                        )), environment)
                        fd = os.pidfd_open(pid)
                        try:
                            if replaced:
                                os.kill(source, signal.SIGTERM)
                            self.assertTrue(select.select([fd], [], [], 5)[0])
                        finally:
                            os.close(fd)
                        self.assertEqual(os.waitpid(pid, 0)[1], 0)
                        reaped = True
                        self.assertFalse(Path(f"/proc/{source}").exists())
                        self.assertFalse(any(child.is_dir() for child in root.iterdir()))
                    finally:
                        parent.close()
                        if not reaped:
                            try:
                                os.killpg(pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            os.waitpid(pid, 0)


def _synthetic_ssh_public_key(key_type, *parts, comment=None, trailing=b""):
    """Build an OpenSSH wire-format public key using synthetic public-only test bytes."""
    wire = bytearray()
    for chunk in (key_type.encode("ascii"), *parts):
        wire.extend(len(chunk).to_bytes(4, "big"))
        wire.extend(chunk)
    wire.extend(trailing)
    encoded = base64.b64encode(bytes(wire)).decode("ascii")
    return f"{key_type} {encoded}" if comment is None else f"{key_type} {encoded} {comment}"


# Standard SEC 2 NIST P-256 base point G (public curve constant, not a secret key).
_SYNTH_P256_G = bytes.fromhex(
    "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)


class NoteAndSshFieldTests(unittest.TestCase):
    SYNTH_ED25519_PUB = _synthetic_ssh_public_key("ssh-ed25519", b"\x11" * 32, comment="user@host")
    SYNTH_RSA_PUB = _synthetic_ssh_public_key(
        "ssh-rsa", b"\x01\x00\x01", b"\x00\x80" + b"\x22" * 127, comment="rsa test key  "
    )
    SYNTH_ECDSA_PUB = _synthetic_ssh_public_key("ecdsa-sha2-nistp256", b"nistp256", _SYNTH_P256_G)
    SYNTH_SK_PUB = _synthetic_ssh_public_key("sk-ssh-ed25519@openssh.com", b"\x44" * 32, b"ssh:", comment="sk-key")
    SYNTH_PKCS8_PRIV = "-----BEGIN PRIVATE KEY-----\nSYNTHETIC-PKCS8-TEST-KEY\n-----END PRIVATE KEY-----"
    SYNTH_OPENSSH_PRIV = "-----BEGIN OPENSSH PRIVATE KEY-----\nSYNTHETIC-OPENSSH-TEST-KEY\n-----END OPENSSH PRIVATE KEY-----\n"

    SSH_ITEM = {
        "id": "ssh1",
        "category": "SSH_KEY",
        "vault": {"id": "v1"},
        "fields": [
            {
                "id": "private_key",
                "type": "SSHKEY",
                "label": "private key",
                "value": SYNTH_PKCS8_PRIV,
                "ssh_formats": {
                    "openssh": {
                        "value": SYNTH_OPENSSH_PRIV,
                        "reference": "op://Private/ssh1/private key?ssh-format=openssh",
                    }
                },
            },
            {"id": "public_key", "type": "STRING", "label": "public key", "value": SYNTH_ED25519_PUB},
            {"id": "fingerprint", "type": "STRING", "label": "fingerprint", "value": "SHA256:abcdef"},
            {"id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain", "value": "ssh note"},
        ],
    }

    def test_select_note_and_ssh_key_fields(self):
        note_item = {
            "id": "note1",
            "category": "SECURE_NOTE",
            "vault": {"id": "v1"},
            "fields": [{"id": "notesPlain", "type": "STRING", "purpose": "NOTES", "value": "line 1\nline 2  "}],
        }
        self.assertEqual(
            security.select_item_field(note_item, "note", expected_vault_id="v1", expected_item_id="note1"),
            b"line 1\nline 2  ",
        )
        self.assertEqual(security.select_item_field(note_item, "note", field_id="notesPlain"), b"line 1\nline 2  ")

        # Ordinary OpenSSH public keys (with/without comments, preserving exact bytes/comments).
        for pub in (self.SYNTH_ED25519_PUB, self.SYNTH_RSA_PUB, self.SYNTH_ECDSA_PUB, self.SYNTH_SK_PUB):
            item = {
                "id": "ssh1",
                "category": "SSH_KEY",
                "vault": {"id": "v1"},
                "fields": [{"id": "public_key", "type": "STRING", "value": pub}],
            }
            with self.subTest(pub=pub[:24]):
                self.assertEqual(
                    security.select_item_field(item, "ssh-public-key", expected_vault_id="v1", expected_item_id="ssh1"),
                    pub.encode("utf-8"),
                )
                self.assertEqual(
                    security.select_item_field(item, "ssh-public-key", field_id="public_key"),
                    pub.encode("utf-8"),
                )

        # Prefer ssh_formats.openssh.value over top-level PKCS#8 in both semantic and explicit paths.
        self.assertEqual(
            security.select_item_field(self.SSH_ITEM, "ssh-private-key", expected_vault_id="v1", expected_item_id="ssh1"),
            self.SYNTH_OPENSSH_PRIV.encode("utf-8"),
        )
        self.assertEqual(
            security.select_item_field(self.SSH_ITEM, "ssh-private-key", field_id="private_key"),
            self.SYNTH_OPENSSH_PRIV.encode("utf-8"),
        )
        self.assertEqual(security.select_item_field(self.SSH_ITEM, "note"), b"ssh note")

        # Compatibility when CLI response has no nested ssh_formats export.
        direct_openssh = {
            "id": "ssh2",
            "category": "SSH_KEY",
            "vault": {"id": "v1"},
            "fields": [{"id": "private_key", "type": "SSHKEY", "value": self.SYNTH_OPENSSH_PRIV}],
        }
        self.assertEqual(security.select_item_field(direct_openssh, "ssh-private-key"), self.SYNTH_OPENSSH_PRIV.encode("utf-8"))
        self.assertEqual(
            security.select_item_field(direct_openssh, "ssh-private-key", field_id="private_key"),
            self.SYNTH_OPENSSH_PRIV.encode("utf-8"),
        )
        direct_pkcs8 = {
            "id": "ssh3",
            "category": "SSH_KEY",
            "vault": {"id": "v1"},
            "fields": [{"id": "private_key", "type": "SSHKEY", "value": self.SYNTH_PKCS8_PRIV}],
        }
        self.assertEqual(security.select_item_field(direct_pkcs8, "ssh-private-key"), self.SYNTH_PKCS8_PRIV.encode("utf-8"))
        self.assertEqual(
            security.select_item_field(direct_pkcs8, "ssh-private-key", field_id="private_key"),
            self.SYNTH_PKCS8_PRIV.encode("utf-8"),
        )

    def test_reject_invalid_note_and_ssh_key_fields(self):
        note_only = {
            "id": "n1",
            "category": "SECURE_NOTE",
            "fields": [{"id": "notesPlain", "type": "STRING", "purpose": "NOTES", "value": "ok"}],
        }
        login_with_pub = {
            "id": "l1",
            "category": "LOGIN",
            "fields": [{"id": "public_key", "type": "STRING", "value": self.SYNTH_ED25519_PUB}],
        }
        no_cat_with_pub = {
            "id": "l2",
            "fields": [{"id": "public_key", "type": "STRING", "value": self.SYNTH_ED25519_PUB}],
        }
        ssh_label_only = {
            "id": "s_lbl",
            "category": "SSH_KEY",
            "fields": [{"id": "custom_pub", "type": "STRING", "label": "Public Key", "value": self.SYNTH_ED25519_PUB}],
        }
        ssh_no_pub = {
            "id": "s_empty",
            "category": "SSH_KEY",
            "fields": [{"id": "fingerprint", "type": "STRING", "value": "SHA256:abcdef"}],
        }
        ssh_wrong_pub_type = {
            "id": "s_type",
            "category": "SSH_KEY",
            "fields": [{"id": "public_key", "type": "CONCEALED", "value": self.SYNTH_ED25519_PUB}],
        }
        ssh_dup_pub = {
            "id": "s_dup_pub",
            "category": "SSH_KEY",
            "fields": [
                {"id": "public_key", "type": "STRING", "value": self.SYNTH_ED25519_PUB},
                {"id": "public_key", "type": "STRING", "value": self.SYNTH_RSA_PUB},
            ],
        }
        bad_note = {"id": "n2", "fields": [{"id": "notesPlain", "type": "CONCEALED", "purpose": "NOTES", "value": "x"}]}
        dup_priv = {"id": "s1", "fields": [{"id": "k1", "type": "SSHKEY", "value": "a"}, {"id": "k2", "type": "SSHKEY", "value": "b"}]}
        bad_formats_type = {
            "id": "s_fmt1",
            "category": "SSH_KEY",
            "fields": [{"id": "private_key", "type": "SSHKEY", "value": self.SYNTH_PKCS8_PRIV, "ssh_formats": "bad"}],
        }
        bad_openssh_val = {
            "id": "s_fmt2",
            "category": "SSH_KEY",
            "fields": [{"id": "private_key", "type": "SSHKEY", "value": self.SYNTH_PKCS8_PRIV, "ssh_formats": {"openssh": {"value": 123}}}],
        }
        empty_openssh_val = {
            "id": "s_fmt3",
            "category": "SSH_KEY",
            "fields": [{"id": "private_key", "type": "SSHKEY", "value": self.SYNTH_PKCS8_PRIV, "ssh_formats": {"openssh": {"value": ""}}}],
        }
        cases = [
            (self.SSH_ITEM, "ssh-public-key", "fingerprint", "wrong-field"),
            (self.SSH_ITEM, "ssh-private-key", "public_key", "wrong-field"),
            (self.SSH_ITEM, "note", "public_key", "wrong-field"),
            (note_only, "ssh-public-key", None, "wrong-item"),
            (login_with_pub, "ssh-public-key", None, "wrong-item"),
            (login_with_pub, "ssh-public-key", "public_key", "wrong-item"),
            (no_cat_with_pub, "ssh-public-key", None, "wrong-item"),
            (no_cat_with_pub, "ssh-public-key", "public_key", "wrong-item"),
            (ssh_label_only, "ssh-public-key", None, "absent"),
            (ssh_label_only, "ssh-public-key", "custom_pub", "wrong-field"),
            (ssh_no_pub, "ssh-public-key", None, "absent"),
            (ssh_wrong_pub_type, "ssh-public-key", None, "wrong-field"),
            (ssh_wrong_pub_type, "ssh-public-key", "public_key", "wrong-field"),
            (ssh_dup_pub, "ssh-public-key", None, "ambiguous"),
            (note_only, "ssh-private-key", None, "absent"),
            (bad_note, "note", None, "wrong-field"),
            (dup_priv, "ssh-private-key", None, "ambiguous"),
            (bad_formats_type, "ssh-private-key", None, "wrong-field"),
            (bad_formats_type, "ssh-private-key", "private_key", "wrong-field"),
            (bad_openssh_val, "ssh-private-key", None, "wrong-field"),
            (empty_openssh_val, "ssh-private-key", None, "empty"),
            (empty_openssh_val, "ssh-private-key", "private_key", "empty"),
        ]
        for item, kind, field_id, expected_code in cases:
            with self.subTest(item_id=item["id"], kind=kind, field_id=field_id, expected_code=expected_code):
                with self.assertRaises(security.BridgeError) as ctx:
                    security.select_item_field(item, kind, field_id=field_id)
                self.assertEqual(ctx.exception.code, expected_code)

        # Reject malformed, truncated, trailing-garbage, private, multiline, and mismatched-type public_key values.
        mismatched_blob = self.SYNTH_ED25519_PUB.split(" ")[1]
        unknown_type_key = _synthetic_ssh_public_key("ssh-unknown", b"\x55" * 16)
        malformed_values = [
            ("private-pem", self.SYNTH_OPENSSH_PRIV),
            ("pkcs8-pem", self.SYNTH_PKCS8_PRIV),
            ("private-in-comment", f"{self.SYNTH_ED25519_PUB} -----BEGIN PRIVATE KEY-----"),
            ("multiline-extra", f"{self.SYNTH_ED25519_PUB}\nextra-line"),
            ("trailing-newline", f"{self.SYNTH_ED25519_PUB}\n"),
            ("crlf", f"{self.SYNTH_ED25519_PUB}\r\n"),
            ("leading-space", f" {self.SYNTH_ED25519_PUB}"),
            ("authorized-keys-option", f'command="/bin/sh" {self.SYNTH_ED25519_PUB}'),
            ("not-base64", "ssh-ed25519 not!valid!base64 user@host"),
            ("short-payload", "ssh-ed25519 AAAA user@host"),
            ("ed25519-one-byte", _synthetic_ssh_public_key("ssh-ed25519", b"\x11", comment="user@host")),
            ("ed25519-trailing-garbage", _synthetic_ssh_public_key("ssh-ed25519", b"\x11" * 32, comment="user@host", trailing=b"GARBAGE")),
            ("rsa-exponent-only", _synthetic_ssh_public_key("ssh-rsa", b"\x01\x00\x01", comment="user@host")),
            ("rsa-trailing-garbage", _synthetic_ssh_public_key("ssh-rsa", b"\x01\x00\x01", b"\x00\x80" + b"\x22" * 127, trailing=b"GARBAGE")),
            ("ecdsa-off-curve", _synthetic_ssh_public_key("ecdsa-sha2-nistp256", b"nistp256", b"\x04" + b"\x33" * 64)),
            ("wire-type-mismatch", f"ssh-rsa {mismatched_blob} user@host"),
            ("unknown-key-type", unknown_type_key),
            ("plain-text", "not an ssh key at all"),
        ]
        for label, bad_val in malformed_values:
            item = {
                "id": "ssh_bad",
                "category": "SSH_KEY",
                "vault": {"id": "v1"},
                "fields": [{"id": "public_key", "type": "STRING", "value": bad_val}],
            }
            for field_id in (None, "public_key"):
                with self.subTest(case=label, field_id=field_id):
                    with self.assertRaises(security.BridgeError) as ctx:
                        security.select_item_field(item, "ssh-public-key", field_id=field_id)
                    self.assertEqual(ctx.exception.code, "wrong-field")

        with patch.object(security.shutil, "which", return_value=None):
            with self.assertRaises(security.BridgeError) as ctx:
                security.select_item_field(self.SSH_ITEM, "ssh-public-key")
            self.assertEqual(ctx.exception.code, "missing-dep")

    def test_copy_from_op_note_and_ssh_key_reveal_and_isolate_bytes(self):
        payload = json.dumps({
            "id": "ssh1",
            "category": "SSH_KEY",
            "vault": {"id": "v1"},
            "fields": [
                {
                    "id": "private_key",
                    "type": "SSHKEY",
                    "label": "private key",
                    "value": self.SYNTH_PKCS8_PRIV,
                    "ssh_formats": {"openssh": {"value": self.SYNTH_OPENSSH_PRIV}},
                },
                {"id": "public_key", "type": "STRING", "label": "public key", "value": self.SYNTH_ED25519_PUB},
                {"id": "notesPlain", "type": "STRING", "purpose": "NOTES", "value": "NOTE-CONTENT"},
            ],
        }).encode("utf-8")
        for kind, expected_bytes, forbidden in (
            ("ssh-public-key", self.SYNTH_ED25519_PUB.encode("utf-8"), "SYNTHETIC-OPENSSH-TEST-KEY"),
            ("ssh-private-key", self.SYNTH_OPENSSH_PRIV.encode("utf-8"), "SYNTHETIC-PKCS8-TEST-KEY"),
            ("note", b"NOTE-CONTENT", "SYNTHETIC-OPENSSH-TEST-KEY"),
        ):
            with self.subTest(kind=kind):
                calls = []
                outputs = {"op": payload, "ssh-keygen": b"256 SHA256:synthetic user@host (ED25519)\n"}

                def fake_run(cmd, **kwargs):
                    calls.append((cmd, kwargs))
                    return subprocess.CompletedProcess(cmd, 0, stdout=outputs.get(cmd[0], b""), stderr=b"")

                with patch.object(security.shutil, "which", return_value="/usr/bin/fake"), \
                        patch.object(security.subprocess, "run", side_effect=fake_run):
                    res = security.copy_from_op("ssh1", kind, 30, vault="v1")

                self.assertEqual(res, {"ok": True, "kind": kind, "wipe": 30})
                self.assertIn("--reveal", calls[0][0])
                if kind == "ssh-public-key":
                    self.assertEqual(calls[1][0], ["ssh-keygen", "-lf", "-"])
                    self.assertEqual(calls[1][1]["input"], expected_bytes + b"\n")
                self.assertEqual(calls[-1][1]["input"], expected_bytes)
                self.assertNotIn(forbidden, repr(calls[-1]))


if __name__ == "__main__":
    unittest.main()
