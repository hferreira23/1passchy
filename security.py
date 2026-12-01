#!/usr/bin/env python3
"""Linux-only boundaries for runtime storage, web URLs, scoped caches, field selection and clipboard ownership."""

from contextlib import contextmanager
import ctypes
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit, urlunsplit


CACHE_VERSION = 2
SCOPE_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
PROBE_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}:[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
OTP_CODE_RE = re.compile(r"^[A-Za-z0-9]{4,16}$")
AUTH_DEADLINE_SECONDS = 15.0
AUTH_REUSE_WINDOW_SECONDS = 3.0
OTP_STDIN_MAX_BYTES = 512
OTP_MIN_REMAINING_MS = 1000
OTP_MAX_HORIZON_MS = 60_000


class BridgeError(ValueError):
    """Structured error with a safe machine code and non-secret message."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _valid_id(value):
    return isinstance(value, str) and bool(SAFE_ID_RE.match(value))


def _valid_text(value, max_len=256, allow_space=False):
    if not isinstance(value, str) or not (1 <= len(value) <= max_len) or value.startswith("-"):
        return False
    min_ord = 32 if allow_space else 33
    return not any(ord(ch) < min_ord or ord(ch) == 127 for ch in value)


def _valid_selector(value):
    return _valid_text(value, max_len=256, allow_space=False)


def _valid_item_id(value):
    return _valid_id(value)


def probe_key(vault_id, item_id):
    if not _valid_id(vault_id) or not _valid_item_id(item_id):
        raise BridgeError("usage", "invalid vault or item identifier")
    return f"{vault_id}:{item_id}"


def runtime_dir():
    """Fail closed: neither caches nor wl-copy staging may use disk-backed /tmp."""
    root = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}"))
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("runtime directory must be owned by you and mode 0700")
    filesystem = subprocess.check_output(
        ["stat", "-f", "-c", "%T", "--", str(root)], text=True
    ).strip()
    if filesystem not in ("tmpfs", "ramfs"):
        raise ValueError("runtime directory must be RAM-backed (tmpfs or ramfs)")
    directory = root / "io.github.hferreira23.1passchy"
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("unsafe plugin runtime directory")
    return directory


def web_url(value):
    """Return one unambiguous ASCII HTTP(S) URL, never a desktop protocol."""
    if not isinstance(value, str) or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise ValueError("invalid web URL")
    if "\\" in value:
        raise ValueError("backslashes are not allowed in web URLs")
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("only absolute HTTP(S) URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URL credentials are not allowed")
    host = parts.hostname.encode("idna").decode("ascii").lower()
    # Avoid Unicode/display ambiguities and parser disagreement on delimiters.
    if any(char not in "abcdefghijklmnopqrstuvwxyz0123456789.-:" for char in host):
        raise ValueError("invalid hostname")
    if ":" in host:
        import ipaddress
        ipaddress.IPv6Address(host)
        host = f"[{host}]"
    port = parts.port  # Raises on invalid/out-of-range ports.
    authority = host + (f":{port}" if port is not None else "")
    return {
        "ok": True,
        "url": urlunsplit((parts.scheme, authority, parts.path, parts.query, parts.fragment)),
        "host": f"{parts.scheme}://{authority}",
    }


def scrub_index(items, allowed_vault_ids=None):
    """Do not cache paths, query strings, fragments or embedded URL credentials."""
    if not isinstance(items, list):
        raise BridgeError("parse", "index items must be a list")
    allowed = set(allowed_vault_ids) if allowed_vault_ids is not None else None
    cleaned = []
    for raw in items:
        if not isinstance(raw, dict):
            raise BridgeError("parse", "index item must be an object")
        item = dict(raw)
        if allowed is not None:
            vault_id = item.get("vaultId", "")
            if not _valid_id(vault_id) or vault_id not in allowed:
                raise BridgeError("stale-scope", "item vault does not match authorized vaults")
        raw_url = item.pop("url", "")
        try:
            item["host"] = urlsplit(web_url(raw_url)["url"]).hostname
        except ValueError:
            item["host"] = ""
        cleaned.append(item)
    return cleaned


def _str_field(mapping, key):
    val = mapping.get(key)
    return val if isinstance(val, str) else ""


def _extract_primary_href(urls):
    if not isinstance(urls, list):
        return ""
    fallback = ""
    for entry in urls:
        if not isinstance(entry, dict):
            continue
        href = _str_field(entry, "href")
        if not href:
            continue
        if entry.get("primary") is True:
            return href
        if not fallback:
            fallback = href
    return fallback


def project_op_items(raw_items, allowed_vault_ids):
    """Project `op item list --format=json` into scrubbed metadata-only records."""
    if not isinstance(raw_items, list):
        raise BridgeError("parse", "could not parse op item list output")
    projected = []
    for entry in raw_items:
        if not isinstance(entry, dict) or not _valid_item_id(entry.get("id", "")):
            raise BridgeError("parse", "invalid item in op item list output")
        vault = entry.get("vault") if isinstance(entry.get("vault"), dict) else {}
        projected.append({
            "id": entry["id"],
            "title": _str_field(entry, "title"),
            "vault": _str_field(vault, "name"),
            "vaultId": _str_field(vault, "id"),
            "sub": _str_field(entry, "additional_information"),
            "cat": _str_field(entry, "category"),
            "up": _str_field(entry, "updated_at"),
            "url": _extract_primary_href(entry.get("urls")),
        })
    return scrub_index(projected, allowed_vault_ids=allowed_vault_ids)


# --- CLI-derived account and vault scope -------------------------------------

def parse_whoami(data):
    """Validate official `op whoami --format=json` output."""
    if not isinstance(data, dict):
        raise BridgeError("identity", "could not verify 1Password account identity")
    user_type = data.get("user_type") or data.get("type") or ""
    is_service_account = (
        user_type == "SERVICE_ACCOUNT" or bool(os.environ.get("OP_SERVICE_ACCOUNT_TOKEN"))
    )
    account_id = data.get("account_uuid")
    user_id = data.get("user_uuid")
    if is_service_account and not user_id:
        user_id = data.get("id")
    if not _valid_id(account_id) or not _valid_id(user_id):
        raise BridgeError("identity", "could not verify 1Password account identity")
    return {
        "accountId": account_id,
        "userId": user_id,
        "isServiceAccount": is_service_account,
    }


def _extract_entity_id(data, primary_key, fallback_key, message):
    if not isinstance(data, dict):
        raise BridgeError("identity", message)
    entity_id = data.get(primary_key) or data.get(fallback_key)
    if not _valid_id(entity_id):
        raise BridgeError("identity", message)
    return entity_id


def parse_account_get(data):
    """Validate official `op account get --format=json` output."""
    return _extract_entity_id(data, "id", "account_uuid", "could not verify 1Password account identity")


def parse_user_me(data):
    """Validate official `op user get --me --format=json` output."""
    return _extract_entity_id(data, "id", "user_uuid", "could not verify 1Password user identity")


def _normalize_url_host(value):
    raw = str(value or "").strip().lower()
    if raw.startswith("https://"):
        raw = raw[8:]
    elif raw.startswith("http://"):
        raw = raw[7:]
    return raw.rstrip("/")


def parse_account_list(data):
    """Validate `op account list --format=json` local entries."""
    if not isinstance(data, list):
        return []
    entries = []
    for item in data:
        if not isinstance(item, dict):
            return []
        account_id = item.get("account_uuid")
        user_id = item.get("user_uuid")
        if not _valid_id(account_id) or not _valid_id(user_id):
            return []
        entries.append({
            "accountId": account_id,
            "userId": user_id,
            "url": _str_field(item, "url"),
            "email": _str_field(item, "email"),
            "shorthand": _str_field(item, "shorthand"),
        })
    return entries


def _entry_matches_selector(entry, selector):
    if selector in (entry["userId"], entry["accountId"], entry["shorthand"]):
        return True
    sel_lower = selector.lower()
    if entry["email"] and sel_lower == entry["email"].lower():
        return True
    if entry["url"] and _normalize_url_host(selector) == _normalize_url_host(entry["url"]):
        return True
    return False


def select_local_account(entries, selector=""):
    """Return a single unambiguous (accountId, userId) entry from `op account list`, or None."""
    if not entries:
        return None
    if selector:
        matches = [e for e in entries if _entry_matches_selector(e, selector)]
        return matches[0] if len(matches) == 1 else None
    if len(entries) == 1:
        return entries[0]
    return None


def parse_vault_list(data):
    """Validate `op vault list --format=json` output and extract sorted vault IDs."""
    if not isinstance(data, list):
        raise BridgeError("identity", "could not verify accessible vaults")
    vault_ids = set()
    vaults = []
    for entry in data:
        if not isinstance(entry, dict):
            raise BridgeError("identity", "could not verify accessible vaults")
        vault_id = entry.get("id")
        if not _valid_id(vault_id):
            raise BridgeError("identity", "could not verify accessible vaults")
        vault_ids.add(vault_id)
        item = {"id": vault_id, "name": _str_field(entry, "name")}
        if isinstance(entry.get("items"), int) and not isinstance(entry.get("items"), bool):
            item["items"] = entry["items"]
        vaults.append(item)
    return {"vaultIds": sorted(vault_ids), "vaults": vaults}


def compute_scope(account_id, user_id, vault_ids):
    """Compute a deterministic opaque scope hash binding account, user and vaults."""
    if not _valid_id(account_id) or not _valid_id(user_id):
        raise BridgeError("identity", "invalid account or user identifier")
    if not isinstance(vault_ids, list) or any(not _valid_id(v) for v in vault_ids):
        raise BridgeError("identity", "invalid vault identifier list")
    canonical = json.dumps(
        {"v": CACHE_VERSION, "account": account_id, "user": user_id, "vaults": sorted(set(vault_ids))},
        separators=(",", ":"), sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _remaining_timeout(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise BridgeError("locked", "1Password CLI timed out")
    return remaining


def _run_op_json(args, deadline, account=None):
    remaining = _remaining_timeout(deadline)
    cmd = ["op", *args, "--format=json", "--cache=false"]
    if account:
        cmd.append(f"--account={account}")
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=remaining, check=False)
    except subprocess.TimeoutExpired:
        raise BridgeError("locked", "1Password CLI timed out")
    except FileNotFoundError:
        raise BridgeError("missing-cli", "missing dependency: op")
    if proc.returncode != 0:
        return proc.returncode, None
    try:
        data = json.loads(proc.stdout.decode("utf-8", "strict"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return 0, None
    return 0, data


def _service_token_digest():
    token = os.environ.get("OP_SERVICE_ACCOUNT_TOKEN", "")
    if not token:
        return ""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _read_auth_ctx_locked(directory, expected_gen=None, active_scope=""):
    status, data = _read_json_nofollow(directory / "auth.ctx")
    if status == "missing":
        return None
    if status != "ok" or not isinstance(data, dict):
        _unlink_quiet(directory / "auth.ctx")
        return None
    if type(data.get("version")) is not int or data.get("version") != CACHE_VERSION:
        _unlink_quiet(directory / "auth.ctx")
        return None
    gen = data.get("generation")
    if type(gen) is not int or gen < 0 or (expected_gen is not None and gen != expected_gen):
        return None
    account_id = data.get("accountId")
    user_id = data.get("userId")
    scope = data.get("scope")
    if not _valid_id(account_id) or not _valid_id(user_id):
        _unlink_quiet(directory / "auth.ctx")
        return None
    if not isinstance(scope, str) or not SCOPE_HEX_RE.match(scope):
        _unlink_quiet(directory / "auth.ctx")
        return None
    if type(data.get("isServiceAccount")) is not bool:
        _unlink_quiet(directory / "auth.ctx")
        return None
    if not isinstance(data.get("configuredSelector"), str) or not isinstance(data.get("tokenDigest"), str):
        _unlink_quiet(directory / "auth.ctx")
        return None
    vault_ids = data.get("vaultIds")
    vaults = data.get("vaults")
    if not isinstance(vault_ids, list) or any(not _valid_id(v) for v in vault_ids) or not isinstance(vaults, list):
        _unlink_quiet(directory / "auth.ctx")
        return None
    if any(not isinstance(v, dict) or not _valid_id(v.get("id", "")) for v in vaults):
        _unlink_quiet(directory / "auth.ctx")
        return None
    if sorted({v["id"] for v in vaults}) != sorted(set(vault_ids)):
        _unlink_quiet(directory / "auth.ctx")
        return None
    if compute_scope(account_id, user_id, vault_ids) != scope:
        _unlink_quiet(directory / "auth.ctx")
        return None
    if active_scope and scope != active_scope:
        _unlink_quiet(directory / "auth.ctx")
        return None
    mono = data.get("verifiedAtMonotonic")
    wall = data.get("verifiedAtWall")
    if not isinstance(mono, (int, float)) or isinstance(mono, bool) or not isinstance(wall, (int, float)) or isinstance(wall, bool):
        _unlink_quiet(directory / "auth.ctx")
        return None
    return data


def _load_auth_snapshot(directory, selector):
    """Read (matching_ctx_or_None, start_gen_or_None) atomically under cache.lock."""
    if directory is None:
        return None, None
    token_digest = _service_token_digest()
    with _cache_lock(directory):
        state = _read_gen_locked(directory)
        if state["corrupt"]:
            return None, None
        start_gen = state["generation"]
        ctx = _read_auth_ctx_locked(directory, expected_gen=start_gen, active_scope=state["scope"])
        if ctx is None:
            return None, start_gen
        if ctx["tokenDigest"] != token_digest:
            return None, start_gen
        selector_ok = (
            ctx["configuredSelector"] == selector
            or (not ctx["isServiceAccount"] and selector != "" and selector == ctx["userId"])
        )
        if not selector_ok:
            return None, start_gen
        return ctx, start_gen


def _save_auth_ctx(directory, expected_gen, selector, account_id, user_id, is_service_account, identity_method, scope, vault_info):
    """Publish auth.ctx only if cache generation has not moved and active scope matches (or is inactive)."""
    if directory is None or expected_gen is None:
        return False
    with _cache_lock(directory):
        state = _read_gen_locked(directory)
        if state["corrupt"] or state["generation"] != expected_gen:
            return False
        if state["scope"] != "" and state["scope"] != scope:
            return False
        _atomic_write_json(directory, "auth.ctx", {
            "version": CACHE_VERSION,
            "generation": expected_gen,
            "configuredSelector": selector,
            "tokenDigest": _service_token_digest(),
            "accountId": account_id,
            "userId": user_id,
            "isServiceAccount": is_service_account,
            "identityMethod": identity_method,
            "scope": scope,
            "vaultIds": vault_info["vaultIds"],
            "vaults": vault_info["vaults"],
            "verifiedAtMonotonic": time.monotonic(),
            "verifiedAtWall": time.time(),
        })
        return True


def _resolve_desktop_identity(selector, deadline, local_entries=None):
    """Resolve (accountId, userId) when `op whoami` exits non-zero under desktop integration."""
    if local_entries is None:
        list_rc, list_data = _run_op_json(["account", "list"], deadline)
        local_entries = parse_account_list(list_data) if list_rc == 0 else []

    # Fast, unambiguous local account resolution: if there is exactly one
    # configured account (or selector matches exactly one entry), pin it and
    # let live `op vault list --account=<user_uuid>` prove live unlock/auth.
    unique_local = select_local_account(local_entries, selector)
    if unique_local is not None:
        return unique_local["accountId"], unique_local["userId"], "desktop-list"
    if selector and local_entries:
        raise BridgeError("identity", "could not uniquely match configured 1Password account")

    acc_rc, acc_data = _run_op_json(["account", "get"], deadline, account=selector or None)
    if acc_rc != 0:
        raise BridgeError("locked", "1Password is locked or unavailable")
    account_id = parse_account_get(acc_data)
    usr_rc, usr_data = _run_op_json(["user", "get", "--me"], deadline, account=selector or account_id)
    if usr_rc == 0:
        return account_id, parse_user_me(usr_data), "account-user-get"
    by_account = [e for e in local_entries if e["accountId"] == account_id]
    if len(by_account) == 1:
        return account_id, by_account[0]["userId"], "account-get-list"
    raise BridgeError("identity", "could not verify 1Password user identity")


def _try_reuse_recent_auth(ctx, reuse_seconds, expected_scope):
    if ctx is None or reuse_seconds <= 0:
        return None
    if expected_scope and ctx["scope"] != expected_scope:
        return None
    mono_age = time.monotonic() - float(ctx["verifiedAtMonotonic"])
    wall_age = time.time() - float(ctx["verifiedAtWall"])
    if not (0.0 <= mono_age <= reuse_seconds and -2.0 <= wall_age <= reuse_seconds + 2.0):
        return None
    pinned_account = "" if ctx["isServiceAccount"] else ctx["userId"]
    return {
        "ok": True,
        "reusedAuth": True,
        "scope": ctx["scope"],
        "accountRef": pinned_account,
        "vaultIds": ctx["vaultIds"],
        "vaults": ctx["vaults"],
    }


def resolve_auth_scope(
    configured_account="",
    timeout=AUTH_DEADLINE_SECONDS,
    state_dir=None,
    allow_pinned_identity=False,
    reuse_seconds=0.0,
    expected_scope="",
):
    """Verify live CLI authorization within ONE bounded monotonic deadline.

    When `state_dir` holds a verified private `auth.ctx` matching the current
    generation, configured account selector, and service-account token:
    - `reuse_seconds > 0` (bounded <= AUTH_REUSE_WINDOW_SECONDS) coalesces
      simultaneous commands right after a live check without repeating `op`.
    - `allow_pinned_identity=True` reuses only the immutable `(accountId, userId)`
      binding and executes ONE live `op vault list --cache=false` to verify
      current unlock and accessible vaults.
    """
    selector = configured_account.strip() if isinstance(configured_account, str) else ""
    if selector and not _valid_selector(selector):
        raise BridgeError("usage", "invalid account selector")
    if reuse_seconds < 0 or reuse_seconds > AUTH_REUSE_WINDOW_SECONDS:
        raise BridgeError("usage", "invalid auth reuse window")
    if shutil.which("op") is None:
        raise BridgeError("missing-cli", "missing dependency: op")

    ctx, start_gen = _load_auth_snapshot(state_dir, selector)
    reused = _try_reuse_recent_auth(ctx, reuse_seconds, expected_scope)
    if reused is not None:
        return reused

    deadline = time.monotonic() + float(timeout)
    if allow_pinned_identity and ctx is not None:
        account_id = ctx["accountId"]
        user_id = ctx["userId"]
        is_service_account = ctx["isServiceAccount"]
        identity_method = ctx.get("identityMethod", "pinned")
        saved_selector = ctx["configuredSelector"]
    elif (
        ctx is not None
        and ctx.get("identityMethod") == "desktop-list"
        and not os.environ.get("OP_SERVICE_ACCOUNT_TOKEN")
    ):
        saved_selector = selector
        # Previously observed desktop integration without `op whoami`: check
        # local `op account list` first to avoid a doomed `op whoami` call when
        # there is still one unambiguous local account.
        list_rc, list_data = _run_op_json(["account", "list"], deadline)
        local_entries = parse_account_list(list_data) if list_rc == 0 else []
        unique_local = select_local_account(local_entries, selector)
        if unique_local is not None:
            account_id = unique_local["accountId"]
            user_id = unique_local["userId"]
            is_service_account = False
            identity_method = "desktop-list"
        else:
            rc, whoami_data = _run_op_json(["whoami"], deadline, account=selector or None)
            if rc == 0:
                identity = parse_whoami(whoami_data)
                account_id = identity["accountId"]
                user_id = identity["userId"]
                is_service_account = identity["isServiceAccount"]
                identity_method = "whoami"
            else:
                account_id, user_id, identity_method = _resolve_desktop_identity(
                    selector, deadline, local_entries=local_entries
                )
                is_service_account = False
    else:
        saved_selector = selector
        rc, whoami_data = _run_op_json(["whoami"], deadline, account=selector or None)
        if rc == 0:
            identity = parse_whoami(whoami_data)
            account_id = identity["accountId"]
            user_id = identity["userId"]
            is_service_account = identity["isServiceAccount"]
            identity_method = "whoami"
        else:
            if os.environ.get("OP_SERVICE_ACCOUNT_TOKEN"):
                raise BridgeError("locked", "1Password is locked or unavailable")
            account_id, user_id, identity_method = _resolve_desktop_identity(selector, deadline)
            is_service_account = False

    pinned_account = "" if is_service_account else user_id
    v_rc, v_data = _run_op_json(["vault", "list"], deadline, account=pinned_account or None)
    if v_rc != 0:
        raise BridgeError("locked", "1Password is locked or unavailable")
    vault_info = parse_vault_list(v_data)
    scope = compute_scope(account_id, user_id, vault_info["vaultIds"])
    _save_auth_ctx(
        state_dir, start_gen, saved_selector, account_id, user_id, is_service_account, identity_method, scope, vault_info
    )
    return {
        "ok": True,
        "reusedAuth": False,
        "scope": scope,
        "accountRef": pinned_account,
        "vaultIds": vault_info["vaultIds"],
        "vaults": vault_info["vaults"],
    }


# --- Locked, generation-gated, versioned RAM cache ---------------------------

def _unlink_quiet(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _read_json_nofollow(path):
    """Read a regular, private, non-symlink JSON file; returns (status, data)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return "missing", None
    except OSError:
        return "invalid", None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            return "invalid", None
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            fd = -1
            return "ok", json.load(stream)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return "invalid", None
    finally:
        if fd >= 0:
            os.close(fd)


def _atomic_write_json(directory, filename, payload):
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", prefix=f".{filename}.", dir=directory, delete=False
        ) as stream:
            tmp_path = Path(stream.name)
            os.fchmod(stream.fileno(), 0o600)
            json.dump(payload, stream, separators=(",", ":"))
            stream.flush()
        os.replace(tmp_path, directory / filename)
        tmp_path = None
    finally:
        if tmp_path is not None:
            _unlink_quiet(tmp_path)


@contextmanager
def _cache_lock(directory):
    lock_path = directory / "cache.lock"
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
    fd = os.open(lock_path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise ValueError("unsafe cache lockfile")
        if info.st_mode & 0o077:
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _read_gen_locked(directory):
    status, data = _read_json_nofollow(directory / "cache.gen")
    if status != "ok" or not isinstance(data, dict):
        return {"generation": 0, "scope": "", "corrupt": status == "invalid"}
    version = data.get("version")
    gen = data.get("generation")
    scope = data.get("scope")
    if type(version) is not int or version != CACHE_VERSION:
        return {"generation": 0, "scope": "", "corrupt": True}
    if type(gen) is not int or gen < 0:
        return {"generation": 0, "scope": "", "corrupt": True}
    if not isinstance(scope, str) or (scope != "" and not SCOPE_HEX_RE.match(scope)):
        return {"generation": 0, "scope": "", "corrupt": True}
    return {"generation": gen, "scope": scope, "corrupt": False}


def _write_gen_locked(directory, generation, scope):
    _atomic_write_json(directory, "cache.gen", {
        "version": CACHE_VERSION,
        "generation": generation,
        "scope": scope,
    })


def _invalidate_locked(directory):
    state = _read_gen_locked(directory)
    next_gen = state["generation"] + 1
    _write_gen_locked(directory, next_gen, "")
    _unlink_quiet(directory / "index.json")
    _unlink_quiet(directory / "probes.json")
    _unlink_quiet(directory / "auth.ctx")
    return next_gen


def _sync_auth_ctx_generation_locked(directory, next_gen, scope):
    ctx = _read_auth_ctx_locked(directory)
    if ctx is None:
        return
    if ctx["scope"] == scope:
        ctx = dict(ctx, generation=next_gen)
        _atomic_write_json(directory, "auth.ctx", ctx)
    else:
        _unlink_quiet(directory / "auth.ctx")


def cache_invalidate(directory):
    with _cache_lock(directory):
        return _invalidate_locked(directory)


def cache_invalidate_if(directory, expected_scope, expected_gen):
    """Invalidate cache only if (scope, generation) still matches; never clobber a newer scope."""
    if not SCOPE_HEX_RE.match(expected_scope):
        return False
    with _cache_lock(directory):
        state = _read_gen_locked(directory)
        if state["corrupt"] or state["scope"] != expected_scope or state["generation"] != expected_gen:
            return False
        _invalidate_locked(directory)
        return True


def _is_valid_envelope_header(raw, scope, generation):
    if not isinstance(raw, dict):
        return False
    return (
        type(raw.get("version")) is int
        and raw.get("version") == CACHE_VERSION
        and raw.get("scope") == scope
        and type(raw.get("generation")) is int
        and raw.get("generation") == generation
    )


def _validate_probe_map(raw, scope, generation, allowed_vault_ids=None, valid_keys=None):
    """Validate v2 probes envelope keyed by `vaultId:itemId`; reject legacy or bloated shapes."""
    if not _is_valid_envelope_header(raw, scope, generation):
        return None
    entries = raw.get("probes")
    if not isinstance(entries, dict):
        return None
    allowed_vaults = set(allowed_vault_ids) if allowed_vault_ids is not None else None
    out = {}
    for key, entry in entries.items():
        if not isinstance(key, str) or not PROBE_KEY_RE.match(key) or not isinstance(entry, dict):
            return None
        vault_id, _ = key.split(":", 1)
        if allowed_vaults is not None and vault_id not in allowed_vaults:
            return None
        if set(entry.keys()) != {"at", "hasOtp"}:
            return None
        if type(entry["at"]) is not int or type(entry["hasOtp"]) is not bool:
            return None
        if valid_keys is None or key in valid_keys:
            out[key] = {"at": entry["at"], "hasOtp": entry["hasOtp"]}
    return out


def _read_valid_probes_locked(directory, scope, generation, allowed_vault_ids=None, valid_keys=None):
    status, data = _read_json_nofollow(directory / "probes.json")
    if status == "missing":
        return {}
    if status != "ok":
        _unlink_quiet(directory / "probes.json")
        return {}
    validated = _validate_probe_map(
        data, scope, generation, allowed_vault_ids=allowed_vault_ids, valid_keys=valid_keys
    )
    if validated is None:
        _unlink_quiet(directory / "probes.json")
        return {}
    return validated


def _is_valid_index_item(item, allowed_vaults):
    if not isinstance(item, dict) or not _valid_item_id(item.get("id", "")) or "url" in item:
        return False
    vault_id = item.get("vaultId", "")
    return _valid_id(vault_id) and vault_id in allowed_vaults


def _validate_index_envelope(raw, scope, generation, allowed_vault_ids, ttl=None, now=None):
    """Validate v2 index envelope. Returns (state, items) where state is ok|expired|invalid."""
    if not _is_valid_envelope_header(raw, scope, generation):
        return "invalid", None
    created_at = raw.get("createdAt")
    items = raw.get("items")
    if type(created_at) is not int or created_at <= 0 or not isinstance(items, list):
        return "invalid", None
    allowed = set(allowed_vault_ids)
    if any(not _is_valid_index_item(item, allowed) for item in items):
        return "invalid", None
    if ttl is not None:
        current_time = int(time.time()) if now is None else int(now)
        if ttl <= 0 or created_at > current_time + 60 or (current_time - created_at) >= ttl:
            return "expired", None
    return "ok", items


def cache_clear_auth(directory):
    """Drop cached auth context after any authenticated op failure so the next check is live."""
    with _cache_lock(directory):
        _unlink_quiet(directory / "auth.ctx")


def cache_check_scope(directory, scope):
    """Purge any cached files belonging to a different scope or legacy format."""
    if not SCOPE_HEX_RE.match(scope):
        raise BridgeError("identity", "invalid scope")
    with _cache_lock(directory):
        state = _read_gen_locked(directory)
        if state["corrupt"] or (state["scope"] != "" and state["scope"] != scope):
            _invalidate_locked(directory)
            return False
        if state["scope"] == "":
            if (directory / "index.json").exists() or (directory / "probes.json").exists():
                _invalidate_locked(directory)
                return False
        return True


def _compute_needs_sweep(items, probes):
    for item in items:
        key = probe_key(item["vaultId"], item["id"])
        existing = probes.get(key)
        if existing is None or existing["at"] < _parse_iso_epoch(item.get("up", "")):
            return True
    return False


def cache_read_index(directory, scope, ttl, allowed_vault_ids, now=None):
    if not SCOPE_HEX_RE.match(scope):
        raise BridgeError("identity", "invalid scope")
    with _cache_lock(directory):
        state = _read_gen_locked(directory)
        if state["corrupt"] or state["scope"] != scope or state["generation"] <= 0:
            if state["corrupt"] or state["scope"] != "" or (directory / "index.json").exists() or (directory / "probes.json").exists():
                _invalidate_locked(directory)
            return None
        status, raw = _read_json_nofollow(directory / "index.json")
        if status == "missing":
            return None
        if status != "ok":
            _invalidate_locked(directory)
            return None
        verdict, items = _validate_index_envelope(
            raw, scope, state["generation"], allowed_vault_ids, ttl=ttl, now=now
        )
        if verdict == "invalid":
            _invalidate_locked(directory)
            return None
        if verdict == "expired":
            _unlink_quiet(directory / "index.json")
            return None
        valid_keys = {probe_key(item["vaultId"], item["id"]) for item in items}
        probes = _read_valid_probes_locked(
            directory, scope, state["generation"], allowed_vault_ids=allowed_vault_ids, valid_keys=valid_keys
        )
        return {
            "items": items,
            "probes": probes,
            "generation": state["generation"],
            "needsSweep": _compute_needs_sweep(items, probes),
        }


def cache_begin_index(directory, scope, force_refresh=False):
    if not SCOPE_HEX_RE.match(scope):
        raise BridgeError("identity", "invalid scope")
    with _cache_lock(directory):
        state = _read_gen_locked(directory)
        if force_refresh or state["corrupt"] or state["scope"] != scope or state["generation"] <= 0:
            next_gen = state["generation"] + 1
            _write_gen_locked(directory, next_gen, scope)
            _unlink_quiet(directory / "index.json")
            _unlink_quiet(directory / "probes.json")
            _sync_auth_ctx_generation_locked(directory, next_gen, scope)
            return next_gen
        _read_valid_probes_locked(directory, scope, state["generation"])
        return state["generation"]


def cache_publish_index(directory, scope, expected_gen, raw_items, allowed_vault_ids, now=None):
    if not SCOPE_HEX_RE.match(scope):
        raise BridgeError("identity", "invalid scope")
    items = project_op_items(raw_items, allowed_vault_ids)
    created_at = int(time.time()) if now is None else int(now)
    with _cache_lock(directory):
        state = _read_gen_locked(directory)
        if state["corrupt"] or state["scope"] != scope or state["generation"] != expected_gen:
            raise BridgeError("stale-scope", "cache was invalidated during index refresh")
        _atomic_write_json(directory, "index.json", {
            "version": CACHE_VERSION,
            "scope": scope,
            "generation": expected_gen,
            "createdAt": created_at,
            "items": items,
        })
        valid_keys = {probe_key(item["vaultId"], item["id"]) for item in items}
        probes = _read_valid_probes_locked(
            directory, scope, expected_gen, allowed_vault_ids=allowed_vault_ids, valid_keys=valid_keys
        )
        return {
            "items": items,
            "probes": probes,
            "generation": expected_gen,
            "needsSweep": _compute_needs_sweep(items, probes),
        }


def cache_begin_probe(directory, scope, item_id, allowed_vault_ids, vault_id="", force_refresh=False):
    """Check probe cache under lock by vault+item key and return hit or publication generation."""
    if not SCOPE_HEX_RE.match(scope):
        raise BridgeError("identity", "invalid scope")
    with _cache_lock(directory):
        state = _read_gen_locked(directory)
        if state["corrupt"] or state["scope"] != scope or state["generation"] <= 0:
            next_gen = state["generation"] + 1
            _write_gen_locked(directory, next_gen, scope)
            _unlink_quiet(directory / "index.json")
            _unlink_quiet(directory / "probes.json")
            _sync_auth_ctx_generation_locked(directory, next_gen, scope)
            return {"hit": None, "vaultId": "", "generation": next_gen}
        probes = _read_valid_probes_locked(
            directory, scope, state["generation"], allowed_vault_ids=allowed_vault_ids
        )
        if not force_refresh:
            if vault_id:
                key = probe_key(vault_id, item_id)
                if key in probes:
                    return {"hit": probes[key], "vaultId": vault_id, "generation": state["generation"]}
            else:
                suffix = f":{item_id}"
                matches = [(k.split(":", 1)[0], v) for k, v in probes.items() if k.endswith(suffix)]
                if len(matches) == 1:
                    return {"hit": matches[0][1], "vaultId": matches[0][0], "generation": state["generation"]}
        return {"hit": None, "vaultId": "", "generation": state["generation"]}


def _sanitize_probe_entries(entries, allowed_vault_ids):
    allowed = set(allowed_vault_ids)
    sanitized = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        item_id = entry.get("id", "")
        vault_id = entry.get("vaultId", "")
        at_ts = entry.get("at")
        has_otp = entry.get("hasOtp")
        if not _valid_item_id(item_id) or not _valid_id(vault_id) or vault_id not in allowed:
            continue
        if type(at_ts) is not int or type(has_otp) is not bool:
            continue
        sanitized.append((vault_id, item_id, {"at": at_ts, "hasOtp": has_otp}))
    return sanitized


def cache_merge_probes(directory, scope, expected_gen, entries, allowed_vault_ids, require_index=False):
    """Merge minimal {at, hasOtp} probes keyed by vaultId:itemId only if scope and generation match."""
    if not SCOPE_HEX_RE.match(scope):
        raise BridgeError("identity", "invalid scope")
    sanitized = _sanitize_probe_entries(entries, allowed_vault_ids)

    with _cache_lock(directory):
        state = _read_gen_locked(directory)
        if state["corrupt"] or state["scope"] != scope or state["generation"] != expected_gen:
            return None
        valid_keys = None
        if require_index:
            status, raw_index = _read_json_nofollow(directory / "index.json")
            if status != "ok":
                return None
            verdict, items = _validate_index_envelope(raw_index, scope, expected_gen, allowed_vault_ids)
            if verdict != "ok":
                return None
            valid_keys = {probe_key(item["vaultId"], item["id"]) for item in items}
        probes = _read_valid_probes_locked(
            directory, scope, expected_gen, allowed_vault_ids=allowed_vault_ids, valid_keys=valid_keys
        )
        accepted = []
        for vault_id, item_id, minimal in sanitized:
            key = probe_key(vault_id, item_id)
            if valid_keys is None or key in valid_keys:
                probes[key] = minimal
                accepted.append({"id": item_id, "vaultId": vault_id, "at": minimal["at"], "hasOtp": minimal["hasOtp"]})
        _atomic_write_json(directory, "probes.json", {
            "version": CACHE_VERSION,
            "scope": scope,
            "generation": expected_gen,
            "probes": probes,
        })
        return accepted


def _parse_iso_epoch(value):
    if not isinstance(value, str) or not value:
        return 0
    cleaned = re.sub(r"\.[0-9]+", "", value)
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return 0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def cache_prepare_sweep(directory, scope, allowed_vault_ids):
    """Validate index for this scope, prune probes, and return generation + {id, vaultId} todo list."""
    if not SCOPE_HEX_RE.match(scope):
        raise BridgeError("identity", "invalid scope")
    with _cache_lock(directory):
        state = _read_gen_locked(directory)
        if state["corrupt"] or state["scope"] != scope or state["generation"] <= 0:
            raise BridgeError("stale-scope", "no valid index for current scope")
        status, raw_index = _read_json_nofollow(directory / "index.json")
        if status != "ok":
            raise BridgeError("usage", "no index yet")
        verdict, items = _validate_index_envelope(raw_index, scope, state["generation"], allowed_vault_ids)
        if verdict != "ok":
            _invalidate_locked(directory)
            raise BridgeError("stale-scope", "index cache does not match current scope")
        valid_keys = {probe_key(item["vaultId"], item["id"]) for item in items}
        probes = _read_valid_probes_locked(
            directory, scope, state["generation"], allowed_vault_ids=allowed_vault_ids, valid_keys=valid_keys
        )
        _atomic_write_json(directory, "probes.json", {
            "version": CACHE_VERSION,
            "scope": scope,
            "generation": state["generation"],
            "probes": probes,
        })
        todo = []
        for item in items:
            key = probe_key(item["vaultId"], item["id"])
            existing = probes.get(key)
            if existing is None or existing["at"] < _parse_iso_epoch(item.get("up", "")):
                todo.append({"id": item["id"], "vaultId": item["vaultId"]})
        return {"generation": state["generation"], "todo": todo}


def cache_generation_matches(directory, scope, expected_gen):
    if not SCOPE_HEX_RE.match(scope):
        return False
    with _cache_lock(directory):
        state = _read_gen_locked(directory)
        return (
            not state["corrupt"]
            and state["scope"] == scope
            and state["generation"] == expected_gen
        )


# --- Structured op JSON field selection and isolated copy --------------------

def _field_section_id(field):
    sec = field.get("section")
    if sec is None:
        return ""
    if isinstance(sec, dict):
        sid = sec.get("id")
        return sid if isinstance(sid, str) else ""
    return None


COPY_KINDS = ("password", "username", "otp", "note", "ssh-public-key", "ssh-private-key")

_SSH_PUBLIC_KEY_TYPES = frozenset({
    "ssh-ed25519",
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-ed25519-cert-v01@openssh.com",
    "ssh-rsa-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
})
_SSH_PUBLIC_KEY_RE = re.compile(r"^([A-Za-z0-9@._-]+) +([A-Za-z0-9+/]+={0,2})(?: +(.*))?$")


def _is_ssh_public_key_field(field):
    return (
        field.get("id") == "public_key"
        and field.get("type") == "STRING"
        and field.get("purpose") in (None, "")
    )


def _validate_ssh_public_key_value(value):
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise BridgeError("wrong-field", "invalid SSH public key value")
    if "-----BEGIN" in value or "PRIVATE KEY" in value:
        raise BridgeError("wrong-field", "invalid SSH public key value")
    match = _SSH_PUBLIC_KEY_RE.match(value)
    if not match or match.group(1) not in _SSH_PUBLIC_KEY_TYPES:
        raise BridgeError("wrong-field", "invalid SSH public key value")
    if shutil.which("ssh-keygen") is None:
        raise BridgeError("missing-dep", "missing dependency: ssh-keygen")
    try:
        proc = subprocess.run(
            ["ssh-keygen", "-lf", "-"],
            input=(value + "\n").encode("utf-8"),
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise BridgeError("wrong-field", "could not validate SSH public key")
    if proc.returncode != 0 or len(proc.stdout.splitlines()) != 1:
        raise BridgeError("wrong-field", "invalid SSH public key value")
    return value.encode("utf-8")


def _extract_ssh_private_key_value(field):
    ssh_formats = field.get("ssh_formats")
    if ssh_formats is not None:
        if not isinstance(ssh_formats, dict):
            raise BridgeError("wrong-field", "SSH private key formats field is invalid")
        openssh = ssh_formats.get("openssh")
        if openssh is not None:
            if not isinstance(openssh, dict):
                raise BridgeError("wrong-field", "SSH OpenSSH format entry is invalid")
            if "value" in openssh:
                openssh_val = openssh.get("value")
                if not isinstance(openssh_val, str):
                    raise BridgeError("wrong-field", "SSH OpenSSH private key value is invalid")
                return openssh_val
    return field.get("value")


def _validate_explicit(chosen, predicate, error_msg, value_getter="value"):
    if not predicate(chosen):
        raise BridgeError("wrong-field", error_msg)
    return value_getter(chosen) if callable(value_getter) else chosen.get(value_getter)


_EXPLICIT_RULES = {
    "password": (
        lambda f: f.get("type") == "CONCEALED" and f.get("purpose") in (None, "", "PASSWORD"),
        "selected field is not a valid password field",
        "value",
    ),
    "username": (
        lambda f: f.get("purpose") == "USERNAME" and f.get("type") in ("STRING", "EMAIL"),
        "selected field is not a valid username field",
        "value",
    ),
    "note": (
        lambda f: f.get("purpose") == "NOTES" and f.get("type") == "STRING",
        "selected field is not a valid note field",
        "value",
    ),
    "ssh-public-key": (
        _is_ssh_public_key_field,
        "selected field is not a valid SSH public key field",
        "value",
    ),
    "ssh-private-key": (
        lambda f: f.get("type") == "SSHKEY",
        "selected field is not a valid SSH private key field",
        _extract_ssh_private_key_value,
    ),
    "otp": (
        lambda f: f.get("type") == "OTP",
        "selected field is not a valid one-time password field",
        "totp",
    ),
}


def _select_explicit_field(fields, kind, field_id, section_id):
    matches = [f for f in fields if isinstance(f, dict) and f.get("id") == field_id]
    if section_id is not None:
        matches = [f for f in matches if _field_section_id(f) == section_id]
    if len(matches) == 0:
        raise BridgeError("absent", f"no matching {kind} field on this item")
    if len(matches) > 1:
        raise BridgeError("ambiguous", f"multiple matching {kind} fields on this item")
    predicate, error_msg, value_key = _EXPLICIT_RULES[kind]
    return _validate_explicit(matches[0], predicate, error_msg, value_key)


def _require_unique(candidates, absent_msg, ambiguous_msg):
    if len(candidates) == 0:
        raise BridgeError("absent", absent_msg)
    if len(candidates) > 1:
        raise BridgeError("ambiguous", ambiguous_msg)
    return candidates[0]


def _select_by_purpose(pool, purpose, allowed_types, label):
    chosen = _require_unique(
        [f for f in pool if f.get("purpose") == purpose],
        f"no {label} field on this item",
        f"multiple {label} fields on this item",
    )
    if chosen.get("type") not in allowed_types:
        raise BridgeError("wrong-field", f"{label} field has unexpected type")
    return chosen.get("value")


def _select_by_type(pool, field_type, singular, plural, value_key="value"):
    chosen = _require_unique(
        [f for f in pool if f.get("type") == field_type],
        f"no {singular} on this item",
        f"multiple {plural} on this item",
    )
    return chosen.get(value_key)


def _select_password_field(pool):
    by_purpose = [f for f in pool if f.get("purpose") == "PASSWORD"]
    if by_purpose:
        chosen = _require_unique(by_purpose, "no password field on this item", "multiple password fields on this item")
        if chosen.get("type") != "CONCEALED":
            raise BridgeError("wrong-field", "password field is not concealed")
        return chosen.get("value")
    concealed = [
        f for f in pool
        if f.get("type") == "CONCEALED" and f.get("purpose") in (None, "", "PASSWORD")
    ]
    return _require_unique(concealed, "no password field on this item", "multiple concealed fields on this item").get("value")


def _select_ssh_public_key_field(pool):
    chosen = _require_unique(
        [f for f in pool if f.get("id") == "public_key"],
        "no SSH public key on this item",
        "multiple SSH public keys on this item",
    )
    if not _is_ssh_public_key_field(chosen):
        raise BridgeError("wrong-field", "SSH public key field has unexpected type")
    return chosen.get("value")


def _select_ssh_private_key_field(pool):
    chosen = _require_unique(
        [f for f in pool if f.get("type") == "SSHKEY"],
        "no SSH private key on this item",
        "multiple SSH private keys on this item",
    )
    return _extract_ssh_private_key_value(chosen)


_SEMANTIC_SELECTORS = {
    "password": _select_password_field,
    "username": lambda pool: _select_by_purpose(pool, "USERNAME", ("STRING", "EMAIL"), "username"),
    "note": lambda pool: _select_by_purpose(pool, "NOTES", ("STRING",), "note"),
    "ssh-public-key": _select_ssh_public_key_field,
    "ssh-private-key": _select_ssh_private_key_field,
    "otp": lambda pool: _select_by_type(pool, "OTP", "one-time password", "one-time passwords", value_key="totp"),
}


def _select_semantic_field(fields, kind, section_id):
    pool = [f for f in fields if isinstance(f, dict)]
    if section_id is not None:
        pool = [f for f in pool if _field_section_id(f) == section_id]
    return _SEMANTIC_SELECTORS[kind](pool)


def select_item_field(
    item, kind, field_id=None, section_id=None, expected_vault_id=None, expected_item_id=None
):
    """Select and verify a field from `op item get --format=json`, preserving exact bytes."""
    if kind not in COPY_KINDS:
        raise BridgeError("usage", f"unknown kind: {kind}")
    if not isinstance(item, dict):
        raise BridgeError("parse", "could not parse item JSON")
    returned_id = item.get("id")
    if not _valid_item_id(returned_id):
        raise BridgeError("parse", "returned item has invalid id")
    if expected_item_id and returned_id != expected_item_id:
        raise BridgeError("wrong-item", "returned item does not match requested item")
    if expected_vault_id:
        vault = item.get("vault")
        if not isinstance(vault, dict) or vault.get("id") != expected_vault_id:
            raise BridgeError("wrong-vault", "item does not belong to the expected vault")
    if kind == "ssh-public-key" and item.get("category") != "SSH_KEY":
        raise BridgeError("wrong-item", "SSH public key copy requires an SSH_KEY item")
    fields = item.get("fields")
    if not isinstance(fields, list):
        raise BridgeError("absent", f"no {kind} field on this item")

    value = _select_explicit_field(fields, kind, field_id, section_id) if field_id else _select_semantic_field(fields, kind, section_id)
    if not isinstance(value, str) or len(value) == 0:
        raise BridgeError("empty", "that field is empty")
    if kind == "otp":
        cleaned = value.strip()
        if not cleaned or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise BridgeError("wrong-field", "invalid one-time password value")
        return cleaned.encode("utf-8")
    if kind == "ssh-public-key":
        return _validate_ssh_public_key_value(value)
    return value.encode("utf-8")


def spawn_clipboard_helper(wipe, secret_bytes):
    """Exec a fresh clipboard-only Python process receiving ONLY selected bytes on stdin."""
    cmd = [sys.executable, str(Path(__file__).resolve()), "copy", str(wipe)]
    try:
        proc = subprocess.run(
            cmd, input=secret_bytes, capture_output=True, timeout=25, check=False
        )
    except (OSError, subprocess.SubprocessError):
        raise BridgeError("clipboard", "wl-copy failed")
    if proc.returncode != 0:
        raise BridgeError("clipboard", "wl-copy failed")


def _extract_copy_secret(stdout_bytes, kind, use_direct_otp, field_id, section_id, item_id, vault):
    if use_direct_otp:
        try:
            raw_code = stdout_bytes.decode("utf-8", "strict").strip()
        except UnicodeDecodeError:
            raise BridgeError("parse", "could not decode one-time password")
        if not raw_code or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_code):
            raise BridgeError("empty", "no one-time password on that item")
        return raw_code.encode("utf-8")
    try:
        item = json.loads(stdout_bytes.decode("utf-8", "strict"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise BridgeError("parse", "could not parse item JSON")
    return select_item_field(
        item, kind, field_id=field_id or None, section_id=section_id,
        expected_vault_id=vault or None, expected_item_id=item_id,
    )


def copy_from_op(item_id, kind, wipe, field_id=None, section_id=None, account=None, vault=None):
    """Fetch an item via op, verify exit/ID/vault/field semantics, then exec isolated clipboard helper."""
    if not _valid_item_id(item_id):
        raise BridgeError("usage", "invalid item id")
    if kind not in COPY_KINDS:
        raise BridgeError("usage", f"unknown kind: {kind}")
    if not 0 <= wipe <= 600:
        raise BridgeError("usage", "clipboard timeout must be between 0 and 600 seconds")
    if account and not _valid_selector(account):
        raise BridgeError("usage", "invalid account selector")
    if vault and not _valid_id(vault):
        raise BridgeError("usage", "invalid vault id")
    if shutil.which("op") is None:
        raise BridgeError("missing-dep", "missing dependency: op")
    if shutil.which("wl-copy") is None:
        raise BridgeError("missing-dep", "missing dependency: wl-copy")

    use_direct_otp = kind == "otp" and not field_id and section_id is None
    cmd = ["op", "item", "get", item_id, "--otp", "--cache=false"] if use_direct_otp else ["op", "item", "get", item_id, "--format=json", "--cache=false"]
    if not use_direct_otp and kind != "otp":
        cmd.append("--reveal")
    if account:
        cmd.append(f"--account={account}")
    if vault:
        cmd.append(f"--vault={vault}")

    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=60, check=False)
    except subprocess.TimeoutExpired:
        raise BridgeError("op-failed", "1Password CLI timed out")

    # Strict success gating with fixed sanitized error: never echo raw op stderr.
    if proc.returncode != 0:
        raise BridgeError("op-failed", "op could not read that item")

    secret_bytes = _extract_copy_secret(
        proc.stdout, kind, use_direct_otp, field_id, section_id, item_id, vault
    )
    spawn_clipboard_helper(wipe, secret_bytes)
    return {"ok": True, "kind": kind, "wipe": wipe}


def validate_otp_stdin_payload(raw_bytes, now_ms=None):
    """Validate bounded JSON `{code, expiresAtMs}` stdin payload for displayed-TOTP fast copy."""
    if not raw_bytes:
        raise BridgeError("empty", "no one-time password provided")
    if len(raw_bytes) > OTP_STDIN_MAX_BYTES:
        raise BridgeError("usage", "one-time password payload too large")
    try:
        payload = json.loads(raw_bytes.decode("utf-8", "strict"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise BridgeError("parse", "invalid one-time password payload")
    if not isinstance(payload, dict) or set(payload.keys()) != {"code", "expiresAtMs"}:
        raise BridgeError("parse", "invalid one-time password payload")
    code = payload.get("code")
    expires_at_ms = payload.get("expiresAtMs")
    if not isinstance(code, str) or not OTP_CODE_RE.match(code):
        raise BridgeError("wrong-field", "invalid one-time password value")
    if type(expires_at_ms) is not int or expires_at_ms <= 0:
        raise BridgeError("usage", "invalid one-time password deadline")
    current_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    remaining_ms = expires_at_ms - current_ms
    if remaining_ms < OTP_MIN_REMAINING_MS:
        raise BridgeError("expired", "displayed one-time code expired")
    if remaining_ms > OTP_MAX_HORIZON_MS:
        raise BridgeError("usage", "one-time password deadline exceeds allowed window")
    return code.encode("utf-8")


def copy_otp_stdin(wipe, raw_bytes=None, now_ms=None):
    """Copy a validated displayed TOTP code from stdin with standard clipboard supervision; no op call."""
    if not 0 <= wipe <= 600:
        raise BridgeError("usage", "clipboard timeout must be between 0 and 600 seconds")
    if shutil.which("wl-copy") is None:
        raise BridgeError("missing-dep", "missing dependency: wl-copy")
    if raw_bytes is None:
        raw_bytes = sys.stdin.buffer.read(OTP_STDIN_MAX_BYTES + 1)
    code_bytes = validate_otp_stdin_payload(raw_bytes, now_ms=now_ms)
    try:
        copy_clipboard(wipe, secret=code_bytes)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise BridgeError("clipboard", "wl-copy failed")
    return {"ok": True, "kind": "otp", "wipe": wipe}


# --- Authorized otp-batch request/response binding ---------------------------

def build_otp_batch_request(specs, allowed_vault_ids, default_vault=""):
    """Build documented `op item get -` JSON stubs and expected (vaultId, id) map."""
    allowed = set(allowed_vault_ids)
    if default_vault and (not _valid_id(default_vault) or default_vault not in allowed):
        raise BridgeError("wrong-vault", "item vault does not match authorized vaults")
    stubs = []
    expected_pairs = set()
    bare_ids = set()
    for raw in specs:
        if ":" in raw:
            vault_id, item_id = raw.split(":", 1)
            if not _valid_id(vault_id) or not _valid_item_id(item_id):
                raise BridgeError("usage", "invalid vault-prefixed item id")
            if vault_id not in allowed:
                raise BridgeError("wrong-vault", "item vault does not match authorized vaults")
            stubs.append({"id": item_id, "vault": {"id": vault_id}})
            expected_pairs.add((vault_id, item_id))
        else:
            if not _valid_item_id(raw):
                raise BridgeError("usage", "invalid item id")
            if default_vault:
                stubs.append({"id": raw, "vault": {"id": default_vault}})
                expected_pairs.add((default_vault, raw))
            else:
                stubs.append({"id": raw})
                bare_ids.add(raw)
    return stubs, expected_pairs, bare_ids


def filter_otp_batch_item(item, allowed_vault_ids, expected_pairs, bare_ids):
    """Return {id, vaultId, code} only if item matches an authorized requested vault+item."""
    if not isinstance(item, dict):
        return None
    item_id = item.get("id")
    vault = item.get("vault")
    vault_id = vault.get("id") if isinstance(vault, dict) else None
    if not _valid_item_id(item_id) or not _valid_id(vault_id) or vault_id not in allowed_vault_ids:
        return None
    if (vault_id, item_id) not in expected_pairs and item_id not in bare_ids:
        return None
    fields = item.get("fields")
    if not isinstance(fields, list):
        return None
    for field in fields:
        if isinstance(field, dict) and field.get("type") == "OTP":
            totp = field.get("totp")
            if isinstance(totp, str):
                cleaned = totp.strip()
                if cleaned and not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
                    return {"id": item_id, "vaultId": vault_id, "code": cleaned}
    return None


def run_otp_batch(specs, allowed_vault_ids, account="", default_vault="", timeout=120):
    """Execute bulk OTP fetch with vault-scoped stubs and emit only verified requested outputs."""
    stubs, expected_pairs, bare_ids = build_otp_batch_request(specs, allowed_vault_ids, default_vault=default_vault)
    if account and not _valid_selector(account):
        raise BridgeError("usage", "invalid account selector")
    if shutil.which("op") is None:
        raise BridgeError("missing-dep", "missing dependency: op")
    cmd = ["op", "item", "get", "-", "--format=json", "--cache=false"]
    if account:
        cmd.append(f"--account={account}")
    try:
        proc = subprocess.run(
            cmd, input=json.dumps(stubs, separators=(",", ":")).encode("utf-8"),
            capture_output=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        raise BridgeError("op-failed", "1Password CLI timed out")
    if proc.returncode != 0:
        raise BridgeError("op-failed", "could not generate one-time codes")

    allowed = set(allowed_vault_ids)
    text = proc.stdout.decode("utf-8", "strict")
    decoder = json.JSONDecoder()
    idx = 0
    length = len(text)
    results = []
    while idx < length:
        while idx < length and text[idx].isspace():
            idx += 1
        if idx >= length:
            break
        try:
            obj, idx = decoder.raw_decode(text, idx)
        except json.JSONDecodeError:
            raise BridgeError("parse", "could not parse one-time password output")
        matched = filter_otp_batch_item(obj, allowed, expected_pairs, bare_ids)
        if matched is not None:
            results.append(matched)
    return results


# --- Clipboard supervision ---------------------------------------------------

def child_pids():
    path = Path(f"/proc/self/task/{os.getpid()}/children")
    return [int(pid) for pid in path.read_text().split()]


def terminate_children():
    # These are unreaped children owned by this dedicated worker, not arbitrary
    # PIDs found by a process-name search. Their PIDs cannot be recycled yet.
    for pid in child_pids():
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)


def clipboard_worker(channel, secret, wipe, directory):
    """Adopt wl-copy's daemon so its successful launcher exit is our ready signal."""
    try:
        os.setsid()
        with open(os.devnull, "r+b", buffering=0) as null:
            for fd in (0, 1, 2):
                os.dup2(null.fileno(), fd)
        # PR_SET_CHILD_SUBREAPER: wl-copy's fork becomes our child after its
        # launcher exits. No secret/hash is passed in argv or the environment.
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(36, 1, 0, 0, 0) != 0:
            raise OSError("could not supervise clipboard source")
        with tempfile.TemporaryDirectory(prefix="clipboard-", dir=directory) as staging:
            env = dict(os.environ, TMPDIR=staging)
            result = subprocess.run(
                ["wl-copy", "--sensitive", "--type", "text/plain;charset=utf-8"],
                input=secret, env=env, timeout=15, check=False,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            secret = b""
            if result.returncode != 0:
                raise ValueError("wl-copy failed")
            sources = child_pids()
            if len(sources) != 1:
                raise ValueError("clipboard source did not stay alive")
            source = sources[0]
            pidfd = os.pidfd_open(source)
            try:
                channel.sendall(b"ok")
                channel.close()
                # Cancellation/replacement makes wl-copy exit. On expiry kill
                # only this source; never read or clear the current clipboard.
                exited, _, _ = select.select([pidfd], [], [], wipe or None)
                if not exited:
                    os.kill(source, signal.SIGTERM)
                # Bound teardown even if a buggy source ignores SIGTERM.
                exited, _, _ = select.select([pidfd], [], [], 2)
                if not exited:
                    os.kill(source, signal.SIGKILL)
                os.waitpid(source, 0)
            finally:
                os.close(pidfd)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    finally:
        terminate_children()
        channel.close()


def copy_clipboard(wipe, secret=None):
    if not 0 <= wipe <= 600:
        raise ValueError("clipboard timeout must be between 0 and 600 seconds")
    directory = runtime_dir()
    if secret is None:
        secret = sys.stdin.buffer.read()
    if not secret:
        raise ValueError("empty clipboard input")
    parent, worker = socket.socketpair(type=socket.SOCK_SEQPACKET)
    pid = os.fork()
    if pid == 0:
        parent.close()
        clipboard_worker(worker, secret, wipe, directory)
        os._exit(0)
    worker.close()
    try:
        parent.settimeout(20)
        if parent.recv(16) != b"ok":
            raise ValueError("clipboard source could not be started")
    except (OSError, ValueError):
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)
        raise
    finally:
        parent.close()


# --- CLI dispatcher ----------------------------------------------------------

def _parse_kv_flags(argv):
    flags = {}
    i = 0
    while i < len(argv):
        arg = argv[i]
        if not arg.startswith("--"):
            raise BridgeError("usage", "unexpected argument")
        key = arg[2:]
        if i + 1 >= len(argv):
            raise BridgeError("usage", f"missing value for --{key}")
        flags[key] = argv[i + 1]
        i += 2
    return flags


def _cli_cache_command(command, args):
    directory = runtime_dir()
    if command == "cache-invalidate":
        print(json.dumps({"ok": True, "generation": cache_invalidate(directory)}))
    elif command == "cache-invalidate-if":
        print(json.dumps({"ok": True, "invalidated": cache_invalidate_if(directory, args[0], int(args[1]))}))
    elif command == "cache-clear-auth":
        cache_clear_auth(directory)
        print(json.dumps({"ok": True}))
    elif command == "cache-check-scope":
        print(json.dumps({"ok": True, "matched": cache_check_scope(directory, args[0])}))
    elif command == "cache-read-index":
        hit = cache_read_index(directory, args[0], int(args[1]), json.loads(args[2]))
        print(json.dumps({"hit": hit is not None, "data": hit}))
    elif command == "cache-begin-index":
        force = len(args) > 1 and args[1] == "--refresh"
        print(json.dumps({"ok": True, "generation": cache_begin_index(directory, args[0], force_refresh=force)}))
    elif command == "cache-publish-index":
        raw_items = json.load(sys.stdin)
        published = cache_publish_index(directory, args[0], int(args[1]), raw_items, json.loads(args[2]))
        print(json.dumps({"ok": True, **published}))
    elif command == "cache-begin-probe":
        flags = _parse_kv_flags(args[2:])
        result = cache_begin_probe(
            directory, args[0], args[1], json.loads(flags["vaults"]),
            vault_id=flags.get("vault", ""), force_refresh=flags.get("refresh") == "1",
        )
        print(json.dumps(result))
    elif command == "cache-merge-probes":
        require_index = len(args) > 3 and args[3] == "--require-index"
        entries = [json.loads(line) for line in sys.stdin if line.strip()]
        accepted = cache_merge_probes(
            directory, args[0], int(args[1]), entries, json.loads(args[2]), require_index=require_index
        )
        if accepted is None:
            print(json.dumps({"ok": False}))
            sys.exit(2)
        print(json.dumps({"ok": True, "accepted": accepted}))
    elif command == "cache-prepare-sweep":
        print(json.dumps(cache_prepare_sweep(directory, args[0], json.loads(args[1]))))
    elif command == "cache-check-gen":
        ok = cache_generation_matches(directory, args[0], int(args[1]))
        print(json.dumps({"ok": ok}))
        if not ok:
            sys.exit(2)
    else:
        raise BridgeError("usage", "unknown cache command")


def main():
    if len(sys.argv) < 2:
        raise BridgeError("usage", "missing security helper command")
    command = sys.argv[1]
    args = sys.argv[2:]
    if command == "runtime-dir":
        print(runtime_dir())
    elif command == "web-url":
        print(json.dumps(web_url(json.load(sys.stdin))))
    elif command == "scrub-index":
        print(json.dumps(scrub_index(json.load(sys.stdin))))
    elif command == "copy":
        copy_clipboard(int(args[0]))
    elif command == "auth-scope":
        flags = _parse_kv_flags(args)
        timeout = float(flags["timeout"]) if "timeout" in flags else AUTH_DEADLINE_SECONDS
        reuse_seconds = float(flags["reuse-seconds"]) if "reuse-seconds" in flags else 0.0
        allow_pinned = flags.get("pinned-identity") == "1"
        print(json.dumps(resolve_auth_scope(
            configured_account=flags.get("account", ""),
            timeout=timeout,
            state_dir=runtime_dir(),
            allow_pinned_identity=allow_pinned,
            reuse_seconds=reuse_seconds,
            expected_scope=flags.get("expected-scope", ""),
        )))
    elif command == "copy-op":
        flags = _parse_kv_flags(args)
        section_id = flags["section"] if "section" in flags else None
        result = copy_from_op(
            item_id=flags.get("id", ""),
            kind=flags.get("kind", ""),
            wipe=int(flags.get("wipe", "0")),
            field_id=flags.get("field") or None,
            section_id=section_id,
            account=flags.get("account") or None,
            vault=flags.get("vault") or None,
        )
        print(json.dumps(result))
    elif command == "copy-otp-stdin":
        if len(args) != 1:
            raise BridgeError("usage", "copy-otp-stdin requires wipe seconds")
        print(json.dumps(copy_otp_stdin(int(args[0]))))
    elif command == "otp-batch":
        sep = args.index("--") if "--" in args else len(args)
        flags = _parse_kv_flags(args[:sep])
        specs = args[sep + 1:]
        items = run_otp_batch(
            specs,
            json.loads(flags["vaults"]),
            account=flags.get("account", ""),
            default_vault=flags.get("vault", ""),
        )
        for entry in items:
            print(json.dumps(entry, separators=(",", ":")))
    elif command.startswith("cache-"):
        _cli_cache_command(command, args)
    else:
        raise BridgeError("usage", "unknown security helper command")


if __name__ == "__main__":
    try:
        main()
    except BridgeError as exc:
        print(json.dumps({"ok": False, "code": exc.code, "error": exc.message}))
        sys.exit(1)
    except (OSError, ValueError, subprocess.SubprocessError):
        # Never echo URLs or field contents in diagnostics.
        print("security helper refused the operation", file=sys.stderr)
        sys.exit(1)
