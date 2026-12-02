# 1Passchy — hferreira23's security-focused fork

Read-only 1Password access from the Omarchy bar: search items, display live
one-time codes, and copy passwords, usernames, or codes.

**This is [hferreira23's fork](https://github.com/hferreira23/1passchy) of
[1Passchy](https://github.com/rafaelsantana6/1passchy), originally developed by
[Rafael Santana](https://github.com/rafaelsantana6).** Credit for the original
plugin, interface, and foundation belongs to Rafael. This fork adds security
hardening and reduces repeated CLI calls; it is not an official 1Password product.
The project remains **MIT licensed**, with the original copyright preserved.

![MIT license](https://img.shields.io/badge/license-MIT-green)
![Omarchy plugin](https://img.shields.io/badge/omarchy-plugin-blue)

<img src="preview.png" width="420" alt="1Password panel showing demo logins with live codes and countdown rings">

**Contents:** [Features](#features) · [Requirements](#requirements) ·
[Install](#install) · [Usage](#usage) · [Settings](#settings) ·
[Security model](#security-model) · [Runtime state](#runtime-state) ·
[Breaking changes and migration](#breaking-changes-and-migration) ·
[Bridge commands](#bridge-commands) · [Releases](#releases) ·
[Dependency updates](#dependency-updates) · [Updating](#updating) ·
[Troubleshooting](#troubleshooting) · [Development](#development) ·
[Known limits](#known-limits) · [Uninstalling](#uninstalling) ·
[Credits and license](#credits-and-license)

## Features

- **Searchable metadata:** accent-folded, multi-word fuzzy search over titles,
  usernames/subtitles, and hostnames. Every query word must match.
- **Live one-time codes:** bulk fetches request up to 24 matching OTP items per
  batch, with a countdown based on a 30-second window.
- **2FA-first view:** show only items with OTP fields by default; switch to the
  full item list without changing the saved default.
- **Mouse and keyboard copying:** passwords and usernames are fetched on demand.
  A verified displayed code can be copied without another `op` call.
- **Expiring clipboard source:** the panel defaults to 30 seconds. Expiry stops
  only its own `wl-copy` source and does not clear a newer selection.
- **Session-scoped metadata:** private RAM-backed caches minimize stored metadata
  and bind it to the verified CLI account, user, and accessible vaults.
- **Explicit URL opening:** fetch a destination on demand, show its ASCII
  scheme/hostname/port, and require a second intentional action to open it.

The plugin has no item create, edit, or delete commands. It is nevertheless
trusted, unsandboxed code: "read-only" describes the implementation, not a
permission boundary enforced by 1Password.

## Requirements

| Dependency | Purpose |
|---|---|
| Omarchy with its Quickshell plugin/bar API | Hosts `Panel.qml` and the plugin settings. |
| [1Password desktop app](https://1password.com/downloads/linux) | Handles unlocking and CLI integration. |
| `1password-cli` (`op` 2.x) | Supplies account identity, vault access, items, and codes. |
| `wl-clipboard` 2.3+ | Provides `wl-copy --sensitive` on Wayland. |
| Python 3.9+ on Linux with pidfd support | Validates storage, authorization, fields, URLs, and clipboard ownership. |
| `jq`, Bash, GNU coreutils, `flock` | Bridge JSON processing, timeouts, filesystem operations, and locking. |
| `openssh` (`ssh-keygen`) | Validates OpenSSH public keys on stdin when copying SSH public keys. |
| `xdg-open` | Opens a confirmed HTTP(S) URL. |
| Private, user-owned RAM-backed runtime directory | Required for metadata caches and clipboard staging; no disk-backed fallback. |

On Omarchy/Arch, install missing runtime packages through your usual package
manager. The main package names are:

```bash
sudo pacman -S 1password 1password-cli wl-clipboard jq python openssh xdg-utils
```

In the 1Password desktop app, enable **Settings → Developer → Integrate with
1Password CLI**. Check vault access with:

```bash
op vault list
```

This is a useful diagnostic, not a complete plugin authorization test. The helper
also verifies account/user identity: it tries `op whoami --format=json`, then
desktop-integration fallbacks using unambiguous `op account list` data or
`op account get` plus `op user get --me`. It pins the verified user UUID for a live
vault check. Missing or ambiguous identity fails closed. With multiple accounts,
set the plugin's **1Password account** explicitly if necessary.

## Install

Review the source before enabling it: plugins execute with your user privileges.

```bash
omarchy plugin add https://github.com/hferreira23/1passchy.git --enable
omarchy bar put io.github.hferreira23.1passchy --section right
```

The fork's plugin ID is `io.github.hferreira23.1passchy`, and its display name is
**1Passchy (hferreira23 fork)**. It has a separate installation, settings, IPC
target, and runtime cache from the original plugin. If an older copy is already
installed, see [migration](#breaking-changes-and-migration) first.

To bind a key, configure your Hyprland version to execute:

```bash
omarchy-shell io.github.hferreira23.1passchy toggle
```

On installations using `~/.config/hypr/bindings.conf`, for example:

```ini
bindd = SUPER, P, 1Password (hferreira23), exec, omarchy-shell io.github.hferreira23.1passchy toggle
```

First open builds an index and probes items for OTP fields in the background.
Later opens still verify authorization before displaying cached metadata.
Index expiry, item edits, forced refreshes, and a new login session can require
more work; opening is not guaranteed to be instantaneous.

## Usage

Click the bar's key icon or use your binding, then type to search.

| Key | Action |
|---|---|
| `↑` / `↓`, `PgUp` / `PgDn` | Move selection. |
| `Enter` | Copy the primary value (note for Secure Notes, public key for SSH Keys, password otherwise). |
| `Ctrl+U` | Copy the username. |
| `Ctrl+T` | Copy a one-time code. |
| `Ctrl+N` | Copy the note (`notesPlain`). |
| `Ctrl+K` | Copy the SSH public key. |
| `Ctrl+Shift+K` | Copy the SSH private key. |
| `Ctrl+F` | Focus search and select its current text. |
| `Ctrl+2` | Toggle the OTP-only filter (turn it off to show Secure Notes, SSH Keys, and other items without 2FA). |
| `Ctrl+O` | Fetch/preview a URL; press again intentionally within four seconds to open. |
| `Ctrl+R` | Rebuild the index and refresh OTP discovery. |
| `Esc` | Close the panel. |

Because the panel starts in the 2FA-only view by default (`onlyOtp` is enabled),
press `Ctrl+2` (or toggle the panel's filter switch) to find Secure Notes and
SSH Keys that do not have a one-time code.

Click a row to copy its primary value (note for Secure Notes, public key for SSH
Keys, password otherwise); right-click or middle-click it for its username (or
private key on SSH Key items). Click the row's OTP zone to copy the code.
Right-clicking the bar icon rebuilds the index. Copy operations can fail when
the corresponding field is absent, empty, ambiguous, or has an unexpected type.

Codes are requested in batches of at most 24 matching OTP items. Rows may have an
OTP indicator before a code is available; copying then falls back to a fresh CLI
request. Search changes and window rollovers can trigger another batch.

<p>
  <img src="screenshots/search.png" width="340" alt="Search filtering demo logins with one-time codes">
  <img src="screenshots/full-vault.png" width="340" alt="Demo vault mixing items with and without one-time codes">
</p>

The bundled screenshots show a demo vault and may differ from the current UI.

## Settings

Configured in **Setup → Plugins**, as declared by `manifest.json`:

| Setting (key) | Default | Behavior |
|---|---|---|
| Only show logins with 2FA (`onlyOtp`) | `true` | Default filter; the panel switch overrides it for the session. |
| Clear clipboard after (`wipeSeconds`) | `30` seconds | Range 0–600; `0` disables source expiry. Does not erase copies retained by other clients. |
| Item index cache (`indexTtlMinutes`) | `15` minutes | Range 1–1440; cached reads still require live authorization. |
| Show vault name (`showVault`) | `false` | Include the vault in row subtitles. |
| Max results (`maxResults`) | `200` | Range 20–1000; limits rendered matches, not indexed items. |
| 1Password account (`account`) | empty | Optional account shorthand, sign-in address, account ID, or user ID; otherwise uses `OP_ACCOUNT` or the CLI default. |

Setting **1Password account** explicitly is optional. Any non-empty selector —
either the plugin's `account` setting or a non-empty `OP_ACCOUNT` environment
variable when the plugin setting is empty — is passed to `op-bridge` as an
explicit selector and, once verified, can reuse the pinned identity in private
`auth.ctx` on warm reopens within the TTL so only the mandatory live vault check
(`op vault list --cache=false`) runs. Only when no selector is configured (both
plugin `account` empty and `OP_ACCOUNT` unset/empty) does the bridge always
re-resolve the active identity on reopen.

The panel sets the `"Indexing…"` / `"Indexing vault"` status whenever a new
`op-bridge index` request starts — including during the mandatory live access
check on a cached warm reopen — and displays no cached rows until live
authorization succeeds. (If the panel is reopened while an older index request
is still in flight, it waits for the old request to exit before queuing a fresh
non-forced load.) Seeing `"Indexing"` therefore does not by itself mean
`op item list` is running.

Changing the account while open clears the current view and blocks item actions
until the new scope loads. Already-running CLI requests cannot be revoked
retroactively; stale panel replies and cache publications are rejected.

## Security model

### Secret handling and clipboard

- Passwords and TOTP seeds are not assigned to QML properties. Displayed codes
  **do** enter QML memory; usernames/subtitles also enter the metadata index.
- Fresh copies use `security.py` to run `op`, require a successful exit, and select
  fields by structured type/purpose or exact field ID and optional section ID.
  Structured responses are checked against the requested item and supplied vault.
  Default OTP copies instead use `op item get --otp`.
- SSH public-key copies require a freshly fetched `SSH_KEY` item with the canonical
  `public_key` `STRING` field and validate the single-line key via `ssh-keygen -lf -`
  on stdin (preserving original key bytes and comments). SSH private-key copies
  prefer `ssh_formats.openssh.value` when provided by `op`, and fall back to the
  field's top-level `value` when the CLI response omits nested `ssh_formats`
  (which may be OpenSSH or PKCS#8 PEM rather than OpenSSH).
- Passwords and usernames retain their exact bytes, including trailing whitespace.
  Only the selected bytes are piped to a freshly executed clipboard helper, so
  its detached worker does not inherit the full revealed item response.
- Copied values and their fingerprints are not placed in process arguments,
  environment variables, bridge diagnostics, or bridge temporary files. Copy/OTP
  failures use sanitized messages rather than raw CLI stderr.
- `wl-copy --sensitive` requests exclusion from compatible clipboard managers.
  **It is a hint, not access control or a guarantee against history/sync.**
- A Linux worker supervises its own `wl-copy` process. At expiry it terminates
  that source, without reading the clipboard, hashing the copied value, or
  clearing a later selection. Clipboard staging files are private and RAM-backed.

Displayed-code copying is an explicit performance/security tradeoff. When the
panel has a current verified code with at least two seconds left, it rechecks the
panel generation, item, account, scope, and deadline, then sends
`{code, expiresAtMs}` over stdin to `copy-otp-stdin`. The helper checks format and
expiry but **does not authenticate with `op` again**. Otherwise the panel uses a
fresh OTP copy request. The deadline validates freshness at copy time; clipboard
source lifetime is still governed by `wipeSeconds`, not the code's deadline.

### Authorization, caches, and display

- Identity resolution and vault authorization share a 15-second monotonic
  deadline. Item/identity/permission fetches request `--cache=false`; actual CLI
  cache-bypass behavior remains controlled by `op`.
- While open, the panel polls status every five seconds. A private verified
  identity binding lets follow-up checks use one pinned live vault-list call.
  Scope-bound `sweep`, `otp-batch`, and `url` requests can reuse a successful
  authorization check for up to three seconds. Cached index/probe reads still
  require a live check.
- Versioned caches are bound to account, user, vault access, and a generation
  counter. Locking, atomic publication, and post-fetch checks prevent invalidated
  work from reviving old cache data. Probe records contain only discovery time
  and the OTP-presence flag, keyed by `vaultId:itemId`.
- Close, detected lock, account/scope changes, and OTP window rollovers discard
  the relevant panel references. Detection is not instantaneous: polling and CLI
  deadlines apply, and desktop UI account focus alone is not the CLI identity.
- Vault-controlled row text is rendered as plain text, and status text is
  neutralized before use in host labels.
- URLs are fetched only on demand. Only absolute HTTP(S) URLs without embedded
  credentials are accepted. The preview uses an ASCII hostname; selection
  changes, close/lock, expiry, and stale replies invalidate confirmation.
  Auto-repeat is not a second confirmation.

**Trust limits:** Omarchy plugins share a long-lived, unsandboxed shell process.
This code cannot protect against malicious plugins, a compromised session, or
clipboard consumers that keep copies. RAM-backed data may reach swap, hibernation
images, or core dumps; dropped references do not guarantee memory zeroization.
TOTP server tolerance can outlast the displayed countdown.

Confirmed full URLs, including paths/queries/fragments, are passed to `xdg-open`
in argv and may appear in process listings. Browser redirects are not checked.
Neither this fork nor manifest validation constitutes a formal security audit.

## Runtime state

State lives in `$XDG_RUNTIME_DIR/io.github.hferreira23.1passchy/`, defaulting to
`/run/user/<uid>/io.github.hferreira23.1passchy/` when the variable is unset.
The runtime parent must be user-owned, private, and on `tmpfs` or `ramfs`; the
plugin directory must also be private and not a symlink. Unsafe storage is
refused, not redirected to disk or `/tmp`. Cache files are mode `0600`;
directories are `0700`.

| File/directory | Purpose |
|---|---|
| `index.json` | Scoped item IDs, titles, subtitles/usernames, vault names/IDs, categories, update times, and hostnames; sensitive metadata. |
| `probes.json` | Scoped `{at, hasOtp}` entries keyed by `vaultId:itemId`; no field references or secret values. |
| `cache.gen` | Generation counter and opaque scope digest. |
| `auth.ctx` | Private verified identity/vault binding for pinned checks and brief authorization reuse. |
| `cache.lock` | Coordinates reads, writes, and invalidation. |
| `sweep.lock` | Prevents overlapping sweeps. |
| `sweep.*` | Temporary minimized sweep requests/results. |
| `clipboard-*` | Private clipboard staging directories, removed on normal teardown. |

Runtime state normally disappears when the login runtime directory is removed,
including on reboot. It is not persistent cross-login storage.

## Breaking changes and migration

This fork's hardening changes are **not backward-compatible with the original
bridge interface**:

| Change | Migration |
|---|---|
| Plugin ID changes to `io.github.hferreira23.1passchy`. | Install the fork under its new ID; reapply settings, bar placement, and keybindings. Old-ID settings and caches are not imported. |
| `update-check` / `update-apply` and the built-in update UI are removed. | Review and apply updates manually. `Ctrl+R` only refreshes item metadata. |
| Index items expose `host`, not full `url`. | Adapt metadata consumers; use `url <itemId>` explicitly when a full destination is needed. |
| Probe output no longer exposes field references; probe-map keys are vault-qualified. | Use `vaultId:itemId` keys and `hasOtp`; do not rely on cached field names/references. |
| `copy` selects exact field IDs, not display labels. | Update custom callers to pass a canonical field ID and optional `--section`. Ambiguous or wrong-type fields are rejected. |
| Persistent disk caches are replaced with scoped RAM-backed caches. | Provide a valid runtime directory and remove legacy files if desired; old cache data is not migrated. |
| Python/Linux pidfds and sensitive clipboard support are required. | Install the added runtime dependencies before enabling the fork. |
| URL opening requires confirmation and only accepts HTTP(S). | Use two deliberate `Ctrl+O` presses; non-web protocols are no longer supported. |

Upstream and earlier versions of this fork used
`io.github.rafaelsantana6.1passchy`. The renamed fork uses a new plugin directory,
settings identity, IPC target, and runtime directory. Settings keys retain their
names, but their saved values do not automatically move to the new ID.

To switch, record your old settings and preserve any local source changes.
Disable the old plugin in **Setup → Plugins**, then install this fork using the
commands above and reapply your settings to **1Passchy (hferreira23 fork)**.
Replace old-ID keybindings and bar entries with `io.github.hferreira23.1passchy`.

Do not merely change the old checkout's Git origin or leave a renamed manifest
inside the old-ID directory. The folder and manifest identity must match. The
separate IDs allow both installations to exist, but keeping the old one disabled
avoids duplicate widgets, shortcuts, and clipboard operations. Once the new
installation is working and any local changes are backed up, the old-ID plugin
can be removed through Omarchy.

The new fork starts with fresh metadata. It neither imports nor deletes
`$XDG_RUNTIME_DIR/omarchy-1passchy/`, the runtime directory used by earlier
hardening builds; that old runtime state normally disappears with the login
session.

Legacy persistent metadata is not automatically deleted. After reviewing the
paths, you can remove the upstream cache files:

```bash
rm -f -- "${XDG_STATE_HOME:-$HOME/.local/state}/omarchy-1passchy/index.json" \
         "${XDG_STATE_HOME:-$HOME/.local/state}/omarchy-1passchy/probes.json" \
         "${XDG_STATE_HOME:-$HOME/.local/state}/omarchy-1passchy/update.json"
```

Deletion does not erase backups or underlying storage blocks.

## Bridge commands

`op-bridge` is executable Bash; `security.py` is its companion, not a separate
end-user application. Run it from the checkout or installed plugin directory.
Global options must precede the command:

```text
./op-bridge [--account SELECTOR] [--vault VAULT_ID] [--section SECTION_ID]
            [--expected-scope SCOPE] [--pinned-session] COMMAND ...
```

| Command | Output/purpose |
|---|---|
| `status` | CLI availability and `unlocked`, `locked`, `unverified`, or `missing-cli` state; verified scope when available. |
| `index [ttlSeconds] [--refresh]` | Authenticated metadata and minimized probes; TTL defaults to 900 seconds. |
| `probe ITEM_ID [--refresh]` | OTP presence, timestamp, item/vault identity, and scope. |
| `sweep` | Discover unprobed/edited items from the index; JSON lines for progress, probes, and completion. |
| `url ITEM_ID` | Validated full URL, ASCII scheme/authority preview (`host`), and scope; does not open it. |
| `otp ITEM_ID` | Current code in JSON; **prints a live secret**. |
| `otp-batch VAULT_ID:ITEM_ID ...` | Authorized requested codes as JSON lines, then a summary; **prints live secrets**. Bare item IDs are also accepted, optionally with `--vault`. |
| `copy ITEM_ID password\|username\|otp\|note\|ssh-public-key\|ssh-private-key [fieldId] [wipeSeconds]` | Copy a fresh value; returns success/error metadata, not the value. |
| `copy-otp-stdin [wipeSeconds]` | Copy bounded `{code, expiresAtMs}` JSON from stdin with format/deadline validation, without an `op` call. |

`--account` overrides `OP_ACCOUNT`; `--vault` narrows applicable item requests.
Use canonical item/vault IDs, not titles. `--section` restricts structured copy
selection. `--expected-scope` and `--pinned-session` support the panel's session
checks; they are not credentials or a replacement for live authorization.

**Standalone `copy` and `copy-otp-stdin` default to `wipeSeconds=0` (no expiry).**
Pass a timeout explicitly. For automatic field selection with a timeout, preserve
the empty field argument:

```bash
./op-bridge status
./op-bridge index 900
./op-bridge --vault VAULT_ID probe ITEM_ID
./op-bridge --vault VAULT_ID copy ITEM_ID password "" 30
./op-bridge --vault VAULT_ID --section SECTION_ID copy ITEM_ID password FIELD_ID 30
```

Normal replies are JSON; `sweep` and `otp-batch` use newline-delimited objects.
Errors generally return `ok: false` with a machine-readable error code/message;
`status` can return `ok: true` with a locked/unavailable state. Missing required
runtime dependencies/storage may fail before command dispatch. Do not publish
real metadata or OTP output in logs, screenshots, or bug reports.

## Releases

Release Please uses the release GitHub App to open a release PR after Conventional
Commits land on `main`. Merging that PR publishes the GitHub release and a
plain SemVer tag (for example `0.3.1`, without a `v` prefix).

The simple release strategy updates `version.txt`, `manifest.json`'s top-level
`version`, `.github/release-please-manifest.json`, and `CHANGELOG.md` together.
The current released version is `0.3.1`; do not bump the version files
independently. The configured bootstrap commit is the original `247f756` import,
used before a release exists. The commit-lint workflow checks PR commits so
release notes and version bumps can be derived consistently. This branch's
breaking-change marker requests a major release under the current configuration;
the release PR, not this merge, performs that version bump.

Before enabling releases in a new repository:

1. Install the existing release GitHub App with access to this repository.
2. Grant it **Contents**, **Issues**, and **Pull requests** read/write access.
3. Configure the repository Actions secrets `APP_ID` and `APP_PRIVATE_KEY`
   for that App. Store the key in GitHub Secrets, never in the checkout.
4. Merge the workflow into `main`. It runs on pushes to `main` and can also
   be dispatched manually on `main`.

The workflow requests a short-lived App token scoped to the current repository,
so bot-authored release PRs can run normal validation. `GITHUB_TOKEN` remains
read-only, and concurrent release runs are serialized. This automation publishes
releases; it does not install or update a running Omarchy plugin.

Validate version synchronization locally with:

```bash
python3 -B -m unittest discover -s .github/tests -v
```

## Dependency updates

Dependabot checks GitHub Actions dependencies daily and opens update PRs.
Its commit messages use `chore(deps): ...` so they pass commitlint and appear
in the release changelog. Updates require review and merge; automatic merging
is not enabled.

There are no application dependency manifests in this repository. Runtime tools
such as `op`, `wl-clipboard`, and `jq` are system packages managed by Omarchy/pacman,
not Dependabot. Add the appropriate ecosystem to `.github/dependabot.yml` if
package-managed dependencies are introduced later.

## Updating

The plugin does not fetch or apply its own updates. In a **clean installed
checkout**, fetch and review an exact revision before loading it:

```bash
cd ~/.config/omarchy/plugins/io.github.hferreira23.1passchy
git status --short
git fetch origin main
reviewed=$(git rev-parse FETCH_HEAD)
git diff HEAD "$reviewed"
# Only after reviewing the diff and confirming the checkout is clean:
git merge --ff-only "$reviewed"
omarchy plugin validate .
omarchy restart shell
```

Do not refetch between review and application. A diverged checkout requires
manual reconciliation; do not reset away local work. Validation checks plugin
structure, not whether new code is trustworthy. Restarting the shell affects all
shell plugins; save other work as appropriate.

## Troubleshooting

- **Locked or unavailable:** unlock 1Password, check desktop CLI integration,
  and run `op vault list` plus `./op-bridge status`. CLI or identity failures are
  not necessarily a locked app.
- **Identity unverified/multiple accounts:** choose an explicit account setting.
  Desktop-app integration does not always provide a standalone `op whoami`
  session; fallback identity must still resolve unambiguously.
- **Runtime-directory error:** check `$XDG_RUNTIME_DIR` ownership, permissions,
  and filesystem. Do not work around it with a disk-backed temporary directory.
- **Copy fails:** check `wl-copy --help` for `--sensitive`, Wayland availability,
  and whether the selected item has one unambiguous field of the required type.
- **Missing OTP rows/codes:** wait for discovery, narrow the search, or use
  `Ctrl+R`. Codes arrive asynchronously in batches of up to 24 OTP items.
- **URL does not open:** use two intentional presses within four seconds on the
  same selection; only credential-free HTTP(S) destinations are supported.
- **Panel shows "Indexing" on reopen:** `Panel.qml` sets `"Indexing…"` /
  `"Indexing vault"` when a new `op-bridge index` request starts (including the
  mandatory live access check on a cache hit with zero `op item list` calls),
  and shows no cached rows before live authorization succeeds. Reopening while
  an older request is still running waits for it to exit before queuing a fresh
  load. An explicit selector (the optional **1Password account** setting, or a
  non-empty `OP_ACCOUNT` when the plugin setting is empty) can reuse a verified
  pinned identity on warm reopens, while the mandatory live vault check still
  runs; only no selector always re-resolves identity. Prefer the offline
  synthetic benchmark (`python3 -B tests/bench_otp_copy.py --startup --smoke`,
  see [Development](#development)) for local testing. If you run a manual bridge
  check, note that it is a **separate new request** (not a passive observation
  of an earlier panel open) and can itself refresh or invalidate the cache;
  match your plugin's `indexTtlMinutes` (in seconds; default `900`) and pass
  global `--account SELECTOR` **before** `index` when an account is configured:
  `./op-bridge [--account SELECTOR] index <ttlSeconds> | jq '{ok, cached, code, needsSweep, itemCount: ((.items // []) | length)}'`.
  Do not share raw `op-bridge` stdout or private runtime files (`index.json`,
  `probes.json`, `auth.ctx`, `cache.gen`) in logs or bug reports.
- **Edits seem ignored:** an instantiated QML panel may retain old code.
  Validate the installed checkout and use `omarchy restart shell` when safe.

## Development

### Repository layout

| Path | Role |
|---|---|
| `Panel.qml` | Bar widget, popup, process orchestration, session state, and shortcuts. |
| `Model.js` | Pure search, row, and display helpers imported by QML. |
| `op-bridge` | Bash command interface for the panel and manual diagnostics. |
| `security.py` | Linux runtime/cache, authorization, field/URL, OTP, and clipboard boundaries. |
| `manifest.json` | Plugin identity, version, entry point, defaults, and settings schema. |
| `tests/test_security.py` | Offline Python helper/bridge regression tests. |
| `tests/panel.test.cjs` | Node tests for model and panel logic. |
| `tests/bench_otp_copy.py` | Synthetic CLI-call/latency benchmark; not a live-vault benchmark. |
| `.github/tests/test_release_config.py` | Offline release-version synchronization checks. |
| `.github/workflows/validate.yml` | Plugin validation CI. |
| `.github/workflows/sem-ver-release.yaml`, `.github/workflows/commit-lint.yaml` | Release Please and Conventional Commit automation. |
| `.github/release-please-config.json`, `.github/release-please-manifest.json` | Release strategy, versioned files, and release state. |
| `.github/dependabot.yml` | Daily GitHub Actions dependency update PRs. |
| `version.txt`, `CHANGELOG.md` | Release-managed version and generated release notes. |
| `preview.png`, `screenshots/` | Demo-vault interface images. |
| `LICENSE` | MIT terms and original copyright. |

From this branch's checkout:

```bash
python3 -m json.tool manifest.json > /dev/null
bash -n op-bridge
shellcheck -e SC2016 op-bridge
python3 -B -m unittest discover -s tests -v
python3 -B -m unittest discover -s .github/tests -v
node --test tests/panel.test.cjs
omarchy plugin validate .
qmllint -I "$OMARCHY_PATH/shell" Panel.qml
git diff --check
```

The Python/Node tests use synthetic data and mocked processes; they are not proof
that every 1Password account plan or desktop session behaves identically.
Node, ShellCheck, and Qt QML tooling are development dependencies, not runtime
requirements. `qmllint` needs the Omarchy shell imports; diagnostics depend on the
installed Qt/Omarchy versions.

For the mocked CLI-call/latency comparison:

```bash
python3 -B tests/bench_otp_copy.py --delay 0.1 --runs 3
```

`--delay` defaults to three seconds per simulated copy fetch and `--runs` to
three iterations. These timings model subprocess latency, not real vault or
network performance.

Validation CI checks manifest JSON/required fields/entry points, release-version
synchronization, QML brace balance, Bash syntax, ShellCheck, and the Python/Node
tests. It does not run `qmllint` or load a real panel. Separate workflows check
Conventional Commits and maintain releases.

The panel uses `qs.Ui` primitives and bar-provided theme colors. Keep model
helpers pure and add regression coverage for changes to process replies, stale
request handling, authorization, or clipboard ownership. Do not test with real
secrets in fixtures. Source edits in this Git checkout do not deploy themselves
to a separately installed copy.

## Known limits

- The panel supports the item's primary OTP, not a UI for choosing among multiple
  OTP fields. Exact field/section selection is available to structured bridge
  callers.
- Countdown/window handling assumes 30-second TOTP periods. Other periods exist
  and are not represented correctly.
- Initial discovery depends on vault size and CLI latency. Sweeps use chunks of
  25 with up to four workers, publish per batch, and can continue after panel
  close. Interrupted or failed work can be retried; caches are not cross-login.
- Discovery knows whether an OTP field exists, not whether every subsequent
  request will succeed. Edits are rediscovered through index refreshes.
- Authentication dialogs and CLI calls can take time. Lock/account changes are
  observed asynchronously, not as immediate revocation of an in-flight call.
- Clipboard expiry cannot erase copies retained by another application, and
  RAM-only storage is not a defense against swap, dumps, or a compromised user.

## Uninstalling

```bash
omarchy plugin remove io.github.hferreira23.1passchy
```

Remove any keybinding you added. Runtime files normally disappear with the login
runtime directory; legacy persistent cache files require the separate cleanup
described above. Plugin removal is not secure erasure of existing clipboard
copies, backups, or memory.

## Credits and license

- **Original developer:** [Rafael Santana](https://github.com/rafaelsantana6).
- **Original project:** [rafaelsantana6/1passchy](https://github.com/rafaelsantana6/1passchy).
- **This fork:** [hferreira23/1passchy](https://github.com/hferreira23/1passchy).

The fork's manifest lists `hferreira23` as its maintainer/author; this does not
replace Rafael Santana's authorship of the original project.

Distributed under the [MIT License](LICENSE). The original
**Copyright (c) 2026 Rafael Santana** notice and MIT terms are retained.
