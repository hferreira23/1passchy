# Repository Guide (`1passchy`)

Security-focused fork of 1Passchy (`io.github.hferreira23.1passchy`): an
Omarchy/Quickshell Qt/QML 1Password bar plugin paired with a Bash and Python
CLI bridge. It is read-only by implementation, not a 1Password-enforced
permission boundary — plugins run as trusted, unsandboxed user code.

## Repository map

| Path | Role |
|---|---|
| `manifest.json` | Plugin ID (`io.github.hferreira23.1passchy`), version, `Panel.qml` entry point, defaults, and settings schema. |
| `Panel.qml` | Quickshell bar widget, popup UI, process orchestration, session state, and keyboard shortcuts. |
| `Model.js` | Pure search, filtering, row, and display helpers imported by `Panel.qml`. |
| `op-bridge` | Executable Bash bridge for panel and diagnostic commands. |
| `security.py` | Python 3.9+ Linux runtime/RAM-cache, authorization, field/URL validation, OTP, and expiring sensitive clipboard boundaries. |
| `tests/` | Offline regression suites (`test_security.py`, `test_bench_startup.py`, `panel.test.cjs`) and mocked synthetic benchmarks (`bench_otp_copy.py`, `bench_startup.py`). |
| `.github/` | Validation CI (`workflows/validate.yml`), Release Please/commitlint workflows, and `.github/tests/test_release_config.py`. |
| `README.md` | Authoritative reference for features, settings, security model, bridge commands, troubleshooting, and releases. |
| `roadmap/` | Performance plan (`roadmap/README.md` for task order/invariants; `roadmap/02-panel-open.md` for warm-reopen evidence). |

## Project-local skills

This repository ships one project-local skill under `.opencode/skills/`
(discovered automatically by OpenCode at project scope; no global symlinks or
config edits required):

- **`1password-cli`** — [`.opencode/skills/1password-cli/SKILL.md`](.opencode/skills/1password-cli/SKILL.md)
  (and [`.opencode/skills/1password-cli/references/troubleshooting.md`](.opencode/skills/1password-cli/references/troubleshooting.md)):
  Load whenever using, testing, benchmarking, or troubleshooting 1Password CLI
  (`op`), account selection, desktop app integration, `--cache=false`
  authorization checks, or `op-bridge` auth/cache behavior.

Load it via OpenCode's `skill` tool when available, or read
`.opencode/skills/1password-cli/SKILL.md` directly if no skill tool is present.

## Offline validation and testing

Core offline checks (mocked `op` and clipboard; no live vault access):

```sh
python3 -m json.tool manifest.json > /dev/null
bash -n op-bridge
shellcheck -e SC2016 op-bridge
python3 -B -m unittest discover -s tests -v
python3 -B -m unittest discover -s .github/tests -v
node --test tests/panel.test.cjs
git diff --check
```

Platform-optional local checks (validate this checkout only, not a live
install; `qmllint` requires Omarchy Qt imports, whereas CI checks QML brace
balance instead):

```sh
omarchy plugin validate .
qmllint -I "$OMARCHY_PATH/shell" Panel.qml
```

Opt-in synthetic benchmarks use a fake CLI and private temporary state (not
real vault, network, prompt, or UI/frame measurements):

- Startup smoke: `python3 -B tests/bench_otp_copy.py --startup --smoke`
- Mocked OTP copy comparison: `python3 -B tests/bench_otp_copy.py --delay 0.1 --runs 3`

Keep mocked tests separate from live runs. Do **not** run live vault queries,
OTP reads, clipboard copy tests, plugin installs, or shell restarts just for
validation unless the user explicitly authorizes them.

## Security and change boundaries

- **Authorization & cache integrity**: Preserve live authorization checks, cache
  scope/generation/TTL guards, private RAM-backed runtime storage, and
  fail-closed permission/storage errors. Never weaken live authorization, drop
  `--cache=false`, or extend TTLs blindly for performance.
- **Identity scoping**: Preserve the distinction between `account_uuid` and
  `user_uuid`, keep verified selectors intact, and retain automatic default
  resolution when no account selector is configured.
- **Data hygiene**: Never log, print, or commit raw vault/item metadata, raw CLI
  stderr, secret values, or tokens. Keep passwords, TOTP seeds, note bodies, and
  private keys out of QML properties, chat output, and process argv. Current
  display OTP codes and bounded in-flight OTP batch replies may reside
  transiently in QML memory only when bound to the current panel generation,
  vault/account scope, and active OTP window. Pending replies must not become
  copy-eligible before validated publication.
- **Attribution & releases**: Preserve the MIT license, original copyright and
  credit to Rafael Santana (`rafaelsantana6/1passchy`), and this fork's
  `io.github.hferreira23.1passchy` namespace (`hferreira23`). Release Please
  maintains `CHANGELOG.md` alongside the version files; do not bump
  `version.txt`, `manifest.json`, or `.github/release-please-manifest.json`
  independently (`.github/tests/test_release_config.py` verifies those three
  version files stay synchronized).
- **Change discipline**: Keep edits minimal and scoped to the task; never reset
  or overwrite unrelated user changes or local backups. Follow active global
  model-routing and Git/PR workflow policies as configured.
