---
name: 1password-cli
description: >
  Use for 1Password CLI (`op`) workflows, account selection, desktop app
  integration, `--cache=false` authorization checks, service accounts,
  read-only diagnostics, and safe automation or testing around `op`.
---

# 1Password CLI (`op`)

Use `op` with minimal, explicit calls, strict secret hygiene, and human-in-the-loop
authorization. Default to read-only diagnostics; keep secret use strictly inside
an explicitly authorized scope.

## Authoritative references

Verify syntax and flags against the installed binary before running commands:

```sh
op --help
op vault list --help
op account list --help
op whoami --help
```

Use `op <command> --help` for any other subcommand rather than guessing flags or
stdin contracts. Official references:

- https://www.1password.dev/cli/use-multiple-accounts
- https://www.1password.dev/cli/app-integration

Read `references/troubleshooting.md` for desktop-integration diagnostics,
wrapper-specific cache/measurement rules, and bounded live-test verification.

## Core safety and authorization rules

- **Human approves prompts**: The user must approve every expected CLI
  authorization prompt (desktop app, PolKit, Touch ID, Windows Hello) themselves.
  Never enter credentials or biometrics, automate unlock, disable desktop
  integration or security controls, extend TTLs, remove `--cache=false`, or skip
  live authorization checks as a workaround.
- **Minimal, announced calls**: Minimize the number of `op` calls and state the
  expected count and nature before running live queries. Never run retry loops.
  Stop on ambiguity, auth failure, or unexpected prompts, or coordinate explicit
  supervised approval before continuing.
- **Scoped authorization**: Approving a single CLI prompt or diagnostic check
  does **not** by itself authorize subsequent `op` queries; ongoing task
  authorization must exist separately for the current scope.
- **Metadata vs. secret retrieval**:
  - Explicitly requested, scoped read-only metadata queries are allowed without
    treating them as authorization to read secrets. Still treat raw vault/item
    lists, account identifiers, and metadata exports as sensitive — never dump
    them into chat or logs.
  - Do not list items, read secret fields, fetch OTPs, or touch the clipboard
    unless explicitly requested for that scope.
  - When secret use is explicitly authorized, prefer `op run -- <command>` to
    pass only the needed secret references to a trusted consumer; never place
    secret values in chat, logs, or process argv. Do not claim `op run` masking
    prevents consumer-side logging or eliminates all exposure risk.
- **No speculative harnesses**: Do not build or run a speculative benchmark or
  test harness just to perform or verify a normal CLI command.

## Account selection and auth contexts

- **`--account` and `OP_ACCOUNT`**: Per `op --help`, `--account` (and
  `OP_ACCOUNT`) accepts account shorthand, sign-in address, account ID, or user
  ID. Pinning by user UUID is supported; do not "fix" auth failures by dropping
  the pin or substituting another identity.
- **Distinct identity scopes**: `account_uuid` and `user_uuid` identify different
  scopes. Preserve both without conflating or overwriting either.
- **Automatic default mode**: An empty configured account together with an absent
  `OP_ACCOUNT` is a valid automatic mode. Do not invent a mandatory selector.
- **Graphical session alignment**: Under desktop integration, effective
  `OP_ACCOUNT` presence matters and must match the actual graphical session
  environment. Check presence/alignment without dumping environment variables or
  tokens.
- **Service accounts**: Service accounts are a separate auth path (for example
  `OP_SERVICE_ACCOUNT_TOKEN`). Check only whether the token is set or unset;
  never print or log its value.
- **Separate auth contexts**: An agent's process context can differ from the
  user's interactive terminal. A direct `op vault list` succeeding in the user's
  terminal does not prove that a helper call such as
  `op vault list --format=json --cache=false --account="$verified_user_id"` is
  authenticated; `--cache=false` calls may still require manual authorization.
  Compare contexts only with minimal, controlled calls within an approved scope.

## Safe diagnostic commands

Choose **one** matching form below (automatic vs. account-pinned are
alternatives; do not run both back-to-back unless a controlled comparison was
explicitly approved):

```sh
# Automatic mode (when no account is pinned and OP_ACCOUNT is unset):
op vault list --format=json --cache=false >/dev/null

# Account-pinned alternative (populate verified_selector privately first):
op vault list --format=json --cache=false --account="$verified_selector" >/dev/null
```

- In the **user's own interactive terminal**, discarding sensitive JSON stdout
  (`>/dev/null`) while letting raw stderr appear locally is acceptable.
- When an **agent** invokes `op` or a wrapper, discard child stdout (or parse
  strictly in memory without printing) and emit only fixed, sanitized outcomes
  to chat/logs — never raw stderr or raw JSON. If automated diagnostics are
  retained, restrict them to an in-memory allowlist or bounded private `0600`
  files without swallowing runner failures blindly.

## Common pitfalls

- **`op whoami` is not a universal login gate**: Under desktop app integration,
  `op whoami` can fail even while `op account list` fallback and a fresh
  `op vault list` succeed.
- **Generic `"locked"` errors**: Helper errors reported as `"locked"` often wrap
  generic non-zero `op vault list` exits or timeouts; they are not proof that
  the OS session or 1Password app is locked.
- **OS unlock ≠ 1Password authorization**: An unlocked desktop session does not
  imply 1Password CLI authorization. Distinguish OS lock state from CLI auth
  state, and do not request or repeat unlock actions when state is unknown.
- **Wrapper cache vs. CLI authorization**: In wrappers that cache item metadata
  while enforcing live vault checks (such as 1Passchy's `index` contract), a
  warm cache hit can still require fresh CLI authorization and trigger a prompt.
  That contract is wrapper-specific, not universal to every `op` subcommand.
