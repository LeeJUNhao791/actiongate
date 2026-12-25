# actiongate

[![CI](https://github.com/LeeJUNhao791/actiongate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/actiongate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/actiongate?include_prereleases)](https://github.com/LeeJUNhao791/actiongate/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

**Offline deterministic static security gate for GitHub Actions AI Coding Agent workflows — catching "PromptPwnd" untrusted-input injection, over-privileged tool/permission scopes, and `pull_request_target` supply-chain traps in milliseconds with zero PyYAML and zero third-party runtime dependencies.**

> Preview release (`v0.1.0-preview.1` / PEP 440 `0.1.0rc1`): install from source in a fresh virtual environment (`pip install --no-deps -e .`). `actiongate --version` prints `actiongate 0.1.0rc1`.

*Pure Python 3.11+ standard library &middot; Zero PyYAML / zero runtime deps &middot; 100% offline strictly read-only &middot; Cross-platform (Linux, macOS, Windows)*

[Offline demo output](docs/assets/actiongate-demo-transcript.txt) &middot; [Demo runner](examples/run_demo.py) — *15-second terminal GIF and overview SVG are rendered purely with Python's standard library from real offline CLI runs against synthetic bundled workflows ([`examples/vulnerable-workflows/`](examples/vulnerable-workflows/) vs [`examples/hardened-workflows/`](examples/hardened-workflows/)) using harmless placeholder tokens, never private repos or live CI runs.*

![actiongate 15-second offline GitHub Actions AI Coding Agent security gate demo](docs/assets/actiongate-demo.gif)

![actiongate catches PromptPwnd injection, write-all permissions, secret leaks, unrestricted tools, and PR head checkout vs hardened pass overview](docs/assets/actiongate-demo.svg)

---

## Why `actiongate`?

Teams are rapidly wiring AI coding agents — `anthropics/claude-code-action`, `google-github-actions/run-gemini-cli`, `openai/codex-action`, `github/copilot-*`, and `cline` / `aider` / `opencode` CLIs — directly into GitHub Actions workflows. One careless workflow turns any public issue, PR description, or comment into remote code execution and secret exfiltration ("PromptPwnd"): untrusted `${{ github.event.comment.body }}` or `${{ github.event.issue.body }}` flows straight into an AI prompt without an `author_association` trust gate; jobs omit `permissions:` or declare `permissions: write-all`; high-value publish and cloud secrets (`NPM_TOKEN`, `PYPI_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `GH_PAT`, `SIGNING_KEY`, or `secrets: inherit`) sit in the agent environment; unrestricted tool flags (`Bash(*)`, `Bash(gh *)`, `Bash(curl *)`, `--dangerously-skip-permissions`, `--yolo`, `WebFetch`, `--mcp-config`) hand attackers full shell and network control; `pull_request_target` checks out untrusted PR head commits; and AI actions float on mutable `@main` or `@beta` refs.

`actiongate` enforces a fast, deterministic, read-only offline gate using only the Python 3.11+ standard library (with its own indentation-aware GitHub Actions YAML & `${{ ... }}` expression analyzer):

1. **`AC1xx` PromptPwnd Untrusted-Input Flow** — Detects AI coding-agent actions and CLI invocations, tracks intra-job taint through `$GITHUB_OUTPUT` / `steps.<id>.outputs.*`, blocks direct interpolation of external `github.event.*` text into prompts/args/`run:` lacking a strict `OWNER`/`MEMBER`/`COLLABORATOR` `author_association` gate (`AC101`), and flags indirect untrusted `env:` feeds lacking a trust gate or explicit untrusted-data prompt boundary (`AC102`).
2. **`AC2xx` Agentic CI Blast Radius & Tool Scopes** — Flags `permissions: write-all`, high-risk write scopes (`contents`, `packages`, `id-token`, `actions`, `security-events`), or omitted `permissions:` on AI agent jobs (`AC201`); catches high-value publish/cloud/admin/signing secrets or `secrets: inherit` mounted into AI agent steps (`AC202`); and blocks unrestricted tool allowlists or approval bypasses (`Bash(*)`, `Bash(gh *)`, `Bash(curl *)`, `--dangerously-skip-permissions`, `--yolo`, `--approval-mode=yolo`, `WebFetch`, `--mcp-config`) while respecting deny-lists such as `disallowed_tools` (`AC203`).
3. **`AC3xx` Dangerous Checkout & Supply-Chain Pinning** — Catches `pull_request_target` workflows checking out untrusted PR head refs (`head.sha`, `head.ref`, `github.head_ref`) alongside AI agents or repository scripts (`AC301`), flags third-party AI agent actions pinned to floating branches/tags (`@main`, `@master`, `@v1`, `@beta`) instead of 40-char commit SHAs (`AC302`), and detects hidden BiDi/zero-width/Unicode-tag spoofing characters in workflow YAML (`AC303`).

---

## 15-Second Quickstart

### Run without installing

```bash
PYTHONPATH=src python -B -m actiongate --version
python -B examples/run_demo.py
```

### Install from editable checkout

```bash
python -m pip install --no-deps -e .
actiongate --version
```

### Core CLI Workflow

```bash
# 1. Catch AC101-AC302 on the synthetic vulnerable repo (exits 1) + create-only report bundle
actiongate scan examples/vulnerable-workflows --out ./actiongate-report

# 2. Verify the hardened synthetic workflow passes cleanly (exits 0)
actiongate scan examples/hardened-workflows

# 3. Scan a workflows dir or single YAML file, adjust --fail-on, or emit JSON / Markdown / HTML
actiongate scan .github/workflows --fail-on high --format json
actiongate scan .github/workflows/ci.yml --format markdown
```

---

## Deterministic Rule Table (`AC101`–`AC303`)

| Rule ID | Family | Severity | What It Catches |
| :---: | :---: | :---: | :--- |
| `AC101` | `AC1xx` | high | External-trigger workflow (`issues`, `issue_comment`, `pull_request_target`, `pull_request_review_comment`, `discussion`, `discussion_comment`, `workflow_run`) interpolates untrusted `github.event.*` or tainted step outputs directly into an AI agent prompt/args/`run:` without an `OWNER`/`MEMBER`/`COLLABORATOR` `author_association` gate. |
| `AC102` | `AC1xx` | medium | AI agent step consumes untrusted `github.event.*` text indirectly via `env:` without an `author_association` trust gate or explicit untrusted-data prompt boundary. |
| `AC201` | `AC2xx` | high | Job containing an AI agent step declares `permissions: write-all`, grants high-risk write scopes (`contents`, `packages`, `id-token`, `actions`, `security-events`), or omits both workflow-level and job-level `permissions:` blocks. |
| `AC202` | `AC2xx` | high | AI agent job/step mounts high-value publish/cloud/admin/signing secrets (`NPM_TOKEN`, `PYPI_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `GCP_*`, `DOCKER_*`, `GH_PAT`, `ADMIN_TOKEN`, `SIGNING_KEY`) or declares `secrets: inherit`. |
| `AC203` | `AC2xx` | high | AI agent step grants dangerous unrestricted tool permissions or approval-bypass flags (`Bash(*)`, `Bash(gh *)`, `Bash(curl *)`, `--dangerously-skip-permissions`, `--yolo`, `--approval-mode=yolo`, `WebFetch`, `--mcp-config`, `mcp_config`). |
| `AC301` | `AC3xx` | high | `pull_request_target` workflow runs `actions/checkout` with an explicit untrusted PR head ref (`head.sha`, `head.ref`, `github.head_ref`) in a job that runs an AI agent or executes repository scripts. |
| `AC302` | `AC3xx` | medium | Third-party AI agent action (`uses: owner/action@ref`) uses a floating branch or tag (`@main`, `@master`, `@v1`, `@beta`) instead of an immutable 40-character hexadecimal commit SHA. |
| `AC303` | `AC3xx` | high | Hidden BiDi override/isolate controls, zero-width characters, embedded BOM, or Unicode Tag smuggling characters in workflow YAML comments, prompts, or expressions. |

---

## CLI Reference & Three-State Exit Contract

| Command | Purpose | Key Flags |
| --- | --- | :--- |
| `actiongate scan <target-path>` | Read-only offline static scan of a repository root (`.github/workflows/`), workflows directory, or single `.yml`/`.yaml` file | `--format text\|json\|markdown\|html`, `--out <new-dir>`, `--fail-on high\|medium\|low`, `--max-files 500`, `--max-file-bytes 2097152` |
| `actiongate --version` | Print installed PEP 440 version (`actiongate 0.1.0rc1`) and exit `0` | — |

### Three-State Exit Contract

| Exit | Status | Meaning |
| :---: | :---: | :--- |
| `0` | `pass` | Zero blocking findings at or above `--fail-on` (or `--version` succeeded). |
| `1` | `fail` | Workflow(s) scanned; at least one `AC101`–`AC303` finding met or exceeded `--fail-on`. |
| `2` | `unable` | Invalid CLI args, missing/empty/non-YAML target, zero workflow files found, oversized/binary file, `..` path traversal, symlink/Windows reparse point escape, malformed YAML (`E_MALFORMED_YAML`), or existing `--out` path (`E_OUTPUT_EXISTS`). |

---

## Honest Offline Boundaries & Security Guarantees

- **Static workflow YAML analysis vs remote reusable workflows**: `actiongate` analyzes local `.yml`/`.yaml` files offline with zero network calls and zero PyYAML. It does not fetch external reusable workflow bodies across GitHub or inspect repository/organization UI settings (such as branch protection or default `GITHUB_TOKEN` org policies).
- **Synthetic bundled fixtures & pure-stdlib visual assets**: [`examples/vulnerable-workflows/`](examples/vulnerable-workflows/), [`examples/hardened-workflows/`](examples/hardened-workflows/), the transcript, SVG, and 15-second GIF are built locally via [`examples/run_demo.py`](examples/run_demo.py) using only the Python 3.11+ standard library and harmless synthetic tokens (`ghp_syntheticDemoToken000000`, scrubbed to `<REDACTED_SECRET>` in every report) — zero real credentials, private workflows, or host paths.
- **Fail-closed safety & create-only reports**: Enforces bounded file counts and byte caps, refuses `..` traversal and POSIX symlinks / Windows reparse points (`exit 2`), fails closed on malformed/tab-indented YAML (`E_MALFORMED_YAML`), and writes `--out <new-dir>` (`report.json`, `report.md`, `report.html`) strictly create-only (`O_CREAT | O_EXCL`).
- **Mandatory redaction & zero-script CSP HTML**: Automatically redacts OS user home paths (including mixed-slash Windows paths like `C:\Users/name`) to `<USER_HOME>` and secret prefixes to `<REDACTED_SECRET>` across stdout, stderr, JSON, Markdown, and zero-script CSP-hardened HTML (`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';`), with full HTML entity and hidden-Unicode escaping.

---

## Verification

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [CHANGELOG.md](CHANGELOG.md), and [LICENSE](LICENSE).
