# Changelog

All notable changes to `actiongate` are documented in this file.

## [0.1.0-preview.1] - 2026-12-25

### Added
- **Pure Python 3.11+ stdlib CLI** (`actiongate scan`, `actiongate --version` -> `actiongate 0.1.0rc1`) with zero third-party runtime dependencies (no PyYAML), 100% offline read-only execution, and strict `0` / `1` / `2` exit codes.
- **Pure-stdlib indentation-aware GitHub Actions YAML & `${{ ... }}` expression analyzer**:
  - Parses block mappings, block sequences, same-indent sequences under keys, inline mapping items (`- key: val`), block scalars (`|`, `|-`, `|+`, `>`, `>-`, `>+`), single/multi-line flow collections (`[...]`, `{...}`), and quoted scalars with exact 1-based line numbers while avoiding YAML 1.1 `on:` boolean traps.
  - Fails closed (`E_MALFORMED_YAML`, exit `2`) on tab indentation, unclosed quotes/brackets, non-mapping roots, or broken structural blocks.
  - Extracts dotted/bracketed `${{ ... }}` contexts, propagates intra-job taint through `$GITHUB_OUTPUT` / `steps.<id>.outputs.*`, and strictly verifies `author_association` allowlists (`OWNER`/`MEMBER`/`COLLABORATOR`) while rejecting weak checks (`!= 'NONE'`, `CONTRIBUTOR`) and `||` bypass branches.
- **`AC1xx` PromptPwnd Untrusted-Input Flow rules**:
  - `AC101` (`high`): Direct interpolation of attacker-controllable GitHub event context (`issue.title/body`, `comment.body`, `pull_request.title/body/head.ref`, `review.body`, `discussion.title/body`, or tainted step outputs) into AI agent prompts, args, or CLI `run:` steps on external triggers without a strict `author_association` gate.
  - `AC102` (`medium`): Indirect consumption of untrusted `github.event.*` text via `env:` in an AI agent step without an `author_association` gate or explicit untrusted-data prompt boundary.
- **`AC2xx` Agentic CI Blast Radius & Over-Privileged Tool Scope rules**:
  - `AC201` (`high`): Excessive permissions (`write-all` or `contents: write` / `packages: write` / `id-token: write` / `actions: write` / `security-events: write`) or omitted top-level/job-level `permissions:` block on AI agent jobs.
  - `AC202` (`high`): High-value publish/cloud/admin/signing secrets (`NPM_TOKEN`, `PYPI_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `GCP_*`, `DOCKER_*`, `GH_PAT`, `ADMIN_TOKEN`, `SIGNING_KEY`) or `secrets: inherit` mounted into AI agent jobs/steps.
  - `AC203` (`high`): Dangerous unrestricted tool permissions or approval-bypass flags (`Bash(*)`, `Bash(gh *)`, `Bash(curl *)`, `--dangerously-skip-permissions`, `--yolo`, `--approval-mode=yolo`, `WebFetch`, `--mcp-config`, `mcp_config`), while safely ignoring deny-list keys (`disallowed_tools`).
- **`AC3xx` Dangerous Checkout & AI Action Supply-Chain Pinning rules**:
  - `AC301` (`high`): `pull_request_target` workflows checking out untrusted PR head refs (`head.sha`, `head.ref`, `github.head_ref`) in jobs running AI agents or repository scripts.
  - `AC302` (`medium`): Third-party AI agent actions using floating branches/tags (`@main`, `@master`, `@v1`, `@beta`) instead of pinned 40-character hexadecimal commit SHAs.
  - `AC303` (`high`): Hidden BiDi override/isolate controls, zero-width characters, and Unicode Tag smuggling in workflow YAML, safely escaped in report snippets.
- **Hardened CI reporting, safety & pure-stdlib visual demo**:
  - Create-only `--out <new-dir>` writing `report.json`, `report.md`, and zero-script CSP `report.html` (`script-src 'none'`, HTML-escaped).
  - Mixed-slash-safe host-path redaction (`<USER_HOME>`) and secret-prefix scrubbing (`<REDACTED_SECRET>`).
  - Bundled synthetic `examples/vulnerable-workflows/` and `examples/hardened-workflows/`, offline demo runner with pure-stdlib 15-second terminal GIF & overview SVG generation, and comprehensive unit test suite.
