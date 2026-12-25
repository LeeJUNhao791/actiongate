---
name: Feature request
about: Suggest a new AI coding-agent workflow detection rule or parser improvement aligned with actiongate's zero-dependency design
title: "[feat] "
labels: enhancement
---

## Problem Statement
Describe the GitHub Actions AI Coding Agent security gap (PromptPwnd vector, new agent action/CLI, permission/secret scope, or supply-chain check).

## Proposed CLI / Rule Design
Include proposed rule ID (`AC1xx` / `AC2xx` / `AC3xx`), severity, exit codes (`0` / `1` / `2`), and remediation guidance.

## Scope Check
- [ ] Works 100% offline with Python 3.11+ standard library only (zero PyYAML, zero pip runtime deps).
- [ ] Preserves fail-closed path/symlink/size/YAML bounds, create-only `--out` safety, and `<USER_HOME>` + `<REDACTED_SECRET>` redaction.
- [ ] Includes synthetic unit tests with zero real credentials or private workflows.
