# Security Policy

## Scope

`actiongate` is an offline, strictly read-only deterministic static security gate for GitHub Actions AI Coding Agent workflows (`anthropics/claude-code-action`, `google-github-actions/run-gemini-cli`, `openai/codex-action`, `github/copilot-*`, and `cline`/`aider`/`opencode` CLI steps). It uses only the Python 3.11+ standard library (no PyYAML), makes zero network or LLM calls, never executes scanned workflow scripts, and never modifies input files.

### Security Guarantees & Known Boundaries

- **Fail-closed input bounds & YAML validation**: Scans enforce `--max-files` (default `500`), `--max-file-bytes` (default `2 MiB`), and a `16 MiB` cumulative read cap. Binary/NUL-byte files, invalid UTF-8, tab-indented or malformed YAML, and targets with zero `.yml`/`.yaml` workflows fail closed with exit code `2`.
- **Path traversal, symlink & create-only guards**: Scan targets, `.github/workflows`, individual workflow files, and `--out` directories reject `..` traversal, POSIX symlinks, and Windows reparse points/junctions (`exit 2`). `--out <new-dir>` strictly refuses any existing directory or file (`E_OUTPUT_EXISTS`) using `O_CREAT | O_EXCL`.
- **Mandatory redaction & zero-script CSP HTML**: All outputs (`stdout`, `stderr`, `report.json`, `report.md`, `report.html`) redact OS user home paths (including mixed-slash Windows paths such as `C:\Users/name`, `C:\Users\name`, `/Users/name`, `/home/name`) to `<USER_HOME>`, scrub secret prefixes (`ghp_*`, `github_pat_*`, `sk-*`, `AKIA*`, `ASIA*`, `AIza*`, `npm_*`, `pypi-AgEI*`, `hf_*`, `xoxb-*`, `glpat-*`) to `<REDACTED_SECRET>`, escape hidden BiDi/zero-width Unicode codepoints and HTML entities, and enforce `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';` in `report.html`.
- **Static analysis boundary**: `actiongate` audits workflow YAML definitions offline and does not inspect remote reusable workflow implementations hosted in external repositories or dynamic runtime repository/org settings.

## Reporting a Vulnerability

Please report YAML parser bypasses, false negatives in `author_association` trust-gate evaluation, symlink/path-traversal escapes, HTML escaping bugs, or redaction leaks via GitHub Security Advisories with a minimal synthetic YAML reproduction containing no real credentials, private repositories, or host user paths.
