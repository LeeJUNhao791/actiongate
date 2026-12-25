# Contributing to actiongate

Thank you for helping secure GitHub Actions AI Coding Agent workflows against PromptPwnd injection, over-privileged tool/permission scopes, and `pull_request_target` supply-chain traps.

## Ground Rules

1. **Zero third-party runtime dependencies**: keep `src/actiongate/` and `examples/run_demo.py` strictly on the Python 3.11+ standard library (no PyYAML, no Pillow, no runtime pip packages).
2. **100% offline & strictly read-only core**: `scan` must never invoke LLMs, execute workflow commands, make network calls, or mutate scanned repositories.
3. **Fail-closed safety guards**: enforce `--max-files` and `--max-file-bytes`, reject `..` path traversal, POSIX symlinks, Windows reparse points/junctions, and malformed YAML (`exit 2`), and keep `--out` strictly create-only (`E_OUTPUT_EXISTS`).
4. **Mandatory redaction & synthetic fixtures**: never commit real host paths, live credentials, or private workflows in `examples/` or `tests/`. Keep fixtures minimal, synthetic, and reproducible.

## Running Verification Locally

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```
