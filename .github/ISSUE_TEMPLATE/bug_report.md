---
name: Bug report
about: Report a reproducible YAML parser bug, false positive/negative, or safety issue in actiongate
title: "[bug] "
labels: bug
---

## Summary
A concise description of the unexpected behavior.

## Minimal Synthetic Reproduction
Provide a minimal synthetic GitHub Actions workflow YAML snippet (no real secrets, private repos, or host user paths) and the exact `actiongate` command:

```bash
PYTHONPATH=src python -B -m actiongate scan ...
```

## Expected vs Actual Behavior
- **Expected** (including exit code `0` / `1` / `2` and rule IDs `AC101`–`AC303`):
- **Actual**:

## Environment
- OS:
- Python version:
- `actiongate --version`:
