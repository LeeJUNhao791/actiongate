"""End-to-end offline read-only scanner orchestrating discovery, YAML parsing, and AC1xx-AC3xx evaluation."""

from __future__ import annotations

from pathlib import Path
import time
from typing import Any

from actiongate import __version__
from actiongate.errors import UnableError
from actiongate.models import Finding, SEVERITY_RANK
from actiongate.rules import evaluate_workflow
from actiongate.safety import (
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_FILE_BYTES,
    collect_workflow_files,
    decode_utf8_source,
    format_display_path,
    redact_data,
)
from actiongate.yaml_parser import parse_workflow


def scan_target(
    raw_target: str | Path,
    *,
    fail_on: str = "medium",
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> dict[str, Any]:
    """Run actiongate offline static security gate on a repo root, workflows dir, or single YAML file."""
    if fail_on not in SEVERITY_RANK:
        raise UnableError(
            "E_INVALID_ARGS",
            f"Unsupported --fail-on value `{fail_on}`. Choose from: high, medium, low.",
        )

    t0 = time.perf_counter()
    target_path, target_kind, collected = collect_workflow_files(
        raw_target,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
    )

    all_findings: list[Finding] = []
    fingerprints: list[dict[str, Any]] = []
    total_bytes = 0
    total_jobs = 0
    total_steps = 0
    total_ai_jobs = 0
    total_ai_steps = 0

    for _, rel_path, raw_bytes, digest in collected:
        total_bytes += len(raw_bytes)
        text = decode_utf8_source(raw_bytes, rel_path)
        wf = parse_workflow(text, rel_path=rel_path, sha256=digest, size_bytes=len(raw_bytes))
        wf_findings, wf_metrics = evaluate_workflow(wf, fail_on=fail_on)
        all_findings.extend(wf_findings)
        total_jobs += wf_metrics["jobs_scanned"]
        total_steps += wf_metrics["steps_scanned"]
        total_ai_jobs += wf_metrics["ai_agent_jobs"]
        total_ai_steps += wf_metrics["ai_agent_steps"]
        fingerprints.append(
            {
                "path": format_display_path(rel_path),
                "size_bytes": len(raw_bytes),
                "sha256": digest,
            }
        )

    all_findings.sort(
        key=lambda f: (
            f.file_path,
            f.line,
            -SEVERITY_RANK.get(f.severity, 0),
            f.rule_id,
            f.target_symbol,
        )
    )

    counts_by_rule: dict[str, int] = {}
    counts_by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    blocking_count = 0
    for item in all_findings:
        counts_by_rule[item.rule_id] = counts_by_rule.get(item.rule_id, 0) + 1
        counts_by_severity[item.severity] = counts_by_severity.get(item.severity, 0) + 1
        if item.blocking:
            blocking_count += 1

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    status = "fail" if blocking_count > 0 else "pass"
    exit_code = 1 if blocking_count > 0 else 0

    report: dict[str, Any] = {
        "schema_version": "1.0",
        "tool": "actiongate",
        "actiongate_version": __version__,
        "target": format_display_path(target_path),
        "target_kind": target_kind,
        "fail_on": fail_on,
        "status": status,
        "exit_code": exit_code,
        "elapsed_ms": elapsed_ms,
        "stats": {
            "workflows_scanned": len(collected),
            "bytes_read": total_bytes,
            "jobs_scanned": total_jobs,
            "steps_scanned": total_steps,
            "ai_agent_jobs": total_ai_jobs,
            "ai_agent_steps": total_ai_steps,
        },
        "summary": {
            "finding_count": len(all_findings),
            "blocking_count": blocking_count,
            "counts_by_severity": counts_by_severity,
            "counts_by_rule": dict(sorted(counts_by_rule.items())),
        },
        "input_fingerprints": fingerprints,
        "findings": [f.to_dict() for f in all_findings],
    }
    return redact_data(report, scrub_secret_tokens=True)
