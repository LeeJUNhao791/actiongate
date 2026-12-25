"""Shared data models for actiongate's static GitHub Actions AI-agent workflow analysis."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class TriggerSpec:
    """Normalized workflow `on:` trigger declaration."""

    event_name: str
    types: tuple[str, ...] = ()
    line: int = 1


@dataclass(frozen=True)
class StepSpec:
    """Normalized GitHub Actions job step."""

    index: int
    step_id: str
    name: str
    line: int
    end_line: int
    uses: str | None = None
    uses_line: int | None = None
    run: str | None = None
    run_line: int | None = None
    if_expr: str | None = None
    if_line: int | None = None
    env: dict[str, tuple[str, int]] = field(default_factory=dict)
    with_map: dict[str, tuple[str, int]] = field(default_factory=dict)


@dataclass(frozen=True)
class JobSpec:
    """Normalized GitHub Actions workflow job."""

    job_id: str
    line: int
    runs_on: str | None = None
    if_expr: str | None = None
    if_line: int | None = None
    has_permissions_key: bool = False
    permissions_mode: str | None = None  # "read-all" | "write-all" | "mapping" | "empty" | None
    permissions_map: dict[str, tuple[str, int]] = field(default_factory=dict)
    permissions_line: int | None = None
    env: dict[str, tuple[str, int]] = field(default_factory=dict)
    uses_reusable: str | None = None
    secrets_raw: str | None = None
    secrets_line: int | None = None
    secrets_map: dict[str, tuple[str, int]] = field(default_factory=dict)
    steps: tuple[StepSpec, ...] = ()


@dataclass(frozen=True)
class WorkflowFile:
    """Normalized parsed GitHub Actions workflow file."""

    rel_path: str
    sha256: str
    size_bytes: int
    line_count: int
    raw_text: str
    name: str | None = None
    triggers: tuple[TriggerSpec, ...] = ()
    has_top_permissions_key: bool = False
    top_permissions_mode: str | None = None
    top_permissions_map: dict[str, tuple[str, int]] = field(default_factory=dict)
    top_permissions_line: int | None = None
    top_env: dict[str, tuple[str, int]] = field(default_factory=dict)
    jobs: tuple[JobSpec, ...] = ()


@dataclass(frozen=True)
class Finding:
    """Deterministic static security finding emitted by AC1xx-AC3xx rules."""

    rule_id: str
    rule_name: str
    family: str
    severity: str  # high | medium | low
    confidence: str  # high | medium
    blocking: bool
    file_path: str
    line: int
    location: str
    target_symbol: str
    message: str
    snippet: str
    detail: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
