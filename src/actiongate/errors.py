"""Typed error hierarchy for actiongate's strict three-state exit contract (0 / 1 / 2)."""

from __future__ import annotations


class ActiongateError(Exception):
    """Base error carrying a machine-readable error code and CLI exit code."""

    exit_code: int = 2

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class UnableError(ActiongateError):
    """Invalid args, missing/unsafe target, symlink escape, malformed YAML, or existing --out (exit 2)."""

    exit_code = 2
