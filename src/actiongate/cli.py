"""CLI entrypoint implementing actiongate's strict 0 / 1 / 2 exit contract."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from actiongate import __version__
from actiongate.errors import ActiongateError, UnableError
from actiongate.reporter import (
    render_report_html,
    render_report_json,
    render_report_markdown,
    render_report_text,
    write_report_bundle,
)
from actiongate.safety import (
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_FILE_BYTES,
    preflight_output_dir,
    redact_text,
)
from actiongate.scanner import scan_target


class _StrictArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise UnableError("E_INVALID_ARGS", message)


def _ensure_utf8_stdio() -> None:
    """Enforce UTF-8 stdout/stderr cleanly on Windows without breaking in-memory test streams."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _build_parser() -> argparse.ArgumentParser:
    parser = _StrictArgumentParser(
        prog="actiongate",
        description=(
            "Offline deterministic static security gate for GitHub Actions AI Coding Agent workflows — "
            "catching PromptPwnd untrusted-input injection, over-privileged tool/permission scopes, "
            "and pull_request_target supply-chain traps."
        ),
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print actiongate version and exit 0.",
    )
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser(
        "scan",
        help="Statically scan a repository root, workflows directory, or single workflow YAML file (read-only).",
    )
    scan_p.add_argument(
        "path",
        help="Repository root (containing .github/workflows/), workflows directory, or single .yml/.yaml file.",
    )
    scan_p.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json", "markdown", "html"),
        default="text",
        help="Stdout report format (default: text; --out always writes report.json, report.md, report.html).",
    )
    scan_p.add_argument(
        "--out",
        dest="out_dir",
        default=None,
        help="Optional brand-new output directory for create-only report.json, report.md, and report.html.",
    )
    scan_p.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=("high", "medium", "low"),
        default="medium",
        help="Minimum severity that triggers exit 1 (default: medium).",
    )
    scan_p.add_argument(
        "--max-files",
        dest="max_files",
        type=int,
        default=DEFAULT_MAX_FILES,
        help=f"Maximum workflow files inspected per scan (default: {DEFAULT_MAX_FILES}).",
    )
    scan_p.add_argument(
        "--max-file-bytes",
        dest="max_file_bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Maximum size per workflow file in bytes (default: {DEFAULT_MAX_FILE_BYTES}).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_utf8_stdio()
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
        if args.version:
            sys.stdout.write(f"actiongate {__version__}\n")
            return 0
        if args.command != "scan":
            raise UnableError("E_INVALID_ARGS", "Expected subcommand `scan` or `--version`.")

        if args.out_dir is not None:
            preflight_output_dir(args.out_dir)

        report = scan_target(
            args.path,
            fail_on=args.fail_on,
            max_files=args.max_files,
            max_file_bytes=args.max_file_bytes,
        )

        written: dict[str, str] | None = None
        if args.out_dir is not None:
            written = write_report_bundle(report, args.out_dir)
            report["reports_written"] = written

        fmt = args.output_format
        if fmt == "json":
            sys.stdout.write(render_report_json(report))
        elif fmt == "markdown":
            sys.stdout.write(render_report_markdown(report))
        elif fmt == "html":
            sys.stdout.write(render_report_html(report))
        else:
            sys.stdout.write(render_report_text(report, written))
        return int(report["exit_code"])
    except ActiongateError as exc:
        safe_msg = redact_text(exc.message, scrub_secret_tokens=True)
        sys.stderr.write(f"{exc.code}: {safe_msg}\n")
        return exc.exit_code
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code


if __name__ == "__main__":
    raise SystemExit(main())
