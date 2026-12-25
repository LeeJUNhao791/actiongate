"""Fail-closed safety guards, workflow discovery, create-only outputs, and mandatory redaction."""

from __future__ import annotations

from functools import lru_cache
import hashlib
import os
from pathlib import Path
import re
import stat
from typing import Any

from actiongate.errors import UnableError

DEFAULT_MAX_FILES = 500
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per workflow file
DEFAULT_MAX_TOTAL_BYTES = 16 * 1024 * 1024  # 16 MiB cumulative read cap

WORKFLOW_EXTENSIONS: frozenset[str] = frozenset({".yml", ".yaml"})

_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

# Mixed-slash safe host user-home path patterns (Windows + macOS + Linux).
_HOST_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)[A-Za-z]:[\\/]Users[\\/][^\\/\s\"',;<>|]+"),
    re.compile(r"(?i)[A-Za-z]:[\\/]Documents and Settings[\\/][^\\/\s\"',;<>|]+"),
    re.compile(r"/Users/[^\\/\s\"',;<>|]+"),
    re.compile(r"/home/[^\\/\s\"',;<>|]+"),
)

_SECRET_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9-])("
    r"github_pat_[A-Za-z0-9_]{6,}|"
    r"gh[pousr]_[A-Za-z0-9_]{6,}|"
    r"glpat-[A-Za-z0-9_-]{6,}|"
    r"sk-[A-Za-z0-9._-]{6,}|"
    r"npm_[A-Za-z0-9]{16,}|"
    r"pypi-AgEI[A-Za-z0-9_-]{10,}|"
    r"hf_[A-Za-z0-9]{8,}|"
    r"AKIA[0-9A-Z]{8,}|"
    r"ASIA[0-9A-Z]{8,}|"
    r"AIza[0-9A-Za-z_-]{8,}|"
    r"xox[baprs]-[0-9A-Za-z-]{6,}"
    r")(?![A-Za-z0-9_-])"
)


@lru_cache(maxsize=1)
def _runtime_home_regex() -> re.Pattern[str] | None:
    """Compile a mixed-slash-safe regex matching the current runtime user home path."""
    try:
        home = Path.home()
    except RuntimeError:
        return None
    raw = str(home).rstrip("\\/")
    if len(raw) < 4:
        return None
    parts = [p for p in re.split(r"[\\/]+", raw) if p]
    if not parts:
        return None
    prefix = r"[\\/]" if raw.startswith(("/", "\\")) else ""
    pattern_str = prefix + r"[\\/]+".join(re.escape(part) for part in parts)
    flags = re.IGNORECASE if os.name == "nt" else 0
    return re.compile(pattern_str, flags)


def redact_host_paths(text: str) -> str:
    """Replace OS user home paths (including mixed-slash Windows paths) with `<USER_HOME>`."""
    out = text
    runtime_re = _runtime_home_regex()
    if runtime_re is not None:
        out = runtime_re.sub("<USER_HOME>", out)
    for pattern in _HOST_PATH_PATTERNS:
        out = pattern.sub("<USER_HOME>", out)
    return out


def scrub_secrets(text: str) -> str:
    """Replace recognized secret prefixes with `<REDACTED_SECRET>`."""
    if len(text) < 8:
        return text
    return _SECRET_PREFIX_RE.sub("<REDACTED_SECRET>", text)


def redact_text(text: str, scrub_secret_tokens: bool = True) -> str:
    """Deterministically redact host user paths and secret tokens from a string."""
    out = redact_host_paths(text)
    if scrub_secret_tokens:
        out = scrub_secrets(out)
    return out


def redact_data(value: Any, scrub_secret_tokens: bool = True) -> Any:
    """Recursively redact strings in JSON-compatible Python data structures."""
    if isinstance(value, str):
        return redact_text(value, scrub_secret_tokens=scrub_secret_tokens)
    if isinstance(value, list):
        return [redact_data(item, scrub_secret_tokens=scrub_secret_tokens) for item in value]
    if isinstance(value, dict):
        return {
            (redact_text(k, scrub_secret_tokens=scrub_secret_tokens) if isinstance(k, str) else k): redact_data(
                v, scrub_secret_tokens=scrub_secret_tokens
            )
            for k, v in value.items()
        }
    return value


def format_display_path(path: Path | str) -> str:
    """Format a path safely for CLI output and reports with host-path & secret redaction."""
    raw = path.as_posix() if isinstance(path, Path) else str(path).replace("\\", "/")
    return redact_text(raw, scrub_secret_tokens=True)


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def is_workflow_file(path: Path) -> bool:
    """Return True if path has a GitHub Actions YAML extension (`.yml` or `.yaml`)."""
    return path.suffix.lower() in WORKFLOW_EXTENSIONS


def is_symlink_or_reparse_point(path: Path) -> bool:
    """Return True if path is a POSIX symlink or Windows reparse point/junction."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _WIN_REPARSE_ATTR)


def reject_path_traversal(raw_path: str | Path, label: str = "path") -> Path:
    """Reject empty strings, NUL bytes, and explicit `..` traversal components."""
    text = str(raw_path)
    if not text or "\x00" in text:
        raise UnableError("E_PATH_TRAVERSAL", f"Invalid empty or NUL-containing {label}.")
    segments = [seg for seg in re.split(r"[\\/]+", text) if seg]
    if ".." in segments:
        raise UnableError(
            "E_PATH_TRAVERSAL",
            f"Refusing path traversal (`..`) in {label}: {format_display_path(text)}",
        )
    return Path(text)


def check_not_symlink(path: Path, label: str = "path") -> None:
    """Reject symlinks and Windows reparse points/junctions explicitly."""
    if is_symlink_or_reparse_point(path):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for {label}: {format_display_path(path)}",
        )


def _check_realpath_contained(root_real: Path, candidate: Path, label: str) -> None:
    """Verify resolved candidate path stays strictly within root_real."""
    try:
        cand_real = Path(os.path.realpath(candidate))
        cand_real.relative_to(root_real)
    except (OSError, ValueError) as exc:
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing path escaping scan root for {label}: {format_display_path(candidate)}",
        ) from exc


def _read_regular_file_bytes(path: Path, max_file_bytes: int) -> bytes:
    """Read a bounded regular non-symlink UTF-8 workflow file in binary mode."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(max_file_bytes + 1)
    except OSError as exc:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Cannot read workflow file {format_display_path(path)}: {exc}",
        ) from exc
    if len(data) > max_file_bytes:
        raise UnableError(
            "E_FILE_TOO_LARGE",
            f"Workflow file exceeds --max-file-bytes ({max_file_bytes}): {format_display_path(path)}",
        )
    if b"\x00" in data:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Refusing binary/NUL-byte file in static YAML scan: {format_display_path(path)}",
        )
    return data


def decode_utf8_source(raw: bytes, rel_path: str) -> str:
    """Decode UTF-8 text (stripping optional leading UTF-8 BOM) or fail closed."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Workflow file is not valid UTF-8 ({exc.reason}): {format_display_path(rel_path)}",
        ) from exc
    if text.startswith("\ufeff"):
        return text[1:]
    return text


def _collect_workflows_in_dir(
    root_dir: Path,
    workflows_dir: Path,
    root_real: Path,
    *,
    max_files: int,
    max_file_bytes: int,
    max_total_bytes: int,
) -> list[tuple[Path, str, bytes, str]]:
    """Collect regular `.yml`/`.yaml` files directly inside workflows_dir, fail-closed on symlinks."""
    check_not_symlink(workflows_dir, label="workflows directory")
    _check_realpath_contained(root_real, workflows_dir, label="workflows directory")

    try:
        entries = sorted(os.listdir(workflows_dir))
    except OSError as exc:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Cannot list workflows directory {format_display_path(workflows_dir)}: {exc}",
        ) from exc

    collected: list[tuple[Path, str, bytes, str]] = []
    cumulative_bytes = 0

    for fname in entries:
        fpath = workflows_dir / fname
        check_not_symlink(fpath, label="workflow file")
        _check_realpath_contained(root_real, fpath, label="workflow file")

        try:
            fst = os.lstat(fpath)
        except OSError as exc:
            raise UnableError(
                "E_FILE_UNREADABLE",
                f"Cannot stat entry {format_display_path(fpath)}: {exc}",
            ) from exc

        if not stat.S_ISREG(fst.st_mode):
            continue
        if not is_workflow_file(fpath):
            continue
        if len(collected) >= max_files:
            raise UnableError(
                "E_TOO_MANY_FILES",
                f"Scan target exceeds --max-files ({max_files}). Narrow the scan directory.",
            )
        if fst.st_size <= 0:
            raise UnableError(
                "E_EMPTY_FILE",
                f"Refusing empty workflow file: {format_display_path(fpath)}",
            )
        if fst.st_size > max_file_bytes:
            raise UnableError(
                "E_FILE_TOO_LARGE",
                f"Workflow file exceeds --max-file-bytes ({fst.st_size} > {max_file_bytes}): "
                f"{format_display_path(fpath)}",
            )
        if cumulative_bytes + fst.st_size > max_total_bytes:
            raise UnableError(
                "E_TOTAL_BYTES_EXCEEDED",
                f"Cumulative workflow input size exceeds safety cap ({max_total_bytes} bytes).",
            )
        raw = _read_regular_file_bytes(fpath, max_file_bytes)
        cumulative_bytes += len(raw)
        rel = fpath.relative_to(root_dir).as_posix()
        collected.append((fpath, rel, raw, sha256_bytes(raw)))

    return collected


def collect_workflow_files(
    raw_target: str | Path,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> tuple[Path, str, list[tuple[Path, str, bytes, str]]]:
    """Validate target and collect GitHub Actions workflow files fail-closed.

    Accepts:
      - A single `.yml`/`.yaml` workflow file (`target_kind="workflow_file"`),
      - A repository root containing `.github/workflows/*.yml|*.yaml` (`target_kind="repository"`), or
      - A workflows directory containing `*.yml|*.yaml` directly (`target_kind="workflows_dir"`).
    """
    if max_files <= 0:
        raise UnableError("E_INVALID_ARGS", f"--max-files must be positive, got {max_files}.")
    if max_file_bytes <= 0:
        raise UnableError("E_INVALID_ARGS", f"--max-file-bytes must be positive, got {max_file_bytes}.")

    target_path = reject_path_traversal(raw_target, label="scan target")
    check_not_symlink(target_path, label="scan target")

    if not os.path.lexists(target_path):
        raise UnableError("E_PATH_NOT_FOUND", f"Missing scan target: {format_display_path(target_path)}")

    try:
        st = os.lstat(target_path)
    except OSError as exc:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Cannot stat scan target {format_display_path(target_path)}: {exc}",
        ) from exc

    if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for scan target: {format_display_path(target_path)}",
        )

    if stat.S_ISREG(st.st_mode):
        if not is_workflow_file(target_path):
            raise UnableError(
                "E_UNSUPPORTED_FORMAT",
                f"Unsupported workflow file `{format_display_path(target_path)}`. Expected `.yml` or `.yaml`.",
            )
        if st.st_size <= 0:
            raise UnableError("E_EMPTY_FILE", f"Refusing empty workflow file: {format_display_path(target_path)}")
        if st.st_size > max_file_bytes:
            raise UnableError(
                "E_FILE_TOO_LARGE",
                f"Workflow file exceeds --max-file-bytes ({st.st_size} > {max_file_bytes}): "
                f"{format_display_path(target_path)}",
            )
        raw = _read_regular_file_bytes(target_path, max_file_bytes)
        return target_path, "workflow_file", [(target_path, target_path.name, raw, sha256_bytes(raw))]

    if not stat.S_ISDIR(st.st_mode):
        raise UnableError(
            "E_UNSUPPORTED_TARGET",
            f"Expected a workflow file, workflows directory, or repository root: {format_display_path(target_path)}",
        )

    root_real = Path(os.path.realpath(target_path))
    gh_dir = target_path / ".github"
    gh_workflows = gh_dir / "workflows"

    if os.path.lexists(gh_dir):
        check_not_symlink(gh_dir, label=".github directory")
        _check_realpath_contained(root_real, gh_dir, label=".github directory")

    if os.path.lexists(gh_workflows):
        check_not_symlink(gh_workflows, label=".github/workflows directory")
        _check_realpath_contained(root_real, gh_workflows, label=".github/workflows directory")
        try:
            wf_st = os.lstat(gh_workflows)
        except OSError as exc:
            raise UnableError(
                "E_FILE_UNREADABLE",
                f"Cannot stat .github/workflows under {format_display_path(target_path)}: {exc}",
            ) from exc
        if stat.S_ISDIR(wf_st.st_mode):
            collected = _collect_workflows_in_dir(
                target_path,
                gh_workflows,
                root_real,
                max_files=max_files,
                max_file_bytes=max_file_bytes,
                max_total_bytes=max_total_bytes,
            )
            if not collected:
                raise UnableError(
                    "E_NO_WORKFLOW_FILES",
                    f"No `.yml` or `.yaml` workflow files found under: {format_display_path(gh_workflows)}",
                )
            return target_path, "repository", collected

    collected = _collect_workflows_in_dir(
        target_path,
        target_path,
        root_real,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
    )
    if not collected:
        raise UnableError(
            "E_NO_WORKFLOW_FILES",
            f"No GitHub Actions `.yml`/`.yaml` workflow files found under: {format_display_path(target_path)}",
        )
    return target_path, "workflows_dir", collected


def check_safe_parent(path: Path, label: str = "output") -> None:
    """Ensure the immediate parent is not a symlink/reparse point and not an existing file."""
    parent = path.parent
    if is_symlink_or_reparse_point(parent):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point parent directory for {label}: {format_display_path(parent)}",
        )
    if parent.exists() and not parent.is_dir():
        raise UnableError(
            "E_OUTPUT_PARENT_INVALID",
            f"Output parent exists and is not a directory: {format_display_path(parent)}",
        )


def preflight_output_dir(raw_path: str | Path) -> Path:
    """Validate --out path before scanning so existing/unsafe paths fail closed with exit 2."""
    path = reject_path_traversal(raw_path, label="output directory")
    check_not_symlink(path, label="output directory")
    check_safe_parent(path, label="output directory")
    if os.path.lexists(path):
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output path: {format_display_path(path)}",
        )
    return path


def create_output_dir(raw_path: str | Path) -> Path:
    """Create a brand-new output directory; refuses traversal, symlinks, or any existing path."""
    path = preflight_output_dir(raw_path)
    try:
        path.mkdir(parents=True, exist_ok=False)
    except FileExistsError as exc:
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output path: {format_display_path(path)}",
        ) from exc
    except OSError as exc:
        raise UnableError(
            "E_OUTPUT_CREATE_FAILED",
            f"Failed to create directory {format_display_path(path)}: {exc}",
        ) from exc
    return path


def write_create_only_file(path: Path, content: str) -> Path:
    """Write a brand-new UTF-8 file safely; refuses existing files and symlinks."""
    check_not_symlink(path, label="output file")
    check_safe_parent(path, label="output file")

    if os.path.lexists(path):
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to overwrite existing output file: {format_display_path(path)}",
        )

    payload = content.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        fd = os.open(str(path), flags, 0o644)
    except FileExistsError as exc:
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to overwrite existing output file: {format_display_path(path)}",
        ) from exc
    except OSError as exc:
        raise UnableError(
            "E_OUTPUT_WRITE_FAILED",
            f"Failed to create {format_display_path(path)}: {exc}",
        ) from exc

    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
    except OSError as exc:
        raise UnableError(
            "E_OUTPUT_WRITE_FAILED",
            f"Failed to write {format_display_path(path)}: {exc}",
        ) from exc

    return path
