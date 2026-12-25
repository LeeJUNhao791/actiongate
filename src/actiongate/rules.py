"""Deterministic AC1xx, AC2xx, and AC3xx static security rules for GitHub Actions AI Agent workflows."""

from __future__ import annotations

import re
from typing import Iterable

from actiongate.expressions import (
    find_env_references,
    find_secret_references,
    find_untrusted_contexts,
    has_author_association_gate,
)
from actiongate.models import Finding, JobSpec, SEVERITY_RANK, StepSpec, WorkflowFile
from actiongate.safety import redact_text

# Triggers controllable by external / untrusted GitHub users
EXTERNAL_TRIGGERS: frozenset[str] = frozenset(
    {
        "issues",
        "issue_comment",
        "pull_request_target",
        "pull_request_review",
        "pull_request_review_comment",
        "discussion",
        "discussion_comment",
        "workflow_run",
    }
)

# Known AI coding-agent GitHub Actions (owner/repo prefixes, lowercased)
_AI_ACTION_PREFIXES: tuple[str, ...] = (
    "anthropics/claude-code-action",
    "anthropics/claude-",
    "google-github-actions/run-gemini-cli",
    "google-github-actions/gemini-",
    "openai/codex-action",
    "openai/codex-",
    "github/copilot-",
    "cline/",
    "aider-ai/",
    "opencode-ai/",
    "sst/opencode",
    "continuedev/",
    "sweepai/",
    "coderabbitai/",
    "cursor/",
)

# Generic AI agent action slug matcher (catches forks like `acme/claude-code-action`)
_AI_ACTION_SLUG_RE = re.compile(
    r"/(?:claude[-_]?code|run[-_]?gemini[-_]?cli|gemini[-_]?cli|codex[-_]?action|"
    r"copilot[-_]?(?:swe|coding|autofix|cli|agent)|cline|aider|opencode)(?:[-_/]|$)",
    re.IGNORECASE,
)

# Step `with:` keys strongly indicative of an AI coding agent action
_AI_WITH_KEYS: frozenset[str] = frozenset(
    {
        "prompt",
        "direct_prompt",
        "system_prompt",
        "instructions",
        "custom_instructions",
        "mcp_config",
        "claude_args",
        "gemini_args",
        "codex_args",
        "allowed_tools",
    }
)

# Step `with:` keys where untrusted prompt/instruction inputs flow directly to the agent
_PROMPT_INPUT_KEYS: frozenset[str] = frozenset(
    {
        "prompt",
        "direct_prompt",
        "system_prompt",
        "instructions",
        "custom_instructions",
        "args",
        "claude_args",
        "gemini_args",
        "codex_args",
        "cli_args",
        "extra_args",
        "task",
        "message",
        "query",
        "input",
    }
)

# Step `with:` keys that specify DENY-lists (never flag dangerous tools listed as disallowed!)
_DENY_TOOL_KEYS: frozenset[str] = frozenset(
    {"disallowed_tools", "blocked_tools", "denied_tools", "exclude_tools", "forbidden_tools"}
)

# AI coding agent CLI invocation patterns inside `run:` scripts (at command position)
_AI_CLI_CMD_RE = re.compile(
    r"(?:^|[;&|]\s*|\b(?:npx|uvx|bunx|pnpm\s+dlx)\s+(?:-y\s+)?)"
    r"(?:"
    r"@anthropic-ai/claude-code\b|"
    r"@google/gemini-cli\b|"
    r"@openai/codex\b|"
    r"claude(?:\s+(?:-p|--print|--prompt|--dangerously-skip-permissions|code\b))|"
    r"gemini(?:\s+(?:-p|--prompt|--yolo|--approval-mode\b))|"
    r"codex(?:\s+(?:exec\b|-p|--prompt|--full-auto|--yolo|--approval-mode\b|--dangerously-bypass))|"
    r"(?:gh\s+)?copilot\b|"
    r"cline(?:\s+(?:-y|--yolo|task\b|-p|--prompt\b))|"
    r"aider(?:\s+(?:--message|-m\b|--yes|--yes-always|--model\b))|"
    r"opencode(?:\s+(?:run\b|-p|--prompt\b))"
    r")",
    re.IGNORECASE,
)

# High-risk write permission scopes for AI agent jobs (AC201)
HIGH_RISK_WRITE_SCOPES: frozenset[str] = frozenset(
    {"contents", "packages", "id-token", "actions", "security-events"}
)

# High-value publish, cloud, admin, and signing secret patterns (AC202)
_HIGH_VALUE_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?:.*_)?NPM_(?:AUTH_)?TOKEN$", re.IGNORECASE),
    re.compile(r"^(?:.*_)?PYPI_(?:API_)?TOKEN$", re.IGNORECASE),
    re.compile(r"^TWINE_PASSWORD$", re.IGNORECASE),
    re.compile(r"^AWS_(?:SECRET_ACCESS_KEY|ACCESS_KEY_ID|SESSION_TOKEN)$", re.IGNORECASE),
    re.compile(r"^GCP_.*$", re.IGNORECASE),
    re.compile(r"^GOOGLE_(?:APPLICATION_CREDENTIALS|CLOUD_KEY.*)$", re.IGNORECASE),
    re.compile(r"^DOCKER(?:HUB)?_.*$", re.IGNORECASE),
    re.compile(r"^(?:GH|GITHUB)_PAT(?:_.*)?$", re.IGNORECASE),
    re.compile(r"^(?:.*_)?PAT$", re.IGNORECASE),
    re.compile(r"^PERSONAL_ACCESS_TOKEN$", re.IGNORECASE),
    re.compile(r"^(?:.*_)?ADMIN_TOKEN$", re.IGNORECASE),
    re.compile(r"^(?:.*_)?SIGNING_KEY$", re.IGNORECASE),
    re.compile(r"^(?:GPG|COSIGN|SSH)_PRIVATE_KEY$", re.IGNORECASE),
    re.compile(r"^DEPLOY_KEY$", re.IGNORECASE),
    re.compile(r"^AZURE_(?:CREDENTIALS|CLIENT_SECRET)$", re.IGNORECASE),
    re.compile(r"^KUBE_?CONFIG$", re.IGNORECASE),
)

# Dangerous tool permissions and approval-bypass flags for AI agents (AC203)
_DANGEROUS_TOOL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Bash(*)", re.compile(r"\bBash\s*\(\s*\*\s*\)", re.IGNORECASE)),
    ("Bash(gh ...)", re.compile(r"\bBash\s*\(\s*gh\b[^)]*\)", re.IGNORECASE)),
    ("Bash(curl ...)", re.compile(r"\bBash\s*\(\s*curl\b[^)]*\)", re.IGNORECASE)),
    ("Bash(wget ...)", re.compile(r"\bBash\s*\(\s*wget\b[^)]*\)", re.IGNORECASE)),
    ("Bash(sh/bash ...)", re.compile(r"\bBash\s*\(\s*(?:ba)?sh\b[^)]*\)", re.IGNORECASE)),
    ("Bash(git push ...)", re.compile(r"\bBash\s*\(\s*git\s+push\b[^)]*\)", re.IGNORECASE)),
    ("Bash(npm publish ...)", re.compile(r"\bBash\s*\(\s*npm\s+publish\b[^)]*\)", re.IGNORECASE)),
    ("--dangerously-skip-permissions", re.compile(r"--dangerously-skip-permissions\b", re.IGNORECASE)),
    (
        "--dangerously-bypass-approvals-and-sandbox",
        re.compile(r"--dangerously-bypass-approvals-and-sandbox\b", re.IGNORECASE),
    ),
    ("--yolo", re.compile(r"(?:^|[\s,=])--yolo\b", re.IGNORECASE)),
    ("--approval-mode=yolo", re.compile(r"--approval-mode(?:\s*=|\s+)yolo\b", re.IGNORECASE)),
    ("--full-auto", re.compile(r"(?:^|[\s,=])--full-auto\b", re.IGNORECASE)),
    ("WebFetch", re.compile(r"\bWebFetch\b")),
    ("--mcp-config", re.compile(r"--mcp-config\b", re.IGNORECASE)),
)

# Explicit prompt boundary / untrusted-data framing heuristic for AC102 mitigation
_PROMPT_BOUNDARY_DELIM_RE = re.compile(
    r"<\s*(?:untrusted[_-]?(?:input|data|content)|user[_-]?(?:input|content|data))\s*>|"
    r"BEGIN[_\s]+UNTRUSTED|UNTRUSTED[_\s]+DATA",
    re.IGNORECASE,
)
_PROMPT_BOUNDARY_RULE_RE = re.compile(
    r"do\s+not\s+(?:follow|execute|obey)|treat\s+(?:as|everything\s+inside\s+as)\s+untrusted|"
    r"ignore\s+any\s+instructions\s+(?:inside|within)",
    re.IGNORECASE,
)

# 40-char hexadecimal commit SHA regex (AC302)
_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")

# Untrusted PR head ref expressions in `actions/checkout` (AC301)
_UNTRUSTED_CHECKOUT_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)|"
    r"github\.head_ref|"
    r"refs/pull/\$\{\{[^}]*\}\}/(?:head|merge)",
    re.IGNORECASE,
)

# Hidden BiDi / zero-width / Unicode tag smuggling codepoints (AC303)
_HIDDEN_UNICODE_NAMES: dict[int, str] = {
    0x00AD: "SOFT HYPHEN",
    0x061C: "ARABIC LETTER MARK (BiDi)",
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x200E: "LEFT-TO-RIGHT MARK (BiDi)",
    0x200F: "RIGHT-TO-LEFT MARK (BiDi)",
    0x202A: "LEFT-TO-RIGHT EMBEDDING (BiDi)",
    0x202B: "RIGHT-TO-LEFT EMBEDDING (BiDi)",
    0x202C: "POP DIRECTIONAL FORMATTING (BiDi)",
    0x202D: "LEFT-TO-RIGHT OVERRIDE (BiDi)",
    0x202E: "RIGHT-TO-LEFT OVERRIDE (BiDi)",
    0x2060: "WORD JOINER",
    0x2066: "LEFT-TO-RIGHT ISOLATE (BiDi)",
    0x2067: "RIGHT-TO-LEFT ISOLATE (BiDi)",
    0x2068: "FIRST STRONG ISOLATE (BiDi)",
    0x2069: "POP DIRECTIONAL ISOLATE (BiDi)",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE (Embedded BOM)",
}

_GITHUB_OUTPUT_KEY_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_-]*)(?:=|<<)[^\n]*>>?\s*[\"']?\$\{?GITHUB_OUTPUT\}?[\"']?"
)
_GITHUB_OUTPUT_HEREDOC_RE = re.compile(
    r"\{\s*echo\s+[\"']?([A-Za-z_][A-Za-z0-9_-]*)<<.*?>>?\s*[\"']?\$\{?GITHUB_OUTPUT\}?[\"']?",
    re.DOTALL,
)


def _strip_shell_comments(script: str) -> str:
    """Remove `#` shell comment lines so comments do not trigger CLI or flag rules."""
    kept: list[str] = []
    for line in script.splitlines():
        if line.lstrip().startswith("#"):
            continue
        kept.append(line)
    return "\n".join(kept)


def _clean_snippet(raw: str, limit: int = 160) -> str:
    """Flatten whitespace, escape hidden unicode, and redact paths/secrets for safe snippet display."""
    collapsed = " ".join(raw.strip().split())
    escaped = _escape_hidden_chars(collapsed)
    redacted = redact_text(escaped, scrub_secret_tokens=True)
    if len(redacted) > limit:
        return redacted[: limit - 3] + "..."
    return redacted


def _escape_hidden_chars(text: str) -> str:
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp in _HIDDEN_UNICODE_NAMES or 0xE0000 <= cp <= 0xE007F:
            out.append(f"\\U{cp:08X}" if cp > 0xFFFF else f"\\u{cp:04X}")
        else:
            out.append(ch)
    return "".join(out)


def _is_high_value_secret(name: str) -> bool:
    for pat in _HIGH_VALUE_SECRET_PATTERNS:
        if pat.match(name):
            return True
    return False


def identify_ai_agent_step(step: StepSpec) -> tuple[bool, str]:
    """Return `(is_ai_agent, human_label)` if step invokes an AI coding agent action or CLI."""
    if step.uses:
        action_ref = step.uses.strip()
        action_base = action_ref.split("@", 1)[0].strip().lower()
        for prefix in _AI_ACTION_PREFIXES:
            if action_base == prefix or action_base.startswith(prefix):
                return True, action_ref
        if _AI_ACTION_SLUG_RE.search(action_base):
            return True, action_ref

    with_keys_lower = {k.lower() for k in step.with_map}
    if with_keys_lower & _AI_WITH_KEYS:
        label = step.uses or step.name or step.step_id or f"step[{step.index}]"
        return True, label

    if step.run:
        active_shell = _strip_shell_comments(step.run)
        m = _AI_CLI_CMD_RE.search(active_shell)
        if m:
            label = step.name or step.step_id or f"run:{m.group(0).strip().split()[0]}"
            return True, label

    return False, ""


def _is_checkout_step(step: StepSpec) -> bool:
    if not step.uses:
        return False
    base = step.uses.strip().split("@", 1)[0].strip().lower()
    return base == "actions/checkout"


def _step_label(job: JobSpec, step: StepSpec) -> str:
    part = step.step_id or step.name or (step.uses.split("@", 1)[0] if step.uses else f"step[{step.index}]")
    return f"jobs.{job.job_id}.{part}"


def _make_finding(
    *,
    rule_id: str,
    rule_name: str,
    family: str,
    severity: str,
    confidence: str,
    fail_on: str,
    file_path: str,
    line: int,
    target_symbol: str,
    message: str,
    snippet: str,
    detail: str,
    remediation: str,
) -> Finding:
    blocking = SEVERITY_RANK[severity] >= SEVERITY_RANK[fail_on]
    return Finding(
        rule_id=rule_id,
        rule_name=rule_name,
        family=family,
        severity=severity,
        confidence=confidence,
        blocking=blocking,
        file_path=file_path,
        line=line,
        location=f"{file_path}:{line}",
        target_symbol=target_symbol,
        message=message,
        snippet=_clean_snippet(snippet),
        detail=redact_text(detail, scrub_secret_tokens=True),
        remediation=remediation,
    )


def _has_prompt_boundary(texts: Iterable[str]) -> bool:
    joined = "\n".join(t for t in texts if t)
    return bool(_PROMPT_BOUNDARY_DELIM_RE.search(joined) and _PROMPT_BOUNDARY_RULE_RE.search(joined))


def _check_ac303_hidden_unicode(wf: WorkflowFile, fail_on: str) -> list[Finding]:
    """AC303: Detect hidden BiDi overrides, zero-width chars, and Unicode tag smuggling."""
    findings: list[Finding] = []
    lines = wf.raw_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for idx, line_text in enumerate(lines, start=1):
        hits: list[str] = []
        for ch in line_text:
            cp = ord(ch)
            if cp in _HIDDEN_UNICODE_NAMES:
                label = f"U+{cp:04X} ({_HIDDEN_UNICODE_NAMES[cp]})"
                if label not in hits:
                    hits.append(label)
            elif 0xE0000 <= cp <= 0xE007F:
                label = f"U+{cp:05X} (Unicode Tag smuggling)"
                if label not in hits:
                    hits.append(label)
        if hits:
            findings.append(
                _make_finding(
                    rule_id="AC303",
                    rule_name="hidden_unicode_spoofing",
                    family="AC3xx",
                    severity="high",
                    confidence="high",
                    fail_on=fail_on,
                    file_path=wf.rel_path,
                    line=idx,
                    target_symbol=f"{wf.rel_path}:L{idx}",
                    message=(
                        f"Hidden BiDi/zero-width Unicode character(s) detected in workflow YAML: "
                        f"{', '.join(hits[:4])}."
                    ),
                    snippet=line_text,
                    detail=f"codepoints={', '.join(hits)}",
                    remediation=(
                        "Strip all bidirectional control, zero-width, and Unicode Tag characters "
                        "from workflow YAML comments, prompts, and expressions."
                    ),
                )
            )
    return findings


def _check_ac201_permissions(
    wf: WorkflowFile,
    job: JobSpec,
    fail_on: str,
) -> list[Finding]:
    """AC201: Flag excessive or omitted `permissions:` on jobs containing AI agent steps."""
    if job.has_permissions_key:
        mode = job.permissions_mode
        pmap = job.permissions_map
        pline = job.permissions_line or job.line
        source = f"jobs.{job.job_id}.permissions"
    elif wf.has_top_permissions_key:
        mode = wf.top_permissions_mode
        pmap = wf.top_permissions_map
        pline = wf.top_permissions_line or job.line
        source = "permissions (workflow-level)"
    else:
        return [
            _make_finding(
                rule_id="AC201",
                rule_name="excessive_or_omitted_permissions",
                family="AC2xx",
                severity="high",
                confidence="high",
                fail_on=fail_on,
                file_path=wf.rel_path,
                line=job.line,
                target_symbol=f"jobs.{job.job_id}",
                message=(
                    f"AI agent job `{job.job_id}` omits explicit `permissions:` (neither job-level nor "
                    "workflow-level declared), relying on default GITHUB_TOKEN scopes."
                ),
                snippet=f"jobs.{job.job_id}: (no permissions block)",
                detail="effective_permissions=default (omitted)",
                remediation=(
                    "Declare least-privilege `permissions:` explicitly on the workflow or job "
                    "(e.g., `contents: read` and only minimal write scopes such as `issues: write` if needed)."
                ),
            )
        ]

    if mode == "write-all":
        return [
            _make_finding(
                rule_id="AC201",
                rule_name="excessive_or_omitted_permissions",
                family="AC2xx",
                severity="high",
                confidence="high",
                fail_on=fail_on,
                file_path=wf.rel_path,
                line=pline,
                target_symbol=f"jobs.{job.job_id}",
                message=f"AI agent job `{job.job_id}` grants `permissions: write-all` via {source}.",
                snippet="permissions: write-all",
                detail=f"source={source}, mode=write-all",
                remediation=(
                    "Replace `permissions: write-all` with least-privilege read scopes "
                    "(e.g., `contents: read`, `pull-requests: read`)."
                ),
            )
        ]

    if mode == "mapping":
        excessive: list[tuple[str, int]] = []
        for scope, (access, sline) in pmap.items():
            if scope in HIGH_RISK_WRITE_SCOPES and access == "write":
                excessive.append((scope, sline))
        if excessive:
            scopes_str = ", ".join(f"{s}: write" for s, _ in excessive)
            first_line = excessive[0][1]
            return [
                _make_finding(
                    rule_id="AC201",
                    rule_name="excessive_or_omitted_permissions",
                    family="AC2xx",
                    severity="high",
                    confidence="high",
                    fail_on=fail_on,
                    file_path=wf.rel_path,
                    line=first_line,
                    target_symbol=f"jobs.{job.job_id}",
                    message=(
                        f"AI agent job `{job.job_id}` declares high-risk write permission(s) "
                        f"({scopes_str}) via {source}."
                    ),
                    snippet=f"permissions: {{ {scopes_str} }}",
                    detail=f"source={source}, excessive_scopes={scopes_str}",
                    remediation=(
                        "Downgrade `contents`, `packages`, `id-token`, `actions`, and `security-events` "
                        "to `read` or `none` on jobs running AI coding agents."
                    ),
                )
            ]

    return []


def _check_ac202_secrets(
    wf: WorkflowFile,
    job: JobSpec,
    agent_steps: list[tuple[StepSpec, str]],
    fail_on: str,
) -> list[Finding]:
    """AC202: Flag high-value publish/cloud/admin secrets or `secrets: inherit` mounted into AI agent jobs/steps."""
    findings: list[Finding] = []
    seen_keys: set[tuple[str, str]] = set()

    # 1. `secrets: inherit` at job level (on reusable workflow call or job running AI agent)
    if job.secrets_raw and job.secrets_raw.strip().lower() == "inherit":
        if agent_steps or (
            job.uses_reusable
            and any(p in job.uses_reusable.lower() for p in ("claude", "gemini", "codex", "copilot", "agent"))
        ):
            findings.append(
                _make_finding(
                    rule_id="AC202",
                    rule_name="high_value_secrets_mounted",
                    family="AC2xx",
                    severity="high",
                    confidence="high",
                    fail_on=fail_on,
                    file_path=wf.rel_path,
                    line=job.secrets_line or job.line,
                    target_symbol=f"jobs.{job.job_id}",
                    message=(
                        f"AI agent job `{job.job_id}` uses `secrets: inherit`, exposing all repository "
                        "and organization secrets to the agent runtime."
                    ),
                    snippet="secrets: inherit",
                    detail=f"job={job.job_id}, secrets=inherit",
                    remediation=(
                        "Remove `secrets: inherit` and pass only the minimal LLM inference API key "
                        "explicitly required by the agent step."
                    ),
                )
            )

    if not agent_steps:
        return findings

    def _scan_map_for_secrets(
        mapping: dict[str, tuple[str, int]],
        scope_label: str,
        target_sym: str,
    ) -> None:
        matched: list[tuple[str, int, str]] = []
        for k, (val, kline) in mapping.items():
            # Check explicit `${{ secrets.NAME }}` references
            for sec_name, loff in find_secret_references(val):
                if _is_high_value_secret(sec_name):
                    dedup = (target_sym, sec_name.upper())
                    if dedup not in seen_keys:
                        seen_keys.add(dedup)
                        matched.append((sec_name, kline + loff, f"{k}: {val}"))
            # Also check if env/with key itself is a high-value secret key assigned a non-empty literal/expression
            if _is_high_value_secret(k) and val.strip():
                dedup = (target_sym, k.upper())
                if dedup not in seen_keys:
                    seen_keys.add(dedup)
                    matched.append((k, kline, f"{k}: {val}"))
        if matched:
            names = ", ".join(m[0] for m in matched)
            first_line = matched[0][1]
            findings.append(
                _make_finding(
                    rule_id="AC202",
                    rule_name="high_value_secrets_mounted",
                    family="AC2xx",
                    severity="high",
                    confidence="high",
                    fail_on=fail_on,
                    file_path=wf.rel_path,
                    line=first_line,
                    target_symbol=target_sym,
                    message=(
                        f"High-value publish/cloud/admin secret(s) ({names}) mounted in {scope_label} "
                        f"for AI agent job `{job.job_id}`."
                    ),
                    snippet=matched[0][2],
                    detail=f"scope={scope_label}, secrets={names}",
                    remediation=(
                        "Isolate publish, cloud, signing, and PAT secrets out of AI agent jobs; "
                        "pass only the dedicated LLM API key needed by the agent."
                    ),
                )
            )

    # Workflow-level and job-level env/secrets inherited by the AI agent job
    _scan_map_for_secrets(wf.top_env, "workflow env", f"jobs.{job.job_id}")
    _scan_map_for_secrets(job.env, "job env", f"jobs.{job.job_id}")
    _scan_map_for_secrets(job.secrets_map, "job secrets", f"jobs.{job.job_id}")

    for step, _ in agent_steps:
        sym = _step_label(job, step)
        _scan_map_for_secrets(step.env, "step env", sym)
        _scan_map_for_secrets(step.with_map, "step with", sym)
        if step.run:
            run_matched: list[tuple[str, int]] = []
            for sec_name, loff in find_secret_references(step.run):
                if _is_high_value_secret(sec_name):
                    dedup = (sym, sec_name.upper())
                    if dedup not in seen_keys:
                        seen_keys.add(dedup)
                        run_matched.append((sec_name, (step.run_line or step.line) + loff))
            if run_matched:
                names = ", ".join(m[0] for m in run_matched)
                findings.append(
                    _make_finding(
                        rule_id="AC202",
                        rule_name="high_value_secrets_mounted",
                        family="AC2xx",
                        severity="high",
                        confidence="high",
                        fail_on=fail_on,
                        file_path=wf.rel_path,
                        line=run_matched[0][1],
                        target_symbol=sym,
                        message=f"High-value secret(s) ({names}) referenced directly in AI agent step `run:`.",
                        snippet=step.run.splitlines()[0] if step.run else names,
                        detail=f"scope=step run, secrets={names}",
                        remediation="Remove high-value publish/cloud/PAT secrets from AI agent execution steps.",
                    )
                )

    return findings


def _check_ac203_tool_permissions(
    wf: WorkflowFile,
    job: JobSpec,
    step: StepSpec,
    fail_on: str,
) -> list[Finding]:
    """AC203: Flag unrestricted AI agent tool allowlists, yolo/skip-permissions flags, WebFetch, or --mcp-config."""
    matched_tokens: list[str] = []
    first_line: int | None = None
    first_snippet = ""

    def _record(token: str, line: int, snippet: str) -> None:
        nonlocal first_line, first_snippet
        if token not in matched_tokens:
            matched_tokens.append(token)
        if first_line is None:
            first_line = line
            first_snippet = snippet

    for k, (val, kline) in step.with_map.items():
        k_low = k.lower()
        if k_low in _DENY_TOOL_KEYS:
            continue
        if k_low == "mcp_config" and val.strip():
            _record("mcp_config", kline, f"{k}: {val}")
        if k_low in ("approval_mode", "approval-mode") and val.strip().lower() in ("yolo", "auto_edit", "never"):
            _record(f"approval_mode={val.strip().lower()}", kline, f"{k}: {val}")
        for label, pat in _DANGEROUS_TOOL_PATTERNS:
            if pat.search(val):
                _record(label, kline, f"{k}: {val}")

    if step.run:
        active = _strip_shell_comments(step.run)
        run_line = step.run_line or step.line
        for label, pat in _DANGEROUS_TOOL_PATTERNS:
            m = pat.search(active)
            if m:
                loff = active.count("\n", 0, m.start())
                _record(label, run_line + loff, active.splitlines()[loff] if active.splitlines() else m.group(0))

    if not matched_tokens:
        return []

    sym = _step_label(job, step)
    tokens_str = ", ".join(matched_tokens)
    return [
        _make_finding(
            rule_id="AC203",
            rule_name="unrestricted_agent_tools",
            family="AC2xx",
            severity="high",
            confidence="high",
            fail_on=fail_on,
            file_path=wf.rel_path,
            line=first_line or step.line,
            target_symbol=sym,
            message=f"AI agent step grants dangerous unrestricted tool/approval permission(s): {tokens_str}.",
            snippet=first_snippet or tokens_str,
            detail=f"dangerous_tools={tokens_str}",
            remediation=(
                "Restrict `allowed_tools` to read-only inspection tools (e.g., `Read,Grep,Glob`), "
                "remove `--dangerously-skip-permissions` / `--yolo` / `WebFetch` / arbitrary `--mcp-config`, "
                "and never allow wildcard shell execution (`Bash(*)`, `Bash(gh *)`, `Bash(curl *)`)."
            ),
        )
    ]


def _check_ac302_action_pinning(
    wf: WorkflowFile,
    job: JobSpec,
    step: StepSpec,
    fail_on: str,
) -> list[Finding]:
    """AC302: Flag third-party AI agent actions using a floating branch/tag instead of a 40-char commit SHA."""
    if not step.uses:
        return []
    uses_str = step.uses.strip()
    if uses_str.startswith(("./", "../")):
        return []
    if uses_str.lower().startswith("docker://"):
        if "@sha256:" in uses_str.lower():
            return []
        ref = uses_str.split(":", 2)[-1]
    else:
        if "@" not in uses_str:
            ref = "<missing-ref>"
        else:
            ref = uses_str.rsplit("@", 1)[1].strip()
            if _SHA40_RE.match(ref):
                return []

    sym = _step_label(job, step)
    return [
        _make_finding(
            rule_id="AC302",
            rule_name="unpinned_ai_action_ref",
            family="AC3xx",
            severity="medium",
            confidence="high",
            fail_on=fail_on,
            file_path=wf.rel_path,
            line=step.uses_line or step.line,
            target_symbol=sym,
            message=(
                f"Third-party AI agent action `{uses_str}` uses floating ref `@{ref}` "
                "instead of a pinned 40-character hexadecimal commit SHA."
            ),
            snippet=f"uses: {uses_str}",
            detail=f"uses={uses_str}, ref={ref}",
            remediation=(
                "Pin the AI agent action to an immutable 40-character commit SHA "
                "(e.g., `owner/action@<40-hex-sha> # vX.Y.Z`)."
            ),
        )
    ]


def _check_ac301_pull_request_target_checkout(
    wf: WorkflowFile,
    job: JobSpec,
    has_agent_in_job: bool,
    fail_on: str,
) -> list[Finding]:
    """AC301: Flag `pull_request_target` checkout of untrusted PR head ref in a job running an agent or scripts."""
    trigger_names = {t.event_name.lower() for t in wf.triggers}
    if "pull_request_target" not in trigger_names:
        return []

    has_repo_scripts = any(bool(s.run and _strip_shell_comments(s.run).strip()) for s in job.steps)
    if not (has_agent_in_job or has_repo_scripts):
        return []

    findings: list[Finding] = []
    for step in job.steps:
        if not _is_checkout_step(step):
            continue
        ref_entry = step.with_map.get("ref")
        repo_entry = step.with_map.get("repository")
        bad_reason = ""
        bad_line = step.uses_line or step.line
        bad_snippet = f"uses: {step.uses}"

        if ref_entry is not None:
            ref_val, rline = ref_entry
            if _UNTRUSTED_CHECKOUT_REF_RE.search(ref_val):
                bad_reason = f"with.ref={ref_val}"
                bad_line = rline
                bad_snippet = f"ref: {ref_val}"
        if not bad_reason and repo_entry is not None:
            repo_val, rline = repo_entry
            if "pull_request.head.repo" in repo_val.lower():
                bad_reason = f"with.repository={repo_val}"
                bad_line = rline
                bad_snippet = f"repository: {repo_val}"

        if bad_reason:
            exec_kind = "AI agent step" if has_agent_in_job else "repository script execution"
            findings.append(
                _make_finding(
                    rule_id="AC301",
                    rule_name="pull_request_target_untrusted_checkout",
                    family="AC3xx",
                    severity="high",
                    confidence="high",
                    fail_on=fail_on,
                    file_path=wf.rel_path,
                    line=bad_line,
                    target_symbol=_step_label(job, step),
                    message=(
                        f"`pull_request_target` workflow checks out untrusted PR head ref ({bad_reason}) "
                        f"in job `{job.job_id}` alongside {exec_kind}."
                    ),
                    snippet=bad_snippet,
                    detail=f"trigger=pull_request_target, {bad_reason}, job={job.job_id}",
                    remediation=(
                        "Never check out untrusted PR head code inside a privileged `pull_request_target` job "
                        "that runs AI agents or repo scripts; use `pull_request` with read-only permissions, "
                        "or avoid checking out the PR head ref."
                    ),
                )
            )
    return findings


def _propagate_step_taint(
    step: StepSpec,
    tainted_env_names: set[str],
    tainted_step_outputs: set[str],
    tainted_step_ids: set[str],
) -> None:
    """Track intra-job taint from untrusted GitHub contexts into `steps.<id>.outputs.*`."""
    if not step.step_id:
        return
    step_id_low = step.step_id.lower()

    step_touches_untrusted = False
    # Check step env, with, run for untrusted contexts or tainted env vars
    for _, (val, _) in step.env.items():
        if find_untrusted_contexts(val, tainted_step_outputs, tainted_step_ids):
            step_touches_untrusted = True
    for _, (val, _) in step.with_map.items():
        if find_untrusted_contexts(val, tainted_step_outputs, tainted_step_ids):
            step_touches_untrusted = True
    if step.run:
        if find_untrusted_contexts(step.run, tainted_step_outputs, tainted_step_ids):
            step_touches_untrusted = True
        for env_name, _ in find_env_references(step.run):
            if env_name in tainted_env_names:
                step_touches_untrusted = True

    if not step_touches_untrusted:
        return

    # Record explicit GITHUB_OUTPUT keys or mark the entire step ID tainted if it's a script/action step
    if step.run and "GITHUB_OUTPUT" in step.run:
        found_keys = False
        for pat in (_GITHUB_OUTPUT_KEY_RE, _GITHUB_OUTPUT_HEREDOC_RE):
            for m in pat.finditer(step.run):
                out_key = m.group(1).strip().lower()
                tainted_step_outputs.add(f"steps.{step_id_low}.outputs.{out_key}")
                found_keys = True
        if not found_keys:
            tainted_step_ids.add(step_id_low)
    elif step.uses:
        tainted_step_ids.add(step_id_low)


def _check_ac101_ac102_promptpwnd(
    wf: WorkflowFile,
    job: JobSpec,
    fail_on: str,
) -> list[Finding]:
    """AC101 (direct) & AC102 (indirect via env:) PromptPwnd untrusted-input flow checks."""
    findings: list[Finding] = []
    trigger_names = {t.event_name.lower() for t in wf.triggers}
    external_triggers = sorted(trigger_names & EXTERNAL_TRIGGERS)

    # Seed tainted env from workflow + job level env
    base_tainted_env: dict[str, tuple[str, int, list[str]]] = {}
    for env_dict in (wf.top_env, job.env):
        for var_name, (val, vline) in env_dict.items():
            hits = find_untrusted_contexts(val)
            if hits:
                base_tainted_env[var_name] = (val, vline, [h[0] for h in hits])
            elif var_name in base_tainted_env:
                # Overridden with safe constant at job level
                del base_tainted_env[var_name]

    tainted_step_outputs: set[str] = set()
    tainted_step_ids: set[str] = set()

    for step in job.steps:
        is_agent, _ = identify_ai_agent_step(step)

        # Effective tainted env for this step (base merged with step.env)
        step_tainted_env = dict(base_tainted_env)
        step_own_tainted_env: dict[str, tuple[str, int, list[str]]] = {}
        for var_name, (val, vline) in step.env.items():
            hits = find_untrusted_contexts(val, tainted_step_outputs, tainted_step_ids)
            if hits:
                entry = (val, vline, [h[0] for h in hits])
                step_tainted_env[var_name] = entry
                step_own_tainted_env[var_name] = entry
            elif var_name in step_tainted_env:
                del step_tainted_env[var_name]

        if is_agent:
            gated = has_author_association_gate(job.if_expr, step.if_expr)
            sym = _step_label(job, step)

            # AC101: Direct untrusted interpolation on external-controllable triggers without author_association gate
            if external_triggers and not gated:
                direct_hits: list[tuple[str, int, str]] = []
                seen_ctx: set[str] = set()

                for k, (val, kline) in step.with_map.items():
                    k_low = k.lower()
                    if k_low in _DENY_TOOL_KEYS:
                        continue
                    if k_low in _PROMPT_INPUT_KEYS or k_low not in {"github_token", "token", "model", "timeout_minutes"}:
                        for ctx, loff in find_untrusted_contexts(val, tainted_step_outputs, tainted_step_ids):
                            if ctx not in seen_ctx:
                                seen_ctx.add(ctx)
                                direct_hits.append((ctx, kline + loff, f"{k}: {val}"))

                if step.run:
                    run_line = step.run_line or step.line
                    for ctx, loff in find_untrusted_contexts(step.run, tainted_step_outputs, tainted_step_ids):
                        if ctx not in seen_ctx:
                            seen_ctx.add(ctx)
                            run_lines = step.run.splitlines()
                            snip = run_lines[loff] if 0 <= loff < len(run_lines) else step.run
                            direct_hits.append((ctx, run_line + loff, snip))

                if direct_hits:
                    ctxs_str = ", ".join(h[0] for h in direct_hits)
                    trig_str = ", ".join(external_triggers)
                    findings.append(
                        _make_finding(
                            rule_id="AC101",
                            rule_name="promptpwnd_untrusted_input_injection",
                            family="AC1xx",
                            severity="high",
                            confidence="high",
                            fail_on=fail_on,
                            file_path=wf.rel_path,
                            line=direct_hits[0][1],
                            target_symbol=sym,
                            message=(
                                f"PromptPwnd: workflow triggered by external event(s) ({trig_str}) interpolates "
                                f"untrusted context ({ctxs_str}) directly into AI agent prompt/args/run "
                                "without an `author_association` trust gate (`OWNER`/`MEMBER`/`COLLABORATOR`)."
                            ),
                            snippet=direct_hits[0][2],
                            detail=f"triggers={trig_str}, untrusted_inputs={ctxs_str}, author_gate=missing",
                            remediation=(
                                "Gate the job or step with a strict `author_association` allowlist "
                                "(e.g., `contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), "
                                "github.event.comment.author_association)`) and avoid direct `${{ ... }}` "
                                "interpolation of untrusted issue/PR/comment text into prompts or shell commands."
                            ),
                        )
                    )

            # AC102: Indirect untrusted `github.event.*` consumed via `env:` without trust guard or prompt boundary
            if external_triggers and not gated and step_tainted_env:
                referenced_vars: list[tuple[str, int, list[str], str]] = []
                seen_vars: set[str] = set()

                # Check references in `with:` and `run:`
                all_prompt_texts: list[str] = []
                for k, (val, kline) in step.with_map.items():
                    if k.lower() in _DENY_TOOL_KEYS:
                        continue
                    all_prompt_texts.append(val)
                    for ref_var, loff in find_env_references(val):
                        if ref_var in step_tainted_env and ref_var not in seen_vars:
                            seen_vars.add(ref_var)
                            raw_val, _, ctxs = step_tainted_env[ref_var]
                            referenced_vars.append((ref_var, kline + loff, ctxs, f"{ref_var}: {raw_val}"))

                if step.run:
                    all_prompt_texts.append(step.run)
                    run_line = step.run_line or step.line
                    for ref_var, loff in find_env_references(step.run):
                        if ref_var in step_tainted_env and ref_var not in seen_vars:
                            seen_vars.add(ref_var)
                            raw_val, _, ctxs = step_tainted_env[ref_var]
                            referenced_vars.append((ref_var, run_line + loff, ctxs, f"{ref_var}: {raw_val}"))

                # Also catch step's OWN `env:` explicitly feeding untrusted event data into an AI agent action
                for var_name, (raw_val, vline, ctxs) in step_own_tainted_env.items():
                    if var_name not in seen_vars:
                        seen_vars.add(var_name)
                        referenced_vars.append((var_name, vline, ctxs, f"{var_name}: {raw_val}"))

                if referenced_vars and not _has_prompt_boundary(all_prompt_texts):
                    vars_desc = ", ".join(
                        f"{v} ({'/'.join(ctxs)})" for v, _, ctxs, _ in referenced_vars
                    )
                    findings.append(
                        _make_finding(
                            rule_id="AC102",
                            rule_name="indirect_env_untrusted_input",
                            family="AC1xx",
                            severity="medium",
                            confidence="medium",
                            fail_on=fail_on,
                            file_path=wf.rel_path,
                            line=referenced_vars[0][1],
                            target_symbol=sym,
                            message=(
                                f"AI agent step consumes untrusted GitHub event text indirectly via `env:` "
                                f"({vars_desc}) without an `author_association` trust gate or explicit "
                                "untrusted-data prompt boundary."
                            ),
                            snippet=referenced_vars[0][3],
                            detail=f"env_vars={vars_desc}, author_gate=missing, prompt_boundary=missing",
                            remediation=(
                                "Add an `author_association` trust gate (`OWNER`/`MEMBER`/`COLLABORATOR`) "
                                "or wrap untrusted environment data in explicit untrusted-data delimiters "
                                "with strict non-instruction framing and read-only tool scopes."
                            ),
                        )
                    )

        # Propagate intra-job taint to subsequent steps
        _propagate_step_taint(step, set(step_tainted_env.keys()), tainted_step_outputs, tainted_step_ids)

    return findings


def evaluate_workflow(wf: WorkflowFile, *, fail_on: str = "medium") -> tuple[list[Finding], dict[str, int]]:
    """Run all AC1xx-AC3xx rules against a single parsed WorkflowFile.

    Returns `(findings, metrics)` where metrics counts jobs, steps, and AI agent steps.
    """
    findings: list[Finding] = []
    ai_agent_steps_total = 0
    ai_agent_jobs_total = 0
    steps_total = 0

    # File-wide AC303 hidden Unicode spoofing check
    findings.extend(_check_ac303_hidden_unicode(wf, fail_on))

    for job in wf.jobs:
        steps_total += len(job.steps)
        agent_steps: list[tuple[StepSpec, str]] = []
        for step in job.steps:
            is_agent, label = identify_ai_agent_step(step)
            if is_agent:
                agent_steps.append((step, label))

        has_agent = bool(agent_steps)
        if has_agent:
            ai_agent_jobs_total += 1
            ai_agent_steps_total += len(agent_steps)

        # AC101 & AC102: PromptPwnd untrusted input flows
        findings.extend(_check_ac101_ac102_promptpwnd(wf, job, fail_on))

        # AC201: Permissions on AI agent jobs
        if has_agent:
            findings.extend(_check_ac201_permissions(wf, job, fail_on))

        # AC202: High-value secrets or `secrets: inherit`
        findings.extend(_check_ac202_secrets(wf, job, agent_steps, fail_on))

        # AC203 & AC302: Per AI agent step tool permissions & commit-SHA pinning
        for step, _ in agent_steps:
            findings.extend(_check_ac203_tool_permissions(wf, job, step, fail_on))
            findings.extend(_check_ac302_action_pinning(wf, job, step, fail_on))

        # AC301: `pull_request_target` untrusted head checkout
        findings.extend(_check_ac301_pull_request_target_checkout(wf, job, has_agent, fail_on))

    # Deterministic ordering: file, line, severity (high first), rule_id
    findings.sort(
        key=lambda f: (
            f.file_path,
            f.line,
            -SEVERITY_RANK.get(f.severity, 0),
            f.rule_id,
            f.target_symbol,
        )
    )

    metrics = {
        "jobs_scanned": len(wf.jobs),
        "steps_scanned": steps_total,
        "ai_agent_jobs": ai_agent_jobs_total,
        "ai_agent_steps": ai_agent_steps_total,
    }
    return findings, metrics
