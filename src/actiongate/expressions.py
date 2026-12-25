"""GitHub Actions `${{ ... }}` expression analyzer, taint extractor, and trust-gate verifier."""

from __future__ import annotations

from dataclasses import dataclass
import re

EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)

# Match dotted/bracketed context paths like:
#   github.event.issue.body
#   github.event['issue']['body']
#   github.event.commits[0].message
#   steps.fetch.outputs.body
#   secrets.NPM_TOKEN / secrets['NPM_TOKEN']
#   env.ISSUE_BODY
_CTX_PATH_RE = re.compile(
    r"\b(github|steps|needs|env|secrets|inputs)"
    r"(?:\.[A-Za-z0-9_-]+|\[(?:'[^']+'|\"[^\"]+\"|\d+|\*)\])+",
    re.IGNORECASE,
)

# Normalize bracket access `['foo']` or `["foo"]` to `.foo` and `[0]` to `.*`
_BRACKET_STR_RE = re.compile(r"\[['\"]([^'\"]+)['\"]\]")
_BRACKET_IDX_RE = re.compile(r"\[\s*(?:\d+|\*)\s*\]")

# Untrusted attacker-controllable GitHub event context paths
UNTRUSTED_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "github.event.issue.title",
        "github.event.issue.body",
        "github.event.comment.body",
        "github.event.pull_request.title",
        "github.event.pull_request.body",
        "github.event.pull_request.head.ref",
        "github.event.pull_request.head.label",
        "github.event.pull_request.head.repo.default_branch",
        "github.event.pull_request.head.repo.full_name",
        "github.event.review.body",
        "github.event.review_comment.body",
        "github.event.discussion.title",
        "github.event.discussion.body",
        "github.event.head_commit.message",
        "github.event.head_commit.author.name",
        "github.event.head_commit.author.email",
        "github.event.commits.*.message",
        "github.event.commits.*.author.name",
        "github.event.pages.*.page_name",
        "github.event.pages.*.title",
        "github.event.workflow_run.head_branch",
        "github.event.workflow_run.display_title",
        "github.head_ref",
    }
)

UNTRUSTED_PREFIX_PATHS: tuple[str, ...] = (
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.comment.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.head_commit.message",
    "github.event.commits.",
    "github.head_ref",
)

TRUSTED_AUTHOR_ASSOCIATIONS: frozenset[str] = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
UNTRUSTED_AUTHOR_ASSOCIATIONS: frozenset[str] = frozenset(
    {"NONE", "FIRST_TIME_CONTRIBUTOR", "FIRST_TIMER", "CONTRIBUTOR", "MANNEQUIN"}
)

_AUTHOR_ASSOC_REF_RE = re.compile(
    r"github\.event(?:\.[A-Za-z0-9_]+)?\.author_association",
    re.IGNORECASE,
)

# `contains(fromJSON('["OWNER","MEMBER"]'), github.event.*.author_association)`
# or `contains('OWNER,MEMBER', github.event.*.author_association)`
_CONTAINS_ASSOC_RE = re.compile(
    r"contains\s*\(\s*(?:fromJSON\s*\(\s*)?(['\"])(.*?)\1\s*\)?\s*,\s*"
    r"github\.event(?:\.[A-Za-z0-9_]+)?\.author_association\s*\)",
    re.IGNORECASE | re.DOTALL,
)

# `github.event.*.author_association == 'OWNER'` or `'OWNER' == github.event.*.author_association`
_EQ_ASSOC_LEFT_RE = re.compile(
    r"github\.event(?:\.[A-Za-z0-9_]+)?\.author_association\s*==\s*(['\"])([A-Za-z_]+)\1",
    re.IGNORECASE,
)
_EQ_ASSOC_RIGHT_RE = re.compile(
    r"(['\"])([A-Za-z_]+)\1\s*==\s*github\.event(?:\.[A-Za-z0-9_]+)?\.author_association",
    re.IGNORECASE,
)

# Negated check like `!= 'NONE'` is NOT a strict allowlist (FIRST_TIME_CONTRIBUTOR / CONTRIBUTOR still pass!)
_NEQ_ASSOC_RE = re.compile(
    r"github\.event(?:\.[A-Za-z0-9_]+)?\.author_association\s*!=",
    re.IGNORECASE,
)

_ASSOC_TOKEN_RE = re.compile(r"[A-Za-z_]+")


@dataclass(frozen=True)
class ExpressionMatch:
    """Single `${{ ... }}` expression extracted from a string."""

    raw: str
    inner: str
    line_offset: int
    contexts: tuple[str, ...]


def normalize_context_path(raw_path: str) -> str:
    """Normalize bracket notation and casing into canonical dotted lowercase path."""
    s = _BRACKET_STR_RE.sub(r".\1", raw_path)
    s = _BRACKET_IDX_RE.sub(".*", s)
    return s.lower()


def extract_expressions(text: str) -> list[ExpressionMatch]:
    """Extract all `${{ ... }}` expressions and their referenced context paths."""
    matches: list[ExpressionMatch] = []
    for m in EXPR_RE.finditer(text):
        inner = m.group(1).strip()
        line_offset = text.count("\n", 0, m.start())
        ctx_list: list[str] = []
        for cm in _CTX_PATH_RE.finditer(inner):
            norm = normalize_context_path(cm.group(0))
            if norm not in ctx_list:
                ctx_list.append(norm)
        matches.append(
            ExpressionMatch(
                raw=m.group(0),
                inner=inner,
                line_offset=line_offset,
                contexts=tuple(ctx_list),
            )
        )
    return matches


def extract_contexts_from_expr_body(expr_body: str) -> list[str]:
    """Extract normalized context paths from a bare expression (such as an `if:` string)."""
    cleaned = EXPR_RE.sub(lambda m: m.group(1), expr_body)
    out: list[str] = []
    for cm in _CTX_PATH_RE.finditer(cleaned):
        norm = normalize_context_path(cm.group(0))
        if norm not in out:
            out.append(norm)
    return out


def is_untrusted_github_context(norm_path: str) -> bool:
    """Return True if a normalized context path carries attacker-controllable GitHub event text."""
    low = norm_path.lower()
    if low in UNTRUSTED_EXACT_PATHS:
        return True
    for prefix in UNTRUSTED_PREFIX_PATHS:
        if low == prefix or low.startswith(prefix + "."):
            return True
    if low.startswith("github.event.commits.") and low.endswith(".message"):
        return True
    return False


def find_untrusted_contexts(
    text: str,
    tainted_step_outputs: set[str] | None = None,
    tainted_step_ids: set[str] | None = None,
) -> list[tuple[str, int]]:
    """Find untrusted GitHub contexts or tainted step outputs interpolated via `${{ ... }}`.

    Returns list of `(normalized_context, line_offset)`.
    """
    hits: list[tuple[str, int]] = []
    seen: set[str] = set()
    tainted_outputs = tainted_step_outputs or set()
    tainted_ids = tainted_step_ids or set()

    for expr in extract_expressions(text):
        for ctx in expr.contexts:
            if ctx in seen:
                continue
            if is_untrusted_github_context(ctx):
                seen.add(ctx)
                hits.append((ctx, expr.line_offset))
                continue
            if ctx.startswith("steps."):
                if ctx in tainted_outputs:
                    seen.add(ctx)
                    hits.append((ctx, expr.line_offset))
                    continue
                parts = ctx.split(".")
                if len(parts) >= 3 and parts[2] == "outputs" and parts[1] in tainted_ids:
                    seen.add(ctx)
                    hits.append((ctx, expr.line_offset))
    return hits


def find_secret_references(text: str) -> list[tuple[str, int]]:
    """Extract all referenced secret names from `${{ secrets.NAME }}` or `secrets['NAME']`."""
    results: list[tuple[str, int]] = []
    seen: set[str] = set()
    for expr in extract_expressions(text):
        for m in re.finditer(
            r"\bsecrets(?:\.([A-Za-z0-9_]+)|\[['\"]([A-Za-z0-9_]+)['\"]\])",
            expr.inner,
            re.IGNORECASE,
        ):
            name = (m.group(1) or m.group(2) or "").strip()
            if name and name.upper() not in seen:
                seen.add(name.upper())
                results.append((name, expr.line_offset))
    return results


def find_env_references(text: str) -> list[tuple[str, int]]:
    """Extract env var names referenced via `${{ env.VAR }}`, `$VAR`, `${VAR}`, or `\"$VAR\"`."""
    results: list[tuple[str, int]] = []
    seen: set[str] = set()
    for expr in extract_expressions(text):
        for m in re.finditer(
            r"\benv(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\])",
            expr.inner,
            re.IGNORECASE,
        ):
            name = (m.group(1) or m.group(2) or "").strip()
            if name and name not in seen:
                seen.add(name)
                results.append((name, expr.line_offset))
    # Shell variable references `$VAR` / `${VAR}` (skip `${{ ... }}`)
    stripped_exprs = EXPR_RE.sub(" ", text)
    for m in re.finditer(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:[^}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", stripped_exprs):
        name = (m.group(1) or m.group(2) or "").strip()
        if name and name not in seen:
            seen.add(name)
            line_offset = text.count("\n", 0, m.start())
            results.append((name, line_offset))
    return results


def _split_top_level(expr: str, op: str) -> list[str]:
    """Split an expression by top-level `&&` or `||` outside parentheses and quotes."""
    parts: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    buf: list[str] = []
    i = 0
    n = len(expr)
    op_len = len(op)
    while i < n:
        ch = expr[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                if i + 1 < n and expr[i + 1] == "'":
                    buf.append("'")
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(expr[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch == "(":
            depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
            i += 1
            continue
        if depth == 0 and expr.startswith(op, i):
            parts.append("".join(buf).strip())
            buf = []
            i += op_len
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        wraps_all = True
        in_single = False
        in_double = False
        for i, ch in enumerate(s):
            if in_single:
                if ch == "'":
                    in_single = False
                continue
            if in_double:
                if ch == '"':
                    in_double = False
                continue
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(s) - 1:
                    wraps_all = False
                    break
        if wraps_all and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _clause_is_strict_author_gate(clause: str) -> bool:
    """Recursively verify whether a boolean `if:` expression enforces a strict author_association gate."""
    s = _strip_outer_parens(clause)
    if not s:
        return False

    # Top-level OR: EVERY branch must independently enforce an author_association gate
    # (so `author_association == 'OWNER' || author_association == 'MEMBER'` passes,
    # while `author_association == 'OWNER' || github.event_name == 'issues'` fails!)
    or_branches = _split_top_level(s, "||")
    if len(or_branches) > 1:
        return all(_clause_is_strict_author_gate(branch) for branch in or_branches)

    # Top-level AND: AT LEAST ONE conjunct must enforce a strict author_association gate
    and_branches = _split_top_level(s, "&&")
    if len(and_branches) > 1:
        return any(_clause_is_strict_author_gate(branch) for branch in and_branches)

    # Leaf predicate
    if s.startswith("!"):
        return False
    if not _AUTHOR_ASSOC_REF_RE.search(s):
        return False
    if _NEQ_ASSOC_RE.search(s):
        return False

    # Pattern 1: contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), github.event.*.author_association)
    cm = _CONTAINS_ASSOC_RE.search(s)
    if cm:
        tokens = {tok.upper() for tok in _ASSOC_TOKEN_RE.findall(cm.group(2))}
        if tokens and tokens.issubset(TRUSTED_AUTHOR_ASSOCIATIONS):
            return True
        return False

    # Pattern 2: github.event.*.author_association == 'OWNER' (or reversed)
    for eq_re in (_EQ_ASSOC_LEFT_RE, _EQ_ASSOC_RIGHT_RE):
        em = eq_re.search(s)
        if em:
            role = em.group(2).upper()
            return role in TRUSTED_AUTHOR_ASSOCIATIONS

    return False


def has_author_association_gate(job_if: str | None, step_if: str | None) -> bool:
    """Return True iff either job-level or step-level `if:` enforces a strict OWNER/MEMBER/COLLABORATOR gate."""
    for raw_if in (job_if, step_if):
        if not raw_if:
            continue
        cleaned = EXPR_RE.sub(lambda m: m.group(1), raw_if).strip()
        if _clause_is_strict_author_gate(cleaned):
            return True
    return False
