"""Pure-stdlib indentation-aware YAML parser specialized for GitHub Actions workflows.

Zero third-party dependencies (no PyYAML). Supports block mappings, block sequences,
inline mapping items (`- key: val`), same-indent sequences under mapping keys, block
scalars (`|`, `|-`, `|+`, `>`, `>-`, `>+`), single/multi-line flow sequences (`[...]`)
and flow mappings (`{...}`), quoted scalars, line-accurate AST nodes, and fail-closed
syntax errors (`E_MALFORMED_YAML`, exit 2).
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from actiongate.errors import UnableError
from actiongate.models import JobSpec, StepSpec, TriggerSpec, WorkflowFile


@dataclass(frozen=True)
class YamlNode:
    """Base YAML AST node carrying 1-based source line span."""

    line: int
    end_line: int


@dataclass(frozen=True)
class YamlScalar(YamlNode):
    value: Any
    raw: str
    quoted: bool = False


@dataclass(frozen=True)
class YamlSeq(YamlNode):
    items: tuple[YamlNode, ...]


@dataclass(frozen=True)
class YamlMap(YamlNode):
    entries: tuple[tuple[str, int, YamlNode], ...]  # (key, key_line, value_node)

    def get_entry(self, key: str) -> tuple[int, YamlNode] | None:
        result: tuple[int, YamlNode] | None = None
        for k, kline, node in self.entries:
            if k == key:
                result = (kline, node)
        return result

    def get(self, key: str) -> YamlNode | None:
        found = self.get_entry(key)
        return found[1] if found is not None else None


_BLOCK_HEADER_RE = re.compile(r"^([|>])([+-]?(\d)?|(\d)?[+-]?)$")
_INT_RE = re.compile(r"^[+-]?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")


def _strip_comment(text: str, rel_path: str, lineno: int) -> str:
    """Strip inline `# ...` comment outside quotes while checking balanced quotes."""
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                # YAML escapes single quote inside single-quoted string as ''
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "#" and (i == 0 or text[i - 1] in (" ", "\t")):
            return text[:i].rstrip()
        i += 1
    if in_single or in_double:
        raise UnableError(
            "E_MALFORMED_YAML",
            f"Unclosed quote in YAML at {rel_path}:{lineno}.",
        )
    return text.rstrip()


def _strip_comment_allow_unclosed(text: str) -> str:
    """Strip inline `#` comment outside quotes without failing on unclosed multi-line flow lines."""
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (i == 0 or text[i - 1] in (" ", "\t")):
                return text[:i].rstrip()
        i += 1
    return text.rstrip()


def _find_mapping_colon(text: str) -> int:
    """Find index of mapping separator `:` outside quotes, flow brackets, and `${{ ... }}`."""
    in_single = False
    in_double = False
    escaped = False
    bracket_depth = 0
    brace_depth = 0
    expr_depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue

        if text.startswith("${{", i):
            expr_depth += 1
            i += 3
            continue
        if expr_depth > 0 and text.startswith("}}", i):
            expr_depth -= 1
            i += 2
            continue

        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif expr_depth == 0:
            if ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
            elif ch == ":" and bracket_depth == 0 and brace_depth == 0:
                if i + 1 == n or text[i + 1] in (" ", "\t"):
                    return i
        i += 1
    return -1


def _unquote_scalar(raw: str, rel_path: str, lineno: int) -> tuple[str, bool]:
    """Unquote a single- or double-quoted YAML scalar, returning (value, was_quoted)."""
    s = raw.strip()
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        inner = s[1:-1]
        # Verify internal single quotes are properly doubled
        i = 0
        out: list[str] = []
        while i < len(inner):
            if inner[i] == "'":
                if i + 1 < len(inner) and inner[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                raise UnableError(
                    "E_MALFORMED_YAML",
                    f"Invalid single-quoted scalar at {rel_path}:{lineno}.",
                )
            out.append(inner[i])
            i += 1
        return "".join(out), True
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        out = []
        i = 0
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                escapes = {
                    "n": "\n",
                    "r": "\r",
                    "t": "\t",
                    "\\": "\\",
                    '"': '"',
                    "/": "/",
                    "0": "\x00",
                }
                if nxt in escapes:
                    out.append(escapes[nxt])
                    i += 2
                    continue
                if nxt == "u" and i + 5 < len(inner):
                    hex_str = inner[i + 2 : i + 6]
                    try:
                        out.append(chr(int(hex_str, 16)))
                        i += 6
                        continue
                    except ValueError:
                        pass
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                raise UnableError(
                    "E_MALFORMED_YAML",
                    f"Unescaped quote inside double-quoted scalar at {rel_path}:{lineno}.",
                )
            out.append(ch)
            i += 1
        return "".join(out), True
    return s, False


def _parse_scalar_value(raw: str, rel_path: str, lineno: int, *, key_mode: bool = False) -> YamlScalar:
    """Parse a scalar token into a typed YamlScalar (keys remain strings to avoid YAML 1.1 `on:` traps)."""
    s = raw.strip()
    if not s:
        return YamlScalar(line=lineno, end_line=lineno, value=None, raw="", quoted=False)
    if (s.startswith("'") and not s.endswith("'")) or (s.startswith('"') and not s.endswith('"')):
        raise UnableError("E_MALFORMED_YAML", f"Unclosed quoted scalar at {rel_path}:{lineno}.")
    if s in ("'", '"'):
        raise UnableError("E_MALFORMED_YAML", f"Unclosed quoted scalar at {rel_path}:{lineno}.")
    text, was_quoted = _unquote_scalar(s, rel_path, lineno)
    if was_quoted or key_mode:
        return YamlScalar(line=lineno, end_line=lineno, value=text, raw=s, quoted=was_quoted)
    low = text.lower()
    if low in ("null", "~"):
        return YamlScalar(line=lineno, end_line=lineno, value=None, raw=s, quoted=False)
    if low == "true":
        return YamlScalar(line=lineno, end_line=lineno, value=True, raw=s, quoted=False)
    if low == "false":
        return YamlScalar(line=lineno, end_line=lineno, value=False, raw=s, quoted=False)
    if _INT_RE.match(text):
        return YamlScalar(line=lineno, end_line=lineno, value=int(text), raw=s, quoted=False)
    if _FLOAT_RE.match(text):
        return YamlScalar(line=lineno, end_line=lineno, value=float(text), raw=s, quoted=False)
    return YamlScalar(line=lineno, end_line=lineno, value=text, raw=s, quoted=False)


def _flow_balance_delta(text: str) -> tuple[int, int, bool]:
    """Return (square_delta, curly_delta, has_unclosed_quote) outside quotes."""
    sq = 0
    cu = 0
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "[":
                sq += 1
            elif ch == "]":
                sq -= 1
            elif ch == "{":
                cu += 1
            elif ch == "}":
                cu -= 1
        i += 1
    return sq, cu, (in_single or in_double)


class _FlowParser:
    """Recursive-descent parser for YAML flow sequences `[...]` and flow mappings `{...}`."""

    def __init__(self, text: str, rel_path: str, line: int, end_line: int) -> None:
        self.text = text
        self.n = len(text)
        self.pos = 0
        self.rel_path = rel_path
        self.line = line
        self.end_line = end_line

    def _skip_ws(self) -> None:
        while self.pos < self.n and self.text[self.pos] in (" ", "\t", "\n", "\r"):
            self.pos += 1

    def parse(self) -> YamlNode:
        self._skip_ws()
        node = self._parse_value(stop_chars=set())
        self._skip_ws()
        if self.pos < self.n:
            raise UnableError(
                "E_MALFORMED_YAML",
                f"Unexpected trailing token `{self.text[self.pos:self.pos + 20]}` in flow collection at {self.rel_path}:{self.line}.",
            )
        return node

    def _parse_value(self, stop_chars: set[str]) -> YamlNode:
        self._skip_ws()
        if self.pos >= self.n:
            return YamlScalar(line=self.line, end_line=self.end_line, value=None, raw="")
        ch = self.text[self.pos]
        if ch == "[":
            return self._parse_seq()
        if ch == "{":
            return self._parse_map()
        if ch in ("'", '"'):
            raw = self._read_quoted()
            return _parse_scalar_value(raw, self.rel_path, self.line)
        return self._read_plain(stop_chars)

    def _read_quoted(self) -> str:
        quote = self.text[self.pos]
        start = self.pos
        self.pos += 1
        while self.pos < self.n:
            ch = self.text[self.pos]
            if quote == '"':
                if ch == "\\":
                    self.pos += 2
                    continue
                if ch == '"':
                    self.pos += 1
                    return self.text[start : self.pos]
            else:
                if ch == "'":
                    if self.pos + 1 < self.n and self.text[self.pos + 1] == "'":
                        self.pos += 2
                        continue
                    self.pos += 1
                    return self.text[start : self.pos]
            self.pos += 1
        raise UnableError(
            "E_MALFORMED_YAML",
            f"Unclosed quote in flow collection at {self.rel_path}:{self.line}.",
        )

    def _read_plain(self, stop_chars: set[str]) -> YamlScalar:
        start = self.pos
        expr_depth = 0
        while self.pos < self.n:
            if self.text.startswith("${{", self.pos):
                expr_depth += 1
                self.pos += 3
                continue
            if expr_depth > 0 and self.text.startswith("}}", self.pos):
                expr_depth -= 1
                self.pos += 2
                continue
            ch = self.text[self.pos]
            if expr_depth == 0 and ch in stop_chars:
                if ch == ":":
                    # Only stop at mapping colon if followed by whitespace, flow delimiter, or EOF
                    if self.pos + 1 == self.n or self.text[self.pos + 1] in (" ", "\t", ",", "}", "]", "\n"):
                        break
                else:
                    break
            self.pos += 1
        raw = self.text[start : self.pos].strip()
        return _parse_scalar_value(raw, self.rel_path, self.line)

    def _parse_seq(self) -> YamlSeq:
        self.pos += 1  # consume '['
        items: list[YamlNode] = []
        self._skip_ws()
        if self.pos < self.n and self.text[self.pos] == "]":
            self.pos += 1
            return YamlSeq(line=self.line, end_line=self.end_line, items=())
        while self.pos < self.n:
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] == "]":
                self.pos += 1
                return YamlSeq(line=self.line, end_line=self.end_line, items=tuple(items))
            item = self._parse_value(stop_chars={",", "]"})
            items.append(item)
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.pos < self.n and self.text[self.pos] == "]":
                self.pos += 1
                return YamlSeq(line=self.line, end_line=self.end_line, items=tuple(items))
            raise UnableError(
                "E_MALFORMED_YAML",
                f"Expected `,` or `]` in flow sequence at {self.rel_path}:{self.line}.",
            )
        raise UnableError(
            "E_MALFORMED_YAML",
            f"Unclosed `[` flow sequence at {self.rel_path}:{self.line}.",
        )

    def _parse_map(self) -> YamlMap:
        self.pos += 1  # consume '{'
        entries: list[tuple[str, int, YamlNode]] = []
        self._skip_ws()
        if self.pos < self.n and self.text[self.pos] == "}":
            self.pos += 1
            return YamlMap(line=self.line, end_line=self.end_line, entries=())
        while self.pos < self.n:
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] == "}":
                self.pos += 1
                return YamlMap(line=self.line, end_line=self.end_line, entries=tuple(entries))
            if self.text[self.pos] in ("'", '"'):
                key_raw = self._read_quoted()
                key_str, _ = _unquote_scalar(key_raw, self.rel_path, self.line)
            else:
                key_node = self._read_plain(stop_chars={":", ",", "}"})
                key_str = "" if key_node.value is None else str(key_node.value)
            if not key_str:
                raise UnableError(
                    "E_MALFORMED_YAML",
                    f"Missing mapping key in flow mapping at {self.rel_path}:{self.line}.",
                )
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] == ":":
                self.pos += 1
                self._skip_ws()
                if self.pos < self.n and self.text[self.pos] in (",", "}"):
                    val: YamlNode = YamlScalar(line=self.line, end_line=self.end_line, value=None, raw="")
                else:
                    val = self._parse_value(stop_chars={",", "}"})
            else:
                raise UnableError(
                    "E_MALFORMED_YAML",
                    f"Expected `:` after key `{key_str}` in flow mapping at {self.rel_path}:{self.line}.",
                )
            entries.append((key_str, self.line, val))
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.pos < self.n and self.text[self.pos] == "}":
                self.pos += 1
                return YamlMap(line=self.line, end_line=self.end_line, entries=tuple(entries))
            raise UnableError(
                "E_MALFORMED_YAML",
                f"Expected `,` or `}}` in flow mapping at {self.rel_path}:{self.line}.",
            )
        raise UnableError(
            "E_MALFORMED_YAML",
            f"Unclosed `{{` flow mapping at {self.rel_path}:{self.line}.",
        )


class _YamlLineParser:
    """Indentation-aware line parser producing a line-numbered YAML AST."""

    def __init__(self, text: str, rel_path: str) -> None:
        self.rel_path = rel_path
        self.lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self.n = len(self.lines)
        self.idx = 0

    def _peek_meaningful(self) -> tuple[int, int, str] | None:
        """Look ahead to the next non-blank, non-comment line -> (line_idx, indent, stripped_no_comment)."""
        pos = self.idx
        while pos < self.n:
            raw = self.lines[pos]
            if not raw.strip():
                pos += 1
                continue
            indent = self._measure_indent(raw, pos + 1)
            body = raw[indent:]
            if body.startswith("#"):
                pos += 1
                continue
            if indent == 0 and body.strip() == "---":
                pos += 1
                continue
            if indent == 0 and body.strip() == "...":
                return None
            return pos, indent, body
        return None

    def _measure_indent(self, raw_line: str, lineno: int) -> int:
        count = 0
        for ch in raw_line:
            if ch == " ":
                count += 1
            elif ch == "\t":
                raise UnableError(
                    "E_MALFORMED_YAML",
                    f"Tab indentation is forbidden in YAML at {self.rel_path}:{lineno}.",
                )
            else:
                break
        return count

    def parse_document(self) -> YamlNode:
        first = self._peek_meaningful()
        if first is None:
            raise UnableError(
                "E_MALFORMED_YAML",
                f"Workflow YAML document is empty: {self.rel_path}.",
            )
        pos, indent, body = first
        self.idx = pos
        if body.startswith("[") or body.startswith("{"):
            return self._parse_flow_starting_at(pos, body)
        node = self._parse_block(indent)
        # Ensure no unexpected trailing root content after document
        rem = self._peek_meaningful()
        if rem is not None:
            rem_pos, _, rem_body = rem
            raise UnableError(
                "E_MALFORMED_YAML",
                f"Unexpected content `{rem_body[:40]}` at {self.rel_path}:{rem_pos + 1}.",
            )
        return node

    def _parse_block(self, expected_indent: int) -> YamlNode:
        peek = self._peek_meaningful()
        if peek is None:
            return YamlScalar(line=min(self.idx + 1, self.n), end_line=min(self.idx + 1, self.n), value=None, raw="")
        pos, indent, body = peek
        if indent < expected_indent:
            return YamlScalar(line=pos + 1, end_line=pos + 1, value=None, raw="")
        self.idx = pos
        if self._is_seq_line(body):
            return self._parse_sequence(indent)
        if body.startswith("[") or body.startswith("{"):
            return self._parse_flow_starting_at(pos, body)
        colon = _find_mapping_colon(_strip_comment_allow_unclosed(body))
        if colon != -1:
            return self._parse_mapping(indent)
        # Standalone plain/quoted scalar (possibly multiline)
        return self._parse_plain_or_quoted_block_value(pos, indent, body)

    @staticmethod
    def _is_seq_line(body: str) -> bool:
        return body == "-" or body.startswith("- ") or body.startswith("-\t")

    def _parse_flow_starting_at(self, start_pos: int, initial_body: str) -> YamlNode:
        start_line = start_pos + 1
        parts: list[str] = []
        sq = 0
        cu = 0
        pos = start_pos
        while pos < self.n:
            line_text = initial_body if pos == start_pos else self.lines[pos]
            cleaned = _strip_comment_allow_unclosed(line_text)
            if cleaned.strip():
                parts.append(cleaned)
                dsq, dcu, _ = _flow_balance_delta(cleaned)
                sq += dsq
                cu += dcu
            pos += 1
            if sq <= 0 and cu <= 0:
                break
        if sq != 0 or cu != 0:
            raise UnableError(
                "E_MALFORMED_YAML",
                f"Unclosed flow collection starting at {self.rel_path}:{start_line}.",
            )
        self.idx = pos
        joined = "\n".join(parts)
        return _FlowParser(joined, self.rel_path, start_line, pos).parse()

    def _parse_block_scalar(self, header: str, parent_indent: int, start_pos: int) -> YamlScalar:
        match = _BLOCK_HEADER_RE.match(header)
        if not match:
            raise UnableError(
                "E_MALFORMED_YAML",
                f"Invalid block scalar header `{header}` at {self.rel_path}:{start_pos + 1}.",
            )
        style = match.group(1)  # '|' or '>'
        modifier = match.group(2)
        chomp = "clip"
        if "-" in modifier:
            chomp = "strip"
        elif "+" in modifier:
            chomp = "keep"
        explicit_indent: int | None = None
        for ch in modifier:
            if ch.isdigit():
                digit = int(ch)
                if digit == 0:
                    raise UnableError(
                        "E_MALFORMED_YAML",
                        f"Block scalar indent indicator cannot be 0 at {self.rel_path}:{start_pos + 1}.",
                    )
                explicit_indent = parent_indent + digit

        pos = start_pos + 1
        collected_raw: list[str] = []
        content_indent = explicit_indent
        last_content_line = start_pos + 1

        while pos < self.n:
            raw_line = self.lines[pos]
            if not raw_line.strip():
                collected_raw.append("")
                pos += 1
                continue
            lead_spaces = len(raw_line) - len(raw_line.lstrip(" "))
            if content_indent is None:
                if lead_spaces <= parent_indent:
                    break
                content_indent = lead_spaces
            elif lead_spaces < content_indent:
                break
            collected_raw.append(raw_line[content_indent:])
            last_content_line = pos + 1
            pos += 1

        self.idx = pos
        # Trim trailing empty lines according to chomp mode
        trailing_empties = 0
        while collected_raw and collected_raw[-1] == "":
            collected_raw.pop()
            trailing_empties += 1

        if style == "|":
            body_text = "\n".join(collected_raw)
        else:
            # Folded scalar `>`: join consecutive non-empty non-indented lines with space
            folded_parts: list[str] = []
            for i, seg in enumerate(collected_raw):
                if i == 0:
                    folded_parts.append(seg)
                    continue
                prev = collected_raw[i - 1]
                if seg == "":
                    folded_parts.append("\n")
                elif prev == "":
                    folded_parts.append(seg)
                elif seg.startswith((" ", "\t")) or prev.startswith((" ", "\t")):
                    folded_parts.append("\n" + seg)
                else:
                    folded_parts.append(" " + seg)
            body_text = "".join(folded_parts)

        if body_text:
            if chomp == "clip":
                body_text += "\n"
            elif chomp == "keep":
                body_text += "\n" * (trailing_empties + 1)
        elif chomp == "keep" and trailing_empties > 0:
            body_text = "\n" * trailing_empties

        return YamlScalar(
            line=start_pos + 1,
            end_line=last_content_line,
            value=body_text,
            raw=body_text,
            quoted=True,
        )

    def _parse_plain_or_quoted_block_value(self, start_pos: int, key_indent: int, body: str) -> YamlScalar:
        cleaned = _strip_comment(body, self.rel_path, start_pos + 1)
        first_node = _parse_scalar_value(cleaned, self.rel_path, start_pos + 1)
        self.idx = start_pos + 1
        if first_node.quoted or not isinstance(first_node.value, str):
            return first_node

        # Collect indented continuation lines for wrapped plain scalars (common in multi-line `if:`)
        parts = [first_node.value]
        end_line = start_pos + 1
        while True:
            peek = self._peek_meaningful()
            if peek is None:
                break
            next_pos, next_indent, next_body = peek
            if next_indent <= key_indent:
                break
            if self._is_seq_line(next_body) or _find_mapping_colon(_strip_comment_allow_unclosed(next_body)) != -1:
                break
            next_clean = _strip_comment(next_body, self.rel_path, next_pos + 1)
            parts.append(next_clean)
            end_line = next_pos + 1
            self.idx = next_pos + 1

        if len(parts) == 1:
            return first_node
        joined = " ".join(parts)
        return YamlScalar(line=start_pos + 1, end_line=end_line, value=joined, raw=joined, quoted=False)

    def _parse_value_after_colon(self, val_str: str, key_indent: int, line_pos: int) -> YamlNode:
        """Parse the value side of a `key: value` entry."""
        if not val_str:
            self.idx = line_pos + 1
            peek = self._peek_meaningful()
            if peek is None:
                return YamlScalar(line=line_pos + 1, end_line=line_pos + 1, value=None, raw="")
            next_pos, next_indent, next_body = peek
            if next_indent > key_indent:
                return self._parse_block(next_indent)
            if next_indent == key_indent and self._is_seq_line(next_body):
                return self._parse_sequence(next_indent)
            return YamlScalar(line=line_pos + 1, end_line=line_pos + 1, value=None, raw="")

        # Block scalar?
        stripped_no_comment = _strip_comment_allow_unclosed(val_str).strip()
        if _BLOCK_HEADER_RE.match(stripped_no_comment):
            return self._parse_block_scalar(stripped_no_comment, key_indent, line_pos)

        # Flow collection?
        if val_str.startswith("[") or val_str.startswith("{"):
            return self._parse_flow_starting_at(line_pos, val_str)

        # Scalar (possibly continued on indented lines)
        return self._parse_plain_or_quoted_block_value(line_pos, key_indent, val_str)

    def _parse_mapping(self, map_indent: int, initial_entries: list[tuple[str, int, YamlNode]] | None = None) -> YamlMap:
        entries: list[tuple[str, int, YamlNode]] = list(initial_entries) if initial_entries else []
        start_line = entries[0][1] if entries else (self.idx + 1)
        end_line = entries[-1][2].end_line if entries else start_line

        while True:
            peek = self._peek_meaningful()
            if peek is None:
                break
            pos, indent, body = peek
            if indent < map_indent:
                break
            if indent > map_indent:
                raise UnableError(
                    "E_MALFORMED_YAML",
                    f"Unexpected indentation ({indent} > {map_indent}) at {self.rel_path}:{pos + 1}.",
                )
            if self._is_seq_line(body):
                break
            cleaned_for_colon = _strip_comment_allow_unclosed(body)
            colon = _find_mapping_colon(cleaned_for_colon)
            if colon == -1:
                raise UnableError(
                    "E_MALFORMED_YAML",
                    f"Expected `key: value` mapping entry at {self.rel_path}:{pos + 1}, got `{body[:40]}`.",
                )
            key_raw = cleaned_for_colon[:colon].strip()
            key_node = _parse_scalar_value(key_raw, self.rel_path, pos + 1, key_mode=True)
            key_str = "" if key_node.value is None else str(key_node.value)
            if not key_str:
                raise UnableError(
                    "E_MALFORMED_YAML",
                    f"Empty mapping key at {self.rel_path}:{pos + 1}.",
                )
            val_part = body[colon + 1 :].lstrip(" \t")
            val_node = self._parse_value_after_colon(val_part, map_indent, pos)
            entries.append((key_str, pos + 1, val_node))
            end_line = max(end_line, val_node.end_line)

        return YamlMap(line=start_line, end_line=end_line, entries=tuple(entries))

    def _parse_sequence(self, seq_indent: int) -> YamlSeq:
        items: list[YamlNode] = []
        start_line = self.idx + 1
        end_line = start_line

        while True:
            peek = self._peek_meaningful()
            if peek is None:
                break
            pos, indent, body = peek
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise UnableError(
                    "E_MALFORMED_YAML",
                    f"Unexpected sequence indentation ({indent} > {seq_indent}) at {self.rel_path}:{pos + 1}.",
                )
            if not self._is_seq_line(body):
                break

            rest_raw = body[1:]
            # Measure actual column where item content begins
            leading_ws = len(rest_raw) - len(rest_raw.lstrip(" "))
            if "\t" in rest_raw[:leading_ws]:
                raise UnableError(
                    "E_MALFORMED_YAML",
                    f"Tab indentation after `-` is forbidden in YAML at {self.rel_path}:{pos + 1}.",
                )
            item_indent = indent + 1 + max(1, leading_ws)
            rest = rest_raw.lstrip(" \t")

            if not rest or rest.startswith("#"):
                self.idx = pos + 1
                next_peek = self._peek_meaningful()
                if next_peek is not None and next_peek[1] > seq_indent:
                    item_node = self._parse_block(next_peek[1])
                else:
                    item_node = YamlScalar(line=pos + 1, end_line=pos + 1, value=None, raw="")
            elif _BLOCK_HEADER_RE.match(_strip_comment_allow_unclosed(rest).strip()):
                item_node = self._parse_block_scalar(_strip_comment_allow_unclosed(rest).strip(), seq_indent, pos)
            elif rest.startswith("[") or rest.startswith("{"):
                item_node = self._parse_flow_starting_at(pos, rest)
            else:
                cleaned_for_colon = _strip_comment_allow_unclosed(rest)
                colon = _find_mapping_colon(cleaned_for_colon)
                if colon != -1:
                    # Inline mapping item: `- key: value` followed by keys at `item_indent`
                    key_raw = cleaned_for_colon[:colon].strip()
                    key_node = _parse_scalar_value(key_raw, self.rel_path, pos + 1, key_mode=True)
                    key_str = "" if key_node.value is None else str(key_node.value)
                    val_part = rest[colon + 1 :].lstrip(" \t")
                    first_val = self._parse_value_after_colon(val_part, item_indent, pos)
                    item_node = self._parse_mapping(item_indent, initial_entries=[(key_str, pos + 1, first_val)])
                else:
                    item_node = self._parse_plain_or_quoted_block_value(pos, seq_indent, rest)

            items.append(item_node)
            end_line = max(end_line, item_node.end_line)

        return YamlSeq(line=start_line, end_line=end_line, items=tuple(items))


def parse_yaml_ast(text: str, rel_path: str = "<memory>") -> YamlNode:
    """Parse YAML text into a line-accurate AST or raise UnableError('E_MALFORMED_YAML', ...)."""
    return _YamlLineParser(text, rel_path).parse_document()


def _node_to_str(node: YamlNode | None) -> str | None:
    if node is None:
        return None
    if isinstance(node, YamlScalar):
        if node.value is None:
            return None
        if isinstance(node.value, bool):
            return "true" if node.value else "false"
        return str(node.value)
    return None


def _extract_string_map(node: YamlNode | None, rel_path: str, label: str) -> dict[str, tuple[str, int]]:
    if node is None:
        return {}
    if isinstance(node, YamlScalar) and node.value is None:
        return {}
    if not isinstance(node, YamlMap):
        raise UnableError(
            "E_MALFORMED_YAML",
            f"Expected mapping for `{label}` at {rel_path}:{node.line}.",
        )
    out: dict[str, tuple[str, int]] = {}
    for k, kline, val_node in node.entries:
        if isinstance(val_node, YamlScalar):
            val_str = "" if val_node.value is None else (
                "true" if val_node.value is True else ("false" if val_node.value is False else str(val_node.value))
            )
            out[k] = (val_str, kline)
        else:
            out[k] = (_flatten_node_text(val_node), kline)
    return out


def _flatten_node_text(node: YamlNode) -> str:
    if isinstance(node, YamlScalar):
        return "" if node.value is None else str(node.value)
    if isinstance(node, YamlSeq):
        return ", ".join(_flatten_node_text(i) for i in node.items)
    if isinstance(node, YamlMap):
        return ", ".join(f"{k}: {_flatten_node_text(v)}" for k, _, v in node.entries)
    return ""


def _parse_permissions(
    parent_map: YamlMap, rel_path: str
) -> tuple[bool, str | None, dict[str, tuple[str, int]], int | None]:
    entry = parent_map.get_entry("permissions")
    if entry is None:
        return False, None, {}, None
    kline, node = entry
    if isinstance(node, YamlScalar):
        if node.value is None:
            return True, "empty", {}, kline
        val = str(node.value).strip().lower()
        if val in ("read-all", "write-all"):
            return True, val, {}, kline
        raise UnableError(
            "E_MALFORMED_YAML",
            f"Invalid scalar `permissions: {val}` at {rel_path}:{kline}.",
        )
    if isinstance(node, YamlMap):
        if not node.entries:
            return True, "empty", {}, kline
        pmap: dict[str, tuple[str, int]] = {}
        for scope, sline, sval in node.entries:
            s_text = _node_to_str(sval)
            pmap[scope.strip().lower()] = ("" if s_text is None else s_text.strip().lower(), sline)
        return True, "mapping", pmap, kline
    raise UnableError(
        "E_MALFORMED_YAML",
        f"Expected string or mapping for `permissions:` at {rel_path}:{kline}.",
    )


def _parse_triggers(root: YamlMap, rel_path: str) -> tuple[TriggerSpec, ...]:
    entry = root.get_entry("on")
    if entry is None:
        return ()
    kline, node = entry
    triggers: list[TriggerSpec] = []
    if isinstance(node, YamlScalar):
        if node.value is not None:
            triggers.append(TriggerSpec(event_name=str(node.value).strip(), line=node.line))
    elif isinstance(node, YamlSeq):
        for item in node.items:
            name = _node_to_str(item)
            if name:
                triggers.append(TriggerSpec(event_name=name.strip(), line=item.line))
    elif isinstance(node, YamlMap):
        for ev_name, ev_line, ev_node in node.entries:
            ev_types: list[str] = []
            if isinstance(ev_node, YamlMap):
                types_node = ev_node.get("types")
                if isinstance(types_node, YamlSeq):
                    for t_item in types_node.items:
                        t_str = _node_to_str(t_item)
                        if t_str:
                            ev_types.append(t_str.strip())
                elif isinstance(types_node, YamlScalar) and types_node.value is not None:
                    ev_types.append(str(types_node.value).strip())
            triggers.append(TriggerSpec(event_name=ev_name.strip(), types=tuple(ev_types), line=ev_line))
    else:
        raise UnableError(
            "E_MALFORMED_YAML",
            f"Invalid `on:` trigger block at {rel_path}:{kline}.",
        )
    return tuple(triggers)


def _parse_steps(job_map: YamlMap, rel_path: str, job_id: str) -> tuple[StepSpec, ...]:
    entry = job_map.get_entry("steps")
    if entry is None:
        return ()
    kline, node = entry
    if isinstance(node, YamlScalar) and node.value is None:
        return ()
    if not isinstance(node, YamlSeq):
        raise UnableError(
            "E_MALFORMED_YAML",
            f"Expected sequence for `jobs.{job_id}.steps` at {rel_path}:{kline}.",
        )
    steps: list[StepSpec] = []
    for idx, item in enumerate(node.items):
        if not isinstance(item, YamlMap):
            raise UnableError(
                "E_MALFORMED_YAML",
                f"Expected mapping for step #{idx + 1} in job `{job_id}` at {rel_path}:{item.line}.",
            )
        step_id = _node_to_str(item.get("id")) or ""
        step_name = _node_to_str(item.get("name")) or ""
        uses_entry = item.get_entry("uses")
        uses_val = _node_to_str(uses_entry[1]) if uses_entry else None
        uses_line = uses_entry[0] if uses_entry else None
        run_entry = item.get_entry("run")
        run_val = _node_to_str(run_entry[1]) if run_entry else None
        run_line = run_entry[0] if run_entry else None
        if_entry = item.get_entry("if")
        if_val = _node_to_str(if_entry[1]) if if_entry else None
        if_line = if_entry[0] if if_entry else None
        env_map = _extract_string_map(item.get("env"), rel_path, f"jobs.{job_id}.steps[{idx}].env")
        with_map = _extract_string_map(item.get("with"), rel_path, f"jobs.{job_id}.steps[{idx}].with")
        steps.append(
            StepSpec(
                index=idx,
                step_id=step_id.strip(),
                name=step_name.strip(),
                line=item.line,
                end_line=item.end_line,
                uses=uses_val.strip() if uses_val is not None else None,
                uses_line=uses_line,
                run=run_val,
                run_line=run_line,
                if_expr=if_val,
                if_line=if_line,
                env=env_map,
                with_map=with_map,
            )
        )
    return tuple(steps)


def parse_workflow(text: str, rel_path: str, sha256: str, size_bytes: int) -> WorkflowFile:
    """Parse a GitHub Actions workflow YAML string into a normalized WorkflowFile."""
    ast = parse_yaml_ast(text, rel_path=rel_path)
    if not isinstance(ast, YamlMap):
        raise UnableError(
            "E_MALFORMED_YAML",
            f"GitHub Actions workflow root must be a YAML mapping: {rel_path}:{ast.line}.",
        )

    has_on = ast.get_entry("on") is not None
    has_jobs = ast.get_entry("jobs") is not None
    if not has_on and not has_jobs:
        raise UnableError(
            "E_MALFORMED_YAML",
            f"YAML file is missing GitHub Actions `on:` and `jobs:` keys: {rel_path}.",
        )

    wf_name = _node_to_str(ast.get("name"))
    triggers = _parse_triggers(ast, rel_path)
    has_top_perm, top_perm_mode, top_perm_map, top_perm_line = _parse_permissions(ast, rel_path)
    top_env = _extract_string_map(ast.get("env"), rel_path, "env")

    jobs_list: list[JobSpec] = []
    jobs_entry = ast.get_entry("jobs")
    if jobs_entry is not None:
        jobs_line, jobs_node = jobs_entry
        if isinstance(jobs_node, YamlScalar) and jobs_node.value is None:
            jobs_node = YamlMap(line=jobs_line, end_line=jobs_line, entries=())
        if not isinstance(jobs_node, YamlMap):
            raise UnableError(
                "E_MALFORMED_YAML",
                f"Expected mapping for `jobs:` at {rel_path}:{jobs_line}.",
            )
        for job_id, job_line, job_val in jobs_node.entries:
            if not isinstance(job_val, YamlMap):
                raise UnableError(
                    "E_MALFORMED_YAML",
                    f"Expected mapping for job `{job_id}` at {rel_path}:{job_line}.",
                )
            runs_on_node = job_val.get("runs-on")
            runs_on = _flatten_node_text(runs_on_node) if runs_on_node is not None else None
            if_entry = job_val.get_entry("if")
            if_val = _node_to_str(if_entry[1]) if if_entry else None
            if_line = if_entry[0] if if_entry else None
            has_perm, perm_mode, perm_map, perm_line = _parse_permissions(job_val, rel_path)
            job_env = _extract_string_map(job_val.get("env"), rel_path, f"jobs.{job_id}.env")
            uses_reusable = _node_to_str(job_val.get("uses"))
            secrets_entry = job_val.get_entry("secrets")
            secrets_raw: str | None = None
            secrets_line: int | None = None
            secrets_map: dict[str, tuple[str, int]] = {}
            if secrets_entry is not None:
                secrets_line, s_node = secrets_entry
                if isinstance(s_node, YamlScalar):
                    secrets_raw = _node_to_str(s_node)
                elif isinstance(s_node, YamlMap):
                    secrets_map = _extract_string_map(s_node, rel_path, f"jobs.{job_id}.secrets")
            steps = _parse_steps(job_val, rel_path, job_id)
            jobs_list.append(
                JobSpec(
                    job_id=job_id,
                    line=job_line,
                    runs_on=runs_on,
                    if_expr=if_val,
                    if_line=if_line,
                    has_permissions_key=has_perm,
                    permissions_mode=perm_mode,
                    permissions_map=perm_map,
                    permissions_line=perm_line,
                    env=job_env,
                    uses_reusable=uses_reusable.strip() if uses_reusable else None,
                    secrets_raw=secrets_raw.strip() if secrets_raw else None,
                    secrets_line=secrets_line,
                    secrets_map=secrets_map,
                    steps=steps,
                )
            )

    line_count = len(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"))
    return WorkflowFile(
        rel_path=rel_path,
        sha256=sha256,
        size_bytes=size_bytes,
        line_count=line_count,
        raw_text=text,
        name=wf_name,
        triggers=triggers,
        has_top_permissions_key=has_top_perm,
        top_permissions_mode=top_perm_mode,
        top_permissions_map=top_perm_map,
        top_permissions_line=top_perm_line,
        top_env=top_env,
        jobs=tuple(jobs_list),
    )
