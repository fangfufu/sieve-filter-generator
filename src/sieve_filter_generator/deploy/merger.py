"""Lossless RFC 5228 Sieve script merger and unified diff utilities."""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass
from typing import Literal

from sieve_filter_generator.sieve.serialiser import format_string_list

MergePosition = Literal["top", "bottom"]

BEGIN_MARKER = "# === BEGIN SIEVE-FILTER-GENERATOR ==="
END_MARKER = "# === END SIEVE-FILTER-GENERATOR ==="
MANAGED_REQUIRES_PREFIX = "# managed-requires:"

_ROUNDCUBE_RULE_RE = re.compile(r"^#\s*rule:\[", re.MULTILINE)
_AUTOSPAM_RULE_RE = re.compile(r"^#\s*rule:\[AutoSpam:", re.MULTILINE)


@dataclass(frozen=True, slots=True)
class MergeResult:
    """Outcome of merging generated Sieve rules into an existing script."""

    merged_text: str
    merged_requires: tuple[str, ...]
    had_existing_block: bool
    used_roundcube_format: bool


def detect_roundcube_format(script_text: str) -> bool:
    """Return True if *script_text* contains Roundcube ``# rule:[...]`` tags."""
    return bool(_ROUNDCUBE_RULE_RE.search(script_text))


def _skip_ws_and_comments(text: str, pos: int) -> int:
    length = len(text)
    while pos < length:
        ch = text[pos]
        if ch.isspace():
            pos += 1
        elif ch == "#":
            nl = text.find("\n", pos)
            pos = length if nl == -1 else nl + 1
        elif text.startswith("/*", pos):
            end = text.find("*/", pos + 2)
            pos = length if end == -1 else end + 2
        else:
            break
    return pos


def _read_quoted_string(text: str, pos: int) -> tuple[str, int]:
    # Assumes text[pos] == '"'
    pos += 1
    chars: list[str] = []
    length = len(text)
    while pos < length:
        cur = text[pos]
        if cur == "\\" and pos + 1 < length:
            chars.append(text[pos + 1])
            pos += 2
        elif cur == '"':
            return "".join(chars), pos + 1
        else:
            chars.append(cur)
            pos += 1
    return "".join(chars), length


def _read_string_list(text: str, pos: int) -> tuple[list[str], int]:
    pos = _skip_ws_and_comments(text, pos)
    if pos >= len(text):
        return [], pos
    if text[pos] == '"':
        val, pos = _read_quoted_string(text, pos)
        return [val], pos
    if text[pos] == "[":
        pos += 1
        items: list[str] = []
        length = len(text)
        while pos < length:
            pos = _skip_ws_and_comments(text, pos)
            if pos >= length:
                break
            if text[pos] == "]":
                return items, pos + 1
            if text[pos] == '"':
                val, pos = _read_quoted_string(text, pos)
                items.append(val)
            elif text[pos] == ",":
                pos += 1
            else:
                break
        return items, pos
    return [], pos


def _scan_require_prolog(
    text: str,
) -> tuple[int, int, list[str]]:
    """Scan top-level ``require`` commands.

    Returns ``(first_require_start, prolog_end, requires)``.
    """
    length = len(text)
    pos = _skip_ws_and_comments(text, 0)
    first_start = pos
    prolog_end = pos
    requires: list[str] = []
    found_any = False

    while pos < length:
        pos = _skip_ws_and_comments(text, pos)
        if not text[pos : pos + 7].lower().startswith("require"):
            break
        after = pos + 7
        if after < length and (text[after].isalnum() or text[after] == "_"):
            break
        if not found_any:
            first_start = pos
            found_any = True
        items, after_list = _read_string_list(text, after)
        requires.extend(items)
        semi = _skip_ws_and_comments(text, after_list)
        pos = semi + 1 if semi < length and text[semi] == ";" else after_list
        prolog_end = pos

    deduped = list(dict.fromkeys(requires))
    if not found_any:
        return first_start, first_start, deduped
    return first_start, prolog_end, deduped


def strip_top_level_requires(script_text: str) -> tuple[list[str], str]:
    """Extract top-level ``require`` extensions and return remaining body."""
    first_start, prolog_end, requires = _scan_require_prolog(script_text)
    if not requires:
        return [], script_text.strip()
    before = script_text[:first_start].strip()
    after = script_text[prolog_end:].strip()
    body = f"{before}\n\n{after}" if before and after else before or after
    return requires, body.strip()


def _cap_referenced_in_user_body(cap: str, body: str) -> bool:
    low = body.lower()
    if cap == "regex":
        return ":regex" in low
    if cap == "relational":
        return ":value" in low or ":count" in low
    if cap.startswith("comparator-"):
        comp = cap.removeprefix("comparator-")
        return comp.lower() in low
    if cap == "imap4flags":
        return any(
            kw in low for kw in ("addflag", "setflag", "removeflag", "hasflag")
        )
    if cap == "subaddress":
        return ":user" in low or ":detail" in low
    return bool(re.search(rf"\b{re.escape(cap.lower())}\b", low))


def _find_matching_brace(text: str, start: int) -> int:
    """Find the closing ``}`` matching the ``{`` at or after *start*."""
    length = len(text)
    pos = start
    depth = 0
    in_brace = False
    while pos < length:
        ch = text[pos]
        if ch == "#":
            nl = text.find("\n", pos)
            pos = length if nl == -1 else nl + 1
        elif text.startswith("/*", pos):
            end = text.find("*/", pos + 2)
            pos = length if end == -1 else end + 2
        elif ch == '"':
            _, pos = _read_quoted_string(text, pos)
        elif ch == "{":
            depth += 1
            in_brace = True
            pos += 1
        elif ch == "}":
            depth -= 1
            pos += 1
            if in_brace and depth == 0:
                return pos
        else:
            pos += 1
    return length


def _strip_managed_sections(
    body_text: str,
) -> tuple[str, set[str], int | None]:
    """Remove existing managed block or AutoSpam Roundcube blocks.

    Returns ``(clean_body, prior_managed_requires, insertion_offset)``.
    """
    prior_reqs: set[str] = set()
    begin_idx = body_text.find(BEGIN_MARKER)
    end_idx = body_text.find(END_MARKER)
    if begin_idx != -1 and end_idx != -1 and end_idx > begin_idx:
        end_line_end = body_text.find("\n", end_idx)
        end_pos = len(body_text) if end_line_end == -1 else end_line_end + 1
        block = body_text[begin_idx:end_pos]
        for line in block.splitlines():
            stripped = line.strip()
            if stripped.startswith(MANAGED_REQUIRES_PREFIX):
                raw = stripped.removeprefix(MANAGED_REQUIRES_PREFIX).strip()
                prior_reqs.update(
                    tok.strip() for tok in raw.split(",") if tok.strip()
                )
        prefix = body_text[:begin_idx].rstrip("\n")
        suffix = body_text[end_pos:].lstrip("\n")
        if prefix and suffix:
            combined = f"{prefix}\n\n{suffix}"
            insert_at = len(prefix)
        elif prefix:
            combined = prefix
            insert_at = len(prefix)
        else:
            combined = suffix
            insert_at = 0
        return combined, prior_reqs, insert_at

    # Fallback: Roundcube may have stripped our banner comments, leaving
    # `# rule:[AutoSpam: ...]` blocks.
    matches = list(_AUTOSPAM_RULE_RE.finditer(body_text))
    if not matches:
        return body_text, prior_reqs, None

    first_offset: int | None = None
    spans: list[tuple[int, int]] = []
    for m in matches:
        if first_offset is None:
            first_offset = m.start()
        brace_open = body_text.find("{", m.end())
        if brace_open == -1:
            continue
        block_end = _find_matching_brace(body_text, brace_open)
        while block_end < len(body_text) and body_text[block_end] in "\r\n":
            block_end += 1
        spans.append((m.start(), block_end))

    if not spans:
        return body_text, prior_reqs, None

    parts: list[str] = []
    cursor = 0
    for s_start, s_end in spans:
        parts.append(body_text[cursor:s_start])
        cursor = s_end
    parts.append(body_text[cursor:])
    cleaned = "".join(parts).strip("\n")
    return cleaned, prior_reqs, min(first_offset or 0, len(cleaned))


def merge_sieve_scripts(
    existing_script: str,
    generated_script: str,
    *,
    position: MergePosition = "top",
) -> MergeResult:
    """Losslessly merge *generated_script* into *existing_script*.

    Preserves all existing user rules, comments, and unrelated extensions.
    """
    use_rc = detect_roundcube_format(existing_script)
    new_reqs, new_body = strip_top_level_requires(generated_script)
    has_active_rules = bool(
        new_body and new_body != "# No active rules selected."
    )

    if not existing_script.strip():
        if not has_active_rules:
            return MergeResult(
                merged_text="# No active rules selected.\n",
                merged_requires=(),
                had_existing_block=False,
                used_roundcube_format=use_rc,
            )
        block = _format_managed_block(new_reqs, new_body)
        req_line = (
            f"require {format_string_list(tuple(new_reqs))};\n\n"
            if new_reqs
            else ""
        )
        return MergeResult(
            merged_text=f"{req_line}{block}\n",
            merged_requires=tuple(new_reqs),
            had_existing_block=False,
            used_roundcube_format=use_rc,
        )

    first_req_start, prolog_end, existing_reqs = _scan_require_prolog(
        existing_script
    )
    leading_comments = existing_script[:first_req_start].rstrip("\n")
    user_body_raw = existing_script[prolog_end:].strip("\n")

    user_body, prior_managed_reqs, prev_offset = _strip_managed_sections(
        user_body_raw
    )
    had_block = prev_offset is not None

    # Compute merged capabilities without dropping anything the user needs.
    kept_existing = [
        cap
        for cap in existing_reqs
        if cap not in prior_managed_reqs
        or _cap_referenced_in_user_body(cap, user_body)
    ]
    active_new_reqs = new_reqs if has_active_rules else []
    merged_reqs = list(
        dict.fromkeys([*kept_existing, *active_new_reqs])
    )

    if has_active_rules:
        block = _format_managed_block(active_new_reqs, new_body)
        if prev_offset is not None:
            left = user_body[:prev_offset].rstrip("\n")
            right = user_body[prev_offset:].lstrip("\n")
            segments = [s for s in (left, block, right) if s]
            merged_body = "\n\n".join(segments)
        elif position == "top":
            segments = [s for s in (block, user_body.strip("\n")) if s]
            merged_body = "\n\n".join(segments)
        else:
            segments = [s for s in (user_body.strip("\n"), block) if s]
            merged_body = "\n\n".join(segments)
    else:
        merged_body = user_body.strip("\n")

    out_parts: list[str] = []
    if leading_comments:
        out_parts.append(leading_comments)
    if merged_reqs:
        out_parts.append(
            f"require {format_string_list(tuple(merged_reqs))};"
        )
    if merged_body:
        out_parts.append(merged_body)
    final_text = "\n\n".join(out_parts).rstrip("\n") + "\n"

    return MergeResult(
        merged_text=final_text,
        merged_requires=tuple(merged_reqs),
        had_existing_block=had_block,
        used_roundcube_format=use_rc,
    )


def _format_managed_block(requires: list[str], body: str) -> str:
    req_meta = ", ".join(requires) if requires else "none"
    return (
        f"{BEGIN_MARKER}\n"
        f"{MANAGED_REQUIRES_PREFIX} {req_meta}\n"
        f"{body.strip()}\n"
        f"{END_MARKER}"
    )


def build_unified_diff(
    old_text: str,
    new_text: str,
    *,
    from_label: str = "remote",
    to_label: str = "merged",
) -> str:
    """Return a unified diff between *old_text* and *new_text*."""
    diff_lines = difflib.unified_diff(
        old_text.splitlines(keepends=True),
        new_text.splitlines(keepends=True),
        fromfile=from_label,
        tofile=to_label,
    )
    return "".join(diff_lines)
