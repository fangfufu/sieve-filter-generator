"""Spec-compliant RFC 5228 Sieve script simulator."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from email import policy
from email.header import decode_header, make_header
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses

from sieve_filter_generator.sieve.ast import (
    AddressPart,
    AddressTest,
    AllOfTest,
    AnyOfTest,
    BodyTest,
    EnvelopeTest,
    ExistsTest,
    FalseTest,
    HeaderTest,
    MatchType,
    NotTest,
    RelationalOp,
    SieveAction,
    SieveScript,
    SieveTest,
    SizeTest,
    StopAction,
    TrueTest,
)

_ASCII_UPPER_TRANS = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)
_LEADING_DIGITS_RE = re.compile(r"^([0-9]+)")


def _ascii_lower(text: str) -> str:
    return text.translate(_ASCII_UPPER_TRANS)


def _decode_header_value(raw: str) -> str:
    try:
        return str(make_header(decode_header(raw)))
    except Exception:
        return raw


def _parse_ascii_numeric(value: str) -> int | None:
    """Parse leading unsigned ASCII digits per RFC 4790 §9.1.1.

    Returns ``None`` to represent positive infinity when *value* does not
    begin with an ASCII digit (for example ``"-2.3"`` or ``""``).
    """
    match = _LEADING_DIGITS_RE.match(value)
    if match is None:
        return None
    return int(match.group(1))


def _compare_relational(
    left: str,
    right: str,
    op: RelationalOp,
    comparator: str,
) -> bool:
    if comparator == "i;ascii-numeric":
        lhs_num = _parse_ascii_numeric(left)
        rhs_num = _parse_ascii_numeric(right)
        if lhs_num is None and rhs_num is None:
            cmp_res = 0
        elif lhs_num is None:
            cmp_res = 1
        elif rhs_num is None:
            cmp_res = -1
        else:
            cmp_res = (lhs_num > rhs_num) - (lhs_num < rhs_num)
    else:
        casemap = comparator == "i;ascii-casemap"
        lhs_str = _ascii_lower(left) if casemap else left
        rhs_str = _ascii_lower(right) if casemap else right
        cmp_res = (lhs_str > rhs_str) - (lhs_str < rhs_str)

    if op == "eq":
        return cmp_res == 0
    if op == "ne":
        return cmp_res != 0
    if op == "gt":
        return cmp_res > 0
    if op == "ge":
        return cmp_res >= 0
    if op == "lt":
        return cmp_res < 0
    if op == "le":
        return cmp_res <= 0
    raise ValueError(f"Unknown relational operator: {op}")


def _matches_pattern_to_regex(pattern: str) -> str:
    parts: list[str] = [r"\A"]
    idx = 0
    length = len(pattern)
    while idx < length:
        ch = pattern[idx]
        if ch == "\\" and idx + 1 < length:
            nxt = pattern[idx + 1]
            parts.append(re.escape(nxt))
            idx += 2
        elif ch == "*":
            parts.append(".*")
            idx += 1
        elif ch == "?":
            parts.append(".")
            idx += 1
        else:
            parts.append(re.escape(ch))
            idx += 1
    parts.append(r"\Z")
    return "".join(parts)


def match_string(
    candidate: str,
    key: str,
    match_type: MatchType,
    comparator: str = "i;ascii-casemap",
    relational_op: RelationalOp | None = None,
) -> bool:
    """Evaluate a single RFC 5228 string comparison."""
    casemap = comparator == "i;ascii-casemap"
    if match_type == "value":
        if relational_op is None:
            raise ValueError("relational_op required for :value")
        return _compare_relational(candidate, key, relational_op, comparator)

    lhs = _ascii_lower(candidate) if casemap else candidate
    rhs = _ascii_lower(key) if casemap else key

    if match_type == "is":
        if comparator == "i;ascii-numeric":
            return _compare_relational(candidate, key, "eq", comparator)
        return lhs == rhs
    if match_type == "contains":
        return rhs in lhs
    if match_type == "matches":
        regex_src = _matches_pattern_to_regex(rhs)
        return re.match(regex_src, lhs, flags=re.DOTALL) is not None
    if match_type == "regex":
        flags = re.IGNORECASE if casemap else 0
        return re.search(key, candidate, flags=flags) is not None
    raise ValueError(f"Unsupported match_type for string: {match_type}")


@dataclass(frozen=True, slots=True)
class SieveEmailView:
    """Lightweight message representation evaluated by the Sieve simulator."""

    headers: dict[str, tuple[str, ...]]
    size_bytes: int
    body_text: str = ""
    body_raw: str = ""
    envelope_from: str = ""
    envelope_to: tuple[str, ...] = ()

    @classmethod
    def from_bytes(cls, raw: bytes) -> SieveEmailView:
        """Build a SieveEmailView directly from raw RFC 5322 bytes."""
        msg = BytesParser(policy=policy.compat32).parsebytes(raw)
        return cls.from_email_message(msg, size_bytes=len(raw))

    @classmethod
    def from_email_message(
        cls,
        msg: Message,
        *,
        size_bytes: int | None = None,
    ) -> SieveEmailView:
        """Build a SieveEmailView from a stdlib email Message."""
        hdr_map: dict[str, list[str]] = {}
        for key, val in msg.raw_items():
            unfolded = re.sub(r"\r?\n[ \t]+", " ", str(val)).strip()
            decoded = _decode_header_value(unfolded)
            hdr_map.setdefault(key.lower(), []).append(decoded)

        text_parts: list[str] = []
        raw_parts: list[str] = []
        if msg.is_multipart():
            for part in msg.walk():
                if part.is_multipart():
                    continue
                ctype = part.get_content_type()
                payload = part.get_payload(decode=True)
                if isinstance(payload, bytes):
                    charset = part.get_content_charset() or "utf-8"
                    text = payload.decode(charset, errors="replace")
                    raw_parts.append(text)
                    if ctype.startswith("text/"):
                        text_parts.append(text)
        else:
            payload = msg.get_payload(decode=True)
            if isinstance(payload, bytes):
                charset = msg.get_content_charset() or "utf-8"
                text = payload.decode(charset, errors="replace")
                raw_parts.append(text)
                text_parts.append(text)
            elif isinstance(payload, str):
                raw_parts.append(payload)
                text_parts.append(payload)

        computed_size = (
            size_bytes if size_bytes is not None else len(msg.as_bytes())
        )
        return cls(
            headers={k: tuple(v) for k, v in hdr_map.items()},
            size_bytes=computed_size,
            body_text="\n".join(text_parts),
            body_raw="\n".join(raw_parts),
        )


def _extract_address_part(addr: str, part: AddressPart) -> str:
    if "@" not in addr:
        return "" if part == "domain" else addr
    localpart, domain = addr.rsplit("@", 1)
    if part == "all":
        return addr
    if part == "localpart":
        return localpart
    if part == "domain":
        return domain
    if part == "user":
        return localpart.split("+", 1)[0]
    if part == "detail":
        return localpart.split("+", 1)[1] if "+" in localpart else ""
    raise ValueError(f"Unsupported address part: {part}")


def _header_values(
    msg: SieveEmailView,
    headers: Iterable[str],
) -> list[str]:
    vals: list[str] = []
    for name in headers:
        vals.extend(msg.headers.get(name.lower(), ()))
    return vals


def _address_values(
    msg: SieveEmailView,
    headers: Iterable[str],
    part: AddressPart,
) -> list[str]:
    raw_vals = _header_values(msg, headers)
    extracted: list[str] = []
    for _, addr in getaddresses(raw_vals):
        if addr:
            extracted.append(_extract_address_part(addr.strip(), part))
    return extracted


def evaluate_test(test: SieveTest, msg: SieveEmailView) -> bool:
    """Evaluate a SieveTest AST node against *msg*."""
    if isinstance(test, TrueTest):
        return True
    if isinstance(test, FalseTest):
        return False
    if isinstance(test, NotTest):
        return not evaluate_test(test.test, msg)
    if isinstance(test, AllOfTest):
        return all(evaluate_test(child, msg) for child in test.tests)
    if isinstance(test, AnyOfTest):
        return any(evaluate_test(child, msg) for child in test.tests)
    if isinstance(test, ExistsTest):
        return all(bool(msg.headers.get(h.lower())) for h in test.headers)
    if isinstance(test, SizeTest):
        if test.over:
            return msg.size_bytes > test.limit_bytes
        return msg.size_bytes < test.limit_bytes
    if isinstance(test, HeaderTest):
        values = _header_values(msg, test.headers)
        if test.match_type == "count":
            if test.relational_op is None:
                raise ValueError("relational_op required for :count")
            count_str = str(len(values))
            return any(
                _compare_relational(
                    count_str, key, test.relational_op, test.comparator
                )
                for key in test.keys
            )
        return any(
            match_string(
                val, key, test.match_type, test.comparator, test.relational_op
            )
            for val in values
            for key in test.keys
        )
    if isinstance(test, AddressTest):
        values = _address_values(msg, test.headers, test.address_part)
        if test.match_type == "count":
            if test.relational_op is None:
                raise ValueError("relational_op required for :count")
            count_str = str(len(values))
            return any(
                _compare_relational(
                    count_str, key, test.relational_op, test.comparator
                )
                for key in test.keys
            )
        return any(
            match_string(
                val, key, test.match_type, test.comparator, test.relational_op
            )
            for val in values
            for key in test.keys
        )
    if isinstance(test, EnvelopeTest):
        env_addrs: list[str] = []
        for hdr in test.headers:
            low = hdr.lower()
            if low == "from" and msg.envelope_from:
                env_addrs.append(
                    _extract_address_part(msg.envelope_from, test.address_part)
                )
            elif low == "to":
                env_addrs.extend(
                    _extract_address_part(addr, test.address_part)
                    for addr in msg.envelope_to
                )
        return any(
            match_string(
                val, key, test.match_type, test.comparator, test.relational_op
            )
            for val in env_addrs
            for key in test.keys
        )
    if isinstance(test, BodyTest):
        corpus = msg.body_raw if test.transform == "raw" else msg.body_text
        return any(
            match_string(
                corpus,
                key,
                test.match_type,
                test.comparator,
                test.relational_op,
            )
            for key in test.keys
        )
    raise TypeError(f"Unsupported SieveTest: {type(test)!r}")


@dataclass(frozen=True, slots=True)
class SieveExecutionResult:
    """Outcome of running a SieveScript against a single message."""

    matched: bool
    actions: tuple[SieveAction, ...]
    matched_rules: tuple[str, ...]


def execute_script(
    script: SieveScript,
    msg: SieveEmailView,
) -> SieveExecutionResult:
    """Execute *script* against *msg* following RFC 5228 control flow."""
    collected_actions: list[SieveAction] = []
    matched_rules: list[str] = []
    stopped = False

    for rule in script.rules:
        if evaluate_test(rule.test, msg):
            matched_rules.append(rule.name)
            for action in rule.actions:
                collected_actions.append(action)
                if isinstance(action, StopAction):
                    stopped = True
                    break
        if stopped:
            break

    return SieveExecutionResult(
        matched=bool(matched_rules),
        actions=tuple(collected_actions),
        matched_rules=tuple(matched_rules),
    )
