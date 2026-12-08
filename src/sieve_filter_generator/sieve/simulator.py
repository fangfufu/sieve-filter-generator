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
from typing import Literal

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


@dataclass(frozen=True, slots=True)
class ClauseEvidence:
    """Evidence for a single atomic Sieve test evaluation."""

    sieve_expr: str
    matched: bool
    target: str
    header_name: str | None = None
    body_field: Literal["raw", "text"] | None = None
    matched_key: str | None = None
    matched_value: str | None = None
    span: tuple[int, int] | None = None


@dataclass(frozen=True, slots=True)
class TestExplanation:
    """Recursive explanation tree for a SieveTest evaluation."""

    matched: bool
    combinator: Literal["atomic", "allof", "anyof", "not"]
    evidence: ClauseEvidence | None = None
    children: tuple[TestExplanation, ...] = ()

    def winning_clauses(self) -> tuple[ClauseEvidence, ...]:
        """Return atomic clauses responsible for a positive match."""
        if not self.matched:
            return ()
        if self.combinator == "atomic":
            return (self.evidence,) if self.evidence is not None else ()
        if self.combinator == "allof":
            out: list[ClauseEvidence] = []
            for child in self.children:
                out.extend(child.winning_clauses())
            return tuple(out)
        if self.combinator == "anyof":
            out_any: list[ClauseEvidence] = []
            for child in self.children:
                if child.matched:
                    out_any.extend(child.winning_clauses())
            return tuple(out_any)
        if self.combinator == "not" and self.children:
            inner = self.children[0]
            if inner.evidence is not None:
                ev = inner.evidence
                return (
                    ClauseEvidence(
                        sieve_expr=f"not {ev.sieve_expr}",
                        matched=True,
                        target=ev.target,
                        header_name=ev.header_name,
                        body_field=ev.body_field,
                        matched_key=ev.matched_key,
                        matched_value=ev.matched_value,
                        span=ev.span,
                    ),
                )
            return inner.failing_clauses()
        return ()

    def failing_clauses(self) -> tuple[ClauseEvidence, ...]:
        """Return atomic clauses that failed to match."""
        if self.combinator == "atomic":
            if not self.matched and self.evidence is not None:
                return (self.evidence,)
            return ()
        out: list[ClauseEvidence] = []
        for child in self.children:
            out.extend(child.failing_clauses())
        return tuple(out)

    def summary(self) -> str:
        """Return a concise one-line summary of the match or non-match."""
        clauses = (
            self.winning_clauses()
            if self.matched
            else self.failing_clauses()
        )
        if not clauses:
            return "Matched" if self.matched else "No match"
        first = clauses[0]
        extra = f" (+{len(clauses) - 1} more)" if len(clauses) > 1 else ""
        if first.matched_key is not None:
            return f"{first.target}: {first.matched_key!r}{extra}"
        return f"{first.sieve_expr}{extra}"


@dataclass(frozen=True, slots=True)
class ScriptRuleTrace:
    """Explanation trace for one rule inside a SieveScript."""

    rule_name: str
    matched: bool
    explanation: TestExplanation
    actions: tuple[SieveAction, ...]


@dataclass(frozen=True, slots=True)
class ScriptExecutionTrace:
    """Full execution trace of a SieveScript against a single message."""

    matched: bool
    actions: tuple[SieveAction, ...]
    matched_rules: tuple[str, ...]
    rule_traces: tuple[ScriptRuleTrace, ...]


def _find_match_span(
    candidate: str,
    key: str,
    match_type: MatchType,
    comparator: str,
) -> tuple[int, int] | None:
    casemap = comparator == "i;ascii-casemap"
    if match_type == "contains":
        lhs = _ascii_lower(candidate) if casemap else candidate
        rhs = _ascii_lower(key) if casemap else key
        if not rhs:
            return (0, 0)
        idx = lhs.find(rhs)
        if idx >= 0:
            return (idx, idx + len(key))
        return None
    if match_type == "regex":
        flags = re.IGNORECASE if casemap else 0
        m = re.search(key, candidate, flags=flags)
        return (m.start(), m.end()) if m is not None else None
    if match_type in {"is", "matches"}:
        return (0, len(candidate))
    return None


def _excerpt_around(text: str, span: tuple[int, int] | None) -> str:
    if span is None:
        return text[:120].replace("\n", " ").strip()
    start, end = span
    left = max(0, start - 40)
    right = min(len(text), end + 60)
    snippet = text[left:right].replace("\r", " ").replace("\n", " ")
    prefix = "..." if left > 0 else ""
    suffix = "..." if right < len(text) else ""
    return f"{prefix}{snippet}{suffix}"


def explain_test(test: SieveTest, msg: SieveEmailView) -> TestExplanation:
    """Evaluate *test* against *msg* and return a clause-level explanation."""
    from sieve_filter_generator.sieve.serialiser import serialise_test

    if isinstance(test, NotTest):
        child = explain_test(test.test, msg)
        return TestExplanation(
            matched=not child.matched,
            combinator="not",
            children=(child,),
        )
    if isinstance(test, AllOfTest):
        children = tuple(explain_test(c, msg) for c in test.tests)
        return TestExplanation(
            matched=all(c.matched for c in children),
            combinator="allof",
            children=children,
        )
    if isinstance(test, AnyOfTest):
        children = tuple(explain_test(c, msg) for c in test.tests)
        return TestExplanation(
            matched=any(c.matched for c in children),
            combinator="anyof",
            children=children,
        )

    expr = serialise_test(test)
    if isinstance(test, TrueTest):
        return TestExplanation(
            matched=True,
            combinator="atomic",
            evidence=ClauseEvidence(
                sieve_expr=expr,
                matched=True,
                target="Constant",
            ),
        )
    if isinstance(test, FalseTest):
        return TestExplanation(
            matched=False,
            combinator="atomic",
            evidence=ClauseEvidence(
                sieve_expr=expr,
                matched=False,
                target="Constant",
            ),
        )
    if isinstance(test, ExistsTest):
        ok = all(bool(msg.headers.get(h.lower())) for h in test.headers)
        first_hdr = test.headers[0].lower() if test.headers else None
        present_vals = msg.headers.get(first_hdr, ()) if first_hdr else ()
        return TestExplanation(
            matched=ok,
            combinator="atomic",
            evidence=ClauseEvidence(
                sieve_expr=expr,
                matched=ok,
                target=f"Exists: {', '.join(test.headers)}",
                header_name=first_hdr,
                matched_value=present_vals[0] if present_vals else None,
            ),
        )
    if isinstance(test, SizeTest):
        ok = (
            msg.size_bytes > test.limit_bytes
            if test.over
            else msg.size_bytes < test.limit_bytes
        )
        return TestExplanation(
            matched=ok,
            combinator="atomic",
            evidence=ClauseEvidence(
                sieve_expr=expr,
                matched=ok,
                target="Size",
                matched_value=f"{msg.size_bytes} B",
            ),
        )
    if isinstance(test, HeaderTest):
        hdr_label = ", ".join(test.headers)
        first_hdr = test.headers[0].lower() if test.headers else None
        if test.match_type == "count":
            if test.relational_op is None:
                raise ValueError("relational_op required for :count")
            values = _header_values(msg, test.headers)
            count_str = str(len(values))
            for key in test.keys:
                if _compare_relational(
                    count_str, key, test.relational_op, test.comparator
                ):
                    return TestExplanation(
                        matched=True,
                        combinator="atomic",
                        evidence=ClauseEvidence(
                            sieve_expr=expr,
                            matched=True,
                            target=f"Header: {hdr_label}",
                            header_name=first_hdr,
                            matched_key=key,
                            matched_value=f"count={count_str}",
                        ),
                    )
            return TestExplanation(
                matched=False,
                combinator="atomic",
                evidence=ClauseEvidence(
                    sieve_expr=expr,
                    matched=False,
                    target=f"Header: {hdr_label}",
                    header_name=first_hdr,
                    matched_key=test.keys[0] if test.keys else None,
                    matched_value=f"count={count_str}",
                ),
            )

        for hdr in test.headers:
            for val in msg.headers.get(hdr.lower(), ()):
                for key in test.keys:
                    if match_string(
                        val,
                        key,
                        test.match_type,
                        test.comparator,
                        test.relational_op,
                    ):
                        span = _find_match_span(
                            val, key, test.match_type, test.comparator
                        )
                        return TestExplanation(
                            matched=True,
                            combinator="atomic",
                            evidence=ClauseEvidence(
                                sieve_expr=expr,
                                matched=True,
                                target=f"Header: {hdr}",
                                header_name=hdr.lower(),
                                matched_key=key,
                                matched_value=val,
                                span=span,
                            ),
                        )
        sample_vals = _header_values(msg, test.headers)
        return TestExplanation(
            matched=False,
            combinator="atomic",
            evidence=ClauseEvidence(
                sieve_expr=expr,
                matched=False,
                target=f"Header: {hdr_label}",
                header_name=first_hdr,
                matched_key=test.keys[0] if test.keys else None,
                matched_value=sample_vals[0] if sample_vals else "(absent)",
            ),
        )
    if isinstance(test, AddressTest):
        hdr_label = ", ".join(test.headers)
        first_hdr = test.headers[0].lower() if test.headers else None
        if test.match_type == "count":
            if test.relational_op is None:
                raise ValueError("relational_op required for :count")
            values = _address_values(msg, test.headers, test.address_part)
            count_str = str(len(values))
            for key in test.keys:
                if _compare_relational(
                    count_str, key, test.relational_op, test.comparator
                ):
                    return TestExplanation(
                        matched=True,
                        combinator="atomic",
                        evidence=ClauseEvidence(
                            sieve_expr=expr,
                            matched=True,
                            target=f"Address: {hdr_label}",
                            header_name=first_hdr,
                            matched_key=key,
                            matched_value=f"count={count_str}",
                        ),
                    )
            return TestExplanation(
                matched=False,
                combinator="atomic",
                evidence=ClauseEvidence(
                    sieve_expr=expr,
                    matched=False,
                    target=f"Address: {hdr_label}",
                    header_name=first_hdr,
                    matched_key=test.keys[0] if test.keys else None,
                    matched_value=f"count={count_str}",
                ),
            )

        for hdr in test.headers:
            for raw_val in msg.headers.get(hdr.lower(), ()):
                for _, addr in getaddresses([raw_val]):
                    if not addr:
                        continue
                    part_val = _extract_address_part(
                        addr.strip(), test.address_part
                    )
                    for key in test.keys:
                        if match_string(
                            part_val,
                            key,
                            test.match_type,
                            test.comparator,
                            test.relational_op,
                        ):
                            return TestExplanation(
                                matched=True,
                                combinator="atomic",
                                evidence=ClauseEvidence(
                                    sieve_expr=expr,
                                    matched=True,
                                    target=f"Address: {hdr}",
                                    header_name=hdr.lower(),
                                    matched_key=key,
                                    matched_value=raw_val,
                                ),
                            )
        sample_vals = _header_values(msg, test.headers)
        return TestExplanation(
            matched=False,
            combinator="atomic",
            evidence=ClauseEvidence(
                sieve_expr=expr,
                matched=False,
                target=f"Address: {hdr_label}",
                header_name=first_hdr,
                matched_key=test.keys[0] if test.keys else None,
                matched_value=sample_vals[0] if sample_vals else "(absent)",
            ),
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
        for val in env_addrs:
            for key in test.keys:
                if match_string(
                    val,
                    key,
                    test.match_type,
                    test.comparator,
                    test.relational_op,
                ):
                    return TestExplanation(
                        matched=True,
                        combinator="atomic",
                        evidence=ClauseEvidence(
                            sieve_expr=expr,
                            matched=True,
                            target=f"Envelope: {', '.join(test.headers)}",
                            matched_key=key,
                            matched_value=val,
                        ),
                    )
        return TestExplanation(
            matched=False,
            combinator="atomic",
            evidence=ClauseEvidence(
                sieve_expr=expr,
                matched=False,
                target=f"Envelope: {', '.join(test.headers)}",
                matched_key=test.keys[0] if test.keys else None,
                matched_value=env_addrs[0] if env_addrs else "(absent)",
            ),
        )
    if isinstance(test, BodyTest):
        body_field: Literal["raw", "text"] = (
            "raw" if test.transform == "raw" else "text"
        )
        corpus = msg.body_raw if test.transform == "raw" else msg.body_text
        for key in test.keys:
            if match_string(
                corpus,
                key,
                test.match_type,
                test.comparator,
                test.relational_op,
            ):
                span = _find_match_span(
                    corpus, key, test.match_type, test.comparator
                )
                return TestExplanation(
                    matched=True,
                    combinator="atomic",
                    evidence=ClauseEvidence(
                        sieve_expr=expr,
                        matched=True,
                        target=f"Body (:{test.transform})",
                        body_field=body_field,
                        matched_key=key,
                        matched_value=_excerpt_around(corpus, span),
                        span=span,
                    ),
                )
        return TestExplanation(
            matched=False,
            combinator="atomic",
            evidence=ClauseEvidence(
                sieve_expr=expr,
                matched=False,
                target=f"Body (:{test.transform})",
                body_field=body_field,
                matched_key=test.keys[0] if test.keys else None,
            ),
        )
    raise TypeError(f"Unsupported SieveTest: {type(test)!r}")


def explain_script(
    script: SieveScript,
    msg: SieveEmailView,
) -> ScriptExecutionTrace:
    """Execute *script* against *msg* and return per-rule explanations."""
    collected_actions: list[SieveAction] = []
    matched_rules: list[str] = []
    rule_traces: list[ScriptRuleTrace] = []
    stopped = False

    for rule in script.rules:
        explanation = explain_test(rule.test, msg)
        rule_actions = rule.actions if explanation.matched else ()
        rule_traces.append(
            ScriptRuleTrace(
                rule_name=rule.name,
                matched=explanation.matched,
                explanation=explanation,
                actions=rule_actions,
            )
        )
        if explanation.matched:
            matched_rules.append(rule.name)
            for action in rule.actions:
                collected_actions.append(action)
                if isinstance(action, StopAction):
                    stopped = True
                    break
        if stopped:
            break

    return ScriptExecutionTrace(
        matched=bool(matched_rules),
        actions=tuple(collected_actions),
        matched_rules=tuple(matched_rules),
        rule_traces=tuple(rule_traces),
    )
