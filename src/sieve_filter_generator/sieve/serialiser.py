"""RFC 5228 Sieve AST factoring and code serialisation."""

from __future__ import annotations

from collections import OrderedDict
from typing import Literal

from sieve_filter_generator.sieve.ast import (
    AddFlagAction,
    AddressPart,
    AddressTest,
    AllOfTest,
    AnyOfTest,
    BodyTest,
    BodyTransform,
    DiscardAction,
    EnvelopeTest,
    ExistsTest,
    FalseTest,
    FileIntoAction,
    HeaderTest,
    KeepAction,
    MatchType,
    NotTest,
    RelationalOp,
    SetFlagAction,
    SieveAction,
    SieveRule,
    SieveScript,
    SieveTest,
    SizeTest,
    StopAction,
    TrueTest,
)
from sieve_filter_generator.sieve.capabilities import CapabilitySet

OutputFormat = Literal["standard", "roundcube"]


def quote_string(value: str) -> str:
    """Return an RFC 5228 quoted-string literal for *value*."""
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "")
        .replace("\n", " ")
    )
    return f'"{escaped}"'


def escape_matches_literal(value: str) -> str:
    """Escape literal ``*`` and ``?`` for Sieve ``:matches`` patterns."""
    return value.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def format_string_list(values: tuple[str, ...], indent: str = "") -> str:
    """Format one or more strings as a Sieve string or bracketed list."""
    if len(values) == 1:
        return quote_string(values[0])
    quoted = [quote_string(item) for item in values]
    single_line = "[" + ", ".join(quoted) + "]"
    if len(indent) + len(single_line) <= 78:
        return single_line
    inner_indent = indent + "    "
    lines = [f"{inner_indent}{item}" for item in quoted]
    return "[\n" + ",\n".join(lines) + f"\n{indent}]"


def _match_tag(
    match_type: MatchType,
    relational_op: str | None,
) -> list[str]:
    if match_type in {"value", "count"}:
        if relational_op is None:
            raise ValueError(f"Missing relational_op for :{match_type}")
        return [f":{match_type}", quote_string(relational_op)]
    return [f":{match_type}"]


def _comparator_tag(comparator: str) -> list[str]:
    if comparator == "i;ascii-casemap":
        return []
    return [":comparator", quote_string(comparator)]


def serialise_test(test: SieveTest, indent: str = "") -> str:
    """Serialise a SieveTest AST node to RFC 5228 syntax."""
    if isinstance(test, TrueTest):
        return "true"
    if isinstance(test, FalseTest):
        return "false"
    if isinstance(test, NotTest):
        return f"not {serialise_test(test.test, indent)}"
    if isinstance(test, ExistsTest):
        hdrs = format_string_list(test.headers, indent)
        return f"exists {hdrs}"
    if isinstance(test, SizeTest):
        tag = ":over" if test.over else ":under"
        return f"size {tag} {test.limit_bytes}"
    if isinstance(test, HeaderTest):
        parts = ["header"]
        parts.extend(_comparator_tag(test.comparator))
        parts.extend(_match_tag(test.match_type, test.relational_op))
        parts.append(format_string_list(test.headers, indent))
        parts.append(format_string_list(test.keys, indent))
        return " ".join(parts)
    if isinstance(test, AddressTest):
        parts = ["address"]
        if test.address_part != "all":
            parts.append(f":{test.address_part}")
        parts.extend(_comparator_tag(test.comparator))
        parts.extend(_match_tag(test.match_type, test.relational_op))
        parts.append(format_string_list(test.headers, indent))
        parts.append(format_string_list(test.keys, indent))
        return " ".join(parts)
    if isinstance(test, EnvelopeTest):
        parts = ["envelope"]
        if test.address_part != "all":
            parts.append(f":{test.address_part}")
        parts.extend(_comparator_tag(test.comparator))
        parts.extend(_match_tag(test.match_type, test.relational_op))
        parts.append(format_string_list(test.headers, indent))
        parts.append(format_string_list(test.keys, indent))
        return " ".join(parts)
    if isinstance(test, BodyTest):
        parts = ["body", f":{test.transform}"]
        if test.transform == "content" and test.content_types:
            parts.append(format_string_list(test.content_types, indent))
        parts.extend(_comparator_tag(test.comparator))
        parts.extend(_match_tag(test.match_type, test.relational_op))
        parts.append(format_string_list(test.keys, indent))
        return " ".join(parts)
    if isinstance(test, (AllOfTest, AnyOfTest)):
        keyword = "allof" if isinstance(test, AllOfTest) else "anyof"
        ordered = sorted(test.tests, key=lambda child: child.cost())
        child_indent = indent + "    "
        rendered = [
            f"{child_indent}{serialise_test(child, child_indent)}"
            for child in ordered
        ]
        return f"{keyword} (\n" + ",\n".join(rendered) + f"\n{indent})"
    raise TypeError(f"Unsupported SieveTest node: {type(test)!r}")


def serialise_action(action: SieveAction) -> str:
    """Serialise a SieveAction AST node to RFC 5228 syntax."""
    if isinstance(action, FileIntoAction):
        return f"fileinto {quote_string(action.mailbox)};"
    if isinstance(action, AddFlagAction):
        return f"addflag {format_string_list(action.flags)};"
    if isinstance(action, SetFlagAction):
        return f"setflag {format_string_list(action.flags)};"
    if isinstance(action, DiscardAction):
        return "discard;"
    if isinstance(action, KeepAction):
        return "keep;"
    if isinstance(action, StopAction):
        return "stop;"
    raise TypeError(f"Unsupported SieveAction node: {type(action)!r}")


_HeaderSig = tuple[
    tuple[str, ...], MatchType, str, RelationalOp | None
]
_AddressSig = tuple[
    tuple[str, ...], AddressPart, MatchType, str, RelationalOp | None
]
_BodySig = tuple[
    BodyTransform, tuple[str, ...], MatchType, str, RelationalOp | None
]


def factor_tests(tests: tuple[SieveTest, ...]) -> tuple[SieveTest, ...]:
    """Merge compatible atomic tests into string-list tests."""
    header_groups: OrderedDict[_HeaderSig, list[str]] = OrderedDict()
    address_groups: OrderedDict[_AddressSig, list[str]] = OrderedDict()
    body_groups: OrderedDict[_BodySig, list[str]] = OrderedDict()
    exists_keys: list[str] = []
    other: list[SieveTest] = []

    for test in tests:
        if isinstance(test, HeaderTest):
            hdr_sig: _HeaderSig = (
                test.headers,
                test.match_type,
                test.comparator,
                test.relational_op,
            )
            header_groups.setdefault(hdr_sig, []).extend(test.keys)
        elif isinstance(test, AddressTest):
            addr_sig: _AddressSig = (
                test.headers,
                test.address_part,
                test.match_type,
                test.comparator,
                test.relational_op,
            )
            address_groups.setdefault(addr_sig, []).extend(test.keys)
        elif isinstance(test, BodyTest):
            body_sig: _BodySig = (
                test.transform,
                test.content_types,
                test.match_type,
                test.comparator,
                test.relational_op,
            )
            body_groups.setdefault(body_sig, []).extend(test.keys)
        elif isinstance(test, ExistsTest):
            exists_keys.extend(test.headers)
        else:
            other.append(test)

    factored: list[SieveTest] = []
    for a_sig, keys in address_groups.items():
        deduped = tuple(dict.fromkeys(keys))
        factored.append(
            AddressTest(
                headers=a_sig[0],
                keys=deduped,
                address_part=a_sig[1],
                match_type=a_sig[2],
                comparator=a_sig[3],
                relational_op=a_sig[4],
            )
        )
    for h_sig, keys in header_groups.items():
        deduped = tuple(dict.fromkeys(keys))
        factored.append(
            HeaderTest(
                headers=h_sig[0],
                keys=deduped,
                match_type=h_sig[1],
                comparator=h_sig[2],
                relational_op=h_sig[3],
            )
        )
    if exists_keys:
        factored.append(ExistsTest(headers=tuple(dict.fromkeys(exists_keys))))
    for b_sig, keys in body_groups.items():
        deduped = tuple(dict.fromkeys(keys))
        factored.append(
            BodyTest(
                keys=deduped,
                transform=b_sig[0],
                content_types=b_sig[1],
                match_type=b_sig[2],
                comparator=b_sig[3],
                relational_op=b_sig[4],
            )
        )
    factored.extend(other)
    return tuple(sorted(factored, key=lambda item: item.cost()))


def build_script(
    tests: tuple[SieveTest, ...],
    actions: tuple[SieveAction, ...],
    *,
    output_format: OutputFormat = "standard",
    capabilities: CapabilitySet | None = None,
    rule_prefix: str = "AutoSpam",
) -> SieveScript:
    """Build a factored SieveScript from selected *tests* and *actions*."""
    if not tests:
        script = SieveScript(requires=(), rules=())
        if capabilities is not None:
            script.validate_capabilities(capabilities)
        return script

    factored = factor_tests(tests)
    if output_format == "standard":
        combined: SieveTest = (
            factored[0] if len(factored) == 1 else AnyOfTest(tests=factored)
        )
        rules: tuple[SieveRule, ...] = (
            SieveRule(
                name=f"{rule_prefix}: Combined Filter",
                test=combined,
                actions=actions,
            ),
        )
    elif output_format == "roundcube":
        atomic: list[SieveTest] = []
        compound: list[SieveTest] = []
        for item in factored:
            if isinstance(item, (AllOfTest, AnyOfTest, NotTest)):
                compound.append(item)
            else:
                atomic.append(item)

        rc_rules: list[SieveRule] = []
        if atomic:
            atomic_test: SieveTest = (
                atomic[0]
                if len(atomic) == 1
                else AnyOfTest(tests=tuple(atomic))
            )
            rc_rules.append(
                SieveRule(
                    name=f"{rule_prefix}: Indicators",
                    test=atomic_test,
                    actions=actions,
                )
            )
        for idx, comp in enumerate(compound, start=1):
            rc_rules.append(
                SieveRule(
                    name=f"{rule_prefix}: Rule {idx}",
                    test=comp,
                    actions=actions,
                )
            )
        rules = tuple(rc_rules)
    else:
        raise ValueError(f"Unknown output format: {output_format}")

    needed: set[str] = set()
    for rule in rules:
        needed.update(rule.required_capabilities())
    script = SieveScript(requires=tuple(sorted(needed)), rules=rules)
    if capabilities is not None:
        script.validate_capabilities(capabilities)
    return script


def serialise_script(
    script: SieveScript,
    *,
    output_format: OutputFormat = "standard",
) -> str:
    """Serialise a SieveScript into valid RFC 5228 text."""
    lines: list[str] = []
    if script.requires:
        reqs = format_string_list(script.requires)
        lines.append(f"require {reqs};")
        lines.append("")

    if not script.rules:
        lines.append("# No active rules selected.")
        return "\n".join(lines) + "\n"

    for idx, rule in enumerate(script.rules):
        if idx > 0:
            lines.append("")
        if output_format == "roundcube":
            safe_name = rule.name.replace("]", ")")
            lines.append(f"# rule:[{safe_name}]")
        elif rule.comment:
            lines.append(f"# {rule.comment}")
        test_str = serialise_test(rule.test, indent="")
        lines.append(f"if {test_str} {{")
        for action in rule.actions:
            lines.append(f"    {serialise_action(action)}")
        lines.append("}")

    return "\n".join(lines) + "\n"
