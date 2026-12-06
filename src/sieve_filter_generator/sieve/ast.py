"""Typed Sieve AST nodes, capability requirements, and complexity costs."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from sieve_filter_generator.sieve.capabilities import (
    CORE_COMPARATORS,
    CapabilityError,
    CapabilitySet,
)

MatchType = Literal["is", "contains", "matches", "regex", "value", "count"]
AddressPart = Literal["all", "localpart", "domain", "user", "detail"]
BodyTransform = Literal["raw", "text", "content"]
RelationalOp = Literal["gt", "ge", "lt", "le", "eq", "ne"]

RELATIONAL_OPS: frozenset[str] = frozenset(
    {"gt", "ge", "lt", "le", "eq", "ne"}
)


def _comparator_caps(comparator: str) -> set[str]:
    if comparator in CORE_COMPARATORS:
        return set()
    return {f"comparator-{comparator}"}


def _match_caps(match_type: MatchType, comparator: str) -> set[str]:
    caps = _comparator_caps(comparator)
    if match_type == "regex":
        caps.add("regex")
    elif match_type in {"value", "count"}:
        caps.add("relational")
    return caps


@dataclass(frozen=True, slots=True)
class HeaderTest:
    """RFC 5228 ``header`` test."""

    headers: tuple[str, ...]
    keys: tuple[str, ...]
    match_type: MatchType = "contains"
    comparator: str = "i;ascii-casemap"
    relational_op: RelationalOp | None = None

    def required_capabilities(self) -> frozenset[str]:
        return frozenset(_match_caps(self.match_type, self.comparator))

    def cost(self) -> float:
        base = 1.0 + 0.15 * max(0, len(self.keys) - 1)
        if self.match_type == "regex":
            base += 0.8
        elif self.match_type == "matches":
            base += 0.2
        return base


@dataclass(frozen=True, slots=True)
class AddressTest:
    """RFC 5228 ``address`` test."""

    headers: tuple[str, ...]
    keys: tuple[str, ...]
    address_part: AddressPart = "all"
    match_type: MatchType = "is"
    comparator: str = "i;ascii-casemap"
    relational_op: RelationalOp | None = None

    def required_capabilities(self) -> frozenset[str]:
        caps = _match_caps(self.match_type, self.comparator)
        if self.address_part in {"user", "detail"}:
            caps.add("subaddress")
        return frozenset(caps)

    def cost(self) -> float:
        base = 1.0 + 0.15 * max(0, len(self.keys) - 1)
        if self.match_type == "regex":
            base += 0.8
        elif self.match_type == "matches":
            base += 0.2
        return base


@dataclass(frozen=True, slots=True)
class EnvelopeTest:
    """RFC 5228 ``envelope`` test."""

    headers: tuple[str, ...]
    keys: tuple[str, ...]
    address_part: AddressPart = "all"
    match_type: MatchType = "is"
    comparator: str = "i;ascii-casemap"
    relational_op: RelationalOp | None = None

    def required_capabilities(self) -> frozenset[str]:
        caps = {"envelope"} | _match_caps(self.match_type, self.comparator)
        if self.address_part in {"user", "detail"}:
            caps.add("subaddress")
        return frozenset(caps)

    def cost(self) -> float:
        return 1.1 + 0.15 * max(0, len(self.keys) - 1)


@dataclass(frozen=True, slots=True)
class ExistsTest:
    """RFC 5228 ``exists`` test."""

    headers: tuple[str, ...]

    def required_capabilities(self) -> frozenset[str]:
        return frozenset()

    def cost(self) -> float:
        return 0.7


@dataclass(frozen=True, slots=True)
class SizeTest:
    """RFC 5228 ``size`` test."""

    over: bool
    limit_bytes: int

    def required_capabilities(self) -> frozenset[str]:
        return frozenset()

    def cost(self) -> float:
        return 0.6


@dataclass(frozen=True, slots=True)
class BodyTest:
    """RFC 5173 ``body`` test."""

    keys: tuple[str, ...]
    transform: BodyTransform = "text"
    content_types: tuple[str, ...] = ()
    match_type: MatchType = "contains"
    comparator: str = "i;ascii-casemap"
    relational_op: RelationalOp | None = None

    def required_capabilities(self) -> frozenset[str]:
        caps = {"body"} | _match_caps(self.match_type, self.comparator)
        return frozenset(caps)

    def cost(self) -> float:
        base = 2.0 + 0.2 * max(0, len(self.keys) - 1)
        if self.match_type == "regex":
            base += 0.9
        return base


@dataclass(frozen=True, slots=True)
class TrueTest:
    """RFC 5228 ``true`` test."""

    def required_capabilities(self) -> frozenset[str]:
        return frozenset()

    def cost(self) -> float:
        return 0.1


@dataclass(frozen=True, slots=True)
class FalseTest:
    """RFC 5228 ``false`` test."""

    def required_capabilities(self) -> frozenset[str]:
        return frozenset()

    def cost(self) -> float:
        return 0.1


@dataclass(frozen=True, slots=True)
class NotTest:
    """RFC 5228 logical negation ``not``."""

    test: SieveTest

    def required_capabilities(self) -> frozenset[str]:
        return self.test.required_capabilities()

    def cost(self) -> float:
        return 0.2 + self.test.cost()


@dataclass(frozen=True, slots=True)
class AllOfTest:
    """RFC 5228 logical conjunction ``allof``."""

    tests: tuple[SieveTest, ...]

    def required_capabilities(self) -> frozenset[str]:
        caps: set[str] = set()
        for child in self.tests:
            caps.update(child.required_capabilities())
        return frozenset(caps)

    def cost(self) -> float:
        return sum(child.cost() for child in self.tests)


@dataclass(frozen=True, slots=True)
class AnyOfTest:
    """RFC 5228 logical disjunction ``anyof``."""

    tests: tuple[SieveTest, ...]

    def required_capabilities(self) -> frozenset[str]:
        caps: set[str] = set()
        for child in self.tests:
            caps.update(child.required_capabilities())
        return frozenset(caps)

    def cost(self) -> float:
        return sum(child.cost() for child in self.tests)


SieveTest = (
    HeaderTest
    | AddressTest
    | EnvelopeTest
    | ExistsTest
    | SizeTest
    | BodyTest
    | TrueTest
    | FalseTest
    | NotTest
    | AllOfTest
    | AnyOfTest
)


@dataclass(frozen=True, slots=True)
class FileIntoAction:
    """RFC 5228 ``fileinto`` action."""

    mailbox: str

    def required_capabilities(self) -> frozenset[str]:
        return frozenset({"fileinto"})


@dataclass(frozen=True, slots=True)
class AddFlagAction:
    """RFC 5232 ``addflag`` action."""

    flags: tuple[str, ...]

    def required_capabilities(self) -> frozenset[str]:
        return frozenset({"imap4flags"})


@dataclass(frozen=True, slots=True)
class SetFlagAction:
    """RFC 5232 ``setflag`` action."""

    flags: tuple[str, ...]

    def required_capabilities(self) -> frozenset[str]:
        return frozenset({"imap4flags"})


@dataclass(frozen=True, slots=True)
class DiscardAction:
    """RFC 5228 ``discard`` action."""

    def required_capabilities(self) -> frozenset[str]:
        return frozenset()


@dataclass(frozen=True, slots=True)
class KeepAction:
    """RFC 5228 ``keep`` action."""

    def required_capabilities(self) -> frozenset[str]:
        return frozenset()


@dataclass(frozen=True, slots=True)
class StopAction:
    """RFC 5228 ``stop`` action."""

    def required_capabilities(self) -> frozenset[str]:
        return frozenset()


SieveAction = (
    FileIntoAction
    | AddFlagAction
    | SetFlagAction
    | DiscardAction
    | KeepAction
    | StopAction
)


@dataclass(frozen=True, slots=True)
class SieveRule:
    """Named Sieve rule pairing a test condition with ordered actions."""

    name: str
    test: SieveTest
    actions: tuple[SieveAction, ...]
    comment: str = ""

    def required_capabilities(self) -> frozenset[str]:
        caps = set(self.test.required_capabilities())
        for action in self.actions:
            caps.update(action.required_capabilities())
        return frozenset(caps)


@dataclass(frozen=True, slots=True)
class SieveScript:
    """Complete Sieve script with ``require`` header and ordered rules."""

    requires: tuple[str, ...]
    rules: tuple[SieveRule, ...]

    def validate_capabilities(self, capabilities: CapabilitySet) -> None:
        """Raise CapabilityError if any rule uses a disabled extension."""
        needed: set[str] = set(self.requires)
        for rule in self.rules:
            needed.update(rule.required_capabilities())
        missing = needed - capabilities.enabled
        if missing:
            joined = ", ".join(sorted(missing))
            raise CapabilityError(
                f"Script requires disabled extension(s): {joined}"
            )
