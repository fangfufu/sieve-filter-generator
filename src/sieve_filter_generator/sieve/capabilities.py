"""Sieve extension registry and capability validation."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass


class CapabilityError(ValueError):
    """Raised when a Sieve AST or capability configuration is invalid."""


@dataclass(frozen=True, slots=True)
class ExtensionSpec:
    """Metadata describing a supported RFC Sieve extension."""

    name: str
    rfc: str
    description: str
    default_enabled: bool = False


SUPPORTED_EXTENSIONS: dict[str, ExtensionSpec] = {
    "fileinto": ExtensionSpec(
        name="fileinto",
        rfc="RFC 5228",
        description="File matched messages into a named mailbox folder.",
        default_enabled=True,
    ),
    "body": ExtensionSpec(
        name="body",
        rfc="RFC 5173",
        description="Inspect message body content.",
        default_enabled=True,
    ),
    "regex": ExtensionSpec(
        name="regex",
        rfc="draft-ietf-sieve-regex",
        description="Match strings using POSIX extended regular expressions.",
        default_enabled=True,
    ),
    "relational": ExtensionSpec(
        name="relational",
        rfc="RFC 5231",
        description="Numeric and lexicographical :value / :count comparisons.",
        default_enabled=True,
    ),
    "comparator-i;ascii-numeric": ExtensionSpec(
        name="comparator-i;ascii-numeric",
        rfc="RFC 5231 / RFC 4790",
        description="Unsigned leading-digit numeric comparator.",
        default_enabled=True,
    ),
    "imap4flags": ExtensionSpec(
        name="imap4flags",
        rfc="RFC 5232",
        description="Set or add IMAP flags such as \\Seen on matched mail.",
        default_enabled=True,
    ),
    "subaddress": ExtensionSpec(
        name="subaddress",
        rfc="RFC 5233",
        description="Match :user and :detail parts of plus-addressed mail.",
        default_enabled=False,
    ),
    "envelope": ExtensionSpec(
        name="envelope",
        rfc="RFC 5228",
        description="Inspect SMTP envelope sender and recipient addresses.",
        default_enabled=False,
    ),
    "spamtest": ExtensionSpec(
        name="spamtest",
        rfc="RFC 5235",
        description="Portable server spamtest evaluation.",
        default_enabled=False,
    ),
}

DEFAULT_EXTENSIONS: frozenset[str] = frozenset(
    spec.name for spec in SUPPORTED_EXTENSIONS.values() if spec.default_enabled
)

# Comparators built into RFC 5228 that do not need a require entry.
CORE_COMPARATORS: frozenset[str] = frozenset(
    {"i;ascii-casemap", "i;octet"}
)


@dataclass(frozen=True, slots=True)
class CapabilitySet:
    """Immutable set of Sieve extensions enabled for generation."""

    enabled: frozenset[str] = DEFAULT_EXTENSIONS

    def __post_init__(self) -> None:
        unknown = self.enabled - frozenset(SUPPORTED_EXTENSIONS)
        if unknown:
            joined = ", ".join(sorted(unknown))
            raise CapabilityError(f"Unsupported Sieve extension(s): {joined}")

    def has(self, capability: str) -> bool:
        """Return True if *capability* is enabled."""
        return capability in self.enabled

    def has_all(self, capabilities: Iterable[str]) -> bool:
        """Return True if every capability in *capabilities* is enabled."""
        return all(cap in self.enabled for cap in capabilities)

    @classmethod
    def from_names(cls, names: Iterable[str]) -> CapabilitySet:
        """Build a CapabilitySet from an iterable of extension names."""
        normalised = frozenset(
            name.strip() for name in names if name.strip()
        )
        return cls(enabled=normalised)

    @classmethod
    def with_overrides(
        cls,
        *,
        replace: Iterable[str] | None = None,
        enable: Iterable[str] = (),
        disable: Iterable[str] = (),
    ) -> CapabilitySet:
        """Return a CapabilitySet starting from defaults or *replace*."""
        base = (
            set(DEFAULT_EXTENSIONS)
            if replace is None
            else {item.strip() for item in replace if item.strip()}
        )
        base.update(item.strip() for item in enable if item.strip())
        base.difference_update(item.strip() for item in disable if item.strip())
        return cls(enabled=frozenset(base))


def parse_managesieve_capabilities(banner_or_line: str) -> CapabilitySet:
    """Parse a ManageSieve SIEVE capability line into a CapabilitySet.

    Unknown server extensions (such as ``vacation`` or ``copy``) are ignored
    so pasted production banners work without failing.
    """
    text = banner_or_line.strip()
    match = re.search(r'"SIEVE"\s+"([^"]*)"', text)
    raw_caps = match.group(1) if match else text.strip('"')
    tokens = raw_caps.split()
    supported = {tok for tok in tokens if tok in SUPPORTED_EXTENSIONS}
    return CapabilitySet(enabled=frozenset(supported))
