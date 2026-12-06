"""Data-leakage prevention, folder-header stripping, and Sent trust."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from sieve_filter_generator.ingest.normaliser import NormalisedMessage

# Headers added by mail clients or IMAP stores after Sieve delivery.
CLIENT_ARTEFACT_HEADERS: frozenset[str] = frozenset(
    {
        "status",
        "x-status",
        "x-uid",
        "x-uidl",
        "x-keywords",
        "x-mozilla-status",
        "x-mozilla-status2",
        "x-mozilla-keys",
        "x-evolution-source",
        "x-evolution-transport",
        "x-apple-mail-remote-attachments",
        "x-gm-thrid",
        "x-gm-msgid",
        "x-gm-labels",
    }
)

UPSTREAM_SPAM_HEADER_PREFIXES: tuple[str, ...] = (
    "x-spam-",
    "x-spamd-",
    "x-rspamd-",
)

FREEMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "msn.com",
        "yahoo.com",
        "yahoo.co.uk",
        "icloud.com",
        "me.com",
        "mac.com",
        "aol.com",
        "proton.me",
        "protonmail.com",
        "pm.me",
        "gmx.com",
        "gmx.de",
        "web.de",
        "yandex.com",
        "zoho.com",
        "fastmail.com",
    }
)


@dataclass(frozen=True, slots=True)
class TrustedCorrespondents:
    """Addresses and non-freemail domains extracted from Sent mail."""

    addresses: frozenset[str] = field(default_factory=frozenset)
    domains: frozenset[str] = field(default_factory=frozenset)

    def matches_sender(self, address: str, domain: str) -> bool:
        """Return True if *address* or *domain* is trusted."""
        if address and address.lower() in self.addresses:
            return True
        return bool(domain and domain.lower() in self.domains)


@dataclass(frozen=True, slots=True)
class SelfAddresses:
    """User's own recipient addresses/domains inferred from ham mail."""

    addresses: frozenset[str] = field(default_factory=frozenset)
    domains: frozenset[str] = field(default_factory=frozenset)


def build_trusted_correspondents(
    sent_messages: Iterable[NormalisedMessage],
) -> TrustedCorrespondents:
    """Extract trusted outbound recipients from Sent messages."""
    addrs: set[str] = set()
    domains: set[str] = set()
    for msg in sent_messages:
        for hdr in ("to", "cc", "bcc"):
            for _, domain, full in msg.addresses.get(hdr, ()):
                if full:
                    addrs.add(full.lower())
                if domain and domain.lower() not in FREEMAIL_DOMAINS:
                    domains.add(domain.lower())
    return TrustedCorrespondents(
        addresses=frozenset(addrs),
        domains=frozenset(domains),
    )


def infer_self_addresses(
    ham_messages: Iterable[NormalisedMessage],
    *,
    min_count: int = 2,
) -> SelfAddresses:
    """Infer user's own recipient addresses and domains from ham headers."""
    addr_counts: Counter[str] = Counter()
    domain_counts: Counter[str] = Counter()
    for msg in ham_messages:
        for hdr in ("delivered-to", "to", "cc"):
            for _, domain, full in msg.addresses.get(hdr, ()):
                if full:
                    addr_counts[full.lower()] += 1
                if domain:
                    domain_counts[domain.lower()] += 1

    self_addrs = {addr for addr, cnt in addr_counts.items() if cnt >= min_count}
    self_domains = {
        dom
        for dom, cnt in domain_counts.items()
        if cnt >= max(min_count, 3) and dom not in FREEMAIL_DOMAINS
    }
    return SelfAddresses(
        addresses=frozenset(self_addrs),
        domains=frozenset(self_domains),
    )


def apply_hygiene(
    messages: Iterable[NormalisedMessage],
    *,
    ignore_upstream_spam_headers: bool = False,
    trusted: TrustedCorrespondents | None = None,
) -> None:
    """Strip post-delivery leakage headers and tag trusted ham messages."""
    for msg in messages:
        cleaned: dict[str, tuple[str, ...]] = {}
        for key, vals in msg.headers.items():
            if key in CLIENT_ARTEFACT_HEADERS or key.startswith("x-evolution"):
                continue
            if ignore_upstream_spam_headers and key.startswith(
                UPSTREAM_SPAM_HEADER_PREFIXES
            ):
                continue
            cleaned[key] = vals
        msg.headers = cleaned

        if trusted is not None and msg.label == "ham":
            for _, dom, full in msg.from_addresses():
                if trusted.matches_sender(full, dom):
                    msg.is_trusted_correspondent = True
                    break
