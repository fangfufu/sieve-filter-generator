"""Exact deduplication and spam campaign clustering."""

from __future__ import annotations

import re

import tldextract

from sieve_filter_generator.ingest.normaliser import NormalisedMessage

# Purely offline extractor using the bundled Public Suffix List snapshot.
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_DIGITS_RE = re.compile(r"\d+")
_REPLY_PREFIX_RE = re.compile(r"^(?:re|fwd|fw)\s*:\s*", re.IGNORECASE)


def registrable_domain(domain: str) -> str:
    """Return the eTLD+1 registrable domain using the offline PSL."""
    clean = domain.strip().lower().rstrip(".")
    if not clean:
        return ""
    ext = _EXTRACTOR(clean)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return clean


def subject_skeleton(subject: str) -> str:
    """Normalise a subject line into a campaign-grouping skeleton."""
    text = _REPLY_PREFIX_RE.sub("", subject.strip().lower())
    text = _DIGITS_RE.sub("#", text)
    text = _NON_ALNUM_RE.sub(" ", text).strip()
    tokens = text.split()[:8]
    return " ".join(tokens)


def deduplicate_messages(
    messages: list[NormalisedMessage],
) -> list[NormalisedMessage]:
    """Drop exact content-hash or Message-ID duplicates, preserving order."""
    seen_hashes: set[str] = set()
    seen_ids: set[str] = set()
    unique: list[NormalisedMessage] = []
    for msg in messages:
        if msg.content_hash in seen_hashes:
            continue
        if msg.message_id and msg.message_id in seen_ids:
            continue
        seen_hashes.add(msg.content_hash)
        if msg.message_id:
            seen_ids.add(msg.message_id)
        unique.append(msg)
    return unique


def assign_campaign_keys(messages: list[NormalisedMessage]) -> None:
    """Populate ``campaign_key`` for campaign-grouped cross-validation."""
    for msg in messages:
        from_addrs = msg.from_addresses()
        dom = registrable_domain(from_addrs[0][1]) if from_addrs else ""
        skel = subject_skeleton(msg.subject())
        if dom or skel:
            msg.campaign_key = f"{dom}|{skel}"
        else:
            msg.campaign_key = msg.uid
