"""Corpus ingestion, normalisation, hygiene, and deduplication."""

from sieve_filter_generator.ingest.deduplicator import (
    assign_campaign_keys,
    deduplicate_messages,
)
from sieve_filter_generator.ingest.hygiene import (
    SelfAddresses,
    TrustedCorrespondents,
    apply_hygiene,
    build_trusted_correspondents,
    infer_self_addresses,
)
from sieve_filter_generator.ingest.imap import (
    ImapClient,
    ImapConfig,
    ImapFolderInfo,
    decode_mutf7,
    encode_mutf7,
)
from sieve_filter_generator.ingest.loader import load_local_corpus
from sieve_filter_generator.ingest.normaliser import (
    NormalisedMessage,
    normalise_email_bytes,
    normalise_email_message,
)

__all__ = [
    "ImapClient",
    "ImapConfig",
    "ImapFolderInfo",
    "NormalisedMessage",
    "SelfAddresses",
    "TrustedCorrespondents",
    "apply_hygiene",
    "assign_campaign_keys",
    "build_trusted_correspondents",
    "decode_mutf7",
    "deduplicate_messages",
    "encode_mutf7",
    "infer_self_addresses",
    "load_local_corpus",
    "normalise_email_bytes",
    "normalise_email_message",
]
