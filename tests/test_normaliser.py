"""Tests for normalisation, local loaders, hygiene, and deduplication."""

from __future__ import annotations

import mailbox
from pathlib import Path

from sieve_filter_generator.ingest import (
    apply_hygiene,
    assign_campaign_keys,
    build_trusted_correspondents,
    deduplicate_messages,
    infer_self_addresses,
    load_local_corpus,
    normalise_email_bytes,
)


def test_broken_8bit_mime_and_html_stripping() -> None:
    raw = (
        b"From: =?utf-8?Q?Sp=C3=A4mmer?= <bad@promo.top>\r\n"
        b"Subject: \xff\xfeBroken\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><style>p{color:red}</style>"
        b"<body><p>Click <b>here</b> now!</p></body></html>"
    )
    msg = normalise_email_bytes(raw, uid="1", label="spam", source="test")
    assert "Broken" in msg.subject()
    assert msg.body_text == "Click here now!"
    assert msg.from_addresses()[0][1] == "promo.top"


def test_local_loaders_eml_maildir_mbox(tmp_path: Path) -> None:
    eml_dir = tmp_path / "emls"
    eml_dir.mkdir()
    sample = (
        b"From: sender@example.biz\r\n"
        b"Subject: Offer 123\r\n"
        b"Message-ID: <m1@example.biz>\r\n\r\n"
        b"Hello world"
    )
    (eml_dir / "one.eml").write_bytes(sample)

    mbox_path = tmp_path / "archive.mbox"
    mbox = mailbox.mbox(mbox_path)
    mbox.add(sample)
    mbox.close()

    mdir_path = tmp_path / "mdir"
    mdir = mailbox.Maildir(mdir_path, create=True)
    mdir.add(sample)
    mdir.close()

    loaded = load_local_corpus(
        [eml_dir, mbox_path, mdir_path],
        label="spam",
    )
    assert len(loaded) == 3
    deduped = deduplicate_messages(loaded)
    assert len(deduped) == 1
    assign_campaign_keys(deduped)
    assert deduped[0].campaign_key == "example.biz|offer"


def test_hygiene_strips_client_headers_and_marks_trusted_sent() -> None:
    sent = normalise_email_bytes(
        b"From: alice@myhost.org\r\n"
        b"To: colleague@partner.org, friend@gmail.com\r\n"
        b"Subject: Meeting\r\n\r\nHi",
        uid="s1",
        label="ham",
        source="sent",
    )
    trusted = build_trusted_correspondents([sent])
    assert "colleague@partner.org" in trusted.addresses
    assert "partner.org" in trusted.domains
    # Freemail domains must not be trusted at domain level.
    assert "gmail.com" not in trusted.domains
    assert "friend@gmail.com" in trusted.addresses

    ham = normalise_email_bytes(
        b"From: someone@partner.org\r\n"
        b"To: alice@myhost.org\r\n"
        b"X-Mozilla-Status: 0001\r\n"
        b"X-Spam-Flag: NO\r\n"
        b"Subject: Re: Meeting\r\n\r\nSure",
        uid="h1",
        label="ham",
        source="inbox",
    )
    apply_hygiene([ham], ignore_upstream_spam_headers=True, trusted=trusted)
    assert "x-mozilla-status" not in ham.headers
    assert "x-spam-flag" not in ham.headers
    assert ham.is_trusted_correspondent is True

    self_addrs = infer_self_addresses([ham, ham], min_count=2)
    assert "alice@myhost.org" in self_addrs.addresses
