"""Tests for read-only IMAP client, modified UTF-7, and UID cache."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sieve_filter_generator.ingest.imap import (
    ImapClient,
    ImapConfig,
    decode_mutf7,
    encode_mutf7,
)


class _FakeImapConn:
    def __init__(self) -> None:
        self.selected: list[tuple[str, bool]] = []
        self.fetch_specs: list[str] = []
        self.logged_out = False

    def login(self, user: str, password: str) -> tuple[str, list[bytes]]:
        return "OK", [b"Logged in"]

    def capability(self) -> tuple[str, list[bytes]]:
        return "OK", [b"IMAP4rev1 IDLE"]

    def list(self) -> tuple[str, list[bytes]]:
        return "OK", [
            b'(\\HasNoChildren) "/" "INBOX"',
            b'(\\HasNoChildren \\Junk) "/" "Junk"',
            b'(\\HasNoChildren \\Sent) "/" "Sent"',
            b'(\\HasNoChildren) "/" "Archive &ACY- Old"',
        ]

    def status(self, mailbox: str, query: str) -> tuple[str, list[bytes]]:
        return "OK", [b'"INBOX" (MESSAGES 2)']

    def select(
        self, mailbox: str = "INBOX", readonly: bool = False
    ) -> tuple[str, list[bytes]]:
        self.selected.append((mailbox, readonly))
        return "OK", [b"2"]

    def response(self, code: str) -> tuple[str, list[bytes]]:
        if code == "UIDVALIDITY":
            return "UIDVALIDITY", [b"42"]
        return code, []

    def uid(self, command: str, *args: Any) -> tuple[str, list[Any]]:
        if command == "SEARCH":
            return "OK", [b"101 102"]
        if command == "FETCH":
            spec = str(args[1])
            self.fetch_specs.append(spec)
            msg1 = (
                b"From: promo@spam.biz\r\n"
                b"Subject: Buy now\r\n"
                b"Message-ID: <1@spam.biz>\r\n\r\n"
                b"Limited offer"
            )
            msg2 = (
                b"From: news@valid.org\r\n"
                b"Subject: Weekly update\r\n"
                b"Message-ID: <2@valid.org>\r\n\r\n"
                b"Hello"
            )
            return "OK", [
                (b"1 (UID 101 RFC822.SIZE 1234 BODY[] {70}", msg1),
                b")",
                (b"2 (UID 102 RFC822.SIZE 567 BODY[] {70}", msg2),
                b")",
            ]
        return "NO", []

    def logout(self) -> tuple[str, list[bytes]]:
        self.logged_out = True
        return "BYE", []


def test_mutf7_round_trip() -> None:
    samples = ["INBOX", "Archive & Old", "Büro/Späm", "Sent"]
    for name in samples:
        encoded = encode_mutf7(name)
        assert decode_mutf7(encoded) == name


def test_imap_client_uses_readonly_examine_and_body_peek(
    tmp_path: Path,
) -> None:
    fake = _FakeImapConn()
    cfg = ImapConfig(
        host="mail.example.org",
        user="alice",
        password="pw",
        cache_dir=tmp_path,
        use_cache=True,
    )
    with ImapClient(cfg, conn_factory=lambda _: fake) as client:
        folders = client.list_folders()
        names = [f.name for f in folders]
        assert "INBOX" in names
        assert "Archive & Old" in names
        assert any(f.is_junk() for f in folders)
        assert any(f.is_sent() for f in folders)

        msgs = client.fetch_folder("Junk", label="spam")
        assert len(msgs) == 2
        assert msgs[0].size_bytes == 1234

        # Sent folder only fetches TO/CC/BCC headers.
        client.fetch_folder(
            "Sent",
            label="ham",
            include_body=False,
            headers_only_fields=("TO", "CC", "BCC"),
        )

    assert all(readonly is True for _, readonly in fake.selected)
    assert all("BODY.PEEK" in spec for spec in fake.fetch_specs)
    assert any("HEADER.FIELDS (TO CC BCC)" in s for s in fake.fetch_specs)
    assert fake.logged_out is True

    # Second run should hit SQLite cache with zero FETCH calls.
    fake2 = _FakeImapConn()
    with ImapClient(cfg, conn_factory=lambda _: fake2) as client2:
        cached_msgs = client2.fetch_folder("Junk", label="spam")
    assert len(cached_msgs) == 2
    assert fake2.fetch_specs == []


def test_imap_client_handles_non_ascii_password_via_auth_plain_and_utf8(
    tmp_path: Path,
) -> None:
    class _AuthPlainConn(_FakeImapConn):
        capabilities = ("IMAP4REV1", "AUTH=PLAIN")

        def __init__(self) -> None:
            super().__init__()
            self.auth_payload: bytes | None = None

        def authenticate(
            self, mech: str, authobject: Any
        ) -> tuple[str, list[bytes]]:
            assert mech == "PLAIN"
            self.auth_payload = authobject(b"")
            return "OK", [b"Authenticated"]

    fake_plain = _AuthPlainConn()
    cfg = ImapConfig(
        host="mail.example.org",
        user="alice",
        password="p@ss£word",
        cache_dir=tmp_path,
        use_cache=False,
    )
    with ImapClient(cfg, conn_factory=lambda _: fake_plain):
        pass
    assert fake_plain.auth_payload == b"\x00alice\x00p@ss\xc2\xa3word"

    class _EncodingLoginConn(_FakeImapConn):
        capabilities = ("IMAP4REV1",)

        def __init__(self) -> None:
            super().__init__()
            self._encoding = "ascii"

        def login(self, user: str, password: str) -> tuple[str, list[bytes]]:
            # Simulate imaplib.IMAP4._command encoding args with self._encoding
            user.encode(self._encoding)
            password.encode(self._encoding)
            return "OK", [b"Logged in"]

    fake_login = _EncodingLoginConn()
    with ImapClient(cfg, conn_factory=lambda _: fake_login):
        pass
    assert fake_login._encoding == "utf-8"
