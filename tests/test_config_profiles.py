"""Tests for saved profiles and OS keyring helpers."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from sieve_filter_generator.config import (
    Profile,
    ProfileStore,
    delete_imap_password,
    get_imap_password,
    set_imap_password,
)


def test_profile_store_round_trip(tmp_path: Path) -> None:
    store = ProfileStore(config_dir=tmp_path)
    prof = Profile(
        name="work",
        imap_host="mail.example.org",
        imap_user="alice@example.org",
        imap_spam_folders=["Junk"],
        imap_ham_folders=["INBOX", "Archive"],
        imap_sent_folders=["Sent"],
        leaked_spam_ids=["<spam-in-inbox@bad.example>"],
    )
    store.save(prof)

    loaded = store.load_all()
    assert "work" in loaded
    assert loaded["work"].imap_host == "mail.example.org"
    assert loaded["work"].imap_sent_folders == ["Sent"]
    assert loaded["work"].leaked_spam_ids == ["<spam-in-inbox@bad.example>"]

    assert store.delete("work") is True
    assert store.delete("work") is False
    assert store.load_all() == {}


def test_keyring_helpers_with_mock() -> None:
    storage: dict[tuple[str, str], str] = {}

    def fake_set(svc: str, acct: str, pwd: str) -> None:
        storage[(svc, acct)] = pwd

    def fake_get(svc: str, acct: str) -> str | None:
        return storage.get((svc, acct))

    def fake_del(svc: str, acct: str) -> None:
        storage.pop((svc, acct), None)

    with (
        patch("keyring.set_password", side_effect=fake_set),
        patch("keyring.get_password", side_effect=fake_get),
        patch("keyring.delete_password", side_effect=fake_del),
    ):
        assert set_imap_password("mail.example.org", "Alice", "s3cr3t")
        assert get_imap_password("mail.example.org", "alice") == "s3cr3t"
        assert delete_imap_password("mail.example.org", "alice")
        assert get_imap_password("mail.example.org", "alice") is None
