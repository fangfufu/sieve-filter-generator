"""Tests for saved profiles and OS keyring helpers."""

from __future__ import annotations

import json
import stat
from pathlib import Path
from unittest.mock import patch

from sieve_filter_generator.config import (
    Profile,
    ProfileStore,
    delete_imap_password,
    delete_sieve_password,
    get_imap_password,
    get_sieve_password,
    set_imap_password,
    set_sieve_password,
)
from sieve_filter_generator.deploy.backups import ScriptBackupStore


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
        assert set_sieve_password("sieve.example.org", "Alice", "ms-pw", 4190)
        assert (
            get_sieve_password("sieve.example.org", "alice", 4190) == "ms-pw"
        )
        assert get_imap_password("sieve.example.org", "alice") is None
        assert delete_imap_password("mail.example.org", "alice")
        assert get_imap_password("mail.example.org", "alice") is None
        assert delete_sieve_password("sieve.example.org", "alice", 4190)
        assert get_sieve_password("sieve.example.org", "alice", 4190) is None


def test_legacy_profile_loads_sieve_defaults(tmp_path: Path) -> None:
    store = ProfileStore(config_dir=tmp_path)
    legacy = {
        "old": {
            "imap_host": "imap.legacy.test",
            "imap_user": "bob@legacy.test",
            "unknown_future_field": 123,
        }
    }
    store.profiles_path.write_text(json.dumps(legacy), encoding="utf-8")
    loaded = store.load_all()
    assert "old" in loaded
    prof = loaded["old"]
    assert prof.sieve_host == ""
    assert prof.sieve_port == 4190
    assert prof.sieve_tls_mode == "starttls"
    assert prof.sieve_deploy_mode == "merge"
    assert prof.sieve_script_name == "sieve-filter-generator"
    assert prof.sieve_merge_position == "top"


def test_script_backup_store_permissions_and_listing(tmp_path: Path) -> None:
    backups = ScriptBackupStore(backup_dir=tmp_path / "backups")
    entry = backups.save_backup(
        host="sieve.example.org",
        port=4190,
        user="alice@example.org",
        script_name="roundcube",
        content='require ["fileinto"];\n',
        was_active=True,
        deploy_mode="merge",
    )
    assert entry.read_script() == 'require ["fileinto"];\n'
    assert stat.S_IMODE(entry.script_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(entry.metadata_path.stat().st_mode) == 0o600

    listed = backups.list_backups(
        host="sieve.example.org", port=4190, user="alice@example.org"
    )
    assert len(listed) == 1
    assert listed[0].script_name == "roundcube"
    assert listed[0].was_active is True
