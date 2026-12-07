"""Configuration, saved profiles, and opt-in OS keyring integration."""

from __future__ import annotations

import contextlib
import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import keyring
from keyring.errors import KeyringError
from platformdirs import user_config_dir

from sieve_filter_generator.sieve.capabilities import DEFAULT_EXTENSIONS

APP_NAME = "sieve-filter-generator"
KEYRING_SERVICE = "sieve-filter-generator-imap"
SIEVE_KEYRING_SERVICE = "sieve-filter-generator-sieve"


@dataclass(slots=True)
class Profile:
    """Persisted non-sensitive configuration profile."""

    name: str = "default"
    source_mode: str = "imap"
    imap_host: str = ""
    imap_port: int = 993
    imap_starttls: bool = False
    imap_user: str = ""
    imap_spam_folders: list[str] = field(default_factory=list)
    imap_ham_folders: list[str] = field(default_factory=list)
    imap_sent_folders: list[str] = field(default_factory=list)
    imap_limit: int = 2000
    imap_since: str = ""
    use_cache: bool = True
    remember_password: bool = False
    local_spam_paths: list[str] = field(default_factory=list)
    local_ham_paths: list[str] = field(default_factory=list)
    local_sent_paths: list[str] = field(default_factory=list)
    enabled_extensions: list[str] = field(
        default_factory=lambda: sorted(DEFAULT_EXTENSIONS)
    )
    output_format: str = "standard"
    action: str = "fileinto"
    target_folder: str = "Junk"
    mark_read: bool = False
    max_fp: int = 0
    min_support: int = 3
    max_rules: int = 40
    cv_folds: int = 5
    ignore_upstream_spam_headers: bool = False
    leaked_spam_ids: list[str] = field(default_factory=list)
    sieve_host: str = ""
    sieve_port: int = 4190
    sieve_tls_mode: str = "starttls"
    sieve_user: str = ""
    remember_sieve_password: bool = False
    sieve_deploy_mode: str = "merge"
    sieve_script_name: str = "sieve-filter-generator"
    sieve_merge_position: str = "top"
    sieve_deploy_format: str = "auto"
    custom_rules: list[dict[str, Any]] = field(default_factory=list)
    user_features: list[dict[str, Any]] = field(default_factory=list)
    fp_confirm_threshold: int | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Profile:
        """Create a Profile from a JSON dictionary, ignoring unknown keys."""
        valid = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**valid)


class ProfileStore:
    """Read and write named profiles under the user's config directory."""

    def __init__(self, config_dir: Path | None = None) -> None:
        base = (
            config_dir
            if config_dir is not None
            else Path(user_config_dir(APP_NAME))
        )
        self.config_dir = base
        self.profiles_path = self.config_dir / "profiles.json"

    def load_all(self) -> dict[str, Profile]:
        """Return all saved profiles keyed by profile name."""
        if not self.profiles_path.exists():
            return {}
        try:
            raw = json.loads(self.profiles_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if not isinstance(raw, dict):
            return {}
        profiles: dict[str, Profile] = {}
        for name, item in raw.items():
            if isinstance(item, dict):
                item_copy = dict(item)
                item_copy["name"] = str(name)
                profiles[str(name)] = Profile.from_dict(item_copy)
        return profiles

    def save(self, profile: Profile) -> None:
        """Persist *profile* to disk with owner-only permissions."""
        self.config_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.config_dir, 0o700)
        profiles = self.load_all()
        profiles[profile.name] = profile
        serialised = {name: asdict(prof) for name, prof in profiles.items()}
        self.profiles_path.write_text(
            json.dumps(serialised, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        with contextlib.suppress(OSError):
            os.chmod(self.profiles_path, 0o600)

    def delete(self, name: str) -> bool:
        """Remove profile *name* if present; return True if removed."""
        profiles = self.load_all()
        if name not in profiles:
            return False
        del profiles[name]
        self.config_dir.mkdir(parents=True, exist_ok=True)
        serialised = {p_name: asdict(prof) for p_name, prof in profiles.items()}
        self.profiles_path.write_text(
            json.dumps(serialised, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        return True


def _keyring_account(host: str, user: str) -> str:
    return f"{user}@{host}".lower()


def get_imap_password(host: str, user: str) -> str | None:
    """Retrieve a stored IMAP password from the OS keyring, if available."""
    if not host or not user:
        return None
    try:
        return keyring.get_password(
            KEYRING_SERVICE, _keyring_account(host, user)
        )
    except KeyringError:
        return None


def set_imap_password(host: str, user: str, password: str) -> bool:
    """Store an IMAP password in the OS keyring; return True on success."""
    if not host or not user:
        return False
    try:
        keyring.set_password(
            KEYRING_SERVICE, _keyring_account(host, user), password
        )
        return True
    except KeyringError:
        return False


def delete_imap_password(host: str, user: str) -> bool:
    """Delete a stored IMAP password from the OS keyring."""
    if not host or not user:
        return False
    try:
        keyring.delete_password(
            KEYRING_SERVICE, _keyring_account(host, user)
        )
        return True
    except KeyringError:
        return False


def _sieve_keyring_account(host: str, user: str, port: int = 4190) -> str:
    return f"{user}@{host}:{port}".lower()


def get_sieve_password(
    host: str, user: str, port: int = 4190
) -> str | None:
    """Retrieve a stored ManageSieve password from the OS keyring."""
    if not host or not user:
        return None
    try:
        return keyring.get_password(
            SIEVE_KEYRING_SERVICE, _sieve_keyring_account(host, user, port)
        )
    except KeyringError:
        return None


def set_sieve_password(
    host: str, user: str, password: str, port: int = 4190
) -> bool:
    """Store a ManageSieve password in the OS keyring; return True if saved."""
    if not host or not user:
        return False
    try:
        keyring.set_password(
            SIEVE_KEYRING_SERVICE,
            _sieve_keyring_account(host, user, port),
            password,
        )
        return True
    except KeyringError:
        return False


def delete_sieve_password(
    host: str, user: str, port: int = 4190
) -> bool:
    """Delete a stored ManageSieve password from the OS keyring."""
    if not host or not user:
        return False
    try:
        keyring.delete_password(
            SIEVE_KEYRING_SERVICE, _sieve_keyring_account(host, user, port)
        )
        return True
    except KeyringError:
        return False
