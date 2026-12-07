"""Local timestamped backup store for remote ManageSieve scripts."""

from __future__ import annotations

import contextlib
import json
import os
import re
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from platformdirs import user_config_dir

from sieve_filter_generator.config import APP_NAME

_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitise_segment(value: str, fallback: str = "default") -> str:
    cleaned = _SAFE_SEGMENT_RE.sub("_", value.strip()).strip("._-")
    return cleaned or fallback


@dataclass(frozen=True, slots=True)
class BackupEntry:
    """Metadata and file locations for a backed-up ManageSieve script."""

    timestamp: str
    host: str
    port: int
    user: str
    script_name: str
    was_active: bool
    deploy_mode: str
    script_path: Path
    metadata_path: Path

    def read_script(self) -> str:
        """Read the backed-up Sieve script text."""
        return self.script_path.read_text(encoding="utf-8")


class ScriptBackupStore:
    """Persist and list owner-only local backups of remote Sieve scripts."""

    def __init__(self, backup_dir: Path | None = None) -> None:
        base = (
            backup_dir
            if backup_dir is not None
            else Path(user_config_dir(APP_NAME)) / "backups"
        )
        self.backup_dir = base

    def _account_dir(self, host: str, port: int, user: str) -> Path:
        slug = (
            f"{_sanitise_segment(host)}_{port}_"
            f"{_sanitise_segment(user)}"
        )
        return self.backup_dir / slug

    def save_backup(
        self,
        *,
        host: str,
        port: int,
        user: str,
        script_name: str,
        content: str,
        was_active: bool,
        deploy_mode: str,
    ) -> BackupEntry:
        """Save *content* and metadata with owner-only permissions."""
        account_dir = self._account_dir(host, port, user)
        account_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.backup_dir, 0o700)
            os.chmod(account_dir, 0o700)

        now = datetime.now(tz=UTC)
        stamp = now.strftime("%Y%m%dT%H%M%S_%fZ")
        safe_script = _sanitise_segment(script_name, "script")
        stem = f"{stamp}_{safe_script}"

        script_path = account_dir / f"{stem}.sieve"
        meta_path = account_dir / f"{stem}.json"

        script_path.write_text(content, encoding="utf-8")
        with contextlib.suppress(OSError):
            os.chmod(script_path, 0o600)

        entry = BackupEntry(
            timestamp=now.isoformat(),
            host=host,
            port=port,
            user=user,
            script_name=script_name,
            was_active=was_active,
            deploy_mode=deploy_mode,
            script_path=script_path,
            metadata_path=meta_path,
        )
        meta_payload = asdict(entry)
        meta_payload["script_path"] = str(script_path)
        meta_payload["metadata_path"] = str(meta_path)
        meta_path.write_text(
            json.dumps(meta_payload, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        with contextlib.suppress(OSError):
            os.chmod(meta_path, 0o600)
        return entry

    def list_backups(
        self, *, host: str, port: int, user: str
    ) -> list[BackupEntry]:
        """Return backups for *(host, port, user)* newest first."""
        account_dir = self._account_dir(host, port, user)
        if not account_dir.exists():
            return []
        entries: list[BackupEntry] = []
        for meta_path in sorted(account_dir.glob("*.json"), reverse=True):
            try:
                raw = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(raw, dict):
                continue
            script_path = Path(str(raw.get("script_path", "")))
            if not script_path.exists():
                continue
            entries.append(
                BackupEntry(
                    timestamp=str(raw.get("timestamp", "")),
                    host=str(raw.get("host", host)),
                    port=int(raw.get("port", port)),
                    user=str(raw.get("user", user)),
                    script_name=str(raw.get("script_name", "")),
                    was_active=bool(raw.get("was_active", False)),
                    deploy_mode=str(raw.get("deploy_mode", "")),
                    script_path=script_path,
                    metadata_path=meta_path,
                )
            )
        return entries
