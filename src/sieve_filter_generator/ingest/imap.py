"""Read-only IMAP4_SSL / STARTTLS corpus fetcher and local UID cache."""

from __future__ import annotations

import base64
import contextlib
import imaplib
import os
import re
import sqlite3
import ssl
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from platformdirs import user_cache_dir

from sieve_filter_generator.ingest.normaliser import (
    CorpusLabel,
    NormalisedMessage,
    normalise_email_bytes,
)

ProgressCallback = Callable[[int, int, str], None]

_LIST_RE = re.compile(
    r'^\((?P<flags>[^)]*)\)\s+(?P<delim>"[^"]*"|NIL)\s+(?P<name>.+)$'
)
_SIZE_RE = re.compile(rb"RFC822\.SIZE\s+(\d+)")
_UID_RE = re.compile(rb"UID\s+(\d+)")
_STATUS_MSG_RE = re.compile(rb"MESSAGES\s+(\d+)")


class ImapError(RuntimeError):
    """Raised on IMAP connection, authentication, or protocol errors."""


def decode_mutf7(text: str) -> str:
    """Decode an RFC 3501 modified UTF-7 mailbox name into Unicode."""
    out: list[str] = []
    idx = 0
    length = len(text)
    while idx < length:
        ch = text[idx]
        if ch == "&":
            end = text.find("-", idx + 1)
            if end == -1:
                out.append(text[idx:])
                break
            if end == idx + 1:
                out.append("&")
            else:
                b64 = text[idx + 1 : end].replace(",", "/")
                pad = (-len(b64)) % 4
                raw = base64.b64decode(b64 + ("=" * pad))
                out.append(raw.decode("utf-16-be", errors="replace"))
            idx = end + 1
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def encode_mutf7(text: str) -> str:
    """Encode a Unicode mailbox name into RFC 3501 modified UTF-7."""
    out: list[str] = []
    buf: list[str] = []

    def _flush() -> None:
        if not buf:
            return
        raw = "".join(buf).encode("utf-16-be")
        b64 = (
            base64.b64encode(raw)
            .decode("ascii")
            .rstrip("=")
            .replace("/", ",")
        )
        out.append(f"&{b64}-")
        buf.clear()

    for ch in text:
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            _flush()
            out.append("&-" if ch == "&" else ch)
        else:
            buf.append(ch)
    _flush()
    return "".join(out)


def _quote_mailbox(name: str) -> str:
    escaped = name.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


@dataclass(frozen=True, slots=True)
class ImapConfig:
    """Connection and fetch settings for a read-only IMAP session."""

    host: str
    user: str
    password: str
    port: int = 993
    use_starttls: bool = False
    max_bytes_per_message: int = 512 * 1024
    batch_size: int = 50
    limit: int | None = None
    since_date: date | None = None
    use_cache: bool = True
    cache_dir: Path | None = None


@dataclass(frozen=True, slots=True)
class ImapFolderInfo:
    """Metadata for a single IMAP mailbox folder."""

    name: str
    delimiter: str
    flags: tuple[str, ...]
    message_count: int | None = None

    def is_junk(self) -> bool:
        """Return True if folder carries RFC 6154 \\Junk or common spam name."""
        low_flags = {flag.lower() for flag in self.flags}
        return "\\junk" in low_flags or self.name.lower() in {"junk", "spam"}

    def is_sent(self) -> bool:
        """Return True if folder carries RFC 6154 \\Sent or common sent name."""
        low_flags = {flag.lower() for flag in self.flags}
        return "\\sent" in low_flags or self.name.lower() in {
            "sent",
            "sent items",
            "sent messages",
        }


class _UidCache:
    """Owner-only SQLite cache for raw IMAP message bytes."""

    def __init__(self, cache_dir: Path | None = None) -> None:
        base = (
            cache_dir
            if cache_dir is not None
            else Path(user_cache_dir("sieve-filter-generator"))
        )
        base.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(base, 0o700)
        self.db_path = base / "imap_cache.sqlite3"
        self._conn = sqlite3.connect(self.db_path)
        with contextlib.suppress(OSError):
            os.chmod(self.db_path, 0o600)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS messages (
                host TEXT NOT NULL,
                username TEXT NOT NULL,
                folder TEXT NOT NULL,
                uidvalidity TEXT NOT NULL,
                uid TEXT NOT NULL,
                mode TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                raw_bytes BLOB NOT NULL,
                PRIMARY KEY (host, username, folder, uidvalidity, uid, mode)
            )
            """
        )
        self._conn.commit()

    def get(
        self,
        host: str,
        user: str,
        folder: str,
        uidvalidity: str,
        uid: str,
        mode: str,
    ) -> tuple[int, bytes] | None:
        row = self._conn.execute(
            """
            SELECT size_bytes, raw_bytes FROM messages
            WHERE host=? AND username=? AND folder=?
              AND uidvalidity=? AND uid=? AND mode=?
            """,
            (host, user, folder, uidvalidity, uid, mode),
        ).fetchone()
        if row is None:
            return None
        return int(row[0]), bytes(row[1])

    def put(
        self,
        host: str,
        user: str,
        folder: str,
        uidvalidity: str,
        uid: str,
        mode: str,
        size_bytes: int,
        raw_bytes: bytes,
    ) -> None:
        self._conn.execute(
            """
            INSERT OR REPLACE INTO messages
            (host, username, folder, uidvalidity, uid, mode,
             size_bytes, raw_bytes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (host, user, folder, uidvalidity, uid, mode, size_bytes, raw_bytes),
        )

    def commit(self) -> None:
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()


class ImapClient:
    """Strictly read-only IMAP4 client using EXAMINE and BODY.PEEK."""

    def __init__(
        self,
        config: ImapConfig,
        *,
        conn_factory: Callable[[ImapConfig], imaplib.IMAP4] | None = None,
    ) -> None:
        self.config = config
        self._conn_factory = conn_factory
        self._conn: imaplib.IMAP4 | None = None
        self._utf8_enabled = False

    def __enter__(self) -> ImapClient:
        self.connect()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def connect(self) -> None:
        """Open a TLS-secured IMAP connection and authenticate."""
        try:
            if self._conn_factory is not None:
                conn = self._conn_factory(self.config)
            else:
                ctx = ssl.create_default_context()
                if self.config.use_starttls:
                    conn = imaplib.IMAP4(self.config.host, self.config.port)
                    conn.starttls(ssl_context=ctx)
                else:
                    conn = imaplib.IMAP4_SSL(
                        self.config.host,
                        self.config.port,
                        ssl_context=ctx,
                    )
            user = self.config.user
            password = self.config.password
            typ: str
            if user.isascii() and password.isascii():
                typ, _ = conn.login(user, password)
            else:
                pre_caps = getattr(conn, "capabilities", ())
                if "AUTH=PLAIN" in pre_caps:
                    payload = f"\x00{user}\x00{password}".encode()
                    typ, _ = conn.authenticate("PLAIN", lambda _: payload)
                else:
                    if hasattr(conn, "_encoding"):
                        conn._encoding = "utf-8"  # type: ignore[attr-defined]
                    typ, _ = conn.login(user, password)
            if typ != "OK":
                raise ImapError(f"IMAP login failed: {typ}")
            self._conn = conn
            try:
                cap_typ, cap_data = conn.capability()
                if cap_typ == "OK" and cap_data:
                    caps = b" ".join(
                        c for c in cap_data if isinstance(c, bytes)
                    ).upper()
                    if b"UTF8=ACCEPT" in caps:
                        en_typ, _ = conn.enable("UTF8=ACCEPT")
                        self._utf8_enabled = en_typ == "OK"
            except Exception:
                self._utf8_enabled = False
        except ImapError:
            raise
        except Exception as exc:
            raise ImapError(f"IMAP connection error: {exc}") from exc

    def close(self) -> None:
        """Logout and close the IMAP connection."""
        if self._conn is not None:
            with contextlib.suppress(Exception):
                self._conn.logout()
            self._conn = None

    def _require_conn(self) -> imaplib.IMAP4:
        if self._conn is None:
            raise ImapError("IMAP client is not connected")
        return self._conn

    def _encode_folder(self, name: str) -> str:
        wire = name if self._utf8_enabled else encode_mutf7(name)
        return _quote_mailbox(wire)

    def _decode_folder(self, wire_name: str) -> str:
        clean = wire_name.strip()
        if clean.startswith('"') and clean.endswith('"'):
            clean = clean[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        return clean if self._utf8_enabled else decode_mutf7(clean)

    def list_folders(
        self, *, include_counts: bool = True
    ) -> list[ImapFolderInfo]:
        """List accessible IMAP folders with optional message counts."""
        conn = self._require_conn()
        typ, data = conn.list()
        if typ != "OK":
            raise ImapError(f"IMAP LIST failed: {typ}")
        folders: list[ImapFolderInfo] = []
        for item in data or ():
            if not isinstance(item, bytes):
                continue
            line = item.decode("utf-8", errors="replace")
            match = _LIST_RE.match(line)
            if match is None:
                continue
            flags = tuple(
                f for f in match.group("flags").split() if f
            )
            delim_raw = match.group("delim")
            delim = "" if delim_raw == "NIL" else delim_raw.strip('"')
            name = self._decode_folder(match.group("name"))
            if "\\NoSelect" in flags or "\\Noselect" in flags:
                continue
            count: int | None = None
            if include_counts:
                try:
                    st_typ, st_data = conn.status(
                        self._encode_folder(name), "(MESSAGES)"
                    )
                    if st_typ == "OK" and st_data:
                        for raw in st_data:
                            if isinstance(raw, bytes):
                                m = _STATUS_MSG_RE.search(raw)
                                if m:
                                    count = int(m.group(1))
                                    break
                except Exception:
                    count = None
            folders.append(
                ImapFolderInfo(
                    name=name,
                    delimiter=delim,
                    flags=flags,
                    message_count=count,
                )
            )
        return folders

    def fetch_folder(
        self,
        folder: str,
        *,
        label: CorpusLabel,
        include_body: bool = True,
        headers_only_fields: tuple[str, ...] | None = None,
        progress_cb: ProgressCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> list[NormalisedMessage]:
        """Fetch messages from *folder* strictly via EXAMINE + BODY.PEEK."""
        conn = self._require_conn()
        typ, _ = conn.select(self._encode_folder(folder), readonly=True)
        if typ != "OK":
            raise ImapError(f"Failed to EXAMINE folder {folder!r}: {typ}")

        uidvalidity = "0"
        try:
            resp = conn.response("UIDVALIDITY")
            if resp and resp[1] and resp[1][0]:
                raw_uv = resp[1][0]
                uidvalidity = (
                    raw_uv.decode("ascii", errors="ignore")
                    if isinstance(raw_uv, bytes)
                    else str(raw_uv)
                )
        except Exception:
            uidvalidity = "0"

        criteria = "ALL"
        if self.config.since_date is not None:
            since_str = self.config.since_date.strftime("%d-%b-%Y")
            criteria = f"SINCE {since_str}"

        s_typ, s_data = conn.uid("SEARCH", None, criteria)  # type: ignore[arg-type]
        if s_typ != "OK" or not s_data:
            return []
        raw_uids = s_data[0]
        if not isinstance(raw_uids, bytes) or not raw_uids.strip():
            return []
        uids = [u.decode("ascii") for u in raw_uids.split()]
        if self.config.limit is not None and len(uids) > self.config.limit:
            # Keep the most recent messages.
            uids = uids[-self.config.limit :]

        if headers_only_fields is not None:
            fields_str = " ".join(headers_only_fields)
            fetch_spec = (
                f"(RFC822.SIZE BODY.PEEK[HEADER.FIELDS ({fields_str})])"
            )
            cache_mode = f"fields:{fields_str}"
        elif include_body:
            max_b = self.config.max_bytes_per_message
            fetch_spec = f"(RFC822.SIZE BODY.PEEK[]<0.{max_b}>)"
            cache_mode = f"full:{max_b}"
        else:
            fetch_spec = "(RFC822.SIZE BODY.PEEK[HEADER])"
            cache_mode = "header"

        cache = (
            _UidCache(self.config.cache_dir)
            if self.config.use_cache
            else None
        )
        results: list[NormalisedMessage] = []
        total = len(uids)
        processed = 0

        try:
            missing_uids: list[str] = []
            for uid in uids:
                if cancel_event is not None and cancel_event.is_set():
                    break
                if cache is not None:
                    cached = cache.get(
                        self.config.host,
                        self.config.user,
                        folder,
                        uidvalidity,
                        uid,
                        cache_mode,
                    )
                    if cached is not None:
                        sz, raw_b = cached
                        results.append(
                            normalise_email_bytes(
                                raw_b,
                                uid=f"imap:{folder}:{uid}",
                                label=label,
                                source=f"imap://{self.config.host}/{folder}",
                                size_bytes=sz,
                                include_body=(
                                    include_body and headers_only_fields is None
                                ),
                            )
                        )
                        processed += 1
                        if progress_cb is not None:
                            progress_cb(processed, total, folder)
                        continue
                missing_uids.append(uid)

            batch = max(1, self.config.batch_size)
            for start in range(0, len(missing_uids), batch):
                if cancel_event is not None and cancel_event.is_set():
                    break
                chunk = missing_uids[start : start + batch]
                uid_set = ",".join(chunk)
                f_typ, f_data = conn.uid("FETCH", uid_set, fetch_spec)
                if f_typ != "OK" or not f_data:
                    continue
                for entry in f_data:
                    if not isinstance(entry, tuple) or len(entry) < 2:
                        continue
                    meta_raw: Any = entry[0]
                    body_raw: Any = entry[1]
                    if not isinstance(meta_raw, bytes) or not isinstance(
                        body_raw, bytes
                    ):
                        continue
                    uid_m = _UID_RE.search(meta_raw)
                    uid_val = (
                        uid_m.group(1).decode("ascii")
                        if uid_m
                        else f"unknown-{processed}"
                    )
                    sz_m = _SIZE_RE.search(meta_raw)
                    sz_val = int(sz_m.group(1)) if sz_m else len(body_raw)
                    if cache is not None and uid_m is not None:
                        cache.put(
                            self.config.host,
                            self.config.user,
                            folder,
                            uidvalidity,
                            uid_val,
                            cache_mode,
                            sz_val,
                            body_raw,
                        )
                    results.append(
                        normalise_email_bytes(
                            body_raw,
                            uid=f"imap:{folder}:{uid_val}",
                            label=label,
                            source=f"imap://{self.config.host}/{folder}",
                            size_bytes=sz_val,
                            include_body=(
                                include_body and headers_only_fields is None
                            ),
                        )
                    )
                    processed += 1
                    if progress_cb is not None:
                        progress_cb(processed, total, folder)
            if cache is not None:
                cache.commit()
        finally:
            if cache is not None:
                cache.close()

        return results
