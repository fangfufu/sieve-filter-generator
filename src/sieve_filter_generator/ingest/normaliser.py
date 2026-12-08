"""RFC 5228-faithful email normalisation and tolerant MIME decoding."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.header import decode_header, make_header
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from typing import Literal

from sieve_filter_generator.sieve.simulator import SieveEmailView

CorpusLabel = Literal["spam", "ham"]

ADDRESS_HEADERS: tuple[str, ...] = (
    "from",
    "sender",
    "reply-to",
    "return-path",
    "to",
    "cc",
    "delivered-to",
)

_UNFOLD_RE = re.compile(r"\r?\n[ \t]+")
_WS_RE = re.compile(r"\s+")
_MAX_BODY_CHARS = 65536


class _HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._skip_depth = 0

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        if tag.lower() in {"script", "style"}:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style"} and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(data)

    def get_text(self) -> str:
        return _WS_RE.sub(" ", " ".join(self._chunks)).strip()


def _strip_html(html_text: str) -> str:
    parser = _HTMLTextExtractor()
    try:
        parser.feed(html_text)
        parser.close()
    except Exception:
        return re.sub(r"<[^>]+>", " ", html_text)
    return parser.get_text()


def _decode_bytes(payload: bytes, charset: str | None) -> str:
    for candidate in (charset, "utf-8", "latin-1"):
        if not candidate:
            continue
        try:
            return payload.decode(candidate, errors="replace")
        except LookupError:
            continue
    return payload.decode("latin-1", errors="replace")


def decode_rfc2047(raw_value: str) -> str:
    """Decode RFC 2047 encoded-words and unfold RFC 5322 whitespace."""
    unfolded = _UNFOLD_RE.sub(" ", raw_value).strip()
    try:
        return str(make_header(decode_header(unfolded)))
    except Exception:
        # Fallback: decode individual segments with latin-1 recovery.
        parts: list[str] = []
        try:
            for chunk, enc in decode_header(unfolded):
                if isinstance(chunk, bytes):
                    parts.append(_decode_bytes(chunk, enc))
                else:
                    parts.append(str(chunk))
            return "".join(parts)
        except Exception:
            return unfolded


@dataclass(slots=True)
class NormalisedMessage:
    """Normalised email representation shared across ingestion and learning."""

    uid: str
    message_id: str
    label: CorpusLabel
    source: str
    headers: dict[str, tuple[str, ...]]
    addresses: dict[str, tuple[tuple[str, str, str], ...]]
    body_text: str
    body_raw: str
    size_bytes: int
    content_hash: str
    date_timestamp: float | None = None
    campaign_key: str = ""
    is_trusted_correspondent: bool = False
    extra_tags: set[str] = field(default_factory=set)

    def subject(self) -> str:
        """Return the primary Subject header or empty string."""
        vals = self.headers.get("subject", ())
        return vals[0] if vals else ""

    def from_addresses(self) -> tuple[tuple[str, str, str], ...]:
        """Return parsed (localpart, domain, full) tuples for From."""
        return self.addresses.get("from", ())

    def to_sieve_view(self) -> SieveEmailView:
        """Convert to a SieveEmailView for independent script simulation."""
        return SieveEmailView(
            headers=self.headers,
            size_bytes=self.size_bytes,
            body_text=self.body_raw or self.body_text,
            body_raw=self.body_raw,
        )


def normalise_email_bytes(
    raw: bytes,
    *,
    uid: str,
    label: CorpusLabel,
    source: str,
    size_bytes: int | None = None,
    include_body: bool = True,
) -> NormalisedMessage:
    """Parse raw RFC 5322 bytes into a NormalisedMessage."""
    msg = BytesParser(policy=policy.compat32).parsebytes(raw)
    return normalise_email_message(
        msg,
        uid=uid,
        label=label,
        source=source,
        size_bytes=size_bytes if size_bytes is not None else len(raw),
        content_hash=hashlib.sha256(raw).hexdigest(),
        include_body=include_body,
    )


def normalise_email_message(
    msg: Message,
    *,
    uid: str,
    label: CorpusLabel,
    source: str,
    size_bytes: int | None = None,
    content_hash: str | None = None,
    include_body: bool = True,
) -> NormalisedMessage:
    """Normalise an email.message.Message into a NormalisedMessage."""
    hdr_map: dict[str, list[str]] = {}
    for key, val in msg.raw_items():
        decoded = decode_rfc2047(str(val))
        hdr_map.setdefault(key.lower(), []).append(decoded)

    addr_map: dict[str, tuple[tuple[str, str, str], ...]] = {}
    for hdr_name in ADDRESS_HEADERS:
        raw_vals = hdr_map.get(hdr_name)
        if not raw_vals:
            continue
        parsed: list[tuple[str, str, str]] = []
        for _, addr in getaddresses(raw_vals):
            clean = addr.strip().lower()
            if not clean:
                continue
            if "@" in clean:
                localpart, domain = clean.rsplit("@", 1)
            else:
                localpart, domain = clean, ""
            parsed.append((localpart, domain, clean))
        if parsed:
            addr_map[hdr_name] = tuple(parsed)

    body_text = ""
    body_raw = ""
    if include_body:
        text_parts: list[str] = []
        raw_parts: list[str] = []
        if msg.is_multipart():
            for part in msg.walk():
                if part.is_multipart():
                    continue
                ctype = part.get_content_type()
                if not ctype.startswith("text/"):
                    continue
                payload = part.get_payload(decode=True)
                if isinstance(payload, bytes):
                    decoded = _decode_bytes(
                        payload, part.get_content_charset()
                    )
                    raw_parts.append(decoded)
                    if ctype == "text/html":
                        text_parts.append(_strip_html(decoded))
                    else:
                        text_parts.append(decoded)
        else:
            ctype = msg.get_content_type()
            payload = msg.get_payload(decode=True)
            if isinstance(payload, bytes):
                decoded = _decode_bytes(payload, msg.get_content_charset())
                raw_parts.append(decoded)
                if ctype == "text/html":
                    text_parts.append(_strip_html(decoded))
                else:
                    text_parts.append(decoded)
            elif isinstance(payload, str):
                raw_parts.append(payload)
                text_parts.append(payload)

        body_text = "\n".join(text_parts)[:_MAX_BODY_CHARS]
        body_raw = "\n".join(raw_parts)[:_MAX_BODY_CHARS]

    msg_ids = hdr_map.get("message-id", ())
    message_id = msg_ids[0].strip() if msg_ids else ""

    date_ts: float | None = None
    date_vals = hdr_map.get("date", ())
    if date_vals:
        try:
            dt = parsedate_to_datetime(date_vals[0])
            date_ts = dt.timestamp()
        except Exception:
            date_ts = None

    computed_size = (
        size_bytes if size_bytes is not None else len(msg.as_bytes())
    )
    computed_hash = (
        content_hash
        if content_hash is not None
        else hashlib.sha256(msg.as_bytes()).hexdigest()
    )
    return NormalisedMessage(
        uid=uid,
        message_id=message_id,
        label=label,
        source=source,
        headers={k: tuple(v) for k, v in hdr_map.items()},
        addresses=addr_map,
        body_text=body_text,
        body_raw=body_raw,
        size_bytes=computed_size,
        content_hash=computed_hash,
        date_timestamp=date_ts,
    )
