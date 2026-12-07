"""Pure standard-library RFC 5804 ManageSieve client."""

from __future__ import annotations

import base64
import contextlib
import re
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from sieve_filter_generator.sieve.capabilities import (
    SUPPORTED_EXTENSIONS,
    CapabilitySet,
)

TlsMode = Literal["starttls", "ssl", "none"]

_LITERAL_RE = re.compile(rb"^\{(\d+)\+?\}$")


class ManageSieveError(RuntimeError):
    """Raised on ManageSieve connection, TLS, auth, or protocol errors."""


@dataclass(frozen=True, slots=True)
class ManageSieveConfig:
    """Connection and authentication settings for a ManageSieve server."""

    host: str
    port: int = 4190
    tls_mode: TlsMode = "starttls"
    user: str = ""
    password: str = ""
    timeout: float = 15.0


@dataclass(frozen=True, slots=True)
class ManageSieveCapabilities:
    """Capabilities advertised by a ManageSieve server."""

    sieve_extensions: tuple[str, ...] = ()
    sasl: tuple[str, ...] = ()
    implementation: str = ""
    max_redirects: int | None = None
    starttls: bool = False
    raw_lines: tuple[str, ...] = ()

    def to_capability_set(self) -> CapabilitySet:
        """Convert server SIEVE extensions into a supported CapabilitySet."""
        supported = [
            ext for ext in self.sieve_extensions if ext in SUPPORTED_EXTENSIONS
        ]
        return CapabilitySet.from_names(supported)


@dataclass(frozen=True, slots=True)
class RemoteScriptInfo:
    """Metadata for a single script stored on a ManageSieve server."""

    name: str
    active: bool = False


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Outcome of a ManageSieve CHECKSCRIPT command."""

    ok: bool
    warnings: tuple[str, ...] = ()
    diagnostics: str = ""


def _quote_ms(text: str) -> bytes:
    """Format *text* as an RFC 5804 quoted string or non-sync literal."""
    raw = text.encode("utf-8")
    if any(ch in text for ch in ("\r", "\n")) or len(raw) > 512:
        return _literal_bytes(text)
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'.encode()


def _literal_bytes(text: str) -> bytes:
    """Format *text* as a ManageSieve non-sync literal ``{N+}\\r\\n``."""
    raw = text.encode("utf-8")
    return f"{{{len(raw)}+}}\r\n".encode("ascii") + raw


class _BufferedByteStream:
    """Buffered byte stream over a socket for exact RFC 5804 octet framing."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._buf = bytearray()

    def replace_socket(self, sock: socket.socket) -> None:
        self._sock = sock
        self._buf.clear()

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self._sock.close()

    def send_all(self, data: bytes) -> None:
        self._sock.sendall(data)

    def _fill(self) -> None:
        chunk = self._sock.recv(4096)
        if not chunk:
            raise ManageSieveError("Unexpected EOF from ManageSieve server")
        self._buf.extend(chunk)

    def read_line(self) -> bytes:
        """Read a single CRLF-terminated line without trailing CRLF."""
        while True:
            idx = self._buf.find(b"\n")
            if idx != -1:
                line = bytes(self._buf[:idx])
                del self._buf[: idx + 1]
                return line.rstrip(b"\r")
            self._fill()

    def read_exact(self, n_bytes: int) -> bytes:
        """Read exactly *n_bytes* octets from the stream."""
        while len(self._buf) < n_bytes:
            self._fill()
        data = bytes(self._buf[:n_bytes])
        del self._buf[:n_bytes]
        return data


def _read_ms_string(
    token: bytes,
    stream: _BufferedByteStream,
) -> str:
    if token.startswith(b'"') and token.endswith(b'"') and len(token) >= 2:
        inner = token[1:-1].decode("utf-8", errors="replace")
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    m = _LITERAL_RE.match(token)
    if m:
        size = int(m.group(1))
        data = stream.read_exact(size)
        # Consume trailing CRLF after literal if present on line.
        trailing = stream.read_line()
        if trailing:
            raise ManageSieveError(
                f"Unexpected trailing bytes after literal: {trailing!r}"
            )
        return data.decode("utf-8", errors="replace")
    return token.decode("utf-8", errors="replace")


def _split_line_tokens(
    line: bytes,
    stream: _BufferedByteStream,
) -> list[str]:
    """Parse a ManageSieve data line into string/atom tokens."""
    tokens: list[str] = []
    pos = 0
    length = len(line)
    while pos < length:
        while pos < length and line[pos : pos + 1] in (b" ", b"\t"):
            pos += 1
        if pos >= length:
            break
        if line[pos : pos + 1] == b'"':
            pos += 1
            chars: list[bytes] = []
            while pos < length:
                cur = line[pos : pos + 1]
                if cur == b"\\" and pos + 1 < length:
                    chars.append(line[pos + 1 : pos + 2])
                    pos += 2
                elif cur == b'"':
                    pos += 1
                    break
                else:
                    chars.append(cur)
                    pos += 1
            tokens.append(b"".join(chars).decode("utf-8", errors="replace"))
        elif line[pos : pos + 1] == b"{":
            end = line.find(b"}", pos)
            if end == -1:
                tokens.append(line[pos:].decode("utf-8", errors="replace"))
                break
            lit_tok = line[pos : end + 1]
            m = _LITERAL_RE.match(lit_tok)
            if m:
                size = int(m.group(1))
                data = stream.read_exact(size)
                tokens.append(data.decode("utf-8", errors="replace"))
                rest = stream.read_line()
                if rest:
                    tokens.extend(_split_line_tokens(rest, stream))
                break
            tokens.append(lit_tok.decode("utf-8", errors="replace"))
            pos = end + 1
        else:
            end = pos
            while end < length and line[end : end + 1] not in (b" ", b"\t"):
                end += 1
            tokens.append(line[pos:end].decode("utf-8", errors="replace"))
            pos = end
    return tokens


def _parse_status_line(
    line: bytes,
    stream: _BufferedByteStream,
) -> tuple[str, str, str]:
    """Parse ``OK|NO|BYE [(CODE)] ["message"|{N}]``."""
    upper = line.upper()
    for status in (b"OK", b"NO", b"BYE"):
        if upper == status or upper.startswith(status + b" "):
            rest = line[len(status) :].lstrip()
            code = ""
            if rest.startswith(b"("):
                close = rest.find(b")")
                if close != -1:
                    code = rest[1:close].decode("utf-8", errors="replace")
                    rest = rest[close + 1 :].lstrip()
            msg = _read_ms_string(rest, stream) if rest else ""
            return status.decode("ascii"), code, msg
    raise ManageSieveError(
        f"Expected OK/NO/BYE, got: {line.decode('utf-8', errors='replace')}"
    )


def _parse_capabilities(lines: list[list[str]]) -> ManageSieveCapabilities:
    sieve_exts: list[str] = []
    sasl: list[str] = []
    implementation = ""
    max_redirects: int | None = None
    starttls = False
    raw_lines: list[str] = []

    for tokens in lines:
        if not tokens:
            continue
        raw_lines.append(" ".join(tokens))
        key = tokens[0].upper()
        val = tokens[1] if len(tokens) > 1 else ""
        if key == "SIEVE":
            sieve_exts = [tok for tok in val.split() if tok]
        elif key == "SASL":
            sasl = [tok.upper() for tok in val.split() if tok]
        elif key == "IMPLEMENTATION":
            implementation = val
        elif key == "MAXREDIRECTS":
            with contextlib.suppress(ValueError):
                max_redirects = int(val)
        elif key == "STARTTLS":
            starttls = True

    return ManageSieveCapabilities(
        sieve_extensions=tuple(sieve_exts),
        sasl=tuple(sasl),
        implementation=implementation,
        max_redirects=max_redirects,
        starttls=starttls,
        raw_lines=tuple(raw_lines),
    )


SocketFactory = Callable[[str, int, float], socket.socket]
SslContextFactory = Callable[[], ssl.SSLContext]


class ManageSieveClient:
    """RFC 5804 ManageSieve client with TLS enforcement and binary framing."""

    def __init__(
        self,
        config: ManageSieveConfig,
        *,
        socket_factory: SocketFactory | None = None,
        ssl_context_factory: SslContextFactory | None = None,
        allow_insecure_for_tests: bool = False,
    ) -> None:
        self.config = config
        self._socket_factory = socket_factory
        self._ssl_context_factory = ssl_context_factory
        self._allow_insecure_for_tests = allow_insecure_for_tests
        self._stream: _BufferedByteStream | None = None
        self._raw_sock: socket.socket | None = None
        self._is_tls = False
        self._caps = ManageSieveCapabilities()

    def __enter__(self) -> ManageSieveClient:
        self.connect()
        if self.config.user and self.config.password:
            self.authenticate(self.config.user, self.config.password)
        return self

    def __exit__(self, *_: object) -> None:
        self.logout()

    @property
    def server_capabilities(self) -> ManageSieveCapabilities:
        """Return the most recently observed server capabilities."""
        return self._caps

    def _require_stream(self) -> _BufferedByteStream:
        if self._stream is None:
            raise ManageSieveError("ManageSieve client is not connected")
        return self._stream

    def _make_ssl_context(self) -> ssl.SSLContext:
        if self._ssl_context_factory is not None:
            return self._ssl_context_factory()
        return ssl.create_default_context()

    def _read_until_status(self) -> tuple[list[list[str]], str, str, str]:
        stream = self._require_stream()
        data_lines: list[list[str]] = []
        while True:
            line = stream.read_line()
            upper = line.upper()
            if (
                upper == b"OK"
                or upper.startswith(b"OK ")
                or upper == b"NO"
                or upper.startswith(b"NO ")
                or upper == b"BYE"
                or upper.startswith(b"BYE ")
            ):
                status, code, msg = _parse_status_line(line, stream)
                return data_lines, status, code, msg
            data_lines.append(_split_line_tokens(line, stream))

    def connect(self) -> ManageSieveCapabilities:
        """Connect to ManageSieve, negotiate TLS, and read capabilities."""
        try:
            if self._socket_factory is not None:
                sock = self._socket_factory(
                    self.config.host, self.config.port, self.config.timeout
                )
            else:
                sock = socket.create_connection(
                    (self.config.host, self.config.port),
                    timeout=self.config.timeout,
                )
            if self.config.tls_mode == "ssl":
                ctx = self._make_ssl_context()
                sock = ctx.wrap_socket(sock, server_hostname=self.config.host)
                self._is_tls = True

            self._raw_sock = sock
            self._stream = _BufferedByteStream(sock)

            lines, status, _, msg = self._read_until_status()
            if status != "OK":
                raise ManageSieveError(
                    f"ManageSieve greeting failed ({status}): {msg}"
                )
            self._caps = _parse_capabilities(lines)

            if self.config.tls_mode == "starttls" and not self._is_tls:
                if not self._caps.starttls:
                    if not self._allow_insecure_for_tests:
                        raise ManageSieveError(
                            "ManageSieve server does not advertise STARTTLS"
                        )
                    return self._caps
                self._stream.send_all(b"STARTTLS\r\n")
                _, st_status, _, st_msg = self._read_until_status()
                if st_status != "OK":
                    raise ManageSieveError(
                        f"STARTTLS failed ({st_status}): {st_msg}"
                    )
                ctx = self._make_ssl_context()
                tls_sock = ctx.wrap_socket(
                    sock, server_hostname=self.config.host
                )
                self._raw_sock = tls_sock
                self._stream.replace_socket(tls_sock)
                self._is_tls = True

                post_lines, post_status, _, post_msg = self._read_until_status()
                if post_status != "OK":
                    raise ManageSieveError(
                        f"Post-TLS banner failed ({post_status}): {post_msg}"
                    )
                self._caps = _parse_capabilities(post_lines)

            return self._caps
        except ManageSieveError:
            self.close()
            raise
        except Exception as exc:
            self.close()
            raise ManageSieveError(
                f"ManageSieve connection error: {exc}"
            ) from exc

    def authenticate(
        self, user: str, password: str
    ) -> ManageSieveCapabilities:
        """Authenticate via SASL PLAIN or LOGIN."""
        stream = self._require_stream()
        if (
            not self._is_tls
            and self.config.tls_mode != "none"
            and not self._allow_insecure_for_tests
        ):
            raise ManageSieveError(
                "Refusing to authenticate without TLS encryption"
            )
        sasl_mechs = self._caps.sasl
        if not sasl_mechs or "PLAIN" in sasl_mechs:
            payload = f"\x00{user}\x00{password}".encode()
            b64 = base64.b64encode(payload).decode("ascii")
            stream.send_all(f'AUTHENTICATE "PLAIN" "{b64}"\r\n'.encode("ascii"))
            _, status, _, msg = self._read_until_status()
            if status != "OK":
                raise ManageSieveError(
                    f"ManageSieve PLAIN authentication failed: {msg}"
                )
        elif "LOGIN" in sasl_mechs:
            stream.send_all(b'AUTHENTICATE "LOGIN"\r\n')
            # Server sends base64 challenge for username, then password.
            _ = stream.read_line()
            u_b64 = base64.b64encode(user.encode("utf-8")).decode("ascii")
            stream.send_all(f'"{u_b64}"\r\n'.encode("ascii"))
            _ = stream.read_line()
            p_b64 = base64.b64encode(password.encode("utf-8")).decode("ascii")
            stream.send_all(f'"{p_b64}"\r\n'.encode("ascii"))
            _, status, _, msg = self._read_until_status()
            if status != "OK":
                raise ManageSieveError(
                    f"ManageSieve LOGIN authentication failed: {msg}"
                )
        else:
            raise ManageSieveError(
                f"No supported SASL mechanism in {sasl_mechs!r}"
            )
        return self.refresh_capabilities()

    def refresh_capabilities(self) -> ManageSieveCapabilities:
        """Send CAPABILITY and return updated server capabilities."""
        stream = self._require_stream()
        stream.send_all(b"CAPABILITY\r\n")
        lines, status, _, msg = self._read_until_status()
        if status != "OK":
            raise ManageSieveError(f"CAPABILITY failed ({status}): {msg}")
        self._caps = _parse_capabilities(lines)
        return self._caps

    def list_scripts(self) -> list[RemoteScriptInfo]:
        """Return all remote scripts and indicate which one is ACTIVE."""
        stream = self._require_stream()
        stream.send_all(b"LISTSCRIPTS\r\n")
        lines, status, _, msg = self._read_until_status()
        if status != "OK":
            raise ManageSieveError(f"LISTSCRIPTS failed ({status}): {msg}")
        scripts: list[RemoteScriptInfo] = []
        for tokens in lines:
            if not tokens:
                continue
            name = tokens[0]
            active = len(tokens) > 1 and tokens[1].upper() == "ACTIVE"
            scripts.append(RemoteScriptInfo(name=name, active=active))
        return scripts

    def get_script(self, name: str) -> str:
        """Download and return the UTF-8 contents of remote script *name*."""
        stream = self._require_stream()
        stream.send_all(b"GETSCRIPT " + _quote_ms(name) + b"\r\n")
        lines, status, _, msg = self._read_until_status()
        if status != "OK":
            raise ManageSieveError(
                f"GETSCRIPT {name!r} failed ({status}): {msg}"
            )
        chunks = [tok for row in lines for tok in row]
        return "\n".join(chunks)

    def check_script(self, content: str) -> CheckResult:
        """Validate *content* on the server using CHECKSCRIPT."""
        stream = self._require_stream()
        stream.send_all(
            b"CHECKSCRIPT " + _literal_bytes(content) + b"\r\n"
        )
        _, status, code, msg = self._read_until_status()
        has_warn = status == "OK" and "WARNINGS" in code.upper()
        warnings = (msg,) if has_warn else ()
        return CheckResult(
            ok=(status == "OK"),
            warnings=warnings,
            diagnostics=msg,
        )

    def have_space(self, name: str, size_bytes: int) -> bool:
        """Check whether the server has quota for *name* of *size_bytes*."""
        stream = self._require_stream()
        stream.send_all(
            b"HAVESPACE "
            + _quote_ms(name)
            + f" {size_bytes}\r\n".encode("ascii")
        )
        _, status, _, _ = self._read_until_status()
        return status == "OK"

    def put_script(self, name: str, content: str) -> list[str]:
        """Upload *content* as *name* via PUTSCRIPT; return any warnings."""
        stream = self._require_stream()
        stream.send_all(
            b"PUTSCRIPT "
            + _quote_ms(name)
            + b" "
            + _literal_bytes(content)
            + b"\r\n"
        )
        _, status, code, msg = self._read_until_status()
        if status != "OK":
            raise ManageSieveError(
                f"PUTSCRIPT {name!r} failed ({status}): {msg}"
            )
        if "WARNINGS" in code.upper() and msg:
            return [msg]
        return []

    def set_active(self, name: str) -> None:
        """Activate script *name* (pass empty string to deactivate all)."""
        stream = self._require_stream()
        stream.send_all(b"SETACTIVE " + _quote_ms(name) + b"\r\n")
        _, status, _, msg = self._read_until_status()
        if status != "OK":
            raise ManageSieveError(
                f"SETACTIVE {name!r} failed ({status}): {msg}"
            )

    def delete_script(self, name: str) -> None:
        """Delete remote script *name*."""
        stream = self._require_stream()
        stream.send_all(b"DELETESCRIPT " + _quote_ms(name) + b"\r\n")
        _, status, _, msg = self._read_until_status()
        if status != "OK":
            raise ManageSieveError(
                f"DELETESCRIPT {name!r} failed ({status}): {msg}"
            )

    def logout(self) -> None:
        """Send LOGOUT and close the underlying socket."""
        if self._stream is not None:
            with contextlib.suppress(Exception):
                self._stream.send_all(b"LOGOUT\r\n")
                self._read_until_status()
            self.close()

    def close(self) -> None:
        """Close the socket without sending LOGOUT."""
        if self._stream is not None:
            self._stream.close()
            self._stream = None
        self._raw_sock = None
        self._is_tls = False


def probe_managesieve_capabilities(
    config: ManageSieveConfig,
    *,
    authenticate: bool = False,
) -> ManageSieveCapabilities:
    """Connect to ManageSieve and return advertised server capabilities."""
    client = ManageSieveClient(config)
    try:
        caps = client.connect()
        if authenticate and config.user and config.password:
            caps = client.authenticate(config.user, config.password)
        return caps
    finally:
        client.logout()
