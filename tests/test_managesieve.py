"""Tests for RFC 5804 ManageSieve client."""

from __future__ import annotations

import base64
import socket
import threading

import pytest

from sieve_filter_generator.deploy.managesieve import (
    ManageSieveClient,
    ManageSieveConfig,
    ManageSieveError,
)


class _FakeManageSieveServer:
    """In-memory RFC 5804 ManageSieve server over a socketpair."""

    def __init__(
        self,
        *,
        advertise_starttls: bool = True,
        sasl_mechs: str = "PLAIN LOGIN",
        pre_auth_sieve: str = "fileinto body",
        post_auth_sieve: str = "fileinto body regex relational",
    ) -> None:
        self.advertise_starttls = advertise_starttls
        self.sasl_mechs = sasl_mechs
        self.pre_auth_sieve = pre_auth_sieve
        self.post_auth_sieve = post_auth_sieve
        self.scripts: dict[str, str] = {"roundcube": 'require ["fileinto"];\n'}
        self.active_script: str | None = "roundcube"
        self.authed = False
        self.tls_upgraded = False
        self.tls_handshake_done = threading.Event()
        self.commands: list[str] = []
        self._client_sock, self._server_sock = socket.socketpair()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def client_socket(self, *_: object) -> socket.socket:
        return self._client_sock

    def _send_caps(self, sieve_str: str, include_starttls: bool) -> None:
        lines = [
            b'"IMPLEMENTATION" "FakeSieve 1.0"\r\n',
            f'"SIEVE" "{sieve_str}"\r\n'.encode(),
            f'"SASL" "{self.sasl_mechs}"\r\n'.encode(),
        ]
        if include_starttls:
            lines.append(b'"STARTTLS"\r\n')
        lines.append(b"OK\r\n")
        self._server_sock.sendall(b"".join(lines))

    def _serve(self) -> None:
        buf = bytearray()

        def read_line() -> bytes:
            while True:
                idx = buf.find(b"\n")
                if idx != -1:
                    ln = bytes(buf[:idx]).rstrip(b"\r")
                    del buf[: idx + 1]
                    return ln
                chunk = self._server_sock.recv(4096)
                if not chunk:
                    raise EOFError
                buf.extend(chunk)

        def read_exact(n: int) -> bytes:
            while len(buf) < n:
                chunk = self._server_sock.recv(4096)
                if not chunk:
                    raise EOFError
                buf.extend(chunk)
            data = bytes(buf[:n])
            del buf[:n]
            return data

        try:
            self._send_caps(self.pre_auth_sieve, self.advertise_starttls)
            while True:
                line = read_line()
                if not line:
                    continue
                text = line.decode("utf-8", errors="replace")
                cmd = text.split(" ", 1)[0].upper()
                self.commands.append(cmd)

                if cmd == "STARTTLS":
                    self._server_sock.sendall(b"OK Begin TLS\r\n")
                    self.tls_upgraded = True
                    self.tls_handshake_done.wait(timeout=2.0)
                    self._send_caps(self.pre_auth_sieve, False)
                elif cmd == "AUTHENTICATE":
                    upper_txt = text.upper()
                    if '"LOGIN"' in upper_txt and '"PLAIN"' not in upper_txt:
                        u_prompt = base64.b64encode(b"Username:").decode()
                        self._server_sock.sendall(
                            f'"{u_prompt}"\r\n'.encode("ascii")
                        )
                        _ = read_line()
                        p_prompt = base64.b64encode(b"Password:").decode()
                        self._server_sock.sendall(
                            f'"{p_prompt}"\r\n'.encode("ascii")
                        )
                        _ = read_line()
                    self.authed = True
                    self._server_sock.sendall(b"OK Authenticated\r\n")
                elif cmd == "CAPABILITY":
                    sieve = (
                        self.post_auth_sieve
                        if self.authed
                        else self.pre_auth_sieve
                    )
                    self._send_caps(sieve, False)
                elif cmd == "LISTSCRIPTS":
                    for name in self.scripts:
                        suffix = (
                            " ACTIVE" if name == self.active_script else ""
                        )
                        self._server_sock.sendall(
                            f'"{name}"{suffix}\r\n'.encode()
                        )
                    self._server_sock.sendall(b"OK\r\n")
                elif cmd == "GETSCRIPT":
                    name = text.split(" ", 1)[1].strip('"')
                    if name not in self.scripts:
                        self._server_sock.sendall(b'NO "No such script"\r\n')
                    else:
                        raw = self.scripts[name].encode("utf-8")
                        self._server_sock.sendall(
                            f"{{{len(raw)}}}\r\n".encode("ascii")
                            + raw
                            + b"\r\nOK\r\n"
                        )
                elif cmd in ("CHECKSCRIPT", "PUTSCRIPT"):
                    if "{" not in text:
                        self._server_sock.sendall(b'NO "Expected literal"\r\n')
                        continue
                    size_str = text.rsplit("{", 1)[1].rstrip("+}")
                    body = read_exact(int(size_str)).decode("utf-8")
                    _ = read_line()  # trailing CRLF
                    if "SYNTAX_ERROR" in body:
                        self._server_sock.sendall(b'NO "Syntax error"\r\n')
                        continue
                    if cmd == "PUTSCRIPT":
                        first_part = text.split(" ", 2)[1]
                        s_name = first_part.strip('"')
                        self.scripts[s_name] = body
                    self._server_sock.sendall(b"OK\r\n")
                elif cmd == "HAVESPACE":
                    self._server_sock.sendall(b"OK\r\n")
                elif cmd == "SETACTIVE":
                    name = text.split(" ", 1)[1].strip('"')
                    self.active_script = name or None
                    self._server_sock.sendall(b"OK\r\n")
                elif cmd == "DELETESCRIPT":
                    name = text.split(" ", 1)[1].strip('"')
                    self.scripts.pop(name, None)
                    self._server_sock.sendall(b"OK\r\n")
                elif cmd == "LOGOUT":
                    self._server_sock.sendall(b"OK Bye\r\n")
                    break
        except EOFError:
            pass
        finally:
            self._server_sock.close()


class _PassthroughSslCtx:
    def __init__(self, srv: _FakeManageSieveServer) -> None:
        self._srv = srv

    def wrap_socket(
        self, sock: socket.socket, server_hostname: str = ""
    ) -> socket.socket:
        _ = server_hostname
        self._srv.tls_handshake_done.set()
        return sock


def test_managesieve_starttls_required_when_missing() -> None:
    srv = _FakeManageSieveServer(advertise_starttls=False)
    cfg = ManageSieveConfig(
        host="mail.example.org", tls_mode="starttls", user="u", password="p"
    )
    with pytest.raises(ManageSieveError, match="STARTTLS"):
        ManageSieveClient(
            cfg, socket_factory=srv.client_socket
        ).connect()


def test_managesieve_full_lifecycle_and_utf8_literals() -> None:
    srv = _FakeManageSieveServer(advertise_starttls=True)
    cfg = ManageSieveConfig(
        host="mail.example.org",
        port=4190,
        tls_mode="starttls",
        user="alice@example.org",
        password="secret",
    )
    with ManageSieveClient(
        cfg,
        socket_factory=srv.client_socket,
        ssl_context_factory=lambda: _PassthroughSslCtx(srv),  # type: ignore[arg-type,return-value]
    ) as client:
        assert srv.tls_upgraded is True
        assert srv.authed is True
        assert "regex" in client.server_capabilities.sieve_extensions

        scripts = client.list_scripts()
        assert len(scripts) == 1
        assert scripts[0].name == "roundcube"
        assert scripts[0].active is True

        # Multi-byte UTF-8 script verifies byte-length literal framing.
        utf8_script = (
            'require ["fileinto"];\n'
            '# UTF-8 café — £100\n'
            'if header :contains "Subject" "café" { fileinto "Junk"; }\n'
        )
        chk = client.check_script(utf8_script)
        assert chk.ok is True

        bad_chk = client.check_script("SYNTAX_ERROR")
        assert bad_chk.ok is False
        assert "Syntax error" in bad_chk.diagnostics

        assert client.have_space("sieve-filter-generator", len(utf8_script))
        client.put_script("sieve-filter-generator", utf8_script)
        client.set_active("sieve-filter-generator")
        assert client.get_script("sieve-filter-generator") == utf8_script
        assert srv.active_script == "sieve-filter-generator"

        client.set_active("roundcube")
        client.delete_script("sieve-filter-generator")
        assert "sieve-filter-generator" not in srv.scripts


def test_managesieve_login_auth_fallback() -> None:
    srv = _FakeManageSieveServer(
        advertise_starttls=True, sasl_mechs="LOGIN"
    )
    cfg = ManageSieveConfig(
        host="mail.example.org",
        tls_mode="starttls",
        user="alice",
        password="pw",
    )
    with ManageSieveClient(
        cfg,
        socket_factory=srv.client_socket,
        ssl_context_factory=lambda: _PassthroughSslCtx(srv),  # type: ignore[arg-type,return-value]
    ) as client:
        assert srv.authed is True
        assert client.list_scripts()[0].name == "roundcube"


def test_managesieve_unencrypted_none_mode() -> None:
    srv = _FakeManageSieveServer(advertise_starttls=False)
    cfg = ManageSieveConfig(
        host="localhost",
        port=4190,
        tls_mode="none",
        user="alice",
        password="pw",
    )
    with ManageSieveClient(
        cfg, socket_factory=srv.client_socket
    ) as client:
        assert srv.tls_upgraded is False
        assert srv.authed is True
        scripts = client.list_scripts()
        assert len(scripts) == 1
        assert scripts[0].name == "roundcube"
