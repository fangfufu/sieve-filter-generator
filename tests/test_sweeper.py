"""Tests for the two-phase retroactive IMAP sweeper."""

from __future__ import annotations

from dataclasses import dataclass, field

from sieve_filter_generator.deploy.sweeper import ImapSweeper
from sieve_filter_generator.ingest.imap import ImapConfig
from sieve_filter_generator.sieve.parser import parse_script


@dataclass
class _FakeImapConn:
    caps: tuple[bytes, ...] = (b"IMAP4rev1 MOVE UIDPLUS",)
    uidvalidity: str = "42"
    folders: list[bytes] = field(
        default_factory=lambda: [
            b'(\\HasNoChildren) "/" "INBOX"',
            b'(\\HasNoChildren \\Junk) "/" "Junk"',
            b'(\\HasNoChildren \\Sent) "/" "Sent"',
        ]
    )
    mailboxes: dict[str, dict[str, bytes]] = field(default_factory=dict)
    select_calls: list[tuple[str, bool]] = field(default_factory=list)
    uid_ops: list[tuple[str, str, tuple[object, ...]]] = field(
        default_factory=list
    )
    selected_folder: str = ""

    def login(self, user: str, pw: str) -> tuple[str, list[bytes]]:
        _ = user, pw
        return "OK", [b"Logged in"]

    def capability(self) -> tuple[str, list[bytes]]:
        return "OK", list(self.caps)

    def list(self) -> tuple[str, list[bytes]]:
        return "OK", list(self.folders)

    def status(
        self, mailbox: str, what: str
    ) -> tuple[str, list[bytes]]:
        _ = what
        clean = mailbox.strip('"')
        cnt = len(self.mailboxes.get(clean, {}))
        return (
            "OK",
            [
                f'"{clean}" (MESSAGES {cnt} UIDVALIDITY {self.uidvalidity})'
                .encode()
            ],
        )

    def select(
        self, mailbox: str, readonly: bool = False
    ) -> tuple[str, list[bytes]]:
        clean = mailbox.strip('"')
        self.selected_folder = clean
        self.select_calls.append((clean, readonly))
        return "OK", [b"1 EXISTS"]

    def response(self, code: str) -> tuple[str, list[bytes | None]]:
        if code == "UIDVALIDITY":
            return "UIDVALIDITY", [self.uidvalidity.encode("ascii")]
        return code, [None]

    def uid(
        self, command: str, *args: object
    ) -> tuple[str, list[object]]:
        cmd = command.upper()
        self.uid_ops.append((self.selected_folder, cmd, args))
        msgs = self.mailboxes.get(self.selected_folder, {})
        if cmd == "SEARCH":
            uids = " ".join(sorted(msgs.keys())).encode("ascii")
            return "OK", [uids]
        if cmd == "FETCH":
            uid_set = str(args[0]).split(",")
            out: list[object] = []
            for uid in uid_set:
                if uid in msgs:
                    raw = msgs[uid]
                    meta = (
                        f"1 (UID {uid} RFC822.SIZE {len(raw)} "
                        f"BODY[] {{{len(raw)}}}"
                    ).encode("ascii")
                    out.append((meta, raw))
            return "OK", out
        return "OK", [b"OK"]

    def logout(self) -> tuple[str, list[bytes]]:
        return "BYE", [b"Bye"]


def _make_raw(from_addr: str, subject: str) -> bytes:
    return (
        f"From: {from_addr}\r\n"
        f"Subject: {subject}\r\n"
        "Message-ID: <1@test.example>\r\n\r\n"
        "Hello\r\n"
    ).encode()


def test_sweeper_dry_run_protects_sent_confirmed_and_target_folder() -> None:
    conn = _FakeImapConn(
        mailboxes={
            "INBOX": {
                "101": _make_raw("bad@spam.example", "Buy now"),
                "102": _make_raw("friend@partner.org", "Buy now"),
                "103": _make_raw("confirmed@spam.example", "Buy now"),
                "104": _make_raw("normal@good.example", "Meeting"),
            },
            "Junk": {
                "201": _make_raw("bad@spam.example", "Already junk"),
            },
            "Sent": {
                "301": b"To: friend@partner.org\r\n\r\n",
            },
        }
    )
    script = parse_script(
        'require ["fileinto", "imap4flags"];\n'
        'if header :contains "Subject" "Buy now" {\n'
        '    addflag "\\\\Seen";\n'
        '    fileinto "Junk";\n'
        "    stop;\n"
        "}\n"
    )
    cfg = ImapConfig(
        host="imap.example.org", user="alice", password="pw", use_cache=False
    )
    sweeper = ImapSweeper(cfg, conn_factory=lambda _: conn)  # type: ignore[arg-type,return-value]

    candidates, skipped, scanned = sweeper.scan_folders(
        script,
        ["INBOX", "Junk"],
        sent_folders=["Sent"],
        confirmed_ham_uids=frozenset({"imap:INBOX:103"}),
    )

    assert skipped == ("Junk",)
    assert scanned == 4
    assert len(candidates) == 1
    assert candidates[0].imap_uid == "101"
    assert candidates[0].target_mailbox == "Junk"
    assert candidates[0].flags_to_add == ("\\Seen",)
    # Scan must remain strictly read-only.
    assert all(readonly for _, readonly in conn.select_calls)

    # Execute sweep using UID MOVE.
    report = sweeper.execute_sweep(candidates)
    assert report.moved_messages == 1
    assert report.flagged_messages == 1
    assert report.errors == ()
    assert any(op[1] == "MOVE" for op in conn.uid_ops)
    assert any(op[1] == "STORE" for op in conn.uid_ops)


def test_sweeper_copy_expunge_fallback_and_uidvalidity_guard() -> None:
    conn = _FakeImapConn(
        caps=(b"IMAP4rev1 UIDPLUS",),
        uidvalidity="10",
        mailboxes={
            "INBOX": {
                "55": _make_raw("bad@spam.example", "Offer"),
            },
            "Junk": {},
        },
    )
    script = parse_script(
        'require ["fileinto"];\n'
        'if address :domain :is "From" "spam.example" {\n'
        '    fileinto "Junk";\n'
        "    stop;\n"
        "}\n"
    )
    cfg = ImapConfig(
        host="imap.example.org", user="alice", password="pw", use_cache=False
    )
    sweeper = ImapSweeper(cfg, conn_factory=lambda _: conn)  # type: ignore[arg-type,return-value]
    candidates, _, _ = sweeper.scan_folders(script, ["INBOX"])
    assert len(candidates) == 1

    # Simulate UIDVALIDITY rotation before execution.
    conn.uidvalidity = "99"
    aborted = sweeper.execute_sweep(candidates)
    assert aborted.moved_messages == 0
    assert len(aborted.errors) == 1
    assert "UIDVALIDITY changed" in aborted.errors[0]

    # Restore matching UIDVALIDITY and verify COPY + STORE + UID EXPUNGE.
    conn.uidvalidity = "10"
    conn.uid_ops.clear()
    ok_report = sweeper.execute_sweep(candidates)
    assert ok_report.moved_messages == 1
    assert ok_report.errors == ()
    ops = [op[1] for op in conn.uid_ops]
    assert "COPY" in ops
    assert "STORE" in ops
    assert "EXPUNGE" in ops
