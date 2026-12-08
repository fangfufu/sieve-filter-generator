"""Opt-in two-phase retroactive IMAP sweeper using verified Sieve rules."""

from __future__ import annotations

import imaplib
import re
import threading
from collections import defaultdict
from collections.abc import Callable, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass

from sieve_filter_generator.ingest.hygiene import (
    TrustedCorrespondents,
    build_trusted_correspondents,
)
from sieve_filter_generator.ingest.imap import (
    ImapClient,
    ImapConfig,
    ProgressCallback,
)
from sieve_filter_generator.ingest.normaliser import NormalisedMessage
from sieve_filter_generator.sieve.ast import (
    AddFlagAction,
    DiscardAction,
    FileIntoAction,
    SetFlagAction,
    SieveAction,
    SieveScript,
)
from sieve_filter_generator.sieve.simulator import explain_script

_UIDVALIDITY_RE = re.compile(rb"UIDVALIDITY\s+(\d+)")


@dataclass(frozen=True, slots=True)
class SweepCandidate:
    """Single existing IMAP message matched during a read-only sweep scan."""

    folder: str
    uidvalidity: str
    imap_uid: str
    message: NormalisedMessage
    matched_rules: tuple[str, ...]
    actions: tuple[SieveAction, ...]
    target_mailbox: str | None
    flags_to_add: tuple[str, ...]
    is_discard: bool
    trigger_summary: str = ""
    match_details: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SweepReport:
    """Summary of a retroactive IMAP sweep execution."""

    scanned_messages: int
    matched_messages: int
    moved_messages: int
    flagged_messages: int
    discarded_messages: int
    skipped_folders: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


def _script_uses_body(script: SieveScript) -> bool:
    return "body" in script.requires or any(
        "body" in r.required_capabilities() for r in script.rules
    )


def _script_target_mailboxes(script: SieveScript) -> set[str]:
    targets: set[str] = set()
    for rule in script.rules:
        for action in rule.actions:
            if isinstance(action, FileIntoAction):
                targets.add(action.mailbox)
    return targets


def _sender_is_trusted(
    msg: NormalisedMessage, trusted: TrustedCorrespondents
) -> bool:
    for _, domain, full in msg.addresses.get("from", ()):
        if trusted.matches_sender(full, domain):
            return True
    return False


def _read_uidvalidity(
    client: ImapClient, folder: str
) -> str:
    conn = client._require_conn()
    try:
        typ, data = conn.status(
            client._encode_folder(folder), "(UIDVALIDITY)"
        )
        if typ == "OK" and data:
            for item in data:
                if isinstance(item, bytes):
                    m = _UIDVALIDITY_RE.search(item)
                    if m:
                        return m.group(1).decode("ascii")
    except Exception:
        pass
    return "0"


def _server_caps(conn: imaplib.IMAP4) -> set[str]:
    caps: set[str] = set()
    try:
        typ, data = conn.capability()
        if typ == "OK" and data:
            raw = b" ".join(c for c in data if isinstance(c, bytes))
            caps.update(
                tok.decode("ascii", errors="ignore").upper()
                for tok in raw.split()
            )
    except Exception:
        pass
    return caps


class ImapSweeper:
    """Two-phase IMAP sweeper: read-only dry-run scan, then UID MOVE."""

    def __init__(
        self,
        config: ImapConfig,
        *,
        conn_factory: Callable[[ImapConfig], imaplib.IMAP4] | None = None,
    ) -> None:
        self.config = config
        self._conn_factory = conn_factory

    def scan_folders(
        self,
        script: SieveScript,
        folders: Sequence[str],
        *,
        sent_folders: Sequence[str] = (),
        confirmed_ham_uids: AbstractSet[str] = frozenset(),
        progress_cb: ProgressCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> tuple[list[SweepCandidate], tuple[str, ...], int]:
        """Scan *folders* read-only and return matched candidates.

        Returns ``(candidates, skipped_folders, scanned_count)``.
        """
        include_body = _script_uses_body(script)
        script_targets = {m.lower() for m in _script_target_mailboxes(script)}
        skipped: list[str] = []
        candidates: list[SweepCandidate] = []
        scanned = 0

        with ImapClient(
            self.config, conn_factory=self._conn_factory
        ) as client:
            sent_msgs: list[NormalisedMessage] = []
            for s_folder in sent_folders:
                if cancel_event is not None and cancel_event.is_set():
                    break
                sent_msgs.extend(
                    client.fetch_folder(
                        s_folder,
                        label="ham",
                        include_body=False,
                        headers_only_fields=("TO", "CC", "BCC"),
                        cancel_event=cancel_event,
                    )
                )
            trusted = build_trusted_correspondents(sent_msgs)

            for folder in folders:
                if cancel_event is not None and cancel_event.is_set():
                    break
                if folder.lower() in script_targets:
                    skipped.append(folder)
                    continue

                uidvalidity = _read_uidvalidity(client, folder)
                messages = client.fetch_folder(
                    folder,
                    label="ham",
                    include_body=include_body,
                    progress_cb=progress_cb,
                    cancel_event=cancel_event,
                )
                scanned += len(messages)
                for msg in messages:
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    if msg.uid in confirmed_ham_uids:
                        continue
                    if sent_msgs and _sender_is_trusted(msg, trusted):
                        continue
                    res = explain_script(script, msg.to_sieve_view())
                    if not res.matched:
                        continue
                    details: list[str] = []
                    for rt in res.rule_traces:
                        if not rt.matched:
                            continue
                        for ev in rt.explanation.winning_clauses():
                            clause_lbl = ev.target
                            if ev.matched_key is not None:
                                clause_lbl = f"{ev.target}: {ev.matched_key!r}"
                            if ev.matched_value:
                                details.append(
                                    f"[{rt.rule_name}] {clause_lbl} -> "
                                    f"{ev.matched_value}"
                                )
                            else:
                                details.append(f"[{rt.rule_name}] {clause_lbl}")
                    first_summary = ""
                    for rt in res.rule_traces:
                        if rt.matched:
                            first_summary = rt.explanation.summary()
                            break
                    target_mb: str | None = None
                    flags: list[str] = []
                    is_discard = False
                    for act in res.actions:
                        if isinstance(act, FileIntoAction):
                            if target_mb is None:
                                target_mb = act.mailbox
                        elif isinstance(act, (AddFlagAction, SetFlagAction)):
                            flags.extend(act.flags)
                        elif isinstance(act, DiscardAction):
                            is_discard = True
                    if target_mb and target_mb.lower() == folder.lower():
                        continue
                    imap_uid = msg.uid.rsplit(":", 1)[-1]
                    candidates.append(
                        SweepCandidate(
                            folder=folder,
                            uidvalidity=uidvalidity,
                            imap_uid=imap_uid,
                            message=msg,
                            matched_rules=res.matched_rules,
                            actions=res.actions,
                            target_mailbox=target_mb,
                            flags_to_add=tuple(dict.fromkeys(flags)),
                            is_discard=is_discard,
                            trigger_summary=first_summary,
                            match_details=tuple(details),
                        )
                    )

        return candidates, tuple(skipped), scanned

    def execute_sweep(
        self,
        candidates: Sequence[SweepCandidate],
        *,
        allow_discard: bool = False,
        create_missing_folders: bool = False,
        progress_cb: ProgressCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> SweepReport:
        """Apply approved sweep actions on the IMAP server."""
        if not candidates:
            return SweepReport(0, 0, 0, 0, 0)

        by_folder: dict[tuple[str, str], list[SweepCandidate]] = defaultdict(
            list
        )
        for cand in candidates:
            by_folder[(cand.folder, cand.uidvalidity)].append(cand)

        moved = 0
        flagged = 0
        discarded = 0
        errors: list[str] = []
        done = 0
        total = len(candidates)

        with ImapClient(
            self.config, conn_factory=self._conn_factory
        ) as client:
            conn = client._require_conn()
            caps = _server_caps(conn)
            existing_folders = {
                f.name for f in client.list_folders(include_counts=False)
            }

            for (folder, expected_uv), items in by_folder.items():
                if cancel_event is not None and cancel_event.is_set():
                    break
                typ, _ = conn.select(
                    client._encode_folder(folder), readonly=False
                )
                if typ != "OK":
                    errors.append(f"Failed to SELECT {folder!r}: {typ}")
                    continue

                actual_uv = _read_uidvalidity(client, folder)
                if (
                    expected_uv != "0"
                    and actual_uv != "0"
                    and actual_uv != expected_uv
                ):
                    errors.append(
                        f"UIDVALIDITY changed for {folder!r} "
                        f"({expected_uv} -> {actual_uv}); skipped."
                    )
                    continue

                # 1. Apply IMAP flags first.
                flag_groups: dict[tuple[str, ...], list[str]] = defaultdict(
                    list
                )
                for c in items:
                    if c.flags_to_add:
                        flag_groups[c.flags_to_add].append(c.imap_uid)
                for flag_tuple, uids in flag_groups.items():
                    flag_spec = "(" + " ".join(flag_tuple) + ")"
                    f_typ, _ = conn.uid(
                        "STORE", ",".join(uids), "+FLAGS.SILENT", flag_spec
                    )
                    if f_typ == "OK":
                        flagged += len(uids)
                    else:
                        errors.append(
                            f"Failed to add flags in {folder!r}: {f_typ}"
                        )

                # 2. Move / copy+expunge matched messages.
                move_groups: dict[str, list[str]] = defaultdict(list)
                discard_uids: list[str] = []
                for c in items:
                    if c.target_mailbox:
                        move_groups[c.target_mailbox].append(c.imap_uid)
                    elif c.is_discard:
                        discard_uids.append(c.imap_uid)

                for mailbox, uids in move_groups.items():
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    if mailbox not in existing_folders:
                        if create_missing_folders:
                            c_typ, _ = conn.create(
                                client._encode_folder(mailbox)
                            )
                            if c_typ != "OK":
                                errors.append(
                                    f"Failed to create {mailbox!r}: {c_typ}"
                                )
                                continue
                            existing_folders.add(mailbox)
                        else:
                            errors.append(
                                f"Target mailbox {mailbox!r} does not exist."
                            )
                            continue

                    uid_set = ",".join(uids)
                    encoded_dest = client._encode_folder(mailbox)
                    if "MOVE" in caps:
                        m_typ, _ = conn.uid("MOVE", uid_set, encoded_dest)
                        if m_typ == "OK":
                            moved += len(uids)
                        else:
                            errors.append(
                                f"UID MOVE to {mailbox!r} failed: {m_typ}"
                            )
                    else:
                        cp_typ, _ = conn.uid("COPY", uid_set, encoded_dest)
                        if cp_typ != "OK":
                            errors.append(
                                f"UID COPY to {mailbox!r} failed: {cp_typ}"
                            )
                            continue
                        st_typ, _ = conn.uid(
                            "STORE", uid_set, "+FLAGS.SILENT", "(\\Deleted)"
                        )
                        if st_typ == "OK" and "UIDPLUS" in caps:
                            conn.uid("EXPUNGE", uid_set)
                        moved += len(uids)

                    done += len(uids)
                    if progress_cb is not None:
                        progress_cb(done, total, folder)

                if discard_uids:
                    if not allow_discard:
                        errors.append(
                            f"Skipped {len(discard_uids)} discard action(s) "
                            f"in {folder!r} without explicit confirmation."
                        )
                    else:
                        uid_set = ",".join(discard_uids)
                        st_typ, _ = conn.uid(
                            "STORE", uid_set, "+FLAGS.SILENT", "(\\Deleted)"
                        )
                        if st_typ == "OK":
                            if "UIDPLUS" in caps:
                                conn.uid("EXPUNGE", uid_set)
                            discarded += len(discard_uids)
                        done += len(discard_uids)
                        if progress_cb is not None:
                            progress_cb(done, total, folder)

        return SweepReport(
            scanned_messages=len(candidates),
            matched_messages=len(candidates),
            moved_messages=moved,
            flagged_messages=flagged,
            discarded_messages=discarded,
            errors=tuple(errors),
        )
