"""Headless Qt tests for rule match attribution, explorer, and sweep."""

from __future__ import annotations

from typing import Any

from sieve_filter_generator.config import ProfileStore
from sieve_filter_generator.deploy.sweeper import SweepCandidate
from sieve_filter_generator.gui.inspector import MessageInspectorWidget
from sieve_filter_generator.gui.main_window import MainWindow
from sieve_filter_generator.gui.message_explorer_panel import (
    MessageExplorerPanel,
    RawEmailTestDialog,
)
from sieve_filter_generator.gui.sweep_dialog import ImapSweepDialog
from sieve_filter_generator.ingest import ImapConfig, normalise_email_bytes
from sieve_filter_generator.ingest.normaliser import NormalisedMessage
from sieve_filter_generator.learner.validator import (
    PipelineConfig,
    run_induction_pipeline,
)
from sieve_filter_generator.session import WorkbenchSession
from sieve_filter_generator.sieve import CapabilitySet


def _make_msg(
    uid: str,
    label: str,
    *,
    frm: str,
    subj: str,
    body: str,
) -> NormalisedMessage:
    domain = frm.split("@", 1)[1]
    raw = (
        f"From: {frm}\r\n"
        f"To: alice@myhost.org\r\n"
        f"Message-ID: <{uid}@{domain}>\r\n"
        f"Subject: {subj}\r\n"
        f"Content-Type: text/html; charset=utf-8\r\n\r\n"
        f"<p>{body}</p>"
    ).encode()
    return normalise_email_bytes(
        raw,
        uid=uid,
        label=label,  # type: ignore[arg-type]
        source="test",
    )


def _make_session() -> WorkbenchSession:
    spam = [
        _make_msg(
            f"s{i}",
            "spam",
            frm=f"offer{i}@promo.example.top",
            subj=f"Urgent crypto offer #{i}",
            body=f"Claim your urgent crypto reward #{i} now.",
        )
        for i in range(4)
    ]
    spam.append(
        _make_msg(
            "s_esc",
            "spam",
            frm="alert@competefor.example",
            subj="Daily opportunities",
            body="Emails and their contents. This e-Newsletter.",
        )
    )
    ham = [
        _make_msg(
            f"h{i}",
            "ham",
            frm=f"colleague{i}@partner.org",
            subj=f"Project status #{i}",
            body=(
                "Meeting notes attached for the quarterly planning review "
                "and upcoming engineering milestones."
            ),
        )
        for i in range(4)
    ]
    return run_induction_pipeline(
        spam,
        ham,
        config=PipelineConfig(capabilities=CapabilitySet(), cv_folds=2),
    )


def test_inspector_shows_trace_and_highlights_clause(qtbot: Any) -> None:
    session = _make_session()
    inspector = MessageInspectorWidget()
    qtbot.addWidget(inspector)

    msg = session.spam[0]
    attrs = session.explain_message(
        msg, corpus_label="spam", corpus_index=0
    )
    inspector.set_messages([msg], attributions=[attrs])

    assert not inspector._trace_box.isHidden()
    assert inspector._trace_table.rowCount() >= 1

    # Select a clause that has a present header or body span.
    target_row = 0
    for idx, cand_ev in enumerate(inspector._trace_clauses):
        if cand_ev is not None and (
            (cand_ev.header_name and cand_ev.matched_value != "(absent)")
            or cand_ev.body_field is not None
        ):
            target_row = idx
            break
    inspector._trace_table.selectRow(target_row)
    ev = inspector._trace_clauses[target_row]
    assert ev is not None
    if ev.header_name and ev.matched_value != "(absent)":
        selected = inspector._headers_table.selectionModel().selectedRows()
        assert selected
    elif ev.body_field is not None:
        assert inspector._raw_body_view.extraSelections()


def test_message_explorer_filters_and_raw_tester(
    qtbot: Any, tmp_path: Any
) -> None:
    session = _make_session()
    store = ProfileStore(config_dir=tmp_path)
    win = MainWindow(profile_store=store)
    qtbot.addWidget(win)
    win.set_session(session)

    assert win._work_tabs.count() == 5
    explorer: MessageExplorerPanel = win._explorer_panel

    # Default filter: Caught Spam
    assert explorer._table.rowCount() == 4
    assert explorer._table.item(0, 4).text()

    # Switch to Escaped Spam filter
    esc_idx = explorer._filter_combo.findData("escaped_spam")
    explorer._filter_combo.setCurrentIndex(esc_idx)
    assert explorer._table.rowCount() == 1
    assert "Daily opportunities" in explorer._table.item(0, 2).text()

    # Raw email tester against active rules
    dlg = RawEmailTestDialog(session, parent=win)
    qtbot.addWidget(dlg)
    raw_matched = (
        b"From: x@promo.example.top\r\n"
        b"Subject: Urgent crypto offer\r\n\r\n"
        b"Hello world\r\n"
    )
    attrs = dlg.evaluate_raw_bytes(raw_matched)
    assert any(a.simulator_matched for a in attrs)
    assert "MATCHED" in dlg._result_lbl.text()

    raw_escaped = (
        b"From: alert@competefor.example\r\n"
        b"Subject: CompeteFor Alert\r\n\r\n"
        b"Emails and their contents. This e-Newsletter.\r\n"
    )
    attrs_esc = dlg.evaluate_raw_bytes(raw_escaped)
    assert not any(a.simulator_matched for a in attrs_esc)
    assert "NO MATCH" in dlg._result_lbl.text()


def test_sweep_dialog_displays_clause_triggers(qtbot: Any) -> None:
    msg = _make_msg(
        "101",
        "spam",
        frm="promo@offers.example",
        subj="Urgent Offer",
        body="Body text",
    )
    cand = SweepCandidate(
        folder="INBOX",
        uidvalidity="1",
        imap_uid="101",
        message=msg,
        matched_rules=("AutoSpam: Combined Filter",),
        actions=(),
        target_mailbox="Junk",
        flags_to_add=(),
        is_discard=False,
        trigger_summary="Header: Subject: 'urgent'",
        match_details=(
            "[AutoSpam: Combined Filter] Header: Subject: 'urgent' "
            "-> Urgent Offer",
        ),
    )
    dlg = ImapSweepDialog(
        ImapConfig(host="imap.example", user="u", password="p"),
        "",
        all_folders=["INBOX", "Junk"],
        default_folders=["INBOX"],
    )
    qtbot.addWidget(dlg)
    dlg._on_scan_completed([cand], (), 1)
    assert dlg._table.columnCount() == 6
    assert dlg._table.item(0, 4).text() == "Header: Subject: 'urgent'"
    dlg._table.selectRow(0)
    assert "Urgent Offer" in dlg._preview.toPlainText()
