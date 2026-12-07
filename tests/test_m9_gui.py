"""Headless pytest-qt tests for M9 Escaped Spam, Crafter, and Features UI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PySide6.QtWidgets import QMessageBox

from sieve_filter_generator.config import Profile, ProfileStore
from sieve_filter_generator.features.user_features import UserSieveFeature
from sieve_filter_generator.gui.main_window import MainWindow
from sieve_filter_generator.gui.rule_crafter import RuleCrafterDialog
from sieve_filter_generator.ingest.normaliser import (
    CorpusLabel,
    normalise_email_bytes,
)
from sieve_filter_generator.learner.validator import (
    PipelineConfig,
    run_induction_pipeline,
)
from sieve_filter_generator.sieve.ast import HeaderTest
from sieve_filter_generator.sieve.capabilities import CapabilitySet


def _msg(
    uid: str,
    label: CorpusLabel,
    *,
    frm: str,
    subj: str,
    extra: str = "",
) -> Any:
    raw = (
        f"From: {frm}\r\n"
        f"To: user@example.com\r\n"
        f"Subject: {subj}\r\n"
        f"Message-ID: <{uid}@gui.local>\r\n"
        f"{extra}\r\nbody\r\n"
    ).encode()
    return normalise_email_bytes(raw, uid=uid, label=label, source="test")


def test_gui_escaped_spam_and_detection_features_tabs(
    qtbot: Any, tmp_path: Path
) -> None:
    store = ProfileStore(config_dir=tmp_path)
    win = MainWindow(profile_store=store)
    qtbot.addWidget(win)

    assert win._work_tabs.count() == 4

    spam = [
        _msg("s1", "spam", frm="a@bad.test", subj="SpamOne"),
        _msg("s2", "spam", frm="a@bad.test", subj="SpamOne"),
        _msg("s3", "spam", frm="a@bad.test", subj="SpamOne"),
        _msg(
            "s_esc",
            "spam",
            frm="esc@gmail.com",
            subj="Escaped Promo",
            extra="X-Escaped-Mark: yes\r\n",
        ),
    ]
    ham = [
        _msg("h1", "ham", frm="ok1@good.test", subj="Normal 1"),
        _msg("h2", "ham", frm="ok2@good.test", subj="Normal 2"),
    ]
    session = run_induction_pipeline(
        spam,
        ham,
        config=PipelineConfig(
            capabilities=CapabilitySet.from_names(["fileinto"]),
            min_support=2,
            cv_folds=0,
        ),
    )
    win.set_session(session)

    assert win._escaped_panel._table.rowCount() >= 1
    assert win._escaped_panel._sig_table.rowCount() >= 1

    # Add a feature in Detection Features tab and apply it.
    win._features_panel._builder.set_raw_test_text(
        'header :contains "X-Escaped-Mark" "yes"'
    )
    win._features_panel._desc_edit.setText("Escaped Mark")
    win._features_panel._on_add_or_update()
    assert len(win._features_panel.features()) == 1

    win._features_panel._apply_btn.click()
    assert win._session is not None
    assert win._session.summary().caught_spam == 4


def test_gui_rule_crafter_fp_fix_and_threshold(
    qtbot: Any, monkeypatch: Any
) -> None:
    spam = [
        _msg(
            "s1",
            "spam",
            frm="promo@bulk.test",
            subj="Flash Deal",
            extra="X-Deal: 1\r\n",
        ),
        _msg(
            "s2",
            "spam",
            frm="promo@bulk.test",
            subj="Flash Deal",
            extra="X-Deal: 1\r\n",
        ),
    ]
    ham = [
        _msg(
            "h1",
            "ham",
            frm="trusted@ok.test",
            subj="Flash Deal Newsletter",
            extra="Authentication-Results: mx; dmarc=pass\r\n",
        ),
        _msg("h2", "ham", frm="friend@ok.test", subj="Lunch"),
    ]
    ham[0].is_trusted_correspondent = True
    session = run_induction_pipeline(
        spam,
        ham,
        config=PipelineConfig(
            capabilities=CapabilitySet(),
            min_support=2,
            cv_folds=0,
        ),
    )

    draft = HeaderTest(
        headers=("Subject",), keys=("Flash Deal",), match_type="contains"
    )
    dlg = RuleCrafterDialog(
        session,
        initial_test=draft,
        initial_description="Flash Deal",
        target_spam_indices=(0, 1),
    )
    qtbot.addWidget(dlg)
    dlg.show()

    assert not dlg._fp_group.isHidden()
    assert dlg._fix_table.rowCount() >= 1

    # Exceeding threshold triggers QMessageBox.warning; declining keeps open.
    monkeypatch.setattr(
        QMessageBox,
        "warning",
        lambda *_args, **_kwargs: QMessageBox.StandardButton.No,
    )
    dlg._on_accept()
    assert dlg.result_rule() is None

    # Apply a 0-FP fix and accept cleanly without warning.
    zero_fp_row = next(
        i for i, f in enumerate(dlg._fixes) if f.resulting_ham_fp == 0
    )
    dlg._fix_table.selectRow(zero_fp_row)
    dlg._on_apply_fix()
    assert dlg._fp_group.isHidden()

    dlg._on_accept()
    assert dlg.result_rule() is not None


def test_gui_profile_loads_features_and_deploy_format(
    qtbot: Any, tmp_path: Path
) -> None:
    store = ProfileStore(config_dir=tmp_path)
    feat = UserSieveFeature(
        feature_id="f1",
        description="Watch X-Test",
        sieve_test='exists "X-Test"',
        role="spam",
    )
    store.save(
        Profile(
            name="m9",
            sieve_deploy_format="roundcube",
            user_features=[feat.to_dict()],
            fp_confirm_threshold=2,
        )
    )
    win = MainWindow(profile_store=store)
    qtbot.addWidget(win)
    win._source_panel._profile_combo.setCurrentText("m9")

    assert win._source_panel.managesieve_deploy_format() == "roundcube"
    assert len(win._features_panel.features()) == 1
    assert win._features_panel.features()[0].sieve_test == 'exists "X-Test"'
