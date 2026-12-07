"""Tests for M9 escaped spam, rule crafting, user features, and deploy."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from sieve_filter_generator.cli import main as cli_main
from sieve_filter_generator.deploy.managesieve import (
    CheckResult,
    RemoteScriptInfo,
)
from sieve_filter_generator.deploy.service import prepare_deployment
from sieve_filter_generator.features.user_features import UserSieveFeature
from sieve_filter_generator.ingest.normaliser import (
    CorpusLabel,
    normalise_email_bytes,
)
from sieve_filter_generator.learner.crafter import (
    add_ascii_numeric_guard,
    evaluate_draft_rule,
    suggest_fp_fixes,
)
from sieve_filter_generator.learner.escaped import (
    analyse_escaped_spam,
    extract_signals_for_selection,
)
from sieve_filter_generator.learner.validator import (
    PipelineConfig,
    rerun_cv_on_session,
    run_induction_pipeline,
)
from sieve_filter_generator.reporting import verify_session_with_simulator
from sieve_filter_generator.sieve.ast import ExistsTest, HeaderTest
from sieve_filter_generator.sieve.capabilities import CapabilitySet
from sieve_filter_generator.sieve.parser import (
    SieveParseError,
    parse_script,
    parse_test,
)
from sieve_filter_generator.sieve.serialiser import (
    build_script,
    serialise_script,
)
from sieve_filter_generator.sieve.simulator import execute_script


def _msg(
    uid: str,
    label: CorpusLabel,
    *,
    frm: str,
    subj: str,
    body: str = "hello",
    extra_headers: str = "",
) -> Any:
    mid_dom = frm.rsplit("@", 1)[-1] if "@" in frm else "test.local"
    raw = (
        f"From: {frm}\r\n"
        f"To: user@example.com\r\n"
        f"Subject: {subj}\r\n"
        f"Message-ID: <{uid}@{mid_dom}>\r\n"
        f"{extra_headers}"
        f"\r\n{body}\r\n"
    ).encode()
    return normalise_email_bytes(raw, uid=uid, label=label, source="test")


def test_parse_test_roundtrip_and_trailing_error() -> None:
    test = parse_test(
        'allof (header :contains "Subject" "win", not exists "X-Ok")'
    )
    assert test is not None
    with pytest.raises(SieveParseError):
        parse_test('header :contains "Subject" "win" extra_token')


def test_exists_tests_are_not_merged_in_anyof() -> None:
    t1 = ExistsTest(headers=("X-Spam-One",))
    t2 = ExistsTest(headers=("X-Spam-Two",))
    from sieve_filter_generator.sieve.ast import FileIntoAction, StopAction

    script = build_script(
        (t1, t2),
        (FileIntoAction(mailbox="Junk"), StopAction()),
        output_format="standard",
    )
    text = serialise_script(script, output_format="standard")
    reparsed = parse_script(text)
    msg_only_one = _msg(
        "e1",
        "spam",
        frm="a@b.test",
        subj="hi",
        extra_headers="X-Spam-One: 1\r\n",
    )
    assert execute_script(reparsed, msg_only_one.to_sieve_view()).matched


def test_escaped_spam_and_signal_extraction() -> None:
    spam = [
        _msg(
            "s1",
            "spam",
            frm="bad@spamdom.biz",
            subj="Win Prize 1",
            body="win prize spamdom",
        ),
        _msg(
            "s2",
            "spam",
            frm="bad@spamdom.biz",
            subj="Win Prize 2",
            body="win prize spamdom",
        ),
        _msg(
            "s3",
            "spam",
            frm="bad@spamdom.biz",
            subj="Win Prize 3",
            body="win prize spamdom",
        ),
        _msg(
            "s_esc",
            "spam",
            frm="sneaky@gmail.com",
            subj="Unique Escaped Offer",
            body="completely unrelated text",
            extra_headers="X-Sneaky-Campaign: xyz123\r\n",
        ),
    ]
    ham = [
        _msg("h1", "ham", frm="alice@example.org", subj="Meeting notes"),
        _msg("h2", "ham", frm="bob@example.org", subj="Lunch tomorrow"),
        _msg("h3", "ham", frm="carol@example.org", subj="Project update"),
    ]
    cfg = PipelineConfig(
        capabilities=CapabilitySet.from_names(["fileinto"]),
        min_support=3,
        cv_folds=0,
    )
    session = run_induction_pipeline(spam, ham, config=cfg)
    items, groups = analyse_escaped_spam(session)
    assert any(it.message.uid == "s_esc" for it in items)
    assert groups

    esc_idx = next(
        it.spam_index for it in items if it.message.uid == "s_esc"
    )
    signals = extract_signals_for_selection(session, [esc_idx])
    assert any(
        "x-sneaky-campaign" in sig.description.lower()
        or "sneaky@gmail.com" in sig.description.lower()
        for sig in signals
    )


def test_crafter_fp_detection_fixes_and_numeric_guard() -> None:
    spam = [
        _msg(
            "s1",
            "spam",
            frm="promo@bulk.test",
            subj="Special Offer",
            extra_headers="X-Bulk-Tag: 1\r\n",
        ),
        _msg(
            "s2",
            "spam",
            frm="promo@bulk.test",
            subj="Special Offer",
            extra_headers="X-Bulk-Tag: 1\r\n",
        ),
    ]
    ham = [
        _msg(
            "h1",
            "ham",
            frm="news@trusted.org",
            subj="Special Offer Digest",
            extra_headers="Authentication-Results: mx; dmarc=pass\r\n",
        ),
        _msg("h2", "ham", frm="friend@trusted.org", subj="Hello"),
    ]
    ham[0].is_trusted_correspondent = True
    cfg = PipelineConfig(
        capabilities=CapabilitySet(),
        min_support=2,
        cv_folds=0,
    )
    session = run_induction_pipeline(spam, ham, config=cfg)

    draft = HeaderTest(
        headers=("Subject",), keys=("Special Offer",), match_type="contains"
    )
    report = evaluate_draft_rule(session, draft)
    assert len(report.total_spam_hits) == 2
    assert report.ham_fp_indices == (0,)
    assert report.trusted_correspondent_fp_indices == (0,)

    fixes = suggest_fp_fixes(session, report, target_spam_indices=[0, 1])
    assert any(f.resulting_ham_fp == 0 for f in fixes)

    # RFC 4790 negative score trap detection and auto-guard
    num_test = HeaderTest(
        headers=("X-Spam-Score",),
        keys=("5",),
        match_type="value",
        comparator="i;ascii-numeric",
        relational_op="ge",
    )
    num_rep = evaluate_draft_rule(session, num_test)
    assert num_rep.has_unguarded_numeric_score is True
    guarded = add_ascii_numeric_guard(num_test)
    rep_guarded = evaluate_draft_rule(session, guarded)
    assert rep_guarded.has_unguarded_numeric_score is False


def test_option_a_custom_rule_lifecycle_and_zero_drift() -> None:
    spam = [
        _msg("s1", "spam", frm="a@bad1.test", subj="Bad One"),
        _msg("s2", "spam", frm="a@bad1.test", subj="Bad One"),
        _msg("s3", "spam", frm="a@bad1.test", subj="Bad One"),
    ]
    ham = [
        _msg("h1", "ham", frm="good@ok.test", subj="Good One"),
        _msg("h2", "ham", frm="good2@ok.test", subj="Good Two"),
    ]
    cfg = PipelineConfig(
        capabilities=CapabilitySet(),
        min_support=2,
        cv_folds=0,
    )
    session = run_induction_pipeline(spam, ham, config=cfg)
    assert session.selected_rules

    custom_test = HeaderTest(
        headers=("Subject",), keys=("Bad One",), match_type="contains"
    )
    added = session.add_custom_rule(custom_test, "Custom Bad One")
    session.reoptimise_rules()
    # Option A: MILP drops redundant auto rules covered by active custom rule.
    assert len(session.selected_rules) == 0
    assert session.summary().caught_spam == 3

    audit = verify_session_with_simulator(session, "standard")
    assert audit.drift_count == 0

    # Deleting custom rule restores auto-generated rule.
    assert session.remove_custom_rule(added.rule_id) is True
    assert len(session.selected_rules) >= 1
    assert session.summary().caught_spam == 3


def test_user_sieve_features_and_cv_rerun() -> None:
    spam = [
        _msg(
            f"s{i}",
            "spam",
            frm=f"u{i}@rand{i}.test",
            subj=f"Random {i}",
            extra_headers="X-User-Hint: hit\r\n" if i < 2 else "",
        )
        for i in range(6)
    ]
    ham = [
        _msg(f"h{i}", "ham", frm=f"h{i}@ok.test", subj=f"Normal {i}")
        for i in range(6)
    ]
    feat = UserSieveFeature(
        feature_id="uf1",
        description="X-User-Hint hit",
        sieve_test='header :contains "X-User-Hint" "hit"',
        role="spam",
    )
    cfg = PipelineConfig(
        capabilities=CapabilitySet(),
        min_support=3,
        cv_folds=2,
        user_features=(feat,),
    )
    session = run_induction_pipeline(spam, ham, config=cfg)
    # min_support=1 for user features allows catching the 2-message signal.
    assert session.summary().caught_spam >= 2

    # Re-running CV in-memory with a second feature updates session cleanly.
    feat2 = UserSieveFeature(
        feature_id="uf2",
        description="Random 5",
        sieve_test='header :contains "Subject" "Random 5"',
        role="spam",
    )
    updated = rerun_cv_on_session(session, user_features=[feat, feat2])
    assert updated.summary().caught_spam >= 3


def test_saved_custom_rule_not_autodisabled_on_fp() -> None:
    spam = [
        _msg("s1", "spam", frm="a@bad.test", subj="Alert"),
        _msg("s2", "spam", frm="b@bad.test", subj="Alert"),
    ]
    ham = [
        _msg("h1", "ham", frm="ok@good.test", subj="Alert from bank"),
        _msg("h2", "ham", frm="ok2@good.test", subj="Normal"),
    ]
    cfg = PipelineConfig(
        capabilities=CapabilitySet(),
        min_support=2,
        cv_folds=0,
        custom_rules=(
            {
                "rule_id": "custom:saved",
                "description": "Saved Alert",
                "sieve_test": 'header :contains "Subject" "Alert"',
                "enabled": True,
            },
        ),
    )
    session = run_induction_pipeline(spam, ham, config=cfg)
    assert "custom:saved" in session.active_rule_ids
    assert session.summary().ham_fp == 1


def test_prepare_deployment_explicit_roundcube_format() -> None:
    class _FakeClient:
        def list_scripts(self) -> list[RemoteScriptInfo]:
            return []

        def get_script(self, name: str) -> str:
            return ""

        def check_script(self, content: str) -> CheckResult:
            return CheckResult(ok=True, diagnostics="")

        def have_space(self, name: str, size: int) -> bool:
            return True

    plan = prepare_deployment(
        _FakeClient(),  # type: ignore[arg-type]
        generated_standard='if header :contains "Subject" "x" { stop; }\n',
        generated_roundcube=(
            '# rule:[AutoSpam: Rule 1]\n'
            'if header :contains "Subject" "x" { stop; }\n'
        ),
        deploy_mode="standalone",
        deploy_format="roundcube",
    )
    assert plan.used_roundcube_format is True
    assert "# rule:[AutoSpam: Rule 1]" in plan.final_content


def test_cli_test_rule_and_show_escaped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spam_dir = tmp_path / "spam"
    ham_dir = tmp_path / "ham"
    spam_dir.mkdir()
    ham_dir.mkdir()
    for i in range(3):
        (spam_dir / f"s{i}.eml").write_text(
            f"From: s{i}@bad{i}.test\nSubject: Offer {i}\n\nspam\n",
            encoding="utf-8",
        )
        (ham_dir / f"h{i}.eml").write_text(
            f"From: h{i}@ok.test\nSubject: Work {i}\n\nham\n",
            encoding="utf-8",
        )

    rc = cli_main(
        [
            "test-rule",
            "--test",
            'header :contains "Subject" "Offer"',
            "--spam",
            str(spam_dir),
            "--ham",
            str(ham_dir),
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Spam hits: 3/3" in out
    assert "Ham false positives: 0/3" in out

    rc2 = cli_main(
        [
            "generate",
            "--spam",
            str(spam_dir),
            "--ham",
            str(ham_dir),
            "--cv-folds",
            "0",
            "--show-escaped",
        ]
    )
    assert rc2 == 0
    err = capsys.readouterr().err
    assert "Escaped spam:" in err
