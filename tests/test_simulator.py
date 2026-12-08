"""Tests for Sieve capabilities, AST serialiser, parser, and simulator."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from sieve_filter_generator.sieve import (
    DEFAULT_EXTENSIONS,
    AddFlagAction,
    AddressTest,
    AllOfTest,
    BodyTest,
    CapabilityError,
    CapabilitySet,
    ExistsTest,
    FileIntoAction,
    HeaderTest,
    NotTest,
    SizeTest,
    StopAction,
    parse_managesieve_capabilities,
)
from sieve_filter_generator.sieve.parser import parse_script
from sieve_filter_generator.sieve.serialiser import (
    build_script,
    escape_matches_literal,
    serialise_script,
)
from sieve_filter_generator.sieve.simulator import (
    SieveEmailView,
    evaluate_test,
    execute_script,
    explain_script,
    explain_test,
)


def test_default_capabilities_and_managesieve_banner() -> None:
    caps = CapabilitySet()
    assert caps.enabled == DEFAULT_EXTENSIONS
    assert caps.has_all(
        [
            "fileinto",
            "body",
            "regex",
            "relational",
            "comparator-i;ascii-numeric",
            "imap4flags",
        ]
    )

    banner = (
        '"IMPLEMENTATION" "Dovecot Pigeonhole"\n'
        '"SIEVE" "fileinto reject envelope subaddress '
        'comparator-i;ascii-numeric relational regex imap4flags copy body"\n'
        'OK "Logout completed."\n'
    )
    parsed = parse_managesieve_capabilities(banner)
    assert parsed.has("envelope")
    assert parsed.has("subaddress")
    assert not parsed.has("spamtest")


def test_capability_validation_rejects_disabled_extension() -> None:
    caps = CapabilitySet.from_names(["fileinto"])
    with pytest.raises(CapabilityError):
        build_script(
            (BodyTest(keys=("urgent",)),),
            (FileIntoAction("Junk"), StopAction()),
            capabilities=caps,
        )


@given(st.text(max_size=40))
def test_matches_literal_escaping_round_trip(literal: str) -> None:
    # Control chars \r and \n are stripped/space-normalised by quote_string.
    clean = literal.replace("\r", "").replace("\n", " ")
    escaped = escape_matches_literal(clean)
    test = HeaderTest(
        headers=("Subject",),
        keys=(escaped,),
        match_type="matches",
    )
    script = build_script((test,), (FileIntoAction("Junk"), StopAction()))
    text = serialise_script(script)
    reparsed = parse_script(text)

    msg = SieveEmailView(
        headers={"subject": (clean,)},
        size_bytes=100,
    )
    assert execute_script(reparsed, msg).matched


def test_rfc4790_ascii_numeric_negative_score_trap_and_guard() -> None:
    unguarded = HeaderTest(
        headers=("X-Spam-Score",),
        keys=("5",),
        match_type="value",
        comparator="i;ascii-numeric",
        relational_op="ge",
    )
    guarded = AllOfTest(
        tests=(
            NotTest(
                HeaderTest(
                    headers=("X-Spam-Score",),
                    keys=("-*",),
                    match_type="matches",
                )
            ),
            unguarded,
        )
    )
    ham_msg = SieveEmailView(
        headers={"x-spam-score": ("-2.3",)},
        size_bytes=200,
    )
    spam_msg = SieveEmailView(
        headers={"x-spam-score": ("7.8",)},
        size_bytes=200,
    )
    # RFC 4790 §9.1.1: "-2.3" has no leading digits -> +inf -> ge "5" is True!
    assert evaluate_test(unguarded, ham_msg) is True
    assert evaluate_test(guarded, ham_msg) is False
    assert evaluate_test(guarded, spam_msg) is True


def test_rfc2047_decoding_and_roundcube_round_trip() -> None:
    raw_email = (
        b"From: =?utf-8?B?VGVzdCBTZW5kZXI=?= <promo@spam.example>\r\n"
        b"Subject: =?utf-8?Q?Win_a_Free_Prize!?=\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Click here to claim your reward.\r\n"
    )
    view = SieveEmailView.from_bytes(raw_email)
    assert "Win a Free Prize!" in view.headers["subject"][0]

    tests = (
        AddressTest(
            headers=("From",),
            keys=("spam.example",),
            address_part="domain",
        ),
        AddressTest(
            headers=("From",),
            keys=("junk.example",),
            address_part="domain",
        ),
        AllOfTest(
            tests=(
                ExistsTest(headers=("Subject",)),
                BodyTest(keys=("claim your reward",)),
            )
        ),
    )
    actions = (
        AddFlagAction(flags=("\\Seen",)),
        FileIntoAction(mailbox="Junk"),
        StopAction(),
    )

    for fmt in ("standard", "roundcube"):
        script = build_script(tests, actions, output_format=fmt)
        sieve_text = serialise_script(script, output_format=fmt)
        reparsed = parse_script(sieve_text)
        res = execute_script(reparsed, view)
        assert res.matched
        assert FileIntoAction(mailbox="Junk") in res.actions

    # Factoring should merge the two From domain tests into a single list.
    std_text = serialise_script(
        build_script(tests, actions, output_format="standard"),
        output_format="standard",
    )
    assert '["spam.example", "junk.example"]' in std_text
    assert 'require ["body", "fileinto", "imap4flags"];' in std_text


def test_size_and_subaddress_evaluation() -> None:
    msg = SieveEmailView(
        headers={"to": ("alice+shopping@example.org",)},
        size_bytes=5000,
    )
    assert evaluate_test(SizeTest(over=True, limit_bytes=4096), msg) is True
    assert evaluate_test(SizeTest(over=False, limit_bytes=5000), msg) is False
    assert (
        evaluate_test(
            AddressTest(
                headers=("To",),
                keys=("shopping",),
                address_part="detail",
                match_type="is",
            ),
            msg,
        )
        is True
    )


def test_explain_test_parity_and_evidence_spans() -> None:
    from sieve_filter_generator.sieve.ast import AnyOfTest, EnvelopeTest

    msg = SieveEmailView(
        headers={
            "from": ("Promo <promo@spam.example>",),
            "subject": ("Urgent Website Offer",),
            "x-spam-score": ("6.5",),
            "authentication-results": ("mx.example; spf=fail",),
        },
        size_bytes=2048,
        body_text="Hello, visit https://promo.example for details.",
        body_raw="<p>Hello, visit https://promo.example for details.</p>",
        envelope_from="bounce@mailer.spam.example",
        envelope_to=("alice@myhost.org",),
    )

    tests = [
        HeaderTest(
            headers=("Subject",),
            keys=("missing", "website"),
            match_type="contains",
        ),
        AddressTest(
            headers=("From",),
            keys=("spam.example",),
            address_part="domain",
            match_type="is",
        ),
        EnvelopeTest(
            headers=("from",),
            keys=("mailer.spam.example",),
            address_part="domain",
            match_type="is",
        ),
        BodyTest(
            keys=("promo.example",),
            transform="text",
            match_type="contains",
        ),
        BodyTest(
            keys=("<p>Hello",),
            transform="raw",
            match_type="contains",
        ),
        ExistsTest(headers=("X-Spam-Score",)),
        SizeTest(over=True, limit_bytes=1024),
        AllOfTest(
            tests=(
                HeaderTest(
                    headers=("X-Spam-Score",),
                    keys=("5",),
                    match_type="value",
                    comparator="i;ascii-numeric",
                    relational_op="ge",
                ),
                NotTest(
                    HeaderTest(
                        headers=("Authentication-Results",),
                        keys=("dkim=pass",),
                        match_type="contains",
                    )
                ),
            )
        ),
        AnyOfTest(
            tests=(
                HeaderTest(
                    headers=("Subject",),
                    keys=("nope",),
                    match_type="contains",
                ),
                BodyTest(
                    keys=("visit https://promo.example",),
                    transform="text",
                    match_type="contains",
                ),
            )
        ),
    ]

    for test in tests:
        expl = explain_test(test, msg)
        assert expl.matched == evaluate_test(test, msg)
        assert expl.matched is True
        clauses = expl.winning_clauses()
        assert clauses

    subj_expl = explain_test(tests[0], msg)
    ev = subj_expl.winning_clauses()[0]
    assert ev.header_name == "subject"
    assert ev.matched_key == "website"
    assert ev.span == (7, 14)

    body_expl = explain_test(tests[3], msg)
    bev = body_expl.winning_clauses()[0]
    assert bev.body_field == "text"
    assert bev.span is not None
    assert msg.body_text[bev.span[0] : bev.span[1]] == "promo.example"

    script = build_script(
        tuple(tests[:2]),
        (FileIntoAction("Junk"), StopAction()),
        output_format="roundcube",
    )
    trace = explain_script(script, msg)
    assert trace.matched is True
    assert trace.matched_rules == ("AutoSpam: Indicators",)
    assert len(trace.rule_traces) == 1
    assert trace.rule_traces[0].explanation.winning_clauses()
