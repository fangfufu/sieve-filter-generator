"""Tests for candidate predicate miners and extension gating."""

from __future__ import annotations

from sieve_filter_generator.features import MiningContext, mine_all_predicates
from sieve_filter_generator.ingest import (
    SelfAddresses,
    TrustedCorrespondents,
    normalise_email_bytes,
)
from sieve_filter_generator.sieve import CapabilitySet
from sieve_filter_generator.sieve.ast import AllOfTest, BodyTest, NotTest


def _build_corpus() -> tuple[list, list]:
    spam = []
    for i in range(5):
        raw = (
            f"From: promo{i}@offers.example.top\r\n"
            f"To: alice@myhost.org\r\n"
            f"Subject: Urgent crypto giveaway #{i}\r\n"
            f"Authentication-Results: mx.example; dmarc=fail\r\n"
            f"X-Spam-Score: 7.5\r\n\r\n"
            f"Claim your urgent crypto giveaway at https://claim-now.top/go"
        ).encode()
        spam.append(
            normalise_email_bytes(raw, uid=f"s{i}", label="spam", source="s")
        )

    ham = []
    for i in range(5):
        raw = (
            f"From: colleague{i}@partner.org\r\n"
            f"To: alice@myhost.org\r\n"
            f"Subject: Weekly project status #{i}\r\n"
            f"Authentication-Results: mx.example; dmarc=pass\r\n"
            f"X-Spam-Score: -2.1\r\n\r\n"
            f"Please review the weekly project status notes."
        ).encode()
        ham.append(
            normalise_email_bytes(raw, uid=f"h{i}", label="ham", source="h")
        )
    return spam, ham


def test_extension_gating_minimal_disallows_body_and_relational() -> None:
    spam, ham = _build_corpus()
    ctx = MiningContext(
        spam=spam,
        ham=ham,
        capabilities=CapabilitySet.from_names(["fileinto"]),
        self_addresses=SelfAddresses(
            addresses=frozenset({"alice@myhost.org"}),
            domains=frozenset({"myhost.org"}),
        ),
        trusted=TrustedCorrespondents(domains=frozenset({"partner.org"})),
        min_support=3,
    )
    cands, guards = mine_all_predicates(ctx)
    assert cands
    assert guards
    for cand in cands + guards:
        assert ctx.capabilities.has_all(cand.test.required_capabilities())
        assert not isinstance(cand.test, BodyTest)


def test_default_capabilities_mine_body_and_guarded_spam_score() -> None:
    spam, ham = _build_corpus()
    ctx = MiningContext(
        spam=spam,
        ham=ham,
        capabilities=CapabilitySet(),
        self_addresses=SelfAddresses(domains=frozenset({"myhost.org"})),
        trusted=TrustedCorrespondents(domains=frozenset({"partner.org"})),
        min_support=3,
    )
    cands, _ = mine_all_predicates(ctx)
    by_id = {c.predicate_id: c for c in cands}

    assert "auth_fail:dmarc=fail" in by_id
    assert "addr_tld:From:top" in by_id
    assert "url_dom:claim-now.top" in by_id
    assert "x_spam_score_ge:5" in by_id

    score_test = by_id["x_spam_score_ge:5"].test
    assert isinstance(score_test, AllOfTest)
    assert any(isinstance(child, NotTest) for child in score_test.tests)
