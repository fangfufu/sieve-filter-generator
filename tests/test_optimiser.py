"""Tests for conjunction synthesis, MILP selection, triage, and session."""

from __future__ import annotations

from sieve_filter_generator.features import MiningContext, mine_all_predicates
from sieve_filter_generator.ingest import (
    SelfAddresses,
    TrustedCorrespondents,
    assign_campaign_keys,
    normalise_email_bytes,
)
from sieve_filter_generator.learner import (
    OptimiserConfig,
    compute_campaign_weights,
    solve_rule_selection,
    synthesise_candidates,
)
from sieve_filter_generator.session import WorkbenchSession, build_actions
from sieve_filter_generator.sieve import CapabilitySet


def _make_synthetic_corpora(
    *, include_leaked_spam_in_ham: bool = False
) -> tuple[list, list]:
    spam = []
    # Campaign A: 6 spams from .top with dmarc=fail
    for i in range(6):
        raw = (
            f"From: promo{i}@alpha.example.top\r\n"
            f"Subject: Exclusive bonus #{i}\r\n"
            f"Authentication-Results: mx; dmarc=fail\r\n\r\n"
            f"Win now"
        ).encode()
        spam.append(
            normalise_email_bytes(raw, uid=f"sA{i}", label="spam", source="s")
        )
    # Campaign B: 5 spams from badshop.biz
    for i in range(5):
        raw = (
            f"From: deals{i}@badshop.biz\r\n"
            f"Subject: Cheap meds #{i}\r\n\r\n"
            f"Order today"
        ).encode()
        spam.append(
            normalise_email_bytes(raw, uid=f"sB{i}", label="spam", source="s")
        )

    ham = []
    for i in range(6):
        raw = (
            f"From: friend{i}@valid.org\r\n"
            f"Subject: Project sync #{i}\r\n"
            f"Authentication-Results: mx; dmarc=pass\r\n\r\n"
            f"See attached notes."
        ).encode()
        ham.append(
            normalise_email_bytes(raw, uid=f"h{i}", label="ham", source="h")
        )
    # One valid .top email with dmarc=pass (must not trigger conjunction)
    ham.append(
        normalise_email_bytes(
            b"From: dev@legit.top\r\nSubject: Status\r\n"
            b"Authentication-Results: mx; dmarc=pass\r\n\r\nOK",
            uid="h_top_legit",
            label="ham",
            source="h",
        )
    )
    if include_leaked_spam_in_ham:
        ham.append(
            normalise_email_bytes(
                b"From: deals99@badshop.biz\r\n"
                b"Subject: Cheap meds #99\r\n\r\nOrder today",
                uid="h_leaked",
                label="ham",
                source="inbox",
            )
        )

    assign_campaign_keys(spam)
    return spam, ham


def test_milp_recovers_zero_fp_rules_and_eliminates_redundancy() -> None:
    spam, ham = _make_synthetic_corpora(include_leaked_spam_in_ham=False)
    caps = CapabilitySet()
    ctx = MiningContext(
        spam=spam,
        ham=ham,
        capabilities=caps,
        self_addresses=SelfAddresses(),
        trusted=TrustedCorrespondents(),
        min_support=3,
    )
    s_preds, g_preds = mine_all_predicates(ctx)
    candidates = synthesise_candidates(
        s_preds, g_preds, n_spam=len(spam), n_ham=len(ham), min_support=3
    )
    weights = compute_campaign_weights(spam)
    selected = solve_rule_selection(
        candidates,
        n_spam=len(spam),
        n_ham=len(ham),
        spam_weights=weights,
        config=OptimiserConfig(max_fp=0, max_rules=10),
    )
    session = WorkbenchSession(
        spam=spam,
        ham=ham,
        capabilities=caps,
        candidates=candidates,
        selected_rules=selected,
        actions=build_actions(),
        optimiser_config=OptimiserConfig(max_fp=0, max_rules=10),
    )
    summary = session.summary()
    assert summary.ham_fp == 0
    assert summary.caught_spam == len(spam)
    assert summary.active_rule_count <= 4

    # Toggling a rule off updates live catch rate immediately.
    first_id = selected[0].rule_id
    session.toggle_rule(first_id, False)
    assert session.summary().caught_spam < len(spam)
    session.toggle_rule(first_id, True)
    assert session.summary().caught_spam == len(spam)


def test_near_miss_triage_unlocks_rule_when_leaked_spam_ignored() -> None:
    spam, ham = _make_synthetic_corpora(include_leaked_spam_in_ham=True)
    caps = CapabilitySet()
    ctx = MiningContext(
        spam=spam,
        ham=ham,
        capabilities=caps,
        self_addresses=SelfAddresses(),
        trusted=TrustedCorrespondents(),
        min_support=3,
    )
    s_preds, g_preds = mine_all_predicates(ctx)
    candidates = synthesise_candidates(
        s_preds, g_preds, n_spam=len(spam), n_ham=len(ham), min_support=3
    )
    opt_cfg = OptimiserConfig(max_fp=0, max_rules=10)
    selected = solve_rule_selection(
        candidates,
        n_spam=len(spam),
        n_ham=len(ham),
        spam_weights=compute_campaign_weights(spam),
        config=opt_cfg,
    )
    session = WorkbenchSession(
        spam=spam,
        ham=ham,
        capabilities=caps,
        candidates=candidates,
        selected_rules=selected,
        actions=build_actions(),
        optimiser_config=opt_cfg,
    )
    before = session.summary()
    assert before.ham_fp == 0
    assert before.caught_spam < len(spam)

    near = session.near_misses()
    assert near
    # Blocking message should be the leaked badshop.biz email in ham.
    blocking_uids = {
        ham[idx].uid for item in near for idx in item.blocking_ham_indices
    }
    assert "h_leaked" in blocking_uids

    # Mark leaked spam as ignored -> MILP re-solves and catches all spam.
    session.mark_leaked_spam("h_leaked")
    after = session.summary()
    assert after.ham_fp == 0
    assert after.caught_spam == len(spam)
