"""Escaped spam analysis, campaign grouping, and signal extraction."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from sieve_filter_generator.ingest.deduplicator import registrable_domain
from sieve_filter_generator.ingest.normaliser import NormalisedMessage
from sieve_filter_generator.learner.matrix import (
    Bitset,
    CandidateRule,
    bits_from_indices,
    bitset_popcount,
)
from sieve_filter_generator.sieve.ast import (
    AddressTest,
    BodyTest,
    ExistsTest,
    HeaderTest,
    SieveTest,
)
from sieve_filter_generator.sieve.simulator import evaluate_test

if TYPE_CHECKING:
    from sieve_filter_generator.session import WorkbenchSession

_ADDR_HEADERS: tuple[str, ...] = ("From", "Reply-To", "Sender", "Return-Path")
_TOKEN_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._'-]{2,}")
_URL_HOST_RE = re.compile(
    r"https?://([a-z0-9.-]+\.[a-z]{2,})", re.IGNORECASE
)
_AUTH_TOKENS: tuple[str, ...] = (
    "spf=fail",
    "spf=softfail",
    "spf=none",
    "dkim=fail",
    "dmarc=fail",
)
_COMMON_HEADERS: frozenset[str] = frozenset(
    {
        "from",
        "to",
        "cc",
        "subject",
        "date",
        "message-id",
        "mime-version",
        "content-type",
        "content-transfer-encoding",
        "received",
        "return-path",
        "reply-to",
        "dkim-signature",
        "arc-seal",
        "arc-message-signature",
        "arc-authentication-results",
    }
)


@dataclass(frozen=True, slots=True)
class BlockedCandidateInfo:
    """An unselected candidate rule matching an escaped spam message."""

    rule: CandidateRule
    ham_fp_count: int
    reason: str


@dataclass(frozen=True, slots=True)
class EscapedSpamItem:
    """Diagnostic record for a single spam message missed by active rules."""

    spam_index: int
    message: NormalisedMessage
    campaign_key: str
    from_domain: str
    escape_reason: str
    matching_unselected: tuple[BlockedCandidateInfo, ...]


@dataclass(frozen=True, slots=True)
class EscapedCampaignGroup:
    """Cluster of escaped spam sharing a campaign or sender domain."""

    campaign_key: str
    from_domain: str
    spam_indices: tuple[int, ...]
    sample_subject: str
    top_reason: str


@dataclass(frozen=True, slots=True)
class ExtractedSignal:
    """A distinguishing Sieve test extracted from selected escaped spam."""

    description: str
    category: str
    test: SieveTest
    selection_hits: int
    total_escaped_hits: int
    total_spam_hits: int
    ham_fp_count: int
    complexity_cost: float


def _primary_from_domain(msg: NormalisedMessage) -> str:
    addrs = msg.from_addresses()
    if not addrs:
        return ""
    return addrs[0][1] or ""


def analyse_escaped_spam(
    session: WorkbenchSession,
    *,
    max_candidates_per_msg: int = 5,
) -> tuple[list[EscapedSpamItem], list[EscapedCampaignGroup]]:
    """Analyse all spam messages not caught by currently active rules."""
    escaped_indices = session.escaped_spam_indices()
    if not escaped_indices:
        return [], []

    n_ham = len(session.ham)
    active_ham_indices = (
        frozenset(range(n_ham)) - session._ignored_ham_indices()
    )
    active_ham_mask: Bitset = bits_from_indices(active_ham_indices, n_ham)
    active_ids = set(session.active_rule_ids)
    selected_ids = {r.rule_id for r in session.selected_rules}
    max_fp = session.optimiser_config.max_fp

    # Pre-index unselected candidates by the escaped spam indices they hit.
    escaped_set = set(escaped_indices)
    hits_by_spam: dict[int, list[BlockedCandidateInfo]] = defaultdict(list)
    for cand in session.candidates:
        if cand.rule_id in active_ids:
            continue
        word_hit = False
        for s_idx in escaped_indices:
            word = s_idx >> 6
            bit = 1 << (s_idx & 63)
            if word < cand.spam_bits.size and (int(cand.spam_bits[word]) & bit):
                word_hit = True
                break
        if not word_hit:
            continue

        fp_cnt = bitset_popcount(cand.ham_bits & active_ham_mask)
        if cand.rule_id in selected_ids:
            reason = "Disabled by user"
        elif fp_cnt > max_fp:
            reason = f"Blocked by {fp_cnt} ham FP"
        else:
            reason = "Excluded by rule budget"

        info = BlockedCandidateInfo(
            rule=cand,
            ham_fp_count=fp_cnt,
            reason=reason,
        )
        for s_idx in escaped_set:
            word = s_idx >> 6
            bit = 1 << (s_idx & 63)
            if word < cand.spam_bits.size and (int(cand.spam_bits[word]) & bit):
                hits_by_spam[s_idx].append(info)

    items: list[EscapedSpamItem] = []
    groups_map: dict[tuple[str, str], list[EscapedSpamItem]] = defaultdict(list)

    for s_idx in escaped_indices:
        msg = session.spam[s_idx]
        cands = hits_by_spam.get(s_idx, [])
        cands.sort(
            key=lambda c: (
                c.ham_fp_count,
                -c.rule.spam_count,
                c.rule.complexity_cost,
            )
        )
        top_cands = tuple(cands[:max_candidates_per_msg])
        if not top_cands:
            esc_reason = "no_candidate_matched"
        elif any(c.reason == "Disabled by user" for c in top_cands):
            esc_reason = "disabled_by_user"
        elif all(c.ham_fp_count > max_fp for c in top_cands):
            esc_reason = "blocked_by_ham_fp"
        else:
            esc_reason = "budget_limit"

        from_dom = _primary_from_domain(msg)
        ckey = msg.campaign_key or registrable_domain(from_dom) or "(ungrouped)"
        item = EscapedSpamItem(
            spam_index=s_idx,
            message=msg,
            campaign_key=ckey,
            from_domain=from_dom,
            escape_reason=esc_reason,
            matching_unselected=top_cands,
        )
        items.append(item)
        groups_map[(ckey, registrable_domain(from_dom) or from_dom)].append(
            item
        )

    groups: list[EscapedCampaignGroup] = []
    for (ckey, reg_dom), grp_items in groups_map.items():
        reason_counts = Counter(it.escape_reason for it in grp_items)
        top_reason = reason_counts.most_common(1)[0][0]
        subj = grp_items[0].message.subject() or "(no subject)"
        groups.append(
            EscapedCampaignGroup(
                campaign_key=ckey,
                from_domain=reg_dom,
                spam_indices=tuple(it.spam_index for it in grp_items),
                sample_subject=subj,
                top_reason=top_reason,
            )
        )

    groups.sort(
        key=lambda g: (len(g.spam_indices), g.campaign_key),
        reverse=True,
    )
    return items, groups


def _collect_raw_signals(
    messages: Sequence[NormalisedMessage],
    *,
    allow_body: bool,
) -> list[tuple[str, str, SieveTest, int]]:
    """Collect atomic SieveTests from *messages* with selection hit counts."""
    proposals: dict[str, tuple[str, str, SieveTest]] = {}
    hit_counts: Counter[str] = Counter()

    for msg in messages:
        seen_in_msg: set[str] = set()

        def _add(
            key: str,
            cat: str,
            desc: str,
            test: SieveTest,
            seen: set[str] = seen_in_msg,
        ) -> None:
            if key not in proposals:
                proposals[key] = (cat, desc, test)
            if key not in seen:
                seen.add(key)
                hit_counts[key] += 1

        # 1. Address headers (domain, wildcard reg domain, TLD, exact)
        for hdr in _ADDR_HEADERS:
            for _, dom, full in msg.addresses.get(hdr.lower(), ()):
                if full and "@" in full:
                    _add(
                        f"addr_is:{hdr}:{full}",
                        "domain",
                        f"{hdr} is {full}",
                        AddressTest(
                            headers=(hdr,),
                            keys=(full,),
                            address_part="all",
                            match_type="is",
                        ),
                    )
                if dom and "." in dom:
                    _add(
                        f"dom_is:{hdr}:{dom}",
                        "domain",
                        f"{hdr} domain is {dom}",
                        AddressTest(
                            headers=(hdr,),
                            keys=(dom,),
                            address_part="domain",
                            match_type="is",
                        ),
                    )
                    reg = registrable_domain(dom)
                    if reg:
                        _add(
                            f"dom_sub:{hdr}:{reg}",
                            "domain",
                            f"{hdr} domain matches *.{reg}",
                            AddressTest(
                                headers=(hdr,),
                                keys=(f"*.{reg}",),
                                address_part="domain",
                                match_type="matches",
                            ),
                        )
                    tld = dom.rsplit(".", 1)[-1]
                    if tld:
                        _add(
                            f"dom_tld:{hdr}:{tld}",
                            "tld",
                            f"{hdr} TLD is .{tld}",
                            AddressTest(
                                headers=(hdr,),
                                keys=(f"*.{tld}",),
                                address_part="domain",
                                match_type="matches",
                            ),
                        )

        # 2. Authentication-Results tokens
        for val in msg.headers.get("authentication-results", ()):
            low = val.lower()
            for tok in _AUTH_TOKENS:
                if tok in low:
                    _add(
                        f"auth:{tok}",
                        "auth",
                        f"Authentication-Results contains {tok}",
                        HeaderTest(
                            headers=("Authentication-Results",),
                            keys=(tok,),
                            match_type="contains",
                        ),
                    )

        # 3. Non-standard / X-* headers
        for hdr_low, vals in msg.headers.items():
            if hdr_low not in _COMMON_HEADERS and hdr_low.startswith("x-"):
                _add(
                    f"exists:{hdr_low}",
                    "header",
                    f"Header {hdr_low} exists",
                    ExistsTest(headers=(hdr_low,)),
                )
                if vals and 3 <= len(vals[0]) <= 48:
                    _add(
                        f"hdr:{hdr_low}:{vals[0]}",
                        "header",
                        f"{hdr_low} contains {vals[0]!r}",
                        HeaderTest(
                            headers=(hdr_low,),
                            keys=(vals[0],),
                            match_type="contains",
                        ),
                    )

        # 4. Subject tokens and bigrams
        subj = msg.subject()
        if subj:
            words = [
                w.lower() for w in _TOKEN_RE.findall(subj) if len(w) >= 4
            ]
            for word in words[:10]:
                _add(
                    f"subj:{word}",
                    "subject",
                    f"Subject contains {word!r}",
                    HeaderTest(
                        headers=("Subject",),
                        keys=(word,),
                        match_type="contains",
                    ),
                )
            for idx in range(len(words) - 1):
                phrase = f"{words[idx]} {words[idx + 1]}"
                _add(
                    f"subj_bg:{phrase}",
                    "subject",
                    f"Subject contains {phrase!r}",
                    HeaderTest(
                        headers=("Subject",),
                        keys=(phrase,),
                        match_type="contains",
                    ),
                )

        # 5. Body URLs & salient tokens (if body capability enabled)
        body_for_urls = msg.body_raw or msg.body_text
        if allow_body and body_for_urls:
            for match in _URL_HOST_RE.findall(body_for_urls):
                host = match.lower()
                reg = registrable_domain(host) or host
                _add(
                    f"url:{reg}",
                    "url",
                    f"Body contains URL domain {reg}",
                    BodyTest(
                        keys=(reg,),
                        transform="text",
                        match_type="contains",
                    ),
                )
            b_words = [
                w.lower()
                for w in _TOKEN_RE.findall(msg.body_text[:4096])
                if len(w) >= 5
            ]
            for word in b_words[:12]:
                _add(
                    f"body:{word}",
                    "body",
                    f"Body contains {word!r}",
                    BodyTest(
                        keys=(word,),
                        transform="text",
                        match_type="contains",
                    ),
                )

    ordered = sorted(
        proposals.items(),
        key=lambda item: (hit_counts[item[0]], -item[1][2].cost()),
        reverse=True,
    )
    return [
        (cat, desc, test, hit_counts[key])
        for key, (cat, desc, test) in ordered[:60]
    ]


def extract_signals_for_selection(
    session: WorkbenchSession,
    selected_spam_indices: Sequence[int],
    *,
    max_signals: int = 40,
) -> list[ExtractedSignal]:
    """Extract and evaluate distinguishing Sieve signals for selected spam."""
    valid_indices = [
        i for i in selected_spam_indices if 0 <= i < len(session.spam)
    ]
    if not valid_indices:
        return []

    selected_msgs = [session.spam[i] for i in valid_indices]
    allow_body = session.capabilities.has("body")
    raw_signals = _collect_raw_signals(selected_msgs, allow_body=allow_body)

    escaped_set = set(session.escaped_spam_indices())
    escaped_views = [
        (i, session.spam[i].to_sieve_view()) for i in escaped_set
    ]
    all_spam_views = [m.to_sieve_view() for m in session.spam]
    ignored = session._ignored_ham_indices()
    active_ham_views = [
        m.to_sieve_view()
        for idx, m in enumerate(session.ham)
        if idx not in ignored
    ]

    results: list[ExtractedSignal] = []
    for cat, desc, test, sel_hits in raw_signals:
        if not session.capabilities.has_all(test.required_capabilities()):
            continue
        esc_hits = sum(
            1 for _, view in escaped_views if evaluate_test(test, view)
        )
        spam_hits = sum(
            1 for view in all_spam_views if evaluate_test(test, view)
        )
        ham_fps = sum(
            1 for view in active_ham_views if evaluate_test(test, view)
        )
        results.append(
            ExtractedSignal(
                description=desc,
                category=cat,
                test=test,
                selection_hits=sel_hits,
                total_escaped_hits=esc_hits,
                total_spam_hits=spam_hits,
                ham_fp_count=ham_fps,
                complexity_cost=test.cost(),
            )
        )

    results.sort(
        key=lambda sig: (
            sig.ham_fp_count == 0,
            sig.selection_hits,
            sig.total_escaped_hits,
            -sig.ham_fp_count,
            -sig.complexity_cost,
        ),
        reverse=True,
    )
    return results[:max_signals]
