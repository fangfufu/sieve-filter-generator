"""Domain, subdomain, TLD, and infrastructure-domain predicate miners."""

from __future__ import annotations

from collections import defaultdict

from sieve_filter_generator.features.base import (
    CandidatePredicate,
    MiningContext,
)
from sieve_filter_generator.ingest.deduplicator import registrable_domain
from sieve_filter_generator.ingest.hygiene import FREEMAIL_DOMAINS
from sieve_filter_generator.ingest.normaliser import NormalisedMessage
from sieve_filter_generator.sieve.ast import AddressTest, HeaderTest

_ADDR_HEADERS: tuple[str, ...] = ("From", "Reply-To", "Sender", "Return-Path")


def _extract_msgid_domains(msg: NormalisedMessage) -> set[str]:
    domains: set[str] = set()
    for val in msg.headers.get("message-id", ()):
        if "@" in val:
            rhs = val.rsplit("@", 1)[1].strip(" >\t\r\n").lower()
            if "." in rhs:
                domains.add(rhs)
    return domains


def mine_domain_predicates(
    ctx: MiningContext,
) -> tuple[list[CandidatePredicate], list[CandidatePredicate]]:
    """Mine domain, wildcard subdomain, TLD, and Message-ID domain rules."""
    # Map (kind, header, key) -> set of message indices
    spam_exact: dict[tuple[str, str], set[int]] = defaultdict(set)
    ham_exact: dict[tuple[str, str], set[int]] = defaultdict(set)
    spam_reg: dict[tuple[str, str], set[int]] = defaultdict(set)
    ham_reg: dict[tuple[str, str], set[int]] = defaultdict(set)
    spam_tld: dict[tuple[str, str], set[int]] = defaultdict(set)
    ham_tld: dict[tuple[str, str], set[int]] = defaultdict(set)
    spam_msgid: dict[str, set[int]] = defaultdict(set)
    ham_msgid: dict[str, set[int]] = defaultdict(set)

    def _collect(
        messages: list[NormalisedMessage],
        exact_map: dict[tuple[str, str], set[int]],
        reg_map: dict[tuple[str, str], set[int]],
        tld_map: dict[tuple[str, str], set[int]],
        msgid_map: dict[str, set[int]],
    ) -> None:
        for idx, msg in enumerate(messages):
            for hdr in _ADDR_HEADERS:
                for _, dom, _ in msg.addresses.get(hdr.lower(), ()):
                    if not dom or "." not in dom:
                        continue
                    exact_map[(hdr, dom)].add(idx)
                    reg = registrable_domain(dom)
                    if reg:
                        reg_map[(hdr, reg)].add(idx)
                    tld = dom.rsplit(".", 1)[-1]
                    if tld:
                        tld_map[(hdr, tld)].add(idx)
            for mid_dom in _extract_msgid_domains(msg):
                reg_mid = registrable_domain(mid_dom)
                if reg_mid:
                    msgid_map[reg_mid].add(idx)

    _collect(ctx.spam, spam_exact, spam_reg, spam_tld, spam_msgid)
    _collect(ctx.ham, ham_exact, ham_reg, ham_tld, ham_msgid)

    spam_candidates: list[CandidatePredicate] = []
    guard_candidates: list[CandidatePredicate] = []

    def _is_protected_domain(dom: str) -> bool:
        reg = registrable_domain(dom)
        return (
            dom in ctx.self_addresses.domains
            or reg in ctx.self_addresses.domains
            or dom in ctx.trusted.domains
            or reg in ctx.trusted.domains
        )

    # 1. Exact address domains (excluding freemail unless not needed; freemail
    #    exact domains are noisy as standalone spam rules).
    for (hdr, dom), s_hits in spam_exact.items():
        if len(s_hits) < ctx.min_support or _is_protected_domain(dom):
            continue
        if dom in FREEMAIL_DOMAINS:
            continue
        h_hits = ham_exact.get((hdr, dom), set())
        spam_candidates.append(
            CandidatePredicate(
                predicate_id=f"addr_dom_is:{hdr}:{dom}",
                category="domain",
                description=f"{hdr} domain is {dom}",
                test=AddressTest(
                    headers=(hdr,),
                    keys=(dom,),
                    address_part="domain",
                    match_type="is",
                ),
                spam_hits=frozenset(s_hits),
                ham_hits=frozenset(h_hits),
            )
        )

    # 2. Wildcard registrable domain (*.example.biz)
    for (hdr, reg), s_hits in spam_reg.items():
        if len(s_hits) < ctx.min_support or _is_protected_domain(reg):
            continue
        if reg in FREEMAIL_DOMAINS:
            continue
        h_hits = ham_reg.get((hdr, reg), set())
        pattern = f"*.{reg}"
        # Only emit wildcard if it catches subdomains beyond exact reg match.
        if s_hits > spam_exact.get((hdr, reg), set()):
            spam_candidates.append(
                CandidatePredicate(
                    predicate_id=f"addr_dom_sub:{hdr}:{reg}",
                    category="domain",
                    description=f"{hdr} subdomain matches {pattern}",
                    test=AddressTest(
                        headers=(hdr,),
                        keys=(pattern,),
                        address_part="domain",
                        match_type="matches",
                    ),
                    spam_hits=frozenset(s_hits),
                    ham_hits=frozenset(h_hits),
                )
            )

    # 3. TLD predicates (*.top, *.icu, etc.) for conjunction building blocks
    for (hdr, tld), s_hits in spam_tld.items():
        if len(s_hits) < ctx.min_support:
            continue
        h_hits = ham_tld.get((hdr, tld), set())
        pattern = f"*.{tld}"
        spam_candidates.append(
            CandidatePredicate(
                predicate_id=f"addr_tld:{hdr}:{tld}",
                category="tld",
                description=f"{hdr} TLD is .{tld}",
                test=AddressTest(
                    headers=(hdr,),
                    keys=(pattern,),
                    address_part="domain",
                    match_type="matches",
                ),
                spam_hits=frozenset(s_hits),
                ham_hits=frozenset(h_hits),
            )
        )

    # 4. Message-ID registrable domain
    for reg_mid, s_hits in spam_msgid.items():
        if len(s_hits) < ctx.min_support or _is_protected_domain(reg_mid):
            continue
        if reg_mid in FREEMAIL_DOMAINS:
            continue
        h_hits = ham_msgid.get(reg_mid, set())
        spam_candidates.append(
            CandidatePredicate(
                predicate_id=f"msgid_dom:{reg_mid}",
                category="domain",
                description=f"Message-ID domain contains @{reg_mid}",
                test=HeaderTest(
                    headers=("Message-ID",),
                    keys=(f"*@{reg_mid}*", f"*@*.{reg_mid}*"),
                    match_type="matches",
                ),
                spam_hits=frozenset(s_hits),
                ham_hits=frozenset(h_hits),
            )
        )

    # 5. Safe-guard domains for From (recurring valid ham senders).
    min_ham_guard = max(3, ctx.min_support)
    for (hdr, reg), h_hits in ham_reg.items():
        if hdr != "From" or len(h_hits) < min_ham_guard:
            continue
        s_hits = spam_reg.get((hdr, reg), set())
        if len(h_hits) > len(s_hits) * 2:
            guard_candidates.append(
                CandidatePredicate(
                    predicate_id=f"guard_from_dom:{reg}",
                    category="safe_guard",
                    description=f"From domain is {reg}",
                    test=AddressTest(
                        headers=("From",),
                        keys=(reg,),
                        address_part="domain",
                        match_type="is",
                    ),
                    spam_hits=frozenset(s_hits),
                    ham_hits=frozenset(h_hits),
                    is_safe_guard=True,
                )
            )

    spam_candidates.sort(
        key=lambda c: (c.spam_count() - 2 * c.ham_count(), c.spam_count()),
        reverse=True,
    )
    return spam_candidates[: ctx.max_candidates_per_miner], guard_candidates
