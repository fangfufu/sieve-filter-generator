"""Authentication, structural header, and upstream spam-score miners."""

from __future__ import annotations

import re
from collections import defaultdict

from sieve_filter_generator.features.base import (
    CandidatePredicate,
    MiningContext,
)
from sieve_filter_generator.ingest.normaliser import NormalisedMessage
from sieve_filter_generator.sieve.ast import (
    AllOfTest,
    ExistsTest,
    HeaderTest,
    NotTest,
    SieveTest,
)

_AUTH_FAIL_TOKENS: tuple[tuple[str, str], ...] = (
    ("spf=fail", "SPF failed"),
    ("spf=softfail", "SPF softfail"),
    ("spf=none", "SPF none"),
    ("dkim=fail", "DKIM failed"),
    ("dmarc=fail", "DMARC failed"),
)

_AUTH_PASS_TOKENS: tuple[tuple[str, str], ...] = (
    ("dmarc=pass", "DMARC passed"),
    ("dkim=pass", "DKIM passed"),
)

_SPAM_SCORE_RE = re.compile(r"(-?\d+(?:\.\d+)?)")


def _extract_numeric_score(msg: NormalisedMessage, header: str) -> float | None:
    vals = msg.headers.get(header.lower(), ())
    if not vals:
        return None
    match = _SPAM_SCORE_RE.search(vals[0].strip())
    if match is None:
        return None
    try:
        return float(match.group(1))
    except ValueError:
        return None


def mine_header_predicates(
    ctx: MiningContext,
) -> tuple[list[CandidatePredicate], list[CandidatePredicate]]:
    """Mine auth-result, structural, X-Mailer, and X-Spam-* predicates."""
    spam_cands: list[CandidatePredicate] = []
    guard_cands: list[CandidatePredicate] = []

    # 1. Authentication-Results fail & pass tokens
    for token, label in _AUTH_FAIL_TOKENS:
        s_hits = {
            i
            for i, m in enumerate(ctx.spam)
            if any(
                token in val.lower()
                for val in m.headers.get("authentication-results", ())
            )
        }
        if len(s_hits) >= ctx.min_support:
            h_hits = {
                i
                for i, m in enumerate(ctx.ham)
                if any(
                    token in val.lower()
                    for val in m.headers.get("authentication-results", ())
                )
            }
            spam_cands.append(
                CandidatePredicate(
                    predicate_id=f"auth_fail:{token}",
                    category="auth",
                    description=f"Authentication-Results has {label}",
                    test=HeaderTest(
                        headers=("Authentication-Results",),
                        keys=(token,),
                        match_type="contains",
                    ),
                    spam_hits=frozenset(s_hits),
                    ham_hits=frozenset(h_hits),
                )
            )

    for token, label in _AUTH_PASS_TOKENS:
        h_hits = {
            i
            for i, m in enumerate(ctx.ham)
            if any(
                token in val.lower()
                for val in m.headers.get("authentication-results", ())
            )
        }
        if len(h_hits) >= max(3, ctx.min_support):
            s_hits = {
                i
                for i, m in enumerate(ctx.spam)
                if any(
                    token in val.lower()
                    for val in m.headers.get("authentication-results", ())
                )
            }
            guard_cands.append(
                CandidatePredicate(
                    predicate_id=f"guard_auth:{token}",
                    category="safe_guard",
                    description=f"Authentication-Results has {label}",
                    test=HeaderTest(
                        headers=("Authentication-Results",),
                        keys=(token,),
                        match_type="contains",
                    ),
                    spam_hits=frozenset(s_hits),
                    ham_hits=frozenset(h_hits),
                    is_safe_guard=True,
                )
            )

    # 2. Structural exists / not exists checks
    s_no_msgid = {
        i for i, m in enumerate(ctx.spam) if "message-id" not in m.headers
    }
    if len(s_no_msgid) >= ctx.min_support:
        h_no_msgid = {
            i for i, m in enumerate(ctx.ham) if "message-id" not in m.headers
        }
        spam_cands.append(
            CandidatePredicate(
                predicate_id="missing_msgid",
                category="header",
                description="Missing Message-ID header",
                test=NotTest(ExistsTest(headers=("Message-ID",))),
                spam_hits=frozenset(s_no_msgid),
                ham_hits=frozenset(h_no_msgid),
            )
        )

    h_list_id = {i for i, m in enumerate(ctx.ham) if "list-id" in m.headers}
    if len(h_list_id) >= max(3, ctx.min_support):
        s_list_id = {
            i for i, m in enumerate(ctx.spam) if "list-id" in m.headers
        }
        guard_cands.append(
            CandidatePredicate(
                predicate_id="guard_list_id",
                category="safe_guard",
                description="Has List-Id mailing-list header",
                test=ExistsTest(headers=("List-Id",)),
                spam_hits=frozenset(s_list_id),
                ham_hits=frozenset(h_list_id),
                is_safe_guard=True,
            )
        )

    for hdr_name in ("X-PHP-Originating-Script", "X-Mailer"):
        low = hdr_name.lower()
        if hdr_name == "X-PHP-Originating-Script":
            s_hits = {i for i, m in enumerate(ctx.spam) if low in m.headers}
            if len(s_hits) >= ctx.min_support:
                h_hits = {i for i, m in enumerate(ctx.ham) if low in m.headers}
                spam_cands.append(
                    CandidatePredicate(
                        predicate_id=f"exists:{low}",
                        category="header",
                        description=f"Has {hdr_name} header",
                        test=ExistsTest(headers=(hdr_name,)),
                        spam_hits=frozenset(s_hits),
                        ham_hits=frozenset(h_hits),
                    )
                )

    # 3. Discriminative X-Mailer values
    mailer_spam: dict[str, set[int]] = defaultdict(set)
    mailer_ham: dict[str, set[int]] = defaultdict(set)
    for idx, msg in enumerate(ctx.spam):
        for val in msg.headers.get("x-mailer", ()):
            clean = val.strip()
            if 3 <= len(clean) <= 60:
                mailer_spam[clean.lower()].add(idx)
    for idx, msg in enumerate(ctx.ham):
        for val in msg.headers.get("x-mailer", ()):
            clean = val.strip()
            if 3 <= len(clean) <= 60:
                mailer_ham[clean.lower()].add(idx)
    for mailer, s_hits in mailer_spam.items():
        if len(s_hits) < ctx.min_support:
            continue
        h_hits = mailer_ham.get(mailer, set())
        spam_cands.append(
            CandidatePredicate(
                predicate_id=f"xmailer:{mailer}",
                category="header",
                description=f"X-Mailer contains {mailer!r}",
                test=HeaderTest(
                    headers=("X-Mailer",),
                    keys=(mailer,),
                    match_type="contains",
                ),
                spam_hits=frozenset(s_hits),
                ham_hits=frozenset(h_hits),
            )
        )

    # 4. Upstream spam-score headers
    s_flag = {
        i
        for i, m in enumerate(ctx.spam)
        if any(
            v.strip().lower().startswith("yes")
            for v in m.headers.get("x-spam-flag", ())
        )
    }
    if len(s_flag) >= ctx.min_support:
        h_flag = {
            i
            for i, m in enumerate(ctx.ham)
            if any(
                v.strip().lower().startswith("yes")
                for v in m.headers.get("x-spam-flag", ())
            )
        }
        spam_cands.append(
            CandidatePredicate(
                predicate_id="x_spam_flag_yes",
                category="spam_score",
                description="X-Spam-Flag is YES",
                test=HeaderTest(
                    headers=("X-Spam-Flag",),
                    keys=("YES",),
                    match_type="is",
                ),
                spam_hits=frozenset(s_flag),
                ham_hits=frozenset(h_flag),
            )
        )

    for star_hdr in ("X-Spam-Level", "X-Spam-Bar"):
        low = star_hdr.lower()
        for stars in (5, 7, 10):
            pat = "*" * stars
            s_hits = {
                i
                for i, m in enumerate(ctx.spam)
                if any(pat in v for v in m.headers.get(low, ()))
            }
            if len(s_hits) >= ctx.min_support:
                h_hits = {
                    i
                    for i, m in enumerate(ctx.ham)
                    if any(pat in v for v in m.headers.get(low, ()))
                }
                spam_cands.append(
                    CandidatePredicate(
                        predicate_id=f"{low}:{stars}",
                        category="spam_score",
                        description=f"{star_hdr} >= {stars} stars",
                        test=HeaderTest(
                            headers=(star_hdr,),
                            keys=(pat,),
                            match_type="contains",
                        ),
                        spam_hits=frozenset(s_hits),
                        ham_hits=frozenset(h_hits),
                    )
                )

    if ctx.capabilities.has_all(("relational", "comparator-i;ascii-numeric")):
        for threshold in (4, 5, 8, 10):
            s_hits = {
                i
                for i, m in enumerate(ctx.spam)
                if (
                    (sc := _extract_numeric_score(m, "X-Spam-Score"))
                    is not None
                    and sc >= threshold
                )
            }
            if len(s_hits) >= ctx.min_support:
                h_hits = {
                    i
                    for i, m in enumerate(ctx.ham)
                    if (
                        (sc := _extract_numeric_score(m, "X-Spam-Score"))
                        is not None
                        and sc >= threshold
                    )
                }
                # RFC 4790 negative-score guard: ignore values starting with "-"
                guarded_test: SieveTest = AllOfTest(
                    tests=(
                        NotTest(
                            HeaderTest(
                                headers=("X-Spam-Score",),
                                keys=("-*",),
                                match_type="matches",
                            )
                        ),
                        HeaderTest(
                            headers=("X-Spam-Score",),
                            keys=(str(threshold),),
                            match_type="value",
                            comparator="i;ascii-numeric",
                            relational_op="ge",
                        ),
                    )
                )
                spam_cands.append(
                    CandidatePredicate(
                        predicate_id=f"x_spam_score_ge:{threshold}",
                        category="spam_score",
                        description=f"X-Spam-Score >= {threshold}",
                        test=guarded_test,
                        spam_hits=frozenset(s_hits),
                        ham_hits=frozenset(h_hits),
                    )
                )

    return spam_cands, guard_cands
