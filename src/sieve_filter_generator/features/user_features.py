"""User-constructed Sieve detection features for induction and CV."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from sieve_filter_generator.sieve.ast import SieveTest
from sieve_filter_generator.sieve.parser import SieveParseError, parse_test
from sieve_filter_generator.sieve.simulator import evaluate_test

if TYPE_CHECKING:
    from sieve_filter_generator.features.base import (
        CandidatePredicate,
        MiningContext,
    )

FeatureRole = Literal["spam", "safe_guard"]


@dataclass(frozen=True, slots=True)
class UserSieveFeature:
    """User-constructed Sieve test supplied to the learner and CV."""

    feature_id: str
    description: str
    sieve_test: str
    role: FeatureRole = "spam"
    enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "feature_id": self.feature_id,
            "description": self.description,
            "sieve_test": self.sieve_test,
            "role": self.role,
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> UserSieveFeature:
        """Deserialise from a JSON dictionary."""
        role_val = str(data.get("role", "spam"))
        role: FeatureRole = (
            "safe_guard" if role_val == "safe_guard" else "spam"
        )
        return cls(
            feature_id=str(data.get("feature_id", "")),
            description=str(data.get("description", "")),
            sieve_test=str(data.get("sieve_test", "")),
            role=role,
            enabled=bool(data.get("enabled", True)),
        )


def parse_user_sieve_feature(feature: UserSieveFeature) -> SieveTest:
    """Parse and validate a UserSieveFeature's Sieve test expression."""
    return parse_test(feature.sieve_test)


def mine_user_feature_predicates(
    ctx: MiningContext,
) -> tuple[list[CandidatePredicate], list[CandidatePredicate]]:
    """Evaluate user-constructed Sieve features with min_support=1."""
    from sieve_filter_generator.features.base import CandidatePredicate

    if not ctx.user_features:
        return [], []

    spam_views = [m.to_sieve_view() for m in ctx.spam]
    ham_views = [m.to_sieve_view() for m in ctx.ham]

    spam_cands: list[CandidatePredicate] = []
    guard_cands: list[CandidatePredicate] = []

    for feat in ctx.user_features:
        if not feat.enabled:
            continue
        try:
            test = parse_user_sieve_feature(feat)
        except SieveParseError:
            continue
        if not ctx.capabilities.has_all(test.required_capabilities()):
            continue

        s_hits = frozenset(
            i for i, view in enumerate(spam_views) if evaluate_test(test, view)
        )
        h_hits = frozenset(
            i for i, view in enumerate(ham_views) if evaluate_test(test, view)
        )

        if feat.role == "safe_guard":
            if not h_hits:
                continue
            guard_cands.append(
                CandidatePredicate(
                    predicate_id=f"user_guard:{feat.feature_id}",
                    category="safe_guard",
                    description=feat.description or feat.sieve_test,
                    test=test,
                    spam_hits=s_hits,
                    ham_hits=h_hits,
                    is_safe_guard=True,
                )
            )
        else:
            # Explicit user-constructed Sieve features allow min_support = 1.
            if not s_hits:
                continue
            spam_cands.append(
                CandidatePredicate(
                    predicate_id=f"user_feat:{feat.feature_id}",
                    category="user_feature",
                    description=feat.description or feat.sieve_test,
                    test=test,
                    spam_hits=s_hits,
                    ham_hits=h_hits,
                    is_safe_guard=False,
                )
            )

    return spam_cands, guard_cands
