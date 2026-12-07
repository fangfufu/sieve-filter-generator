"""Tests for lossless RFC 5228 Sieve script merging."""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from sieve_filter_generator.deploy.merger import (
    BEGIN_MARKER,
    END_MARKER,
    build_unified_diff,
    detect_roundcube_format,
    merge_sieve_scripts,
)


def test_merge_preserves_vacation_variables_and_comments() -> None:
    existing = (
        "# User header comment\n"
        "/* block comment */\n"
        'require ["fileinto", "vacation", "variables"];\n\n'
        '# rule:[Vacation]\n'
        'if header :matches "Subject" "*urgent*" {\n'
        '    set "subj" "${1}";\n'
        '    vacation :days 7 "Out of office: ${subj}";\n'
        "}\n"
    )
    generated = (
        'require ["body", "fileinto", "regex"];\n\n'
        '# rule:[AutoSpam: Indicators]\n'
        'if address :domain :is "From" "spam.example" {\n'
        '    fileinto "Junk";\n'
        "    stop;\n"
        "}\n"
    )
    res = merge_sieve_scripts(existing, generated, position="top")
    assert res.used_roundcube_format is True
    assert res.had_existing_block is False
    assert "vacation" in res.merged_requires
    assert "variables" in res.merged_requires
    assert "regex" in res.merged_requires
    assert "body" in res.merged_requires
    assert "# User header comment" in res.merged_text
    assert 'vacation :days 7 "Out of office: ${subj}";' in res.merged_text
    assert BEGIN_MARKER in res.merged_text
    assert END_MARKER in res.merged_text

    # Top placement: managed block appears before user Vacation rule.
    assert res.merged_text.index(BEGIN_MARKER) < res.merged_text.index(
        "# rule:[Vacation]"
    )


def test_merge_updates_in_place_and_prunes_unused_managed_caps() -> None:
    existing = (
        'require ["vacation"];\n\n'
        '# rule:[Custom]\n'
        'if header :is "X-Tag" "keep" {\n'
        '    keep;\n'
        "}\n"
    )
    gen_v1 = (
        'require ["fileinto", "regex"];\n\n'
        'if header :regex "Subject" "^WIN [0-9]+" {\n'
        '    fileinto "Junk";\n'
        "    stop;\n"
        "}\n"
    )
    first = merge_sieve_scripts(existing, gen_v1, position="bottom")
    assert "regex" in first.merged_requires
    assert first.merged_text.index("# rule:[Custom]") < first.merged_text.index(
        BEGIN_MARKER
    )

    # Now update with a rule that no longer uses regex.
    gen_v2 = (
        'require ["fileinto"];\n\n'
        'if address :domain :is "From" "bad.example" {\n'
        '    fileinto "Junk";\n'
        "    stop;\n"
        "}\n"
    )
    second = merge_sieve_scripts(first.merged_text, gen_v2, position="top")
    assert second.had_existing_block is True
    assert "regex" not in second.merged_requires
    assert "vacation" in second.merged_requires
    assert "fileinto" in second.merged_requires
    assert "bad.example" in second.merged_text
    assert "^WIN [0-9]+" not in second.merged_text
    # In-place update preserves bottom position from first merge.
    assert second.merged_text.index(
        "# rule:[Custom]"
    ) < second.merged_text.index(BEGIN_MARKER)


def test_merge_roundcube_stripped_banner_fallback() -> None:
    # Simulate Roundcube re-saving the script and stripping our custom banner.
    resaved = (
        'require ["fileinto"];\n\n'
        '# rule:[AutoSpam: Indicators]\n'
        'if address :domain :is "From" "oldspam.example" {\n'
        '    fileinto "Junk";\n'
        "    stop;\n"
        "}\n\n"
        '# rule:[Keep Family]\n'
        'if address :domain :is "From" "family.example" {\n'
        "    keep;\n"
        "    stop;\n"
        "}\n"
    )
    new_gen = (
        'require ["fileinto"];\n\n'
        '# rule:[AutoSpam: Indicators]\n'
        'if address :domain :is "From" "newspam.example" {\n'
        '    fileinto "Junk";\n'
        "    stop;\n"
        "}\n"
    )
    res = merge_sieve_scripts(resaved, new_gen)
    assert res.had_existing_block is True
    assert "oldspam.example" not in res.merged_text
    assert "newspam.example" in res.merged_text
    assert "family.example" in res.merged_text
    assert detect_roundcube_format(res.merged_text) is True


def test_merge_empty_rules_removes_managed_block() -> None:
    existing = (
        'require ["fileinto", "regex"];\n\n'
        f"{BEGIN_MARKER}\n"
        "# managed-requires: fileinto, regex\n"
        'if header :regex "Subject" "foo" {\n'
        '    fileinto "Junk";\n'
        "}\n"
        f"{END_MARKER}\n\n"
        'if header :is "X-Keep" "1" {\n'
        "    keep;\n"
        "}\n"
    )
    empty_gen = "# No active rules selected.\n"
    res = merge_sieve_scripts(existing, empty_gen)
    assert BEGIN_MARKER not in res.merged_text
    assert "regex" not in res.merged_requires
    assert 'if header :is "X-Keep" "1"' in res.merged_text


def test_unified_diff_output() -> None:
    diff = build_unified_diff("a\nb\n", "a\nc\n")
    assert "-b\n" in diff
    assert "+c\n" in diff


@given(
    domain=st.from_regex(r"[a-z]{3,10}\.[a-z]{2,4}", fullmatch=True),
    pos=st.sampled_from(["top", "bottom"]),
)
def test_merge_is_idempotent(domain: str, pos: str) -> None:
    existing = (
        'require ["vacation"];\n\n'
        'if header :is "Subject" "ping" {\n'
        '    vacation "pong";\n'
        "}\n"
    )
    generated = (
        'require ["fileinto"];\n\n'
        f'if address :domain :is "From" "{domain}" {{\n'
        '    fileinto "Junk";\n'
        "    stop;\n"
        "}\n"
    )
    once = merge_sieve_scripts(
        existing,
        generated,
        position=pos,  # type: ignore[arg-type]
    )
    twice = merge_sieve_scripts(
        once.merged_text,
        generated,
        position=pos,  # type: ignore[arg-type]
    )
    assert once.merged_text == twice.merged_text
