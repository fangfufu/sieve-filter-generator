"""End-to-end tests for cross-validation, simulator parity, and CLI."""

from __future__ import annotations

from pathlib import Path

from sieve_filter_generator.cli import main as cli_main


def _write_corpus(root: Path) -> tuple[Path, Path]:
    spam_dir = root / "spam"
    ham_dir = root / "ham"
    spam_dir.mkdir()
    ham_dir.mkdir()

    for i in range(10):
        domain = "alpha.example.top" if i < 5 else "beta.example.biz"
        (spam_dir / f"s{i}.eml").write_bytes(
            (
                f"From: promo{i}@{domain}\r\n"
                f"Subject: Claim reward #{i}\r\n"
                f"Message-ID: <s{i}@{domain}>\r\n"
                f"Authentication-Results: mx; dmarc=fail\r\n\r\n"
                f"Urgent bonus awaiting you."
            ).encode()
        )

    for i in range(10):
        (ham_dir / f"h{i}.eml").write_bytes(
            (
                f"From: colleague{i}@partner.org\r\n"
                f"Subject: Weekly sync #{i}\r\n"
                f"Message-ID: <h{i}@partner.org>\r\n"
                f"Authentication-Results: mx; dmarc=pass\r\n\r\n"
                f"Agenda for Tuesday."
            ).encode()
        )
    return spam_dir, ham_dir


def test_cli_generate_and_evaluate_round_trip(
    tmp_path: Path, capsys: object
) -> None:
    spam_dir, ham_dir = _write_corpus(tmp_path)
    out_sieve = tmp_path / "filter.sieve"

    rc = cli_main(
        [
            "generate",
            "--spam",
            str(spam_dir),
            "--ham",
            str(ham_dir),
            "--format",
            "roundcube",
            "--emit-visual-guide",
            "--cv-folds",
            "2",
            "--min-support",
            "2",
            "--output",
            str(out_sieve),
        ]
    )
    assert rc == 0
    assert out_sieve.exists()
    content = out_sieve.read_text(encoding="utf-8")
    assert "# rule:[" in content
    assert 'fileinto "Junk";' in content

    rc_eval = cli_main(
        [
            "evaluate",
            "--script",
            str(out_sieve),
            "--spam",
            str(spam_dir),
            "--ham",
            str(ham_dir),
        ]
    )
    assert rc_eval == 0


def test_cli_list_extensions() -> None:
    assert cli_main(["list-extensions"]) == 0
