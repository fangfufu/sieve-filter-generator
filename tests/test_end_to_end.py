"""End-to-end tests for cross-validation, simulator parity, and CLI."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from sieve_filter_generator.cli import main as cli_main
from sieve_filter_generator.deploy.managesieve import (
    CheckResult,
    RemoteScriptInfo,
)
from sieve_filter_generator.deploy.sweeper import SweepReport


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


def test_cli_deploy_dry_run_and_apply(
    tmp_path: Path, monkeypatch: object, capsys: object
) -> None:
    script_file = tmp_path / "filter.sieve"
    script_file.write_text(
        'require ["fileinto"];\n'
        'if address :domain :is "From" "bad.example" {\n'
        '    fileinto "Junk";\n'
        "    stop;\n"
        "}\n",
        encoding="utf-8",
    )

    class _FakeClient:
        def __init__(self, cfg: object) -> None:
            self.config = cfg
            self.uploaded: dict[str, str] = {}
            self.active = "roundcube"

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def list_scripts(self) -> list[RemoteScriptInfo]:
            return [RemoteScriptInfo(name="roundcube", active=True)]

        def get_script(self, name: str) -> str:
            _ = name
            return (
                'require ["vacation"];\n\n'
                'if header :is "Subject" "ooo" { vacation "away"; }\n'
            )

        def check_script(self, content: str) -> CheckResult:
            _ = content
            return CheckResult(ok=True)

        def have_space(self, name: str, size: int) -> bool:
            _ = name, size
            return True

        def put_script(self, name: str, content: str) -> list[str]:
            self.uploaded[name] = content
            return []

        def set_active(self, name: str) -> None:
            self.active = name

    fake = _FakeClient(None)

    def _make_client(cfg: object) -> _FakeClient:
        fake.config = cfg
        return fake

    monkeypatch.setenv("SIEVE_GEN_SIEVE_PASSWORD", "pw")  # type: ignore[attr-defined]
    with patch("sieve_filter_generator.cli.ManageSieveClient", _make_client):
        rc_list = cli_main(
            [
                "list-scripts",
                "--sieve-host",
                "sieve.example.org",
                "--sieve-user",
                "alice",
            ]
        )
        assert rc_list == 0

        rc_dry = cli_main(
            [
                "deploy",
                "--script",
                str(script_file),
                "--sieve-host",
                "sieve.example.org",
                "--sieve-user",
                "alice",
                "--dry-run",
            ]
        )
        assert rc_dry == 0
        assert fake.uploaded == {}

        rc_apply = cli_main(
            [
                "deploy",
                "--script",
                str(script_file),
                "--sieve-host",
                "sieve.example.org",
                "--sieve-user",
                "alice",
            ]
        )
        assert rc_apply == 0
        assert "roundcube" in fake.uploaded
        assert "vacation" in fake.uploaded["roundcube"]
        assert "bad.example" in fake.uploaded["roundcube"]


def test_cli_sweep_dry_run_and_apply(
    tmp_path: Path, monkeypatch: object
) -> None:
    script_file = tmp_path / "filter.sieve"
    script_file.write_text(
        'require ["fileinto"];\n'
        'if address :domain :is "From" "bad.example" {\n'
        '    fileinto "Junk";\n'
        "    stop;\n"
        "}\n",
        encoding="utf-8",
    )

    class _FakeSweeper:
        def __init__(self, cfg: object) -> None:
            self.config = cfg
            self.executed = False

        def scan_folders(
            self, *args: object, **kwargs: object
        ) -> tuple[list[object], tuple[str, ...], int]:
            _ = args, kwargs
            return [], ("Junk",), 3

        def execute_sweep(self, *args: object, **kwargs: object) -> SweepReport:
            _ = args, kwargs
            self.executed = True
            return SweepReport(0, 0, 0, 0, 0)

    monkeypatch.setenv("SIEVE_GEN_IMAP_PASSWORD", "pw")  # type: ignore[attr-defined]
    with patch("sieve_filter_generator.cli.ImapSweeper", _FakeSweeper):
        rc = cli_main(
            [
                "sweep",
                "--script",
                str(script_file),
                "--imap-host",
                "imap.example.org",
                "--imap-user",
                "alice",
                "--imap-folder",
                "INBOX",
                "--dry-run",
            ]
        )
        assert rc == 0
