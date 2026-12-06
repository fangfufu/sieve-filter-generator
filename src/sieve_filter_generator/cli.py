"""Command-line interface for sieve-filter-generator."""

from __future__ import annotations

import argparse
import getpass
import os
import socket
import ssl
import sys
from datetime import date
from pathlib import Path

from sieve_filter_generator.config import get_imap_password
from sieve_filter_generator.ingest import (
    ImapClient,
    ImapConfig,
    NormalisedMessage,
    load_local_corpus,
)
from sieve_filter_generator.learner.validator import (
    PipelineConfig,
    run_induction_pipeline,
)
from sieve_filter_generator.reporting import (
    format_audit_report,
    format_visual_guide,
    verify_script_against_corpora,
    verify_session_with_simulator,
)
from sieve_filter_generator.sieve.capabilities import (
    SUPPORTED_EXTENSIONS,
    CapabilitySet,
    parse_managesieve_capabilities,
)
from sieve_filter_generator.sieve.parser import parse_script
from sieve_filter_generator.sieve.serialiser import OutputFormat


def probe_managesieve(host: str, port: int = 4190, timeout: float = 8.0) -> str:
    """Connect to ManageSieve, upgrade via STARTTLS, and read caps."""
    banner_lines: list[str] = []
    with socket.create_connection((host, port), timeout=timeout) as sock:
        reader = sock.makefile("r", encoding="utf-8", errors="replace")
        while True:
            line = reader.readline()
            if not line:
                break
            banner_lines.append(line.rstrip("\r\n"))
            if line.startswith("OK") or line.startswith("NO"):
                break
        if any('"STARTTLS"' in ln for ln in banner_lines):
            sock.sendall(b"STARTTLS\r\n")
            resp = reader.readline()
            if resp.startswith("OK"):
                ctx = ssl.create_default_context()
                tls_sock = ctx.wrap_socket(sock, server_hostname=host)
                tls_reader = tls_sock.makefile(
                    "r", encoding="utf-8", errors="replace"
                )
                banner_lines.clear()
                while True:
                    line = tls_reader.readline()
                    if not line:
                        break
                    banner_lines.append(line.rstrip("\r\n"))
                    if line.startswith("OK") or line.startswith("NO"):
                        break
                tls_sock.sendall(b"LOGOUT\r\n")
                return "\n".join(banner_lines)
        sock.sendall(b"LOGOUT\r\n")
    return "\n".join(banner_lines)


def _resolve_imap_password(args: argparse.Namespace) -> str:
    env_name = getattr(args, "imap_password_env", "SIEVE_GEN_IMAP_PASSWORD")
    if getattr(args, "imap_password_stdin", False):
        return sys.stdin.readline().rstrip("\r\n")
    env_val = os.environ.get(env_name)
    if env_val is not None:
        return env_val
    stored = get_imap_password(args.imap_host, args.imap_user)
    if stored is not None:
        return stored
    return getpass.getpass(
        f"IMAP password for {args.imap_user}@{args.imap_host}: "
    )


def _resolve_capabilities(args: argparse.Namespace) -> CapabilitySet:
    if getattr(args, "sieve_capabilities", None):
        return parse_managesieve_capabilities(args.sieve_capabilities)
    replace = (
        [x.strip() for x in args.extensions.split(",") if x.strip()]
        if getattr(args, "extensions", None)
        else None
    )
    enable = (
        [x.strip() for x in args.enable_extensions.split(",") if x.strip()]
        if getattr(args, "enable_extensions", None)
        else ()
    )
    disable = (
        [x.strip() for x in args.disable_extensions.split(",") if x.strip()]
        if getattr(args, "disable_extensions", None)
        else ()
    )
    return CapabilitySet.with_overrides(
        replace=replace,
        enable=enable,
        disable=disable,
    )


def _add_corpus_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--spam",
        action="append",
        default=[],
        help="Local spam path (.eml dir, Maildir, or mbox). Repeatable.",
    )
    parser.add_argument(
        "--ham",
        action="append",
        default=[],
        help="Local ham path (.eml dir, Maildir, or mbox). Repeatable.",
    )
    parser.add_argument(
        "--sent",
        action="append",
        default=[],
        help="Optional local Sent mail path for correspondent trust.",
    )
    parser.add_argument("--imap-host", default="", help="IMAP server host.")
    parser.add_argument("--imap-port", type=int, default=993)
    parser.add_argument("--imap-starttls", action="store_true")
    parser.add_argument("--imap-user", default="", help="IMAP username.")
    parser.add_argument(
        "--imap-password-env",
        default="SIEVE_GEN_IMAP_PASSWORD",
        help="Env var holding IMAP password.",
    )
    parser.add_argument(
        "--imap-password-stdin",
        action="store_true",
        help="Read IMAP password from stdin.",
    )
    parser.add_argument(
        "--imap-spam-folder",
        action="append",
        default=[],
        help="IMAP spam folder name. Repeatable.",
    )
    parser.add_argument(
        "--imap-ham-folder",
        action="append",
        default=[],
        help="IMAP ham folder name. Repeatable.",
    )
    parser.add_argument(
        "--imap-sent-folder",
        action="append",
        default=[],
        help="Optional IMAP Sent folder for correspondent trust.",
    )
    parser.add_argument("--imap-limit", type=int, default=2000)
    parser.add_argument("--imap-since", default="", help="YYYY-MM-DD cutoff.")
    parser.add_argument("--no-cache", action="store_true")
    parser.add_argument("--cache-dir", default="")


def _load_corpora(
    args: argparse.Namespace,
    *,
    include_body: bool,
) -> tuple[
    list[NormalisedMessage], list[NormalisedMessage], list[NormalisedMessage]
]:
    spam: list[NormalisedMessage] = []
    ham: list[NormalisedMessage] = []
    sent: list[NormalisedMessage] = []

    if args.spam:
        spam.extend(
            load_local_corpus(
                args.spam, label="spam", include_body=include_body
            )
        )
    if args.ham:
        ham.extend(
            load_local_corpus(
                args.ham, label="ham", include_body=include_body
            )
        )
    if args.sent:
        sent.extend(
            load_local_corpus(args.sent, label="ham", include_body=False)
        )

    if args.imap_host and (
        args.imap_spam_folder or args.imap_ham_folder or args.imap_sent_folder
    ):
        since_dt = (
            date.fromisoformat(args.imap_since) if args.imap_since else None
        )
        cfg = ImapConfig(
            host=args.imap_host,
            port=args.imap_port,
            use_starttls=args.imap_starttls,
            user=args.imap_user,
            password=_resolve_imap_password(args),
            limit=args.imap_limit,
            since_date=since_dt,
            use_cache=not args.no_cache,
            cache_dir=Path(args.cache_dir) if args.cache_dir else None,
        )
        with ImapClient(cfg) as client:
            for folder in args.imap_spam_folder:
                spam.extend(
                    client.fetch_folder(
                        folder, label="spam", include_body=include_body
                    )
                )
            for folder in args.imap_ham_folder:
                ham.extend(
                    client.fetch_folder(
                        folder, label="ham", include_body=include_body
                    )
                )
            for folder in args.imap_sent_folder:
                sent.extend(
                    client.fetch_folder(
                        folder,
                        label="ham",
                        include_body=False,
                        headers_only_fields=("TO", "CC", "BCC"),
                    )
                )
    return spam, ham, sent


def _cmd_list_extensions() -> int:
    print("Supported Sieve extensions:")
    for spec in SUPPORTED_EXTENSIONS.values():
        state = "default" if spec.default_enabled else "optional"
        print(
            f"  - {spec.name:28s} [{state:8s}] ({spec.rfc}) "
            f"{spec.description}"
        )
    return 0


def _cmd_probe(args: argparse.Namespace) -> int:
    output = probe_managesieve(args.host, args.port)
    print(output)
    caps = parse_managesieve_capabilities(output)
    print("\nDetected supported extensions:", ", ".join(sorted(caps.enabled)))
    return 0


def _cmd_list_folders(args: argparse.Namespace) -> int:
    cfg = ImapConfig(
        host=args.imap_host,
        port=args.imap_port,
        use_starttls=args.imap_starttls,
        user=args.imap_user,
        password=_resolve_imap_password(args),
    )
    with ImapClient(cfg) as client:
        for folder in client.list_folders():
            cnt = (
                str(folder.message_count)
                if folder.message_count is not None
                else "?"
            )
            flags = " ".join(folder.flags)
            print(f"{folder.name:35s} msgs={cnt:6s} {flags}")
    return 0


def _cmd_generate(args: argparse.Namespace) -> int:
    caps = _resolve_capabilities(args)
    spam, ham, sent = _load_corpora(args, include_body=caps.has("body"))
    if not spam or not ham:
        print(
            "Error: both spam and ham corpora must be non-empty.",
            file=sys.stderr,
        )
        return 2

    cfg = PipelineConfig(
        capabilities=caps,
        action_kind=args.action,
        target_folder=args.folder,
        mark_read=args.mark_read,
        max_fp=args.max_fp,
        min_support=args.min_support,
        max_rules=args.max_rules,
        cv_folds=args.cv_folds,
        ignore_upstream_spam_headers=args.ignore_upstream_spam_headers,
        leaked_spam_uids=frozenset(args.exclude_ham_id),
    )
    session = run_induction_pipeline(
        spam,
        ham,
        config=cfg,
        sent_messages=sent,
    )
    fmt: OutputFormat = args.format
    sieve_text = session.serialise(output_format=fmt)
    audit = verify_session_with_simulator(session, output_format=fmt)

    if args.output:
        Path(args.output).write_text(sieve_text, encoding="utf-8")
    else:
        sys.stdout.write(sieve_text)

    sys.stderr.write(format_audit_report(session, audit))
    if args.emit_visual_guide:
        script = session.build_sieve_script(output_format=fmt)
        sys.stderr.write("\n" + format_visual_guide(script))

    return 0 if audit.drift_count == 0 else 1


def _cmd_evaluate(args: argparse.Namespace) -> int:
    script_text = Path(args.script).read_text(encoding="utf-8")
    script = parse_script(script_text)
    spam, ham, _ = _load_corpora(args, include_body=True)
    if not spam or not ham:
        print(
            "Error: both spam and ham corpora must be non-empty.",
            file=sys.stderr,
        )
        return 2
    audit = verify_script_against_corpora(script, spam, ham)
    print(
        f"Spam caught: {audit.caught_spam}/{audit.total_spam} "
        f"({audit.spam_recall * 100:.1f}%)"
    )
    print(f"Ham false positives: {audit.ham_fp}/{audit.total_ham}")
    if audit.fp_uids:
        print("FP UIDs:", ", ".join(audit.fp_uids[:20]))
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argparse parser."""
    parser = argparse.ArgumentParser(
        prog="sieve-gen",
        description="Induce compact RFC 5228 Sieve spam filters.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="Generate a .sieve spam filter.")
    _add_corpus_args(gen)
    gen.add_argument("--extensions", default=None)
    gen.add_argument("--enable-extensions", default=None)
    gen.add_argument("--disable-extensions", default=None)
    gen.add_argument("--sieve-capabilities", default=None)
    gen.add_argument(
        "--format",
        choices=["standard", "roundcube"],
        default="standard",
    )
    gen.add_argument("--emit-visual-guide", action="store_true")
    gen.add_argument(
        "--action",
        choices=["fileinto", "discard", "keep"],
        default="fileinto",
    )
    gen.add_argument("--folder", default="Junk")
    gen.add_argument("--mark-read", action="store_true")
    gen.add_argument("--max-fp", type=int, default=0)
    gen.add_argument("--min-support", type=int, default=3)
    gen.add_argument("--max-rules", type=int, default=40)
    gen.add_argument("--cv-folds", type=int, default=5)
    gen.add_argument("--ignore-upstream-spam-headers", action="store_true")
    gen.add_argument("--exclude-ham-id", action="append", default=[])
    gen.add_argument("--output", "-o", default="")

    ev = sub.add_parser("evaluate", help="Evaluate an existing .sieve script.")
    ev.add_argument("--script", required=True)
    _add_corpus_args(ev)

    lf = sub.add_parser("list-folders", help="List IMAP folders (read-only).")
    lf.add_argument("--imap-host", required=True)
    lf.add_argument("--imap-port", type=int, default=993)
    lf.add_argument("--imap-starttls", action="store_true")
    lf.add_argument("--imap-user", required=True)
    lf.add_argument("--imap-password-env", default="SIEVE_GEN_IMAP_PASSWORD")
    lf.add_argument("--imap-password-stdin", action="store_true")

    sub.add_parser("list-extensions", help="List supported Sieve extensions.")

    pr = sub.add_parser("probe", help="Query ManageSieve port 4190.")
    pr.add_argument("--host", required=True)
    pr.add_argument("--port", type=int, default=4190)

    sub.add_parser("gui", help="Launch the PySide6 desktop workbench.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "list-extensions":
        return _cmd_list_extensions()
    if args.command == "probe":
        return _cmd_probe(args)
    if args.command == "list-folders":
        return _cmd_list_folders(args)
    if args.command == "generate":
        return _cmd_generate(args)
    if args.command == "evaluate":
        return _cmd_evaluate(args)
    if args.command == "gui":
        from sieve_filter_generator.gui.app import main as gui_main

        return gui_main()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
