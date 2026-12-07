"""Command-line interface for sieve-filter-generator."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import socket
import ssl
import sys
from datetime import date
from pathlib import Path
from typing import Any, cast

from sieve_filter_generator.config import (
    get_imap_password,
    get_sieve_password,
)
from sieve_filter_generator.deploy import (
    DeployFormat,
    DeployMode,
    ImapSweeper,
    ManageSieveClient,
    ManageSieveConfig,
    ManageSieveError,
    MergePosition,
    TlsMode,
    apply_deployment,
    prepare_deployment,
    probe_managesieve_capabilities,
)
from sieve_filter_generator.features.user_features import UserSieveFeature
from sieve_filter_generator.ingest import (
    ImapClient,
    ImapConfig,
    NormalisedMessage,
    load_local_corpus,
)
from sieve_filter_generator.learner.crafter import (
    evaluate_draft_rule,
    suggest_fp_fixes,
)
from sieve_filter_generator.learner.escaped import analyse_escaped_spam
from sieve_filter_generator.learner.optimiser import OptimiserConfig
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
from sieve_filter_generator.session import WorkbenchSession, build_actions
from sieve_filter_generator.sieve.capabilities import (
    SUPPORTED_EXTENSIONS,
    CapabilitySet,
    parse_managesieve_capabilities,
)
from sieve_filter_generator.sieve.parser import (
    SieveParseError,
    parse_script,
    parse_test,
)
from sieve_filter_generator.sieve.serialiser import OutputFormat
from sieve_filter_generator.sieve.simulator import execute_script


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


def _resolve_sieve_password(args: argparse.Namespace) -> str:
    env_name = getattr(args, "sieve_password_env", "SIEVE_GEN_SIEVE_PASSWORD")
    if getattr(args, "sieve_password_stdin", False):
        return sys.stdin.readline().rstrip("\r\n")
    env_val = os.environ.get(env_name)
    if env_val is not None:
        return env_val
    host = getattr(args, "sieve_host", "") or getattr(args, "host", "")
    port = getattr(args, "sieve_port", 4190)
    if not getattr(args, "sieve_host", "") and getattr(args, "port", None):
        port = args.port
    user = getattr(args, "sieve_user", "")
    stored = get_sieve_password(host, user, port)
    if stored is not None:
        return stored
    return getpass.getpass(
        f"ManageSieve password for {user}@{host}:{port}: "
    )


def _sieve_config_from_args(
    args: argparse.Namespace, *, require_auth: bool
) -> ManageSieveConfig:
    host = getattr(args, "sieve_host", "") or getattr(args, "host", "")
    port = getattr(args, "sieve_port", 4190)
    if not getattr(args, "sieve_host", "") and getattr(args, "port", None):
        port = args.port
    tls_mode = cast(TlsMode, getattr(args, "sieve_tls", "starttls"))
    user = getattr(args, "sieve_user", "")
    password = (
        _resolve_sieve_password(args) if (require_auth or user) else ""
    )
    return ManageSieveConfig(
        host=host,
        port=port,
        tls_mode=tls_mode,
        user=user,
        password=password,
    )


def _add_managesieve_args(
    parser: argparse.ArgumentParser, *, required: bool = True
) -> None:
    parser.add_argument(
        "--sieve-host",
        required=required,
        default="" if not required else argparse.SUPPRESS,
        help="ManageSieve server host.",
    )
    parser.add_argument("--sieve-port", type=int, default=4190)
    parser.add_argument(
        "--sieve-tls",
        choices=["starttls", "ssl", "none"],
        default="starttls",
    )
    parser.add_argument(
        "--sieve-user",
        required=required,
        default="" if not required else argparse.SUPPRESS,
        help="ManageSieve username.",
    )
    parser.add_argument(
        "--sieve-password-env",
        default="SIEVE_GEN_SIEVE_PASSWORD",
        help="Env var holding ManageSieve password.",
    )
    parser.add_argument(
        "--sieve-password-stdin",
        action="store_true",
        help="Read ManageSieve password from stdin.",
    )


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
    host = args.sieve_host or args.host
    if not host:
        print("Error: --sieve-host (or --host) is required.", file=sys.stderr)
        return 2
    cfg = _sieve_config_from_args(args, require_auth=bool(args.sieve_user))
    caps = probe_managesieve_capabilities(
        cfg, authenticate=bool(cfg.user and cfg.password)
    )
    for line in caps.raw_lines:
        print(line)
    supported = sorted(caps.to_capability_set().enabled)
    print("\nDetected supported extensions:", ", ".join(supported))
    return 0


def _cmd_list_scripts(args: argparse.Namespace) -> int:
    cfg = _sieve_config_from_args(args, require_auth=True)
    with ManageSieveClient(cfg) as client:
        for script in client.list_scripts():
            marker = " [ACTIVE]" if script.active else ""
            print(f"{script.name}{marker}")
    return 0


def _deploy_to_server(
    args: argparse.Namespace,
    *,
    std_text: str,
    rc_text: str | None,
) -> int:
    cfg = _sieve_config_from_args(args, require_auth=True)
    mode = cast(
        DeployMode,
        getattr(args, "sieve_mode", None) or getattr(args, "mode", "merge"),
    )
    script_name = str(
        getattr(args, "sieve_script_name", None)
        or getattr(args, "script_name", "sieve-filter-generator")
    )
    position = cast(
        MergePosition,
        getattr(args, "sieve_position", None)
        or getattr(args, "position", "top"),
    )
    no_activate = getattr(args, "sieve_no_activate", False) or getattr(
        args, "no_activate", False
    )
    deploy_fmt = cast(
        DeployFormat,
        getattr(args, "deploy_format", "auto") or "auto",
    )
    dry_run = getattr(args, "sieve_dry_run", False) or getattr(
        args, "dry_run", False
    )

    with ManageSieveClient(cfg) as client:
        plan = prepare_deployment(
            client,
            generated_standard=std_text,
            generated_roundcube=rc_text,
            deploy_mode=mode,
            deploy_format=deploy_fmt,
            script_name=script_name,
            position=position,
        )
        sys.stderr.write(
            f"Target script: {plan.target_name} (mode={plan.deploy_mode})\n"
        )
        if plan.diff_text:
            sys.stderr.write(plan.diff_text)
        else:
            sys.stderr.write("(No changes compared to remote script.)\n")

        if not plan.check_result.ok:
            sys.stderr.write(
                f"CHECKSCRIPT failed: {plan.check_result.diagnostics}\n"
            )
            return 1
        if dry_run:
            sys.stderr.write("Dry-run mode: no changes uploaded.\n")
            return 0
        outcome = apply_deployment(client, plan, activate=not no_activate)
        state = "activated" if outcome.activated else "uploaded (inactive)"
        sys.stderr.write(
            f"ManageSieve script {plan.target_name!r} {state}.\n"
        )
        if outcome.backup_entry is not None:
            sys.stderr.write(
                f"Backup saved: {outcome.backup_entry.script_path}\n"
            )
    return 0


def _cmd_deploy(args: argparse.Namespace) -> int:
    text = Path(args.script).read_text(encoding="utf-8")
    return _deploy_to_server(args, std_text=text, rc_text=None)


def _cmd_sweep(args: argparse.Namespace) -> int:
    script_text = Path(args.script).read_text(encoding="utf-8")
    script = parse_script(script_text)
    since_dt = date.fromisoformat(args.imap_since) if args.imap_since else None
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
    sweeper = ImapSweeper(cfg)
    candidates, skipped, scanned = sweeper.scan_folders(
        script,
        args.imap_folder,
        sent_folders=args.imap_sent_folder,
    )
    if skipped:
        sys.stderr.write(
            f"Skipped target folder(s): {', '.join(skipped)}\n"
        )
    sys.stderr.write(
        f"Scanned {scanned} message(s); matched {len(candidates)}.\n"
    )
    for cand in candidates[:50]:
        dest = cand.target_mailbox or ("DISCARD" if cand.is_discard else "KEEP")
        sys.stderr.write(
            f"  [{cand.folder} UID {cand.imap_uid}] -> {dest} | "
            f"{cand.message.subject()[:60]}\n"
        )
    if args.dry_run or not candidates:
        return 0
    if not args.yes:
        ans = input(
            f"Apply actions to {len(candidates)} message(s)? [y/N]: "
        ).strip()
        if ans.lower() not in {"y", "yes"}:
            sys.stderr.write("Sweep aborted.\n")
            return 0
    report = sweeper.execute_sweep(
        candidates,
        allow_discard=args.allow_discard,
        create_missing_folders=args.create_missing_folders,
    )
    sys.stderr.write(
        f"Moved: {report.moved_messages}, Flagged: {report.flagged_messages}, "
        f"Discarded: {report.discarded_messages}\n"
    )
    for err in report.errors:
        sys.stderr.write(f"Warning: {err}\n")
    return 1 if report.errors else 0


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


def _load_user_features(
    args: argparse.Namespace,
) -> tuple[UserSieveFeature, ...]:
    features: list[UserSieveFeature] = []
    fpath = getattr(args, "detection_features", "")
    if fpath:
        raw = json.loads(Path(fpath).read_text(encoding="utf-8"))
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, dict):
                    features.append(UserSieveFeature.from_dict(item))
    for idx, expr in enumerate(getattr(args, "suggest_feature", [])):
        features.append(
            UserSieveFeature(
                feature_id=f"cli_feat_{idx}",
                description=expr,
                sieve_test=expr,
                role="spam",
            )
        )
    for idx, expr in enumerate(getattr(args, "suggest_guard", [])):
        features.append(
            UserSieveFeature(
                feature_id=f"cli_guard_{idx}",
                description=expr,
                sieve_test=expr,
                role="safe_guard",
            )
        )
    return tuple(features)


def _load_custom_rules(args: argparse.Namespace) -> tuple[dict[str, Any], ...]:
    cpath = getattr(args, "custom_rules", "")
    if not cpath:
        return ()
    raw = json.loads(Path(cpath).read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return tuple(item for item in raw if isinstance(item, dict))
    return ()


def _print_escaped_report(
    session: WorkbenchSession, limit: int, *, stream: Any
) -> None:
    items, groups = analyse_escaped_spam(session)
    stream.write(
        f"\nEscaped spam: {len(items)}/{len(session.spam)} "
        f"({len(groups)} campaign group(s))\n"
    )
    for grp in groups[:limit]:
        stream.write(
            f"  - [{len(grp.spam_indices):3d}] {grp.campaign_key} "
            f"({grp.from_domain or '-'}) | {grp.top_reason} | "
            f"{grp.sample_subject[:55]}\n"
        )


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
        user_features=_load_user_features(args),
        custom_rules=_load_custom_rules(args),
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
    if args.show_escaped:
        _print_escaped_report(
            session, args.escaped_limit, stream=sys.stderr
        )
    if args.emit_visual_guide:
        script = session.build_sieve_script(output_format=fmt)
        sys.stderr.write("\n" + format_visual_guide(script))

    if args.deploy:
        try:
            deploy_rc = _deploy_to_server(
                args,
                std_text=session.serialise("standard"),
                rc_text=session.serialise("roundcube"),
            )
            if deploy_rc != 0:
                return deploy_rc
        except ManageSieveError as exc:
            sys.stderr.write(f"ManageSieve deployment error: {exc}\n")
            return 1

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
    if getattr(args, "show_escaped", False):
        escaped = [
            m
            for m in spam
            if not execute_script(script, m.to_sieve_view()).matched
        ]
        print(f"Escaped spam: {len(escaped)}/{len(spam)}")
        for msg in escaped[: getattr(args, "escaped_limit", 25)]:
            from_val = msg.headers.get("from", ("",))[0]
            print(f"  - {msg.uid} | {from_val} | {msg.subject()[:55]}")
    return 0


def _cmd_test_rule(args: argparse.Namespace) -> int:
    try:
        test = parse_test(args.test)
    except SieveParseError as exc:
        print(f"Sieve syntax error: {exc}", file=sys.stderr)
        return 2
    caps = _resolve_capabilities(args)
    spam, ham, _ = _load_corpora(args, include_body=caps.has("body"))
    if not spam or not ham:
        print(
            "Error: both spam and ham corpora must be non-empty.",
            file=sys.stderr,
        )
        return 2
    session = WorkbenchSession(
        spam=spam,
        ham=ham,
        capabilities=caps,
        candidates=[],
        selected_rules=[],
        actions=build_actions(capabilities=caps),
        optimiser_config=OptimiserConfig(),
    )
    report = evaluate_draft_rule(session, test)
    print(f"Spam hits: {len(report.total_spam_hits)}/{len(spam)}")
    print(f"Ham false positives: {len(report.ham_fp_indices)}/{len(ham)}")
    req = ", ".join(sorted(report.required_capabilities)) or "core"
    print(f"Required extensions: {req}")
    for warn in report.warnings:
        print(f"Warning: {warn}")
    for idx in report.ham_fp_indices[:15]:
        msg = ham[idx]
        from_val = msg.headers.get("from", ("",))[0]
        print(f"  FP: {msg.uid} | {from_val} | {msg.subject()[:55]}")
    if report.ham_fp_indices:
        fixes = suggest_fp_fixes(session, report, max_fixes=5)
        if fixes:
            print("Suggested fixes:")
            for fix in fixes:
                print(
                    f"  - {fix.description} "
                    f"(escaped={fix.resulting_escaped_gain}, "
                    f"fp={fix.resulting_ham_fp})"
                )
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
    gen.add_argument("--show-escaped", action="store_true")
    gen.add_argument("--escaped-limit", type=int, default=25)
    gen.add_argument("--custom-rules", default="")
    gen.add_argument("--detection-features", default="")
    gen.add_argument("--suggest-feature", action="append", default=[])
    gen.add_argument("--suggest-guard", action="append", default=[])
    gen.add_argument("--output", "-o", default="")
    gen.add_argument("--deploy", action="store_true")
    _add_managesieve_args(gen, required=False)
    gen.add_argument(
        "--sieve-mode", choices=["merge", "standalone"], default="merge"
    )
    gen.add_argument(
        "--deploy-format",
        choices=["auto", "standard", "roundcube"],
        default="auto",
    )
    gen.add_argument(
        "--sieve-script-name", default="sieve-filter-generator"
    )
    gen.add_argument(
        "--sieve-position", choices=["top", "bottom"], default="top"
    )
    gen.add_argument("--sieve-no-activate", action="store_true")
    gen.add_argument("--sieve-dry-run", action="store_true")

    ev = sub.add_parser("evaluate", help="Evaluate an existing .sieve script.")
    ev.add_argument("--script", required=True)
    ev.add_argument("--show-escaped", action="store_true")
    ev.add_argument("--escaped-limit", type=int, default=25)
    _add_corpus_args(ev)

    tr = sub.add_parser(
        "test-rule", help="Evaluate a single RFC 5228 Sieve test expression."
    )
    tr.add_argument("--test", required=True, help="Sieve test expression.")
    tr.add_argument("--extensions", default=None)
    tr.add_argument("--enable-extensions", default=None)
    tr.add_argument("--disable-extensions", default=None)
    tr.add_argument("--sieve-capabilities", default=None)
    _add_corpus_args(tr)

    lf = sub.add_parser("list-folders", help="List IMAP folders (read-only).")
    lf.add_argument("--imap-host", required=True)
    lf.add_argument("--imap-port", type=int, default=993)
    lf.add_argument("--imap-starttls", action="store_true")
    lf.add_argument("--imap-user", required=True)
    lf.add_argument("--imap-password-env", default="SIEVE_GEN_IMAP_PASSWORD")
    lf.add_argument("--imap-password-stdin", action="store_true")

    sub.add_parser("list-extensions", help="List supported Sieve extensions.")

    pr = sub.add_parser("probe", help="Query ManageSieve port 4190.")
    pr.add_argument("--host", default="")
    pr.add_argument("--port", type=int, default=4190)
    _add_managesieve_args(pr, required=False)

    ls = sub.add_parser(
        "list-scripts", help="List scripts on a ManageSieve server."
    )
    _add_managesieve_args(ls, required=True)

    dp = sub.add_parser(
        "deploy", help="Deploy a .sieve script to a ManageSieve server."
    )
    dp.add_argument("--script", required=True)
    _add_managesieve_args(dp, required=True)
    dp.add_argument("--mode", choices=["merge", "standalone"], default="merge")
    dp.add_argument("--script-name", default="sieve-filter-generator")
    dp.add_argument("--position", choices=["top", "bottom"], default="top")
    dp.add_argument("--no-activate", action="store_true")
    dp.add_argument("--dry-run", action="store_true")

    sw = sub.add_parser(
        "sweep", help="Retroactively apply a .sieve script to IMAP folders."
    )
    sw.add_argument("--script", required=True)
    sw.add_argument("--imap-host", required=True)
    sw.add_argument("--imap-port", type=int, default=993)
    sw.add_argument("--imap-starttls", action="store_true")
    sw.add_argument("--imap-user", required=True)
    sw.add_argument("--imap-password-env", default="SIEVE_GEN_IMAP_PASSWORD")
    sw.add_argument("--imap-password-stdin", action="store_true")
    sw.add_argument(
        "--imap-folder", action="append", required=True, help="Folder to sweep."
    )
    sw.add_argument("--imap-sent-folder", action="append", default=[])
    sw.add_argument("--imap-limit", type=int, default=2000)
    sw.add_argument("--imap-since", default="")
    sw.add_argument("--no-cache", action="store_true")
    sw.add_argument("--cache-dir", default="")
    sw.add_argument("--dry-run", action="store_true")
    sw.add_argument("--yes", "-y", action="store_true")
    sw.add_argument("--allow-discard", action="store_true")
    sw.add_argument("--create-missing-folders", action="store_true")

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
    if args.command == "list-scripts":
        return _cmd_list_scripts(args)
    if args.command == "deploy":
        return _cmd_deploy(args)
    if args.command == "sweep":
        return _cmd_sweep(args)
    if args.command == "list-folders":
        return _cmd_list_folders(args)
    if args.command == "generate":
        return _cmd_generate(args)
    if args.command == "evaluate":
        return _cmd_evaluate(args)
    if args.command == "test-rule":
        return _cmd_test_rule(args)
    if args.command == "gui":
        from sieve_filter_generator.gui.app import main as gui_main

        return gui_main()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
