"""Background QThread workers for non-blocking IMAP and pipeline tasks."""

from __future__ import annotations

import threading
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from PySide6.QtCore import QThread, Signal

from sieve_filter_generator.deploy import (
    BackupEntry,
    DeployFormat,
    DeploymentPlan,
    DeployMode,
    ImapSweeper,
    ManageSieveClient,
    ManageSieveConfig,
    MergePosition,
    SweepCandidate,
    apply_deployment,
    prepare_deployment,
    probe_managesieve_capabilities,
)
from sieve_filter_generator.features.user_features import UserSieveFeature
from sieve_filter_generator.ingest import (
    ImapClient,
    ImapConfig,
    ImapFolderInfo,
    NormalisedMessage,
    load_local_corpus,
)
from sieve_filter_generator.learner.validator import (
    PipelineConfig,
    rerun_cv_on_session,
    run_induction_pipeline,
)
from sieve_filter_generator.session import WorkbenchSession


@dataclass(frozen=True, slots=True)
class InductionJobSpec:
    """Parameters passed from the GUI to the background induction worker."""

    source_mode: str
    pipeline_config: PipelineConfig
    imap_host: str = ""
    imap_port: int = 993
    imap_starttls: bool = False
    imap_user: str = ""
    imap_password: str = ""
    imap_spam_folders: tuple[str, ...] = ()
    imap_ham_folders: tuple[str, ...] = ()
    imap_sent_folders: tuple[str, ...] = ()
    imap_limit: int = 2000
    imap_since: str = ""
    use_cache: bool = True
    local_spam_paths: tuple[str, ...] = ()
    local_ham_paths: tuple[str, ...] = ()
    local_sent_paths: tuple[str, ...] = ()


class FolderListWorker(QThread):
    """Fetch IMAP folder list in a background thread."""

    folders_loaded = Signal(list)
    error = Signal(str)

    def __init__(self, config: ImapConfig) -> None:
        super().__init__()
        self._config = config

    def run(self) -> None:
        try:
            with ImapClient(self._config) as client:
                folders: list[ImapFolderInfo] = client.list_folders()
            self.folders_loaded.emit(folders)
        except Exception as exc:
            self.error.emit(str(exc))


class InductionWorker(QThread):
    """Run corpus loading, cross-validation, and MILP selection off-thread."""

    progress = Signal(str, int, int)
    completed = Signal(object)
    cancelled = Signal()
    error = Signal(str)

    def __init__(self, spec: InductionJobSpec) -> None:
        super().__init__()
        self._spec = spec
        self._cancel_event = threading.Event()

    def request_cancel(self) -> None:
        """Signal cooperative cancellation to IMAP fetch and CV loops."""
        self._cancel_event.set()

    def run(self) -> None:
        try:
            include_body = self._spec.pipeline_config.capabilities.has("body")
            spam: list[NormalisedMessage] = []
            ham: list[NormalisedMessage] = []
            sent: list[NormalisedMessage] = []

            if self._spec.source_mode == "imap":
                since_dt = (
                    date.fromisoformat(self._spec.imap_since)
                    if self._spec.imap_since
                    else None
                )
                cfg = ImapConfig(
                    host=self._spec.imap_host,
                    port=self._spec.imap_port,
                    use_starttls=self._spec.imap_starttls,
                    user=self._spec.imap_user,
                    password=self._spec.imap_password,
                    limit=self._spec.imap_limit,
                    since_date=since_dt,
                    use_cache=self._spec.use_cache,
                )
                with ImapClient(cfg) as client:
                    for folder in self._spec.imap_spam_folders:
                        if self._cancel_event.is_set():
                            self.cancelled.emit()
                            return
                        spam.extend(
                            client.fetch_folder(
                                folder,
                                label="spam",
                                include_body=include_body,
                                progress_cb=lambda d, t, n: self.progress.emit(
                                    f"IMAP spam: {n}", d, t
                                ),
                                cancel_event=self._cancel_event,
                            )
                        )
                    for folder in self._spec.imap_ham_folders:
                        if self._cancel_event.is_set():
                            self.cancelled.emit()
                            return
                        ham.extend(
                            client.fetch_folder(
                                folder,
                                label="ham",
                                include_body=include_body,
                                progress_cb=lambda d, t, n: self.progress.emit(
                                    f"IMAP ham: {n}", d, t
                                ),
                                cancel_event=self._cancel_event,
                            )
                        )
                    for folder in self._spec.imap_sent_folders:
                        if self._cancel_event.is_set():
                            self.cancelled.emit()
                            return
                        sent.extend(
                            client.fetch_folder(
                                folder,
                                label="ham",
                                include_body=False,
                                headers_only_fields=("TO", "CC", "BCC"),
                                progress_cb=lambda d, t, n: self.progress.emit(
                                    f"IMAP sent: {n}", d, t
                                ),
                                cancel_event=self._cancel_event,
                            )
                        )
            else:
                spam = load_local_corpus(
                    [Path(p) for p in self._spec.local_spam_paths],
                    label="spam",
                    include_body=include_body,
                    progress_cb=lambda d, t, n: self.progress.emit(
                        f"Local spam: {n}", d, t
                    ),
                    cancel_event=self._cancel_event,
                )
                ham = load_local_corpus(
                    [Path(p) for p in self._spec.local_ham_paths],
                    label="ham",
                    include_body=include_body,
                    progress_cb=lambda d, t, n: self.progress.emit(
                        f"Local ham: {n}", d, t
                    ),
                    cancel_event=self._cancel_event,
                )
                if self._spec.local_sent_paths:
                    sent = load_local_corpus(
                        [Path(p) for p in self._spec.local_sent_paths],
                        label="ham",
                        include_body=False,
                        cancel_event=self._cancel_event,
                    )

            if self._cancel_event.is_set():
                self.cancelled.emit()
                return

            if not spam or not ham:
                self.error.emit(
                    "Both spam and ham corpora must contain at least "
                    "one message."
                )
                return

            session: WorkbenchSession = run_induction_pipeline(
                spam,
                ham,
                config=self._spec.pipeline_config,
                sent_messages=sent,
                progress_cb=lambda st, d, t: self.progress.emit(st, d, t),
                cancel_event=self._cancel_event,
            )
            if self._cancel_event.is_set():
                self.cancelled.emit()
                return
            self.completed.emit(session)
        except Exception as exc:
            self.error.emit(str(exc))


class RerunCvWorker(QThread):
    """Re-run k-fold cross-validation on an already-loaded session."""

    progress = Signal(str, int, int)
    completed = Signal(object)
    cancelled = Signal()
    error = Signal(str)

    def __init__(
        self,
        session: WorkbenchSession,
        user_features: list[UserSieveFeature],
    ) -> None:
        super().__init__()
        self._session = session
        self._user_features = list(user_features)
        self._cancel_event = threading.Event()

    def request_cancel(self) -> None:
        """Signal cooperative cancellation."""
        self._cancel_event.set()

    def run(self) -> None:
        try:
            updated = rerun_cv_on_session(
                self._session,
                user_features=self._user_features,
                progress_cb=lambda st, d, t: self.progress.emit(st, d, t),
                cancel_event=self._cancel_event,
            )
            if self._cancel_event.is_set():
                self.cancelled.emit()
                return
            self.completed.emit(updated)
        except Exception as exc:
            self.error.emit(str(exc))


class ManageSieveProbeWorker(QThread):
    """Probe ManageSieve capabilities off-thread."""

    capabilities_loaded = Signal(object)
    error = Signal(str)

    def __init__(
        self, config: ManageSieveConfig, *, authenticate: bool = False
    ) -> None:
        super().__init__()
        self._config = config
        self._authenticate = authenticate

    def run(self) -> None:
        try:
            caps = probe_managesieve_capabilities(
                self._config, authenticate=self._authenticate
            )
            self.capabilities_loaded.emit(caps)
        except Exception as exc:
            self.error.emit(str(exc))


class ManageSievePrepareWorker(QThread):
    """Prepare ManageSieve merge/upload plan and run CHECKSCRIPT off-thread."""

    plan_ready = Signal(object)
    error = Signal(str)

    def __init__(
        self,
        config: ManageSieveConfig,
        *,
        generated_standard: str,
        generated_roundcube: str | None,
        deploy_mode: DeployMode,
        deploy_format: DeployFormat = "auto",
        script_name: str,
        position: MergePosition,
    ) -> None:
        super().__init__()
        self._config = config
        self._generated_standard = generated_standard
        self._generated_roundcube = generated_roundcube
        self._deploy_mode = deploy_mode
        self._deploy_format: DeployFormat = deploy_format
        self._script_name = script_name
        self._position = position

    def run(self) -> None:
        try:
            with ManageSieveClient(self._config) as client:
                plan = prepare_deployment(
                    client,
                    generated_standard=self._generated_standard,
                    generated_roundcube=self._generated_roundcube,
                    deploy_mode=self._deploy_mode,
                    deploy_format=self._deploy_format,
                    script_name=self._script_name,
                    position=self._position,
                )
            self.plan_ready.emit(plan)
        except Exception as exc:
            self.error.emit(str(exc))


class ManageSieveApplyWorker(QThread):
    """Back up prior script, upload, and activate on ManageSieve."""

    applied = Signal(object)
    error = Signal(str)

    def __init__(
        self,
        config: ManageSieveConfig,
        plan: DeploymentPlan,
        *,
        activate: bool = True,
    ) -> None:
        super().__init__()
        self._config = config
        self._plan = plan
        self._activate = activate

    def run(self) -> None:
        try:
            with ManageSieveClient(self._config) as client:
                outcome = apply_deployment(
                    client, self._plan, activate=self._activate
                )
            self.applied.emit(outcome)
        except Exception as exc:
            self.error.emit(str(exc))


class ManageSieveRestoreWorker(QThread):
    """Restore a local backup script onto the ManageSieve server."""

    restored = Signal(str)
    error = Signal(str)

    def __init__(
        self, config: ManageSieveConfig, entry: BackupEntry
    ) -> None:
        super().__init__()
        self._config = config
        self._entry = entry

    def run(self) -> None:
        try:
            content = self._entry.read_script()
            with ManageSieveClient(self._config) as client:
                chk = client.check_script(content)
                if not chk.ok:
                    raise RuntimeError(
                        f"Backup CHECKSCRIPT failed: {chk.diagnostics}"
                    )
                client.put_script(self._entry.script_name, content)
                if self._entry.was_active:
                    client.set_active(self._entry.script_name)
            self.restored.emit(self._entry.script_name)
        except Exception as exc:
            self.error.emit(str(exc))


class ImapSweepScanWorker(QThread):
    """Run read-only IMAP sweep scan off-thread."""

    progress = Signal(str, int, int)
    scan_completed = Signal(list, tuple, int)
    cancelled = Signal()
    error = Signal(str)

    def __init__(
        self,
        config: ImapConfig,
        script_text: str,
        folders: Sequence[str],
        *,
        sent_folders: Sequence[str] = (),
        confirmed_ham_uids: frozenset[str] = frozenset(),
    ) -> None:
        super().__init__()
        self._config = config
        self._script_text = script_text
        self._folders = tuple(folders)
        self._sent_folders = tuple(sent_folders)
        self._confirmed_ham_uids = confirmed_ham_uids
        self._cancel_event = threading.Event()

    def request_cancel(self) -> None:
        """Signal cooperative cancellation to the IMAP scan."""
        self._cancel_event.set()

    def run(self) -> None:
        try:
            from sieve_filter_generator.sieve.parser import parse_script

            script = parse_script(self._script_text)
            sweeper = ImapSweeper(self._config)
            candidates, skipped, scanned = sweeper.scan_folders(
                script,
                self._folders,
                sent_folders=self._sent_folders,
                confirmed_ham_uids=self._confirmed_ham_uids,
                progress_cb=lambda d, t, n: self.progress.emit(
                    f"Scanning {n}", d, t
                ),
                cancel_event=self._cancel_event,
            )
            if self._cancel_event.is_set():
                self.cancelled.emit()
                return
            self.scan_completed.emit(candidates, skipped, scanned)
        except Exception as exc:
            self.error.emit(str(exc))


class ImapSweepApplyWorker(QThread):
    """Apply approved IMAP sweep moves/flags off-thread."""

    progress = Signal(str, int, int)
    sweep_completed = Signal(object)
    error = Signal(str)

    def __init__(
        self,
        config: ImapConfig,
        candidates: Sequence[SweepCandidate],
        *,
        allow_discard: bool = False,
        create_missing_folders: bool = False,
    ) -> None:
        super().__init__()
        self._config = config
        self._candidates = tuple(candidates)
        self._allow_discard = allow_discard
        self._create_missing_folders = create_missing_folders
        self._cancel_event = threading.Event()

    def request_cancel(self) -> None:
        """Signal cooperative cancellation."""
        self._cancel_event.set()

    def run(self) -> None:
        try:
            sweeper = ImapSweeper(self._config)
            report = sweeper.execute_sweep(
                self._candidates,
                allow_discard=self._allow_discard,
                create_missing_folders=self._create_missing_folders,
                progress_cb=lambda d, t, n: self.progress.emit(
                    f"Sweeping {n}", d, t
                ),
                cancel_event=self._cancel_event,
            )
            self.sweep_completed.emit(report)
        except Exception as exc:
            self.error.emit(str(exc))
