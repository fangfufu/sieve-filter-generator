"""Background QThread workers for non-blocking IMAP and pipeline tasks."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from PySide6.QtCore import QThread, Signal

from sieve_filter_generator.ingest import (
    ImapClient,
    ImapConfig,
    ImapFolderInfo,
    NormalisedMessage,
    load_local_corpus,
)
from sieve_filter_generator.learner.validator import (
    PipelineConfig,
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
