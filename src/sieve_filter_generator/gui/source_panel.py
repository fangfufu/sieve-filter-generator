"""Left sidebar for profiles, IMAP/local sources, extensions, and tuning."""

from __future__ import annotations

from typing import Any, cast

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sieve_filter_generator.config import (
    Profile,
    ProfileStore,
    delete_imap_password,
    delete_sieve_password,
    get_imap_password,
    get_sieve_password,
    set_imap_password,
    set_sieve_password,
)
from sieve_filter_generator.deploy import (
    DeployFormat,
    DeployMode,
    ManageSieveCapabilities,
    ManageSieveConfig,
    MergePosition,
    TlsMode,
)
from sieve_filter_generator.features.user_features import UserSieveFeature
from sieve_filter_generator.gui.worker import (
    FolderListWorker,
    InductionJobSpec,
    ManageSieveProbeWorker,
)
from sieve_filter_generator.ingest import ImapConfig, ImapFolderInfo
from sieve_filter_generator.learner.validator import PipelineConfig
from sieve_filter_generator.sieve.capabilities import (
    DEFAULT_EXTENSIONS,
    SUPPORTED_EXTENSIONS,
    CapabilitySet,
)


class SourceConfigPanel(QWidget):
    """Configuration sidebar emitting InductionJobSpec on Generate."""

    generate_requested = Signal(object)
    cancel_requested = Signal()
    user_features_loaded = Signal(list)

    def __init__(
        self,
        profile_store: ProfileStore | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._store = profile_store or ProfileStore()
        self._folder_worker: FolderListWorker | None = None
        self._probe_worker: ManageSieveProbeWorker | None = None
        self._leaked_spam_ids: list[str] = []
        self._custom_rules: list[dict[str, Any]] = []
        self._user_features: list[UserSieveFeature] = []
        self._fp_confirm_threshold: int | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        container = QWidget(scroll)
        layout = QVBoxLayout(container)

        layout.addWidget(self._build_profile_group())
        layout.addWidget(self._build_source_tabs())
        layout.addWidget(self._build_managesieve_group())
        layout.addWidget(self._build_extensions_group())
        layout.addWidget(self._build_tuning_group())
        layout.addStretch(1)

        scroll.setWidget(container)
        outer.addWidget(scroll)
        outer.addWidget(self._build_run_bar())

        self._refresh_profile_combo()

    def _build_profile_group(self) -> QGroupBox:
        box = QGroupBox("Saved Profiles")
        vbox = QVBoxLayout(box)
        row = QHBoxLayout()
        self._profile_combo = QComboBox()
        self._profile_combo.currentTextChanged.connect(self._on_profile_selected)
        save_btn = QPushButton("Save")
        save_btn.clicked.connect(self._on_save_profile)
        del_btn = QPushButton("Delete")
        del_btn.clicked.connect(self._on_delete_profile)
        row.addWidget(self._profile_combo, 1)
        row.addWidget(save_btn)
        row.addWidget(del_btn)
        vbox.addLayout(row)

        self._remember_pw_cb = QCheckBox(
            "Remember password in system keyring"
        )
        vbox.addWidget(self._remember_pw_cb)
        return box

    def _build_source_tabs(self) -> QTabWidget:
        self._source_tabs = QTabWidget()

        # Tab 0: IMAP
        imap_w = QWidget()
        imap_l = QVBoxLayout(imap_w)
        form = QFormLayout()
        self._imap_host = QLineEdit()
        self._imap_host.setPlaceholderText("mail.example.com")
        self._imap_port = QSpinBox()
        self._imap_port.setRange(1, 65535)
        self._imap_port.setValue(993)
        self._imap_starttls = QCheckBox("Use STARTTLS (port 143)")
        self._imap_user = QLineEdit()
        self._imap_pw = QLineEdit()
        self._imap_pw.setEchoMode(QLineEdit.EchoMode.Password)
        self._imap_limit = QSpinBox()
        self._imap_limit.setRange(10, 50000)
        self._imap_limit.setValue(2000)
        self._use_cache_cb = QCheckBox("Cache fetched messages locally")
        self._use_cache_cb.setChecked(True)

        form.addRow("Host:", self._imap_host)
        form.addRow("Port:", self._imap_port)
        form.addRow("", self._imap_starttls)
        form.addRow("Username:", self._imap_user)
        form.addRow("Password:", self._imap_pw)
        form.addRow("Max msgs/folder:", self._imap_limit)
        form.addRow("", self._use_cache_cb)
        imap_l.addLayout(form)

        self._fetch_folders_btn = QPushButton("Connect & Fetch Folders")
        self._fetch_folders_btn.clicked.connect(self._on_fetch_folders)
        imap_l.addWidget(self._fetch_folders_btn)

        self._spam_folder_list = self._make_folder_list()
        self._ham_folder_list = self._make_folder_list()
        self._sent_folder_list = self._make_folder_list()

        imap_l.addWidget(QLabel("Spam folders:"))
        imap_l.addWidget(self._spam_folder_list)
        imap_l.addWidget(QLabel("Ham folders:"))
        imap_l.addWidget(self._ham_folder_list)
        imap_l.addWidget(QLabel("Sent folders (optional correspondent trust):"))
        imap_l.addWidget(self._sent_folder_list)

        # Tab 1: Local Stores
        local_w = QWidget()
        local_l = QVBoxLayout(local_w)
        self._local_spam = QListWidget()
        self._local_spam.setMaximumHeight(85)
        self._local_ham = QListWidget()
        self._local_ham.setMaximumHeight(85)
        self._local_sent = QListWidget()
        self._local_sent.setMaximumHeight(65)

        local_l.addWidget(QLabel("Local Spam paths:"))
        local_l.addWidget(self._local_spam)
        local_l.addLayout(self._make_path_buttons(self._local_spam))
        local_l.addWidget(QLabel("Local Ham paths:"))
        local_l.addWidget(self._local_ham)
        local_l.addLayout(self._make_path_buttons(self._local_ham))
        local_l.addWidget(QLabel("Local Sent paths (optional):"))
        local_l.addWidget(self._local_sent)
        local_l.addLayout(self._make_path_buttons(self._local_sent))

        self._source_tabs.addTab(imap_w, "IMAP")
        self._source_tabs.addTab(local_w, "Local Files")
        return self._source_tabs

    def _make_folder_list(self) -> QListWidget:
        lst = QListWidget()
        lst.setMaximumHeight(85)
        return lst

    def _make_path_buttons(self, target: QListWidget) -> QHBoxLayout:
        row = QHBoxLayout()
        add_dir = QPushButton("+ Folder")
        add_dir.clicked.connect(lambda: self._add_local_dir(target))
        add_file = QPushButton("+ File")
        add_file.clicked.connect(lambda: self._add_local_file(target))
        clr = QPushButton("Clear")
        clr.clicked.connect(target.clear)
        row.addWidget(add_dir)
        row.addWidget(add_file)
        row.addWidget(clr)
        return row

    def _build_managesieve_group(self) -> QGroupBox:
        box = QGroupBox("ManageSieve Server")
        form = QFormLayout(box)

        self._sieve_host = QLineEdit()
        self._sieve_host.setPlaceholderText("sieve.example.com")
        self._sieve_port = QSpinBox()
        self._sieve_port.setRange(1, 65535)
        self._sieve_port.setValue(4190)
        self._sieve_tls = QComboBox()
        self._sieve_tls.addItem("STARTTLS (port 4190)", "starttls")
        self._sieve_tls.addItem("Implicit SSL/TLS", "ssl")
        self._sieve_tls.addItem("None (unencrypted / localhost)", "none")
        self._sieve_user = QLineEdit()
        self._sieve_pw = QLineEdit()
        self._sieve_pw.setEchoMode(QLineEdit.EchoMode.Password)
        self._remember_sieve_pw_cb = QCheckBox(
            "Remember ManageSieve password in keyring"
        )
        self._sieve_deploy_mode = QComboBox()
        self._sieve_deploy_mode.addItem("Merge into active script", "merge")
        self._sieve_deploy_mode.addItem("Standalone script", "standalone")
        self._sieve_script_name = QLineEdit("sieve-filter-generator")
        self._sieve_merge_pos = QComboBox()
        self._sieve_merge_pos.addItem("Top (after require)", "top")
        self._sieve_merge_pos.addItem("Bottom (end of script)", "bottom")
        self._sieve_deploy_format = QComboBox()
        self._sieve_deploy_format.addItem("Auto (match remote)", "auto")
        self._sieve_deploy_format.addItem("Standard (.sieve)", "standard")
        self._sieve_deploy_format.addItem(
            "Roundcube (# rule:[...])", "roundcube"
        )

        form.addRow("Host:", self._sieve_host)
        form.addRow("Port:", self._sieve_port)
        form.addRow("TLS:", self._sieve_tls)
        form.addRow("Username:", self._sieve_user)
        form.addRow("Password:", self._sieve_pw)
        form.addRow("", self._remember_sieve_pw_cb)
        form.addRow("Deploy mode:", self._sieve_deploy_mode)
        form.addRow("Upload format:", self._sieve_deploy_format)
        form.addRow("Script name:", self._sieve_script_name)
        form.addRow("Merge position:", self._sieve_merge_pos)
        return box

    def _build_extensions_group(self) -> QGroupBox:
        box = QGroupBox("Enabled Sieve Extensions")
        vbox = QVBoxLayout(box)
        self._ext_checks: dict[str, QCheckBox] = {}
        for name, spec in SUPPORTED_EXTENSIONS.items():
            cb = QCheckBox(f"{name} ({spec.rfc})")
            cb.setChecked(spec.default_enabled)
            cb.setToolTip(spec.description)
            self._ext_checks[name] = cb
            vbox.addWidget(cb)
        self._probe_btn = QPushButton("Detect Extensions from ManageSieve")
        self._probe_btn.clicked.connect(self._on_probe_4190)
        vbox.addWidget(self._probe_btn)
        return box

    def _build_tuning_group(self) -> QGroupBox:
        box = QGroupBox("Filter & Solver Settings")
        form = QFormLayout(box)
        self._action_combo = QComboBox()
        self._action_combo.addItems(["fileinto", "discard", "keep"])
        self._target_folder = QLineEdit("Junk")
        self._mark_read_cb = QCheckBox("Mark matched spam as \\Seen")
        self._max_fp_spin = QSpinBox()
        self._max_fp_spin.setRange(0, 100)
        self._max_fp_spin.setValue(0)
        self._min_sup_spin = QSpinBox()
        self._min_sup_spin.setRange(1, 500)
        self._min_sup_spin.setValue(3)
        self._max_rules_spin = QSpinBox()
        self._max_rules_spin.setRange(1, 200)
        self._max_rules_spin.setValue(40)
        self._cv_folds_spin = QSpinBox()
        self._cv_folds_spin.setRange(0, 10)
        self._cv_folds_spin.setValue(5)
        self._ignore_spam_hdrs_cb = QCheckBox(
            "Ignore upstream X-Spam-* headers"
        )

        form.addRow("Action:", self._action_combo)
        form.addRow("Target folder:", self._target_folder)
        form.addRow("", self._mark_read_cb)
        form.addRow("Max ham FP:", self._max_fp_spin)
        form.addRow("Min support:", self._min_sup_spin)
        form.addRow("Max rules:", self._max_rules_spin)
        form.addRow("CV folds:", self._cv_folds_spin)
        form.addRow("", self._ignore_spam_hdrs_cb)
        return box

    def _build_run_bar(self) -> QWidget:
        panel = QWidget()
        vbox = QVBoxLayout(panel)
        btn_row = QHBoxLayout()
        self._gen_btn = QPushButton("Generate Rules")
        self._gen_btn.clicked.connect(self._on_generate)
        self._cancel_btn = QPushButton("Cancel")
        self._cancel_btn.setEnabled(False)
        self._cancel_btn.clicked.connect(self.cancel_requested.emit)
        btn_row.addWidget(self._gen_btn, 1)
        btn_row.addWidget(self._cancel_btn)
        vbox.addLayout(btn_row)

        self._progress_bar = QProgressBar()
        self._progress_bar.setRange(0, 100)
        self._progress_bar.setValue(0)
        self._status_lbl = QLabel("Ready.")
        vbox.addWidget(self._progress_bar)
        vbox.addWidget(self._status_lbl)
        return panel

    def set_busy(self, busy: bool, status: str = "") -> None:
        """Toggle busy state for Generate / Cancel controls."""
        self._gen_btn.setEnabled(not busy)
        self._cancel_btn.setEnabled(busy)
        if status:
            self._status_lbl.setText(status)
        if not busy:
            self._progress_bar.setRange(0, 100)

    def update_progress(self, stage: str, done: int, total: int) -> None:
        """Update progress bar and status label."""
        self._status_lbl.setText(f"{stage} ({done}/{total})")
        if total > 0:
            self._progress_bar.setRange(0, total)
            self._progress_bar.setValue(min(done, total))
        else:
            self._progress_bar.setRange(0, 0)

    def set_leaked_spam_ids(self, uids: list[str]) -> None:
        """Store triaged leaked-spam UIDs for profile persistence."""
        self._leaked_spam_ids = list(uids)

    def set_custom_rules(self, specs: list[dict[str, Any]]) -> None:
        """Store custom rule specs for profile persistence."""
        self._custom_rules = list(specs)

    def set_user_features(self, features: list[UserSieveFeature]) -> None:
        """Store user detection features for profile persistence & next run."""
        self._user_features = list(features)

    def set_fp_confirm_threshold(self, threshold: int | None) -> None:
        """Store FP confirmation threshold for profile persistence."""
        self._fp_confirm_threshold = threshold

    def _add_local_dir(self, target: QListWidget) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Select Mail Folder")
        if folder:
            target.addItem(folder)

    def _add_local_file(self, target: QListWidget) -> None:
        files, _ = QFileDialog.getOpenFileNames(
            self,
            "Select mbox or .eml Files",
            "",
            "Mail Files (*.mbox *.eml);;All Files (*)",
        )
        for fpath in files:
            target.addItem(fpath)

    def _selected_extensions(self) -> CapabilitySet:
        names = [
            name for name, cb in self._ext_checks.items() if cb.isChecked()
        ]
        return CapabilitySet.from_names(names)

    def _checked_items(self, lst: QListWidget) -> list[str]:
        out: list[str] = []
        for idx in range(lst.count()):
            item = lst.item(idx)
            if item is not None and item.checkState() == Qt.CheckState.Checked:
                val = item.data(Qt.ItemDataRole.UserRole) or item.text()
                out.append(str(val))
        return out

    def _list_texts(self, lst: QListWidget) -> list[str]:
        out: list[str] = []
        for idx in range(lst.count()):
            item = lst.item(idx)
            if item is not None:
                out.append(item.text())
        return out

    def managesieve_settings(
        self,
    ) -> tuple[ManageSieveConfig, DeployMode, str, MergePosition]:
        """Return current ManageSieve connection and deployment settings."""
        cfg = ManageSieveConfig(
            host=self._sieve_host.text().strip(),
            port=self._sieve_port.value(),
            tls_mode=cast(TlsMode, self._sieve_tls.currentData() or "starttls"),
            user=self._sieve_user.text().strip(),
            password=self._sieve_pw.text(),
        )
        mode = cast(
            DeployMode, self._sieve_deploy_mode.currentData() or "merge"
        )
        script_name = (
            self._sieve_script_name.text().strip() or "sieve-filter-generator"
        )
        pos = cast(
            MergePosition, self._sieve_merge_pos.currentData() or "top"
        )
        return cfg, mode, script_name, pos

    def managesieve_deploy_format(self) -> DeployFormat:
        """Return selected ManageSieve upload format."""
        return cast(
            DeployFormat, self._sieve_deploy_format.currentData() or "auto"
        )

    def imap_sweep_settings(
        self,
    ) -> tuple[ImapConfig | None, list[str], list[str], list[str]]:
        """Return IMAP config, all folders, ham folders, and sent folders."""
        host = self._imap_host.text().strip()
        user = self._imap_user.text().strip()
        pw = self._imap_pw.text()
        if not host or not user or not pw:
            return None, [], [], []
        cfg = ImapConfig(
            host=host,
            port=self._imap_port.value(),
            use_starttls=self._imap_starttls.isChecked(),
            user=user,
            password=pw,
            limit=self._imap_limit.value(),
            use_cache=self._use_cache_cb.isChecked(),
        )
        all_folders = [
            str(
                self._ham_folder_list.item(i).data(Qt.ItemDataRole.UserRole)
                or self._ham_folder_list.item(i).text()
            )
            for i in range(self._ham_folder_list.count())
            if self._ham_folder_list.item(i) is not None
        ]
        ham_folders = self._checked_items(self._ham_folder_list)
        sent_folders = self._checked_items(self._sent_folder_list)
        return cfg, all_folders, ham_folders, sent_folders

    def _on_probe_4190(self) -> None:
        cfg, _, _, _ = self.managesieve_settings()
        if not cfg.host:
            QMessageBox.information(
                self,
                "ManageSieve Host Required",
                "Enter the ManageSieve server host first.",
            )
            return
        if self._probe_worker is not None and self._probe_worker.isRunning():
            return
        self._probe_btn.setEnabled(False)
        self._status_lbl.setText(f"Probing {cfg.host}:{cfg.port}...")
        auth = bool(cfg.user and cfg.password)
        self._probe_worker = ManageSieveProbeWorker(cfg, authenticate=auth)
        self._probe_worker.capabilities_loaded.connect(self._on_probe_loaded)
        self._probe_worker.error.connect(self._on_probe_error)
        self._probe_worker.start()

    def _on_probe_loaded(self, caps_obj: object) -> None:
        self._probe_btn.setEnabled(True)
        if isinstance(caps_obj, ManageSieveCapabilities):
            caps = caps_obj.to_capability_set()
            for name, cb in self._ext_checks.items():
                cb.setChecked(caps.has(name))
            self._status_lbl.setText(
                "Updated extensions from ManageSieve server."
            )

    def _on_probe_error(self, message: str) -> None:
        self._probe_btn.setEnabled(True)
        self._status_lbl.setText("ManageSieve probe failed.")
        QMessageBox.warning(
            self,
            "ManageSieve Probe Failed",
            f"Could not query ManageSieve ({message}). "
            "Using checked extensions.",
        )

    def _on_fetch_folders(self) -> None:
        host = self._imap_host.text().strip()
        user = self._imap_user.text().strip()
        pw = self._imap_pw.text()
        if not host or not user or not pw:
            QMessageBox.warning(
                self,
                "Missing Credentials",
                "Please enter IMAP host, username, and password.",
            )
            return
        self._fetch_folders_btn.setEnabled(False)
        self._status_lbl.setText("Connecting to IMAP...")
        cfg = ImapConfig(
            host=host,
            port=self._imap_port.value(),
            use_starttls=self._imap_starttls.isChecked(),
            user=user,
            password=pw,
        )
        self._folder_worker = FolderListWorker(cfg)
        self._folder_worker.folders_loaded.connect(self._on_folders_loaded)
        self._folder_worker.error.connect(self._on_folders_error)
        self._folder_worker.start()

    def _populate_folder_list(
        self,
        lst: QListWidget,
        folders: list[ImapFolderInfo],
        precheck: set[str],
        auto_kind: str,
    ) -> None:
        lst.clear()
        for info in folders:
            cnt = (
                f" ({info.message_count})"
                if info.message_count is not None
                else ""
            )
            item = QListWidgetItem(f"{info.name}{cnt}")
            item.setData(Qt.ItemDataRole.UserRole, info.name)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            auto_match = (
                (auto_kind == "spam" and info.is_junk())
                or (auto_kind == "ham" and info.name.upper() == "INBOX")
                or (auto_kind == "sent" and info.is_sent())
            )
            checked = info.name in precheck or (not precheck and auto_match)
            item.setCheckState(
                Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
            )
            lst.addItem(item)

    def _on_folders_loaded(self, folders: list[ImapFolderInfo]) -> None:
        self._fetch_folders_btn.setEnabled(True)
        self._status_lbl.setText(f"Loaded {len(folders)} IMAP folders.")
        self._populate_folder_list(
            self._spam_folder_list,
            folders,
            set(self._checked_items(self._spam_folder_list)),
            "spam",
        )
        self._populate_folder_list(
            self._ham_folder_list,
            folders,
            set(self._checked_items(self._ham_folder_list)),
            "ham",
        )
        self._populate_folder_list(
            self._sent_folder_list,
            folders,
            set(self._checked_items(self._sent_folder_list)),
            "sent",
        )

    def _on_folders_error(self, message: str) -> None:
        self._fetch_folders_btn.setEnabled(True)
        self._status_lbl.setText("IMAP folder fetch failed.")
        QMessageBox.warning(self, "IMAP Error", message)

    def _on_generate(self) -> None:
        caps = self._selected_extensions()
        mode = "imap" if self._source_tabs.currentIndex() == 0 else "local"
        pipe_cfg = PipelineConfig(
            capabilities=caps,
            action_kind=self._action_combo.currentText(),
            target_folder=self._target_folder.text().strip() or "Junk",
            mark_read=self._mark_read_cb.isChecked(),
            max_fp=self._max_fp_spin.value(),
            min_support=self._min_sup_spin.value(),
            max_rules=self._max_rules_spin.value(),
            cv_folds=self._cv_folds_spin.value(),
            ignore_upstream_spam_headers=self._ignore_spam_hdrs_cb.isChecked(),
            leaked_spam_uids=frozenset(self._leaked_spam_ids),
            user_features=tuple(self._user_features),
            custom_rules=tuple(self._custom_rules),
            fp_confirm_threshold=self._fp_confirm_threshold,
        )
        spec = InductionJobSpec(
            source_mode=mode,
            pipeline_config=pipe_cfg,
            imap_host=self._imap_host.text().strip(),
            imap_port=self._imap_port.value(),
            imap_starttls=self._imap_starttls.isChecked(),
            imap_user=self._imap_user.text().strip(),
            imap_password=self._imap_pw.text(),
            imap_spam_folders=tuple(
                self._checked_items(self._spam_folder_list)
            ),
            imap_ham_folders=tuple(
                self._checked_items(self._ham_folder_list)
            ),
            imap_sent_folders=tuple(
                self._checked_items(self._sent_folder_list)
            ),
            imap_limit=self._imap_limit.value(),
            use_cache=self._use_cache_cb.isChecked(),
            local_spam_paths=tuple(self._list_texts(self._local_spam)),
            local_ham_paths=tuple(self._list_texts(self._local_ham)),
            local_sent_paths=tuple(self._list_texts(self._local_sent)),
        )
        self.generate_requested.emit(spec)

    def _refresh_profile_combo(self, select_name: str = "") -> None:
        profiles = self._store.load_all()
        self._profile_combo.blockSignals(True)
        self._profile_combo.clear()
        self._profile_combo.addItem("")
        for name in sorted(profiles):
            self._profile_combo.addItem(name)
        if select_name and select_name in profiles:
            self._profile_combo.setCurrentText(select_name)
        self._profile_combo.blockSignals(False)

    def _on_profile_selected(self, name: str) -> None:
        if not name:
            return
        prof = self._store.load_all().get(name)
        if prof is None:
            return
        tab_idx = 0 if prof.source_mode == "imap" else 1
        self._source_tabs.setCurrentIndex(tab_idx)
        self._imap_host.setText(prof.imap_host)
        self._imap_port.setValue(prof.imap_port)
        self._imap_starttls.setChecked(prof.imap_starttls)
        self._imap_user.setText(prof.imap_user)
        self._imap_limit.setValue(prof.imap_limit)
        self._use_cache_cb.setChecked(prof.use_cache)
        self._remember_pw_cb.setChecked(prof.remember_password)
        if prof.remember_password:
            pw = get_imap_password(prof.imap_host, prof.imap_user)
            if pw is not None:
                self._imap_pw.setText(pw)

        self._local_spam.clear()
        self._local_spam.addItems(prof.local_spam_paths)
        self._local_ham.clear()
        self._local_ham.addItems(prof.local_ham_paths)
        self._local_sent.clear()
        self._local_sent.addItems(prof.local_sent_paths)

        ext_set = (
            set(prof.enabled_extensions)
            if prof.enabled_extensions
            else set(DEFAULT_EXTENSIONS)
        )
        for ext_name, cb in self._ext_checks.items():
            cb.setChecked(ext_name in ext_set)

        self._action_combo.setCurrentText(prof.action)
        self._target_folder.setText(prof.target_folder)
        self._mark_read_cb.setChecked(prof.mark_read)
        self._max_fp_spin.setValue(prof.max_fp)
        self._min_sup_spin.setValue(prof.min_support)
        self._max_rules_spin.setValue(prof.max_rules)
        self._cv_folds_spin.setValue(prof.cv_folds)
        self._ignore_spam_hdrs_cb.setChecked(prof.ignore_upstream_spam_headers)
        self._leaked_spam_ids = list(prof.leaked_spam_ids)

        self._sieve_host.setText(prof.sieve_host)
        self._sieve_port.setValue(prof.sieve_port)
        tls_idx = self._sieve_tls.findData(prof.sieve_tls_mode)
        if tls_idx >= 0:
            self._sieve_tls.setCurrentIndex(tls_idx)
        self._sieve_user.setText(prof.sieve_user)
        self._remember_sieve_pw_cb.setChecked(prof.remember_sieve_password)
        if prof.remember_sieve_password:
            s_pw = get_sieve_password(
                prof.sieve_host, prof.sieve_user, prof.sieve_port
            )
            if s_pw is not None:
                self._sieve_pw.setText(s_pw)
        mode_idx = self._sieve_deploy_mode.findData(prof.sieve_deploy_mode)
        if mode_idx >= 0:
            self._sieve_deploy_mode.setCurrentIndex(mode_idx)
        self._sieve_script_name.setText(prof.sieve_script_name)
        pos_idx = self._sieve_merge_pos.findData(prof.sieve_merge_position)
        if pos_idx >= 0:
            self._sieve_merge_pos.setCurrentIndex(pos_idx)
        fmt_idx = self._sieve_deploy_format.findData(prof.sieve_deploy_format)
        if fmt_idx >= 0:
            self._sieve_deploy_format.setCurrentIndex(fmt_idx)
        self._custom_rules = list(prof.custom_rules)
        self._fp_confirm_threshold = prof.fp_confirm_threshold
        self._user_features = [
            UserSieveFeature.from_dict(item)
            for item in prof.user_features
            if isinstance(item, dict)
        ]
        self.user_features_loaded.emit(list(self._user_features))

    def _on_save_profile(self) -> None:
        current = self._profile_combo.currentText().strip()
        name, ok = QInputDialog.getText(
            self, "Save Profile", "Profile name:", text=current or "default"
        )
        if not ok or not name.strip():
            return
        clean = name.strip()
        host = self._imap_host.text().strip()
        user = self._imap_user.text().strip()
        remember = self._remember_pw_cb.isChecked()
        if remember and host and user and self._imap_pw.text():
            set_imap_password(host, user, self._imap_pw.text())
        elif not remember and host and user:
            delete_imap_password(host, user)

        s_host = self._sieve_host.text().strip()
        s_port = self._sieve_port.value()
        s_user = self._sieve_user.text().strip()
        s_remember = self._remember_sieve_pw_cb.isChecked()
        if s_remember and s_host and s_user and self._sieve_pw.text():
            set_sieve_password(s_host, s_user, self._sieve_pw.text(), s_port)
        elif not s_remember and s_host and s_user:
            delete_sieve_password(s_host, s_user, s_port)

        mode_str = "imap" if self._source_tabs.currentIndex() == 0 else "local"
        prof = Profile(
            name=clean,
            source_mode=mode_str,
            imap_host=host,
            imap_port=self._imap_port.value(),
            imap_starttls=self._imap_starttls.isChecked(),
            imap_user=user,
            imap_spam_folders=self._checked_items(self._spam_folder_list),
            imap_ham_folders=self._checked_items(self._ham_folder_list),
            imap_sent_folders=self._checked_items(self._sent_folder_list),
            imap_limit=self._imap_limit.value(),
            use_cache=self._use_cache_cb.isChecked(),
            remember_password=remember,
            local_spam_paths=self._list_texts(self._local_spam),
            local_ham_paths=self._list_texts(self._local_ham),
            local_sent_paths=self._list_texts(self._local_sent),
            enabled_extensions=sorted(self._selected_extensions().enabled),
            action=self._action_combo.currentText(),
            target_folder=self._target_folder.text().strip() or "Junk",
            mark_read=self._mark_read_cb.isChecked(),
            max_fp=self._max_fp_spin.value(),
            min_support=self._min_sup_spin.value(),
            max_rules=self._max_rules_spin.value(),
            cv_folds=self._cv_folds_spin.value(),
            ignore_upstream_spam_headers=self._ignore_spam_hdrs_cb.isChecked(),
            leaked_spam_ids=list(self._leaked_spam_ids),
            sieve_host=s_host,
            sieve_port=s_port,
            sieve_tls_mode=str(self._sieve_tls.currentData() or "starttls"),
            sieve_user=s_user,
            remember_sieve_password=s_remember,
            sieve_deploy_mode=str(
                self._sieve_deploy_mode.currentData() or "merge"
            ),
            sieve_script_name=(
                self._sieve_script_name.text().strip()
                or "sieve-filter-generator"
            ),
            sieve_merge_position=str(
                self._sieve_merge_pos.currentData() or "top"
            ),
            sieve_deploy_format=str(
                self._sieve_deploy_format.currentData() or "auto"
            ),
            custom_rules=list(self._custom_rules),
            user_features=[f.to_dict() for f in self._user_features],
            fp_confirm_threshold=self._fp_confirm_threshold,
        )
        self._store.save(prof)
        self._refresh_profile_combo(clean)
        self._status_lbl.setText(f"Saved profile {clean!r}.")

    def _on_delete_profile(self) -> None:
        name = self._profile_combo.currentText().strip()
        if not name:
            return
        if self._store.delete(name):
            self._refresh_profile_combo()
            self._status_lbl.setText(f"Deleted profile {name!r}.")
