"""ManageSieve deployment, lossless merging, backups, and IMAP sweeping."""

from sieve_filter_generator.deploy.backups import BackupEntry, ScriptBackupStore
from sieve_filter_generator.deploy.managesieve import (
    CheckResult,
    ManageSieveCapabilities,
    ManageSieveClient,
    ManageSieveConfig,
    ManageSieveError,
    RemoteScriptInfo,
    TlsMode,
    probe_managesieve_capabilities,
)
from sieve_filter_generator.deploy.merger import (
    BEGIN_MARKER,
    END_MARKER,
    MergePosition,
    MergeResult,
    build_unified_diff,
    detect_roundcube_format,
    merge_sieve_scripts,
)
from sieve_filter_generator.deploy.service import (
    DeployFormat,
    DeploymentOutcome,
    DeploymentPlan,
    DeployMode,
    apply_deployment,
    prepare_deployment,
)
from sieve_filter_generator.deploy.sweeper import (
    ImapSweeper,
    SweepCandidate,
    SweepReport,
)

__all__ = [
    "BEGIN_MARKER",
    "BackupEntry",
    "CheckResult",
    "DeployFormat",
    "DeployMode",
    "DeploymentOutcome",
    "DeploymentPlan",
    "END_MARKER",
    "ImapSweeper",
    "ManageSieveCapabilities",
    "ManageSieveClient",
    "ManageSieveConfig",
    "ManageSieveError",
    "MergePosition",
    "MergeResult",
    "RemoteScriptInfo",
    "ScriptBackupStore",
    "SweepCandidate",
    "SweepReport",
    "TlsMode",
    "apply_deployment",
    "build_unified_diff",
    "detect_roundcube_format",
    "merge_sieve_scripts",
    "prepare_deployment",
    "probe_managesieve_capabilities",
]
