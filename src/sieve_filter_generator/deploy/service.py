"""High-level ManageSieve deployment planning and execution workflow."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from sieve_filter_generator.deploy.backups import BackupEntry, ScriptBackupStore
from sieve_filter_generator.deploy.managesieve import (
    CheckResult,
    ManageSieveClient,
    ManageSieveError,
)
from sieve_filter_generator.deploy.merger import (
    MergePosition,
    build_unified_diff,
    detect_roundcube_format,
    merge_sieve_scripts,
)

DeployMode = Literal["merge", "standalone"]
DeployFormat = Literal["auto", "standard", "roundcube"]


@dataclass(frozen=True, slots=True)
class DeploymentPlan:
    """Prepared remote ManageSieve deployment awaiting confirmation."""

    target_name: str
    deploy_mode: DeployMode
    previous_active_name: str | None
    previous_content: str
    final_content: str
    diff_text: str
    check_result: CheckResult
    has_space: bool
    used_roundcube_format: bool


@dataclass(frozen=True, slots=True)
class DeploymentOutcome:
    """Result after applying a DeploymentPlan to ManageSieve."""

    plan: DeploymentPlan
    backup_entry: BackupEntry | None
    warnings: tuple[str, ...]
    activated: bool


def prepare_deployment(
    client: ManageSieveClient,
    *,
    generated_standard: str,
    generated_roundcube: str | None = None,
    deploy_mode: DeployMode = "merge",
    deploy_format: DeployFormat = "auto",
    script_name: str = "sieve-filter-generator",
    position: MergePosition = "top",
) -> DeploymentPlan:
    """Fetch remote state, merge/prepare script, and run CHECKSCRIPT."""
    scripts = client.list_scripts()
    existing_names = {s.name for s in scripts}
    active_name = next((s.name for s in scripts if s.active), None)

    if deploy_mode == "merge":
        target_name = active_name or script_name
    else:
        target_name = script_name

    previous_content = ""
    if target_name in existing_names:
        previous_content = client.get_script(target_name)

    used_rc = False
    if deploy_format == "roundcube" and generated_roundcube is not None:
        used_rc = True
        chosen = generated_roundcube
    elif deploy_format == "standard":
        used_rc = False
        chosen = generated_standard
    elif deploy_mode == "merge":
        used_rc = (
            detect_roundcube_format(previous_content)
            and generated_roundcube is not None
        )
        chosen = (
            generated_roundcube
            if used_rc and generated_roundcube
            else generated_standard
        )
    else:
        chosen = generated_standard

    if deploy_mode == "merge":
        merged = merge_sieve_scripts(
            previous_content, chosen, position=position
        )
        final_content = merged.merged_text
    else:
        final_content = chosen

    check_res = client.check_script(final_content)
    byte_len = len(final_content.encode("utf-8"))
    has_space = client.have_space(target_name, byte_len)
    diff_text = build_unified_diff(
        previous_content,
        final_content,
        from_label=f"remote:{target_name}",
        to_label="proposed",
    )

    return DeploymentPlan(
        target_name=target_name,
        deploy_mode=deploy_mode,
        previous_active_name=active_name,
        previous_content=previous_content,
        final_content=final_content,
        diff_text=diff_text,
        check_result=check_res,
        has_space=has_space,
        used_roundcube_format=used_rc,
    )


def apply_deployment(
    client: ManageSieveClient,
    plan: DeploymentPlan,
    *,
    activate: bool = True,
    backup_store: ScriptBackupStore | None = None,
) -> DeploymentOutcome:
    """Back up prior remote script, upload *plan*, and optionally activate."""
    if not plan.check_result.ok:
        raise ManageSieveError(
            f"Server CHECKSCRIPT failed: {plan.check_result.diagnostics}"
        )
    if not plan.has_space:
        raise ManageSieveError(
            f"Insufficient server quota for script {plan.target_name!r}"
        )

    store = backup_store or ScriptBackupStore()
    backup_entry: BackupEntry | None = None
    if plan.previous_content.strip():
        backup_entry = store.save_backup(
            host=client.config.host,
            port=client.config.port,
            user=client.config.user,
            script_name=plan.target_name,
            content=plan.previous_content,
            was_active=(plan.previous_active_name == plan.target_name),
            deploy_mode=plan.deploy_mode,
        )

    warnings = tuple(client.put_script(plan.target_name, plan.final_content))
    if activate:
        client.set_active(plan.target_name)

    return DeploymentOutcome(
        plan=plan,
        backup_entry=backup_entry,
        warnings=warnings,
        activated=activate,
    )
