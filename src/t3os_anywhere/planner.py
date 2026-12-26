from __future__ import annotations

import json
import re
import secrets
import shlex
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib.resources import files
from typing import Any

from t3os_anywhere import upstream
from t3os_anywhere.kexec import assess_kexec
from t3os_anywhere.models import (
    REACHABILITY_KEYS,
    ArtifactSpec,
    InstallPlan,
    ModelError,
    ProfileSpec,
    Reachability,
    ReachabilityResult,
    TargetSpec,
)
from t3os_anywhere.network import CapturedNetwork, parse_network
from t3os_anywhere.ssh import Endpoint, SshClient, SshError
from t3os_anywhere.storage import (
    DiskSelection,
    StorageError,
    root_disk_paths,
    select_disk,
)

MIN_RAM_MIB = 1800
COMFORTABLE_RAM_MIB = 3800
RESCUE_RAM_MIB = 1100
MIN_WORKER_TMPFS_MIB = 32
DEFAULT_DEADMAN_SEC = 300
PROBE_TIMEOUT_SEC = 120
SCRATCH_CANDIDATES = ("/var/tmp", "/dev/shm", "/run")
RESCUE_COMMANDS = (
    *("bash", "jq", "flock", "sgdisk", "mkfs.vfat", "mkfs.btrfs", "mkfs.xfs", "mkswap"),
    *("btrfs", "pvcreate", "vgcreate", "lvcreate", "vgs", "lsblk", "blkid", "udevadm"),
    *(
        "curl",
        "tar",
        "rsync",
        "chroot",
        "sha256sum",
        "losetup",
        "findmnt",
        "mountpoint",
    ),
    *("realpath", "setsid"),
)
ARTIFACT_RESCUE_COMMANDS: dict[str, tuple[str, ...]] = {
    "cloudimg": ("unsquashfs",),
    "layer": (),
}
RESCUE_PACKAGES = "jq gdisk dosfstools btrfs-progs xfsprogs lvm2 squashfs-tools rsync curl ca-certificates"
PROBE_FIELDS: dict[str, tuple[type, ...]] = {
    "arch": (str,),
    "boot_id": (str,),
    "ram_mib": (int,),
    "free_tmpfs_mib": (int,),
    "firmware": (str,),
    "secure_boot": (bool,),
    "lockdown": (str,),
    "kexec_load_disabled": (int,),
    "kexec_bin": (bool,),
    "root_fstype": (str,),
    "root_source": (str,),
    "in_rescue_mode": (bool,),
    "ssh_connection": (str,),
    "ssh_listen_port": (int,),
    "lsblk_json": (str, dict),
    "by_id_links": (dict,),
    "ip_link_json": (str, list),
    "ip_addr4_json": (str, list),
    "ip_addr6_json": (str, list),
    "ip_route4_json": (str, list),
    "ip_route6_json": (str, list),
    "ip_rule4_json": (str, list),
    "ip_rule6_json": (str, list),
    "perm_macs": (dict,),
    "dns_servers": (list,),
    "search_domains": (list,),
    "cloud_init_network": (bool,),
    "netplan_files": (list,),
    "existing_vgs": (list,),
    "authorized_keys_present": (bool,),
    "reachability": (dict,),
}
FIRSTBOOT_SOURCES = {
    "claude_downloads": "Claude Code",
    "chatgpt_codex": "Codex",
    "t3_codes": "T3 Code",
}


class PreflightError(RuntimeError):
    pass


@dataclass(frozen=True)
class PlanOptions:
    disk: str | None = None
    artifact_mode: str = "cloudimg"
    artifact_base_url: str | None = None
    upload_artifacts: bool = False
    deb_cache: bool = False
    skip_kexec: bool = False
    ssh_port: int | None = None
    network_profile: str = "vps"
    kernel_profile: str = "lts"
    allow_cloud_metadata: bool = False
    user: str = "t3os"
    hostname: str | None = None
    hostname_prefix: str = "t3os"
    t3code_channel: str = "stable"
    install_ping: bool = True
    deadman_timeout_sec: int = DEFAULT_DEADMAN_SEC
    offline_firstboot: bool = False

    def profile(self) -> ProfileSpec:
        return ProfileSpec(
            network_profile=self.network_profile,
            kernel_profile=self.kernel_profile,
            allow_cloud_metadata=self.allow_cloud_metadata,
            t3os_user=self.user,
            hostname=self.hostname,
            hostname_prefix=self.hostname_prefix,
            t3code_channel=self.t3code_channel,
            t3os_install_ping=self.install_ping,
            deadman_timeout_sec=self.deadman_timeout_sec,
            offline_firstboot=self.offline_firstboot,
        )


@dataclass(frozen=True)
class SiteFacts:
    scratch_mib: dict[str, int] = field(default_factory=dict)
    artifact_urls: dict[str, str | None] = field(default_factory=dict)
    missing_rescue_commands: tuple[str, ...] = ()

    def best_scratch(self) -> tuple[str, int]:
        if not self.scratch_mib:
            return SCRATCH_CANDIDATES[-1], 0
        path = max(
            self.scratch_mib,
            key=lambda item: (self.scratch_mib[item], -SCRATCH_CANDIDATES.index(item)),
        )
        return path, self.scratch_mib[path]


def script_asset(name: str) -> bytes:
    return files("t3os_anywhere.assets").joinpath("scripts", name).read_bytes()


def validate_probe(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PreflightError("the preflight probe did not return a JSON object")
    problems = []
    for name, kinds in PROBE_FIELDS.items():
        if name not in value:
            problems.append(f"missing {name}")
        elif not isinstance(value[name], kinds) or (
            isinstance(value[name], bool) and bool not in kinds
        ):
            problems.append(f"{name} has type {type(value[name]).__name__}")
    for name in REACHABILITY_KEYS:
        if name not in (value.get("reachability") or {}):
            problems.append(f"missing reachability.{name}")
    if problems:
        raise PreflightError("the preflight probe is malformed: " + ", ".join(problems))
    return value


def run_probe(client: SshClient) -> dict[str, Any]:
    result = client.script(
        script_asset("preflight_probe.sh"),
        upstream.T3OS_TARBALL_URL,
        root=True,
        timeout=PROBE_TIMEOUT_SEC,
    )
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise PreflightError(
            f"the preflight probe returned invalid JSON: {error}"
        ) from None
    return validate_probe(value)


def measure_scratch(client: SshClient) -> dict[str, int]:
    command = (
        "for d in " + " ".join(SCRATCH_CANDIDATES) + "; do "
        '[ -d "$d" ] && df -Pm "$d" | awk -v d="$d" \'NR == 2 { print d, $4 }\'; done; true'
    )
    result = {}
    for line in client.text(command, root=True).splitlines():
        path, _, free = line.partition(" ")
        if path in SCRATCH_CANDIDATES and free.isdigit():
            result[path] = int(free)
    return result


def reachable_urls(
    client: SshClient, artifacts: tuple[upstream.Artifact, ...], base_url: str | None
) -> dict[str, str | None]:
    lines = ["set -u", "check() {"]
    lines.append("  if command -v curl >/dev/null 2>&1; then")
    lines.append(
        '    curl -q -fsSL -m 20 -r 0-0 -o /dev/null "$2" 2>/dev/null || return 1'
    )
    lines.append("  else")
    lines.append('    wget -q -T 20 --spider "$2" 2>/dev/null || return 1')
    lines.append("  fi")
    lines.append('  printf \'%s %s\\n\' "$1" "$2"')
    lines.append("}")
    for artifact in artifacts:
        attempts = [
            f"check {artifact.name} {shlex.quote(url)}"
            for url in artifact.candidate_urls(base_url)
        ]
        lines.append(" || ".join([*attempts, "true"]))
    output = client.script("\n".join(lines) + "\n", timeout=300).stdout.decode()
    found: dict[str, str | None] = {artifact.name: None for artifact in artifacts}
    for line in output.splitlines():
        name, _, url = line.partition(" ")
        if name in found:
            found[name] = url
    return found


def required_rescue_commands(artifact_mode: str) -> tuple[str, ...]:
    extra = ARTIFACT_RESCUE_COMMANDS.get(artifact_mode, ())
    return (*RESCUE_COMMANDS, *extra)


def missing_commands(
    client: SshClient, artifact_mode: str = "cloudimg"
) -> tuple[str, ...]:
    commands = required_rescue_commands(artifact_mode)
    command = (
        f"for c in {' '.join(commands)}; do "
        'command -v "$c" >/dev/null 2>&1 || echo "$c"; done'
    )
    return tuple(client.text(command, root=True).split())


def collect_site_facts(
    client: SshClient, options: PlanOptions, arch: str, in_rescue_mode: bool
) -> SiteFacts:
    try:
        artifacts = upstream.install_artifacts(options.artifact_mode, arch)
    except upstream.ArtifactError:
        artifacts = ()
    return SiteFacts(
        scratch_mib=measure_scratch(client),
        artifact_urls=reachable_urls(client, artifacts, options.artifact_base_url),
        missing_rescue_commands=(
            missing_commands(client, options.artifact_mode) if in_rescue_mode else ()
        ),
    )


class PlanBuilder:
    def __init__(
        self,
        endpoint: Endpoint,
        options: PlanOptions,
        probe: Mapping[str, Any],
        facts: SiteFacts,
        now: datetime | None = None,
    ) -> None:
        self.endpoint = endpoint
        self.options = options
        self.probe = probe
        self.facts = facts
        self.now = now or datetime.now(UTC)
        self.blockers: list[str] = []
        self.warnings: list[str] = []

    def build(self) -> InstallPlan:
        profile = self.options.profile()
        arch = self.architecture()
        target = self.target_spec(arch)
        network = self.network_plan()
        storage = self.storage_plan()
        self.check_kexec(target)
        self.check_memory(target)
        artifacts = self.artifact_spec(arch, target)
        reachability = self.reachability_spec()
        self.check_sources(reachability)
        self.check_profile(arch, profile, target)
        return InstallPlan(
            plan_id=f"{self.now:%Y%m%dT%H%M%SZ}-{secrets.token_hex(4)}",
            created_at=f"{self.now:%Y-%m-%dT%H:%M:%SZ}",
            target=target,
            artifacts=artifacts,
            reachability=reachability,
            network=network.topology,
            storage=storage.plan,
            profile=profile,
            blockers=tuple(dict.fromkeys(self.blockers)),
            warnings=tuple(dict.fromkeys(self.warnings)),
        )

    def architecture(self) -> str:
        try:
            arch = upstream.normalize_arch(self.probe["arch"])
        except upstream.ArtifactError as error:
            raise PreflightError(str(error)) from None
        if arch not in upstream.VERIFIED_ARCHES:
            self.blockers.append(
                f"{arch} is not yet supported for destructive installs: bootloader and "
                "upstream Chrome/dev tool installers require amd64"
            )
        return arch

    def target_spec(self, arch: str) -> TargetSpec:
        probe = self.probe
        capability = assess_kexec(
            probe["kexec_load_disabled"], probe["lockdown"], probe["secure_boot"]
        )
        rescue = probe["in_rescue_mode"]
        return TargetSpec(
            host=self.endpoint.host,
            ssh_user=self.endpoint.user,
            port=self.endpoint.port,
            original_boot_id=probe["boot_id"],
            arch=arch,
            ram_mib=probe["ram_mib"],
            free_tmpfs_mib=probe["free_tmpfs_mib"],
            firmware=probe["firmware"],
            secure_boot=probe["secure_boot"],
            lockdown=probe["lockdown"],
            kexec_load_disabled=1 if probe["kexec_load_disabled"] else 0,
            kexec_file_load_supported=capability.file_load,
            kexec_load_supported=capability.legacy_load,
            in_rescue_mode=rescue,
            effective_skip_kexec=self.options.skip_kexec
            or (rescue and not capability.usable),
        )

    def network_plan(self) -> CapturedNetwork:
        captured = parse_network(self.probe)
        self.blockers.extend(captured.blockers)
        self.warnings.extend(captured.warnings)
        topology = captured.topology
        if topology is None or self.options.ssh_port is None:
            return captured
        if self.options.ssh_port == topology.ssh_listen_port:
            return captured
        if self.endpoint.port != topology.ssh_listen_port:
            self.warnings.append(
                f"SSH port {self.endpoint.port} is forwarded to {topology.ssh_listen_port} on "
                f"the machine; port {self.options.ssh_port} must be forwarded too"
            )
        return CapturedNetwork(topology.with_ssh_port(self.options.ssh_port), (), ())

    def storage_plan(self) -> DiskSelection:
        probe = self.probe
        try:
            selection = select_disk(
                probe["lsblk_json"],
                probe["by_id_links"],
                probe["existing_vgs"],
                probe["ram_mib"],
                self.options.disk,
            )
        except StorageError as error:
            selection = DiskSelection(None, (str(error),), ())
        self.blockers.extend(selection.blockers)
        self.warnings.extend(selection.warnings)
        return selection

    def check_kexec(self, target: TargetSpec) -> None:
        capability = assess_kexec(
            target.kexec_load_disabled, target.lockdown, target.secure_boot
        )
        if target.effective_skip_kexec:
            self.check_rescue_mode(target)
        elif not capability.usable:
            self.blockers.append(
                f"{capability.reason}; boot the provider's rescue system and use --skip-kexec"
            )
        if target.secure_boot:
            self.blockers.append(
                "the firmware enforces Secure Boot, and the installed GRUB is not signed, so "
                "the new system would not start; turn Secure Boot off first"
            )

    def check_rescue_mode(self, target: TargetSpec) -> None:
        if not target.in_rescue_mode:
            disks = ", ".join(root_disk_paths(self.probe["lsblk_json"])) or "a disk"
            self.blockers.append(
                "--skip-kexec needs a rescue system that runs from memory, but the root file "
                f"system ({self.probe['root_fstype']} on {self.probe['root_source']}) lives on "
                f"{disks}"
            )
        elif self.facts.missing_rescue_commands:
            missing = ", ".join(self.facts.missing_rescue_commands)
            self.blockers.append(
                f"the rescue system lacks {missing}; on Debian or Ubuntu run: "
                f"apt-get install -y {RESCUE_PACKAGES}"
            )
        if target.free_tmpfs_mib < MIN_WORKER_TMPFS_MIB:
            self.blockers.append(
                f"/run has {target.free_tmpfs_mib} MiB free; the installer needs "
                f"{MIN_WORKER_TMPFS_MIB} MiB"
            )

    def check_memory(self, target: TargetSpec) -> None:
        if target.ram_mib < MIN_RAM_MIB:
            self.blockers.append(
                f"{target.ram_mib} MiB of RAM; the in-memory installer needs {MIN_RAM_MIB} MiB"
            )
        elif target.ram_mib < COMFORTABLE_RAM_MIB:
            self.warnings.append(
                f"{target.ram_mib} MiB of RAM is little for agents with browsers"
            )
        if target.effective_skip_kexec:
            return
        needed = self.staging_mib(target.arch)
        path, free = self.facts.best_scratch()
        free = max(free, target.free_tmpfs_mib)
        if free < needed:
            self.blockers.append(
                f"staging the rescue kernel needs {needed} MiB, but {path} has only {free} MiB"
            )

    @staticmethod
    def staging_mib(arch: str) -> int:
        return 3 * sum(item.size_mib for item in upstream.rescue_artifacts(arch))

    def artifact_spec(self, arch: str, target: TargetSpec) -> ArtifactSpec:
        options = self.options
        try:
            artifacts = upstream.install_artifacts(options.artifact_mode, arch)
        except upstream.ArtifactError as error:
            self.blockers.append(str(error))
            artifacts = ()
        unreachable = sorted(
            item.name
            for item in artifacts
            if not self.facts.artifact_urls.get(item.name)
        )
        upload = options.upload_artifacts
        if unreachable and not upload:
            self.blockers.append(
                f"the target cannot download {', '.join(unreachable)}; use --upload-artifacts "
                "or --artifact-base-url"
            )
        size = sum(item.size_mib for item in artifacts)
        if upload and target.ram_mib < size + RESCUE_RAM_MIB:
            self.blockers.append(
                f"--upload-artifacts keeps {size} MiB in memory next to the installer, which "
                f"needs {size + RESCUE_RAM_MIB} MiB of RAM; the target has {target.ram_mib} MiB"
            )
        digests = {item.name: item.sha256 for item in artifacts}
        digests |= {item.name: item.sha256 for item in upstream.rescue_artifacts(arch)}
        return ArtifactSpec(
            upstream_tag=upstream.UPSTREAM_TAG,
            upstream_commit=upstream.UPSTREAM_COMMIT,
            artifact_mode=options.artifact_mode,
            base_url=options.artifact_base_url,
            digests=digests,
            requires_upload_fallback=upload or bool(unreachable),
        )

    def reachability_spec(self) -> Reachability:
        entries = {}
        for name in REACHABILITY_KEYS:
            raw = self.probe["reachability"][name]
            entries[name] = ReachabilityResult(
                ok=bool(raw.get("ok")),
                status_code=int(raw.get("status_code") or 0),
                detail=str(raw.get("detail") or ""),
            )
        return Reachability(**entries)

    def check_sources(self, reachability: Reachability) -> None:
        archive = reachability.ubuntu_archive
        if not archive.ok and not self.options.deb_cache:
            self.blockers.append(
                "the target cannot reach the Ubuntu archive "
                f"({archive.detail or archive.status_code}), which provides its kernel and "
                "GRUB; use --deb-cache"
            )
        if self.options.offline_firstboot:
            return
        blocked = [
            label
            for name, label in FIRSTBOOT_SOURCES.items()
            if not getattr(reachability, name).ok
        ]
        if blocked:
            self.warnings.append(
                f"the target cannot reach the installers of {', '.join(blocked)}, so first "
                "boot will finish without them"
            )

    def check_profile(
        self, arch: str, profile: ProfileSpec, target: TargetSpec
    ) -> None:
        if profile.kernel_profile == "hardware-edge" and arch != "amd64":
            self.blockers.append(
                "--kernel-profile hardware-edge exists only for amd64: upstream pins that "
                "kernel source to amd64"
            )
        if (
            profile.network_profile == "vps"
            and not profile.allow_cloud_metadata
            and re.search(r"cloud-init", " ".join(self.probe["netplan_files"]))
        ):
            self.warnings.append(
                "the installed firewall blocks the cloud metadata service; provider agents "
                "that need it require --allow-cloud-metadata"
            )
        if target.in_rescue_mode and not target.effective_skip_kexec:
            self.warnings.append(
                "the target already runs from memory; kexec still replaces it with the pinned "
                "rescue system unless you use --skip-kexec"
            )


def build_plan(
    endpoint: Endpoint,
    options: PlanOptions,
    probe: Mapping[str, Any],
    facts: SiteFacts,
    now: datetime | None = None,
) -> InstallPlan:
    checked = validate_probe(dict(probe))
    try:
        return PlanBuilder(endpoint, options, checked, facts, now).build()
    except ModelError as error:
        raise PreflightError(f"cannot build a plan: {error}") from error


@dataclass(frozen=True)
class Preflight:
    plan: InstallPlan
    probe: dict[str, Any]
    facts: SiteFacts


def preflight(client: SshClient, options: PlanOptions) -> Preflight:
    try:
        probe = run_probe(client)
        arch = upstream.normalize_arch(probe["arch"])
        facts = collect_site_facts(client, options, arch, probe["in_rescue_mode"])
    except upstream.ArtifactError as error:
        raise PreflightError(str(error)) from None
    except SshError as error:
        if "sudo" in error.stderr:
            raise PreflightError(
                f"{client.endpoint.user} needs passwordless sudo on the target: {error.stderr}"
            ) from error
        raise
    return Preflight(build_plan(client.endpoint, options, probe, facts), probe, facts)
