from __future__ import annotations

import dataclasses
import functools
import hashlib
import ipaddress
import json
import re
import types
import typing
from dataclasses import dataclass, fields, is_dataclass
from typing import Any, Literal, Self

SCHEMA_VERSION = 1

Firmware = Literal["uefi", "bios"]
Lockdown = Literal["none", "integrity", "confidentiality"]
Arch = Literal["amd64", "arm64"]
ArtifactMode = Literal["cloudimg", "layer"]
NetworkProfile = Literal["vps", "lan"]
KernelProfile = Literal["lts", "hardware-edge"]
InterfaceKind = Literal["physical", "vlan", "bond", "bridge"]
MacProvenance = Literal["ethtool", "permaddr", "sysfs"]
Channel = Literal["stable", "nightly", "preview"]
Family = Literal[4, 6]

REACHABILITY_KEYS = (
    "ubuntu_archive",
    "github_releases",
    "claude_downloads",
    "chatgpt_codex",
    "t3_codes",
)
SUBVOLUMES = ("@", "@home", "@var_log", "@tmp")
SNAPPER_CONFIGS = ("root", "home")
ESP_GRUBENV_RELPATH = "EFI/t3os/bootcount.grubenv"
EFI_MIB = 512
BIOS_BOOT_MIB = 2
MIN_DEADMAN_SEC = 15
MAX_DEADMAN_SEC = 86400

SHA256_RE = re.compile(r"[0-9a-f]{64}")
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
PLAN_ID_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")
BOOT_ID_RE = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
HOSTNAME_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?")
HOST_RE = re.compile(r"[A-Za-z0-9_]([A-Za-z0-9._-]{0,252}[A-Za-z0-9_])?")
MAC_RE = re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}")
IFNAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
VG_RE = re.compile(r"t3os-vg(-[a-z0-9]{1,16})?")
DISK_BY_ID_RE = re.compile(r"/dev/disk/by-id/[A-Za-z0-9._:+@=,-]+")
DISK_PATH_RE = re.compile(r"/dev/[A-Za-z0-9/_-]+")
DOMAIN_RE = re.compile(r"[A-Za-z0-9_]([A-Za-z0-9._-]{0,252})")
BOND_PARAM_RE = re.compile(r"[a-z][a-z0-9-]{0,40}")
BOND_VALUE_RE = re.compile(r"[A-Za-z0-9+_.-]{1,40}")
RESERVED_USERS = frozenset(
    {
        *("root", "admin", "backup", "games", "news", "mail", "man", "list", "staff"),
        *(
            "users",
            "operator",
            "sync",
            "sys",
            "bin",
            "daemon",
            "audio",
            "video",
            "voice",
        ),
        *("input", "proxy", "ftp", "ssh", "sudo", "adm", "kvm", "maas", "render"),
        *("scanner", "fuse", "bind", "nobody"),
    }
)


class ModelError(ValueError):
    pass


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def digest_without(value: dict[str, Any], key: str) -> str:
    return sha256_text(canonical_json({k: v for k, v in value.items() if k != key}))


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ModelError(message)


def require_match(pattern: re.Pattern[str], value: str, label: str) -> None:
    require(pattern.fullmatch(value) is not None, f"{label}: invalid value {value!r}")


@functools.cache
def type_hints(cls: type) -> dict[str, Any]:
    return typing.get_type_hints(cls)


def encode(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return {item.name: encode(getattr(value, item.name)) for item in fields(value)}
    if isinstance(value, dict):
        return {key: encode(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [encode(item) for item in value]
    return value


def decode(kind: Any, value: Any, label: str) -> Any:
    origin = typing.get_origin(kind)
    if origin in (typing.Union, types.UnionType):
        return decode_union(typing.get_args(kind), value, label)
    if origin is Literal:
        choices = typing.get_args(kind)
        matched = any(value == item and type(value) is type(item) for item in choices)
        require(matched, f"{label}: expected one of {list(choices)}, got {value!r}")
        return value
    if origin is tuple:
        require(isinstance(value, (list, tuple)), f"{label}: expected a list")
        item_kind = typing.get_args(kind)[0]
        return tuple(
            decode(item_kind, item, f"{label}[{index}]")
            for index, item in enumerate(value)
        )
    if origin is dict:
        require(isinstance(value, dict), f"{label}: expected an object")
        item_kind = typing.get_args(kind)[1]
        require(all(isinstance(key, str) for key in value), f"{label}: non-string key")
        return {
            key: decode(item_kind, item, f"{label}.{key}")
            for key, item in value.items()
        }
    if is_dataclass(kind):
        if isinstance(value, kind):
            return value
        return decode_dataclass(kind, value, label)
    if kind is type(None):
        require(value is None, f"{label}: expected null")
        return None
    require(
        type(value) is kind,
        f"{label}: expected {kind.__name__}, got {type(value).__name__}",
    )
    return value


def decode_union(kinds: tuple[Any, ...], value: Any, label: str) -> Any:
    if value is None and type(None) in kinds:
        return None
    concrete = [kind for kind in kinds if kind is not type(None)]
    require(value is not None, f"{label}: must not be null")
    return decode(concrete[0], value, label)


def decode_dataclass(cls: Any, value: Any, label: str) -> Any:
    require(isinstance(value, dict), f"{label}: expected an object")
    hints = type_hints(cls)
    known = {item.name: item for item in fields(cls)}
    unknown = sorted(set(value) - set(known))
    require(not unknown, f"{label}: unknown fields {unknown}")
    missing = sorted(set(known) - set(value))
    require(not missing, f"{label}: missing fields {missing}")
    try:
        return cls(
            **{
                name: decode(hints[name], value[name], f"{label}.{name}")
                for name in known
            }
        )
    except ModelError as error:
        text = str(error)
        raise ModelError(
            text if text.startswith(label) else f"{label}.{text}"
        ) from None


class Record:
    def __post_init__(self) -> None:
        hints = type_hints(type(self))
        for item in fields(self):
            checked = decode(hints[item.name], getattr(self, item.name), item.name)
            object.__setattr__(self, item.name, checked)
        self.validate()

    def validate(self) -> None:
        return None

    def to_dict(self) -> dict[str, Any]:
        return encode(self)

    @classmethod
    def from_dict(cls, value: Any) -> Self:
        return decode_dataclass(cls, value, cls.__name__)

    def replace(self, **changes: Any) -> Self:
        return dataclasses.replace(self, **changes)


def is_ip(value: str, version: int | None = None) -> bool:
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        return False
    return "%" not in value and (version is None or parsed.version == version)


def is_interface_address(value: str, version: int) -> bool:
    address, slash, _ = value.partition("/")
    if not slash or not is_ip(address, version):
        return False
    try:
        ipaddress.ip_interface(value)
    except ValueError:
        return False
    return True


def is_network(value: str, version: int) -> bool:
    try:
        return ipaddress.ip_network(value).version == version
    except ValueError:
        return False


@dataclass(frozen=True)
class TargetSpec(Record):
    host: str
    ssh_user: str
    port: int
    original_boot_id: str
    arch: Arch
    ram_mib: int
    free_tmpfs_mib: int
    firmware: Firmware
    secure_boot: bool
    lockdown: Lockdown
    kexec_load_disabled: int
    kexec_file_load_supported: bool
    kexec_load_supported: bool
    in_rescue_mode: bool
    effective_skip_kexec: bool

    def validate(self) -> None:
        validate_host(self.host)
        require_match(USER_RE, self.ssh_user, "ssh_user")
        validate_port(self.port, "port")
        require_match(BOOT_ID_RE, self.original_boot_id, "original_boot_id")
        require(self.ram_mib > 0, "ram_mib: must be positive")
        require(self.free_tmpfs_mib >= 0, "free_tmpfs_mib: must not be negative")
        require(
            self.kexec_load_disabled in (0, 1), "kexec_load_disabled: must be 0 or 1"
        )


def validate_host(host: str) -> None:
    require(
        is_ip(host) or HOST_RE.fullmatch(host) is not None, f"host: invalid {host!r}"
    )


def validate_port(port: int, label: str) -> None:
    require(1 <= port <= 65535, f"{label}: {port} is not a TCP port")


@dataclass(frozen=True)
class ArtifactSpec(Record):
    upstream_tag: str
    upstream_commit: str
    artifact_mode: ArtifactMode
    base_url: str | None
    digests: dict[str, str]
    requires_upload_fallback: bool

    def validate(self) -> None:
        require_match(re.compile(r"v\d+\.\d+\.\d+"), self.upstream_tag, "upstream_tag")
        require_match(COMMIT_RE, self.upstream_commit, "upstream_commit")
        require(bool(self.digests), "digests: must not be empty")
        for name, digest in self.digests.items():
            require_match(SHA256_RE, digest, f"digests.{name}")


@dataclass(frozen=True)
class ReachabilityResult(Record):
    ok: bool
    status_code: int
    detail: str


@dataclass(frozen=True)
class Reachability(Record):
    ubuntu_archive: ReachabilityResult
    github_releases: ReachabilityResult
    claude_downloads: ReachabilityResult
    chatgpt_codex: ReachabilityResult
    t3_codes: ReachabilityResult


@dataclass(frozen=True)
class InterfaceSpec(Record):
    name: str
    perm_mac: str | None
    mac_provenance: MacProvenance
    mtu: int
    kind: InterfaceKind
    vlan_id: int | None = None
    parent: str | None = None
    bond_mode: str | None = None
    bond_slaves: tuple[str, ...] = ()
    bond_params: dict[str, str] = dataclasses.field(default_factory=dict)
    bridge_ports: tuple[str, ...] = ()
    dhcp4: bool = False
    dhcp6: bool = False
    dhcp_identifier: Literal["mac", "duid"] = "mac"
    accept_ra: bool = False
    ipv4_addrs: tuple[str, ...] = ()
    ipv6_addrs: tuple[str, ...] = ()
    dns_servers: tuple[str, ...] = ()
    search_domains: tuple[str, ...] = ()
    rename_safe: bool = False

    def validate(self) -> None:
        require_match(IFNAME_RE, self.name, "name")
        require(68 <= self.mtu <= 65535, f"mtu: {self.mtu} is out of range")
        if self.perm_mac is not None:
            require_match(MAC_RE, self.perm_mac, "perm_mac")
        self.validate_kind()
        for address in self.ipv4_addrs:
            require(
                is_interface_address(address, 4), f"ipv4_addrs: invalid {address!r}"
            )
        for address in self.ipv6_addrs:
            require(
                is_interface_address(address, 6), f"ipv6_addrs: invalid {address!r}"
            )
        for server in self.dns_servers:
            require(is_ip(server), f"dns_servers: invalid {server!r}")
        for domain in self.search_domains:
            require_match(DOMAIN_RE, domain, "search_domains")

    def validate_kind(self) -> None:
        if self.kind == "physical":
            require(
                self.perm_mac is not None, "perm_mac: required for a physical interface"
            )
        is_vlan = self.kind == "vlan"
        require((self.vlan_id is not None) == is_vlan, "vlan_id: only valid for a VLAN")
        require((self.parent is not None) == is_vlan, "parent: only valid for a VLAN")
        if self.vlan_id is not None:
            require(1 <= self.vlan_id <= 4094, f"vlan_id: {self.vlan_id} out of range")
        is_bond = self.kind == "bond"
        require(
            (self.bond_mode is not None) == is_bond, "bond_mode: only valid for a bond"
        )
        require(bool(self.bond_slaves) == is_bond, "bond_slaves: only valid for a bond")
        require(is_bond or not self.bond_params, "bond_params: only valid for a bond")
        require(
            bool(self.bridge_ports) == (self.kind == "bridge"),
            "bridge_ports: only valid for a bridge",
        )
        for key, item in self.bond_params.items():
            require_match(BOND_PARAM_RE, key, "bond_params key")
            require_match(BOND_VALUE_RE, item, f"bond_params.{key}")
        if self.bond_mode is not None:
            require_match(BOND_VALUE_RE, self.bond_mode, "bond_mode")
        for member in (*self.bond_slaves, *self.bridge_ports):
            require_match(IFNAME_RE, member, "member interface")
        require(
            self.kind == "physical" or not self.rename_safe,
            "rename_safe: only valid for a physical interface",
        )


@dataclass(frozen=True)
class RouteSpec(Record):
    dst: str
    dst_family: Family
    gateway: str | None
    gw_family: Family | None
    dev: str
    onlink: bool = False
    scope: str | None = None
    metric: int | None = None
    table: int | None = None
    prefsrc: str | None = None

    def validate(self) -> None:
        require(
            is_network(self.dst, self.dst_family),
            f"dst: {self.dst!r} is not an IPv{self.dst_family} network",
        )
        require_match(IFNAME_RE, self.dev, "dev")
        require(
            (self.gateway is None) == (self.gw_family is None),
            "gw_family: must be set exactly when gateway is set",
        )
        if self.gateway is not None:
            require(
                is_ip(self.gateway, self.gw_family), f"gateway: invalid {self.gateway}"
            )
            require(
                self.dst_family == self.gw_family
                or (self.dst_family == 4 and self.gw_family == 6),
                "gw_family: only IPv4 destinations may use a gateway of the other family",
            )
        require(
            self.scope in (None, "global", "link", "host", "site"), "scope: invalid"
        )
        require(self.metric is None or self.metric >= 0, "metric: must not be negative")
        require(
            self.table is None or 1 <= self.table < 2**32, "table: outside the range"
        )
        if self.prefsrc is not None:
            require(is_ip(self.prefsrc, self.dst_family), "prefsrc: wrong family")

    @property
    def mixed_family(self) -> bool:
        return self.gw_family is not None and self.gw_family != self.dst_family

    @property
    def is_default(self) -> bool:
        return ipaddress.ip_network(self.dst).prefixlen == 0


@dataclass(frozen=True)
class PolicyRuleSpec(Record):
    family: Family
    priority: int
    table: int
    dev: str
    from_prefix: str | None = None
    to_prefix: str | None = None
    fwmark: int | None = None

    def validate(self) -> None:
        require(0 <= self.priority < 2**32, "priority: outside the range")
        require(1 <= self.table < 2**32, "table: outside the range")
        require_match(IFNAME_RE, self.dev, "dev")
        for label, prefix in (
            ("from_prefix", self.from_prefix),
            ("to_prefix", self.to_prefix),
        ):
            require(
                prefix is None or is_network(prefix, self.family),
                f"{label}: {prefix!r} is not an IPv{self.family} network",
            )
        require(
            self.fwmark is None or 0 <= self.fwmark < 2**32, "fwmark: outside range"
        )


@dataclass(frozen=True)
class NetworkTopology(Record):
    management_iface: str
    management_peer_ip: str
    ssh_listen_port: int
    interfaces: tuple[InterfaceSpec, ...]
    routes: tuple[RouteSpec, ...]
    policy_rules: tuple[PolicyRuleSpec, ...]
    dns_servers: tuple[str, ...]
    search_domains: tuple[str, ...]
    cloud_init_managed: bool
    topology_digest: str = ""

    def validate(self) -> None:
        names = [item.name for item in self.interfaces]
        known = set(names)
        require(len(names) == len(known), "interfaces: duplicate name")
        require(
            self.management_iface in known,
            f"management_iface: {self.management_iface!r} is not a captured interface",
        )
        require(is_ip(self.management_peer_ip), "management_peer_ip: invalid address")
        validate_port(self.ssh_listen_port, "ssh_listen_port")
        macs = [item.perm_mac for item in self.interfaces if item.kind == "physical"]
        require(len(macs) == len(set(macs)), "interfaces: duplicate permanent MAC")
        for item in self.interfaces:
            references = (*item.bond_slaves, *item.bridge_ports, item.parent)
            for reference in references:
                require(
                    reference is None or reference in known,
                    f"interfaces.{item.name}: unknown member or parent {reference!r}",
                )
        for route in self.routes:
            require(route.dev in known, f"routes: unknown interface {route.dev!r}")
        for rule in self.policy_rules:
            require(rule.dev in known, f"policy_rules: unknown interface {rule.dev!r}")
        for server in self.dns_servers:
            require(is_ip(server), f"dns_servers: invalid {server!r}")
        for domain in self.search_domains:
            require_match(DOMAIN_RE, domain, "search_domains")
        expected = digest_without(self.to_dict(), "topology_digest")
        if not self.topology_digest:
            object.__setattr__(self, "topology_digest", expected)
        require(
            self.topology_digest == expected,
            "topology_digest: does not match the topology",
        )

    def interface(self, name: str) -> InterfaceSpec:
        return next(item for item in self.interfaces if item.name == name)

    def routes_for(self, name: str) -> tuple[RouteSpec, ...]:
        return tuple(route for route in self.routes if route.dev == name)

    def rules_for(self, name: str) -> tuple[PolicyRuleSpec, ...]:
        return tuple(rule for rule in self.policy_rules if rule.dev == name)

    def with_ssh_port(self, port: int) -> NetworkTopology:
        return self.replace(ssh_listen_port=port, topology_digest="")


@dataclass(frozen=True)
class DiskCandidate(Record):
    by_id: str | None
    path: str
    bytes: int
    serial: str | None
    wwn: str | None
    model: str | None
    removable: bool
    mounted: bool

    def validate(self) -> None:
        require_match(DISK_PATH_RE, self.path, "path")
        require(self.bytes > 0, "bytes: must be positive")
        if self.by_id is not None:
            require_match(DISK_BY_ID_RE, self.by_id, "by_id")


@dataclass(frozen=True)
class DiskPlan(Record):
    selected_disk_by_id: str
    selected_disk_path: str
    disk_bytes: int
    serial: str | None
    wwn: str | None
    candidate_disks: tuple[DiskCandidate, ...]
    vg_name: str
    swap_gib: int
    t3_lv_gib: int | None
    t3_fs: Literal["xfs"] | None
    efi_mib: int = EFI_MIB
    bios_boot_mib: int = BIOS_BOOT_MIB
    root_fs: Literal["btrfs"] = "btrfs"
    subvolumes: tuple[str, ...] = SUBVOLUMES
    snapper_configs: tuple[str, ...] = SNAPPER_CONFIGS
    esp_grubenv_relpath: str = ESP_GRUBENV_RELPATH

    def validate(self) -> None:
        require_match(DISK_BY_ID_RE, self.selected_disk_by_id, "selected_disk_by_id")
        require(
            re.search(r"-part\d+$", self.selected_disk_by_id) is None,
            "selected_disk_by_id: must name a whole disk, not a partition",
        )
        require_match(DISK_PATH_RE, self.selected_disk_path, "selected_disk_path")
        require(self.disk_bytes > 0, "disk_bytes: must be positive")
        require(
            bool(self.serial) or bool(self.wwn),
            "serial: a serial or WWN is required to recognise the disk after kexec",
        )
        require_match(VG_RE, self.vg_name, "vg_name")
        require(self.swap_gib >= 1, "swap_gib: must be at least 1")
        require(
            self.t3_lv_gib is None or 32 <= self.t3_lv_gib <= 128,
            "t3_lv_gib: must be null or 32 to 128",
        )
        require(
            (self.t3_lv_gib is None) == (self.t3_fs is None),
            "t3_fs: must be set exactly when t3_lv_gib is set",
        )
        require(self.efi_mib == EFI_MIB, f"efi_mib: must be {EFI_MIB}")
        require(
            self.bios_boot_mib == BIOS_BOOT_MIB,
            f"bios_boot_mib: must be {BIOS_BOOT_MIB}",
        )
        require(self.subvolumes == SUBVOLUMES, f"subvolumes: must be {SUBVOLUMES}")
        require(
            self.snapper_configs == SNAPPER_CONFIGS,
            f"snapper_configs: must be {SNAPPER_CONFIGS}",
        )
        require(
            self.esp_grubenv_relpath == ESP_GRUBENV_RELPATH,
            f"esp_grubenv_relpath: must be {ESP_GRUBENV_RELPATH}",
        )


@dataclass(frozen=True)
class ProfileSpec(Record):
    network_profile: NetworkProfile
    kernel_profile: KernelProfile
    allow_cloud_metadata: bool
    t3os_user: str
    hostname: str | None
    hostname_prefix: str
    t3code_channel: Channel
    t3os_install_ping: bool
    deadman_timeout_sec: int
    offline_firstboot: bool

    def validate(self) -> None:
        require_match(USER_RE, self.t3os_user, "t3os_user")
        require(
            self.t3os_user not in RESERVED_USERS,
            f"t3os_user: Ubuntu reserves {self.t3os_user!r}",
        )
        if self.hostname is not None:
            require_match(HOSTNAME_RE, self.hostname, "hostname")
        require_match(HOSTNAME_RE, self.hostname_prefix, "hostname_prefix")
        require(
            MIN_DEADMAN_SEC <= self.deadman_timeout_sec <= MAX_DEADMAN_SEC,
            f"deadman_timeout_sec: must be {MIN_DEADMAN_SEC} to {MAX_DEADMAN_SEC}",
        )


@dataclass(frozen=True)
class InstallPlan(Record):
    plan_id: str
    created_at: str
    target: TargetSpec
    artifacts: ArtifactSpec
    reachability: Reachability
    network: NetworkTopology | None
    storage: DiskPlan | None
    profile: ProfileSpec
    blockers: tuple[str, ...]
    warnings: tuple[str, ...]
    schema_version: int = SCHEMA_VERSION
    plan_digest: str = ""

    def validate(self) -> None:
        require(
            self.schema_version == SCHEMA_VERSION,
            f"schema_version: {self.schema_version} is not {SCHEMA_VERSION}",
        )
        require_match(PLAN_ID_RE, self.plan_id, "plan_id")
        require_match(
            re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"),
            self.created_at,
            "created_at",
        )
        complete = self.network is not None and self.storage is not None
        require(
            complete or bool(self.blockers),
            "blockers: a plan without network or storage must say why",
        )
        expected = digest_without(self.to_dict(), "plan_digest")
        if not self.plan_digest:
            object.__setattr__(self, "plan_digest", expected)
        require(self.plan_digest == expected, "plan_digest: does not match the plan")

    @property
    def ready(self) -> bool:
        return not self.blockers

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    @classmethod
    def from_json(cls, text: str) -> InstallPlan:
        try:
            value = json.loads(text)
        except json.JSONDecodeError as error:
            raise ModelError(f"plan is not valid JSON: {error}") from None
        return cls.from_dict(value)
