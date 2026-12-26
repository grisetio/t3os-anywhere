from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from t3os_anywhere.models import (
    BIOS_BOOT_MIB,
    EFI_MIB,
    DiskCandidate,
    DiskPlan,
    ModelError,
)

GIB = 1 << 30
MIB = 1 << 20
MIN_DISK_GIB = 16
COMFORTABLE_DISK_GIB = 32
T3_LV_THRESHOLD_GIB = 64
T3_LV_MIN_GIB = 32
T3_LV_MAX_GIB = 128
SWAP_TARGET_GIB = 32
SWAP_VG_DIVISOR = 8
PARTITION_SLACK_MIB = 4
BASE_VG_NAME = "t3os-vg"
BY_ID_PREFIX = "/dev/disk/by-id/"
BY_ID_PREFERENCE = (
    "wwn-",
    "nvme-eui.",
    "nvme-",
    "scsi-",
    "ata-",
    "virtio-",
)
PARTITION_LINK_RE = re.compile(r"-part\d+$")
PSEUDO_DISK_RE = re.compile(r"(zram|loop|ram|fd|sr|nbd)\d+|mmcblk\d+(boot\d+|rpmb)")


class StorageError(ValueError):
    pass


@dataclass(frozen=True)
class DiskNode:
    path: str
    kind: str
    bytes: int
    serial: str | None
    wwn: str | None
    model: str | None
    read_only: bool
    removable: bool
    mountpoints: tuple[str, ...]
    fstype: str | None
    children: tuple[DiskNode, ...]

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[1]

    def descendants(self) -> Iterable[DiskNode]:
        yield self
        for child in self.children:
            yield from child.descendants()

    @property
    def mounted(self) -> bool:
        return any(node.mountpoints for node in self.descendants())


@dataclass(frozen=True)
class DiskInventory:
    disks: tuple[DiskNode, ...]
    links: dict[str, str]

    def candidates(self) -> tuple[DiskCandidate, ...]:
        return tuple(
            DiskCandidate(
                by_id=preferred_by_id(self.links, disk.path),
                path=disk.path,
                bytes=disk.bytes,
                serial=disk.serial,
                wwn=disk.wwn,
                model=disk.model,
                removable=disk.removable,
                mounted=disk.mounted,
            )
            for disk in self.disks
        )


@dataclass(frozen=True)
class DiskSelection:
    plan: DiskPlan | None
    blockers: tuple[str, ...]
    warnings: tuple[str, ...]


def truthy(value: Any) -> bool:
    return value in (True, 1, "1", "true")


def text_or_none(value: Any) -> str | None:
    text = str(value) if value is not None else ""
    return text or None


def parse_node(entry: Mapping[str, Any]) -> DiskNode:
    path = entry.get("path") or f"/dev/{entry['name']}"
    raw_mounts = entry.get("mountpoints")
    if raw_mounts is None:
        raw_mounts = [entry.get("mountpoint")]
    return DiskNode(
        path=path,
        kind=str(entry.get("type") or ""),
        bytes=int(entry.get("size") or 0),
        serial=text_or_none(entry.get("serial")),
        wwn=text_or_none(entry.get("wwn")),
        model=text_or_none(entry.get("model")),
        read_only=truthy(entry.get("ro")),
        removable=truthy(entry.get("rm")),
        mountpoints=tuple(str(item) for item in raw_mounts if item),
        fstype=text_or_none(entry.get("fstype")),
        children=tuple(parse_node(child) for child in entry.get("children") or []),
    )


def parse_inventory(lsblk: Any, by_id_links: Mapping[str, str]) -> DiskInventory:
    if isinstance(lsblk, str):
        try:
            lsblk = json.loads(lsblk)
        except json.JSONDecodeError as error:
            raise StorageError(f"lsblk: invalid JSON: {error}") from None
    if not isinstance(lsblk, dict) or not isinstance(lsblk.get("blockdevices"), list):
        raise StorageError("lsblk: expected an object with a blockdevices list")
    try:
        nodes = [parse_node(entry) for entry in lsblk["blockdevices"]]
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise StorageError(f"lsblk: unexpected device record: {error!r}") from None
    disks = tuple(
        node
        for node in nodes
        if node.kind == "disk"
        and node.bytes > 0
        and not node.read_only
        and not PSEUDO_DISK_RE.fullmatch(node.name)
    )
    return DiskInventory(disks, dict(by_id_links))


def by_id_rank(link: str) -> tuple[int, int, str]:
    name = link.removeprefix(BY_ID_PREFIX)
    for index, prefix in enumerate(BY_ID_PREFERENCE):
        if name.startswith(prefix):
            return index, len(name), name
    return len(BY_ID_PREFERENCE), len(name), name


def preferred_by_id(links: Mapping[str, str], path: str) -> str | None:
    whole = [
        link
        for link, target in links.items()
        if target == path
        and link.startswith(BY_ID_PREFIX)
        and not PARTITION_LINK_RE.search(link)
    ]
    return min(whole, key=by_id_rank) if whole else None


def size_layout(disk_bytes: int, ram_mib: int) -> tuple[int, int | None]:
    disk_gib = disk_bytes // GIB
    ram_gib = -(-ram_mib // 1024)
    swap_gib = min(max(SWAP_TARGET_GIB, ram_gib), max(1, disk_gib // SWAP_VG_DIVISOR))
    overhead = (EFI_MIB + BIOS_BOOT_MIB + PARTITION_SLACK_MIB) * MIB
    vg_free_after_swap = (disk_bytes - overhead) // GIB - swap_gib
    if vg_free_after_swap < T3_LV_THRESHOLD_GIB:
        return swap_gib, None
    t3_lv_gib = min(max(vg_free_after_swap // 4, T3_LV_MIN_GIB), T3_LV_MAX_GIB)
    return swap_gib, t3_lv_gib


def resolve_vg_name(existing: Iterable[str], identity: str) -> str:
    taken = set(existing)
    if BASE_VG_NAME not in taken:
        return BASE_VG_NAME
    for attempt in range(1000):
        seed = f"{identity}#{attempt}".encode()
        name = f"{BASE_VG_NAME}-{hashlib.sha256(seed).hexdigest()[:6]}"
        if name not in taken:
            return name
    raise StorageError("no free LVM volume group name")


def describe(candidate: DiskCandidate) -> str:
    size = f"{candidate.bytes / GIB:.0f} GiB"
    label = candidate.by_id or f"{candidate.path} without a /dev/disk/by-id link"
    details = ", ".join(filter(None, (candidate.path, size, candidate.model)))
    return f"{label} ({details})"


def find_requested(
    inventory: DiskInventory, candidates: tuple[DiskCandidate, ...], requested: str
) -> tuple[DiskCandidate | None, str | None]:
    if PARTITION_LINK_RE.search(requested):
        whole = PARTITION_LINK_RE.sub("", requested)
        return None, f"--disk {requested} is a partition; name the whole disk {whole}"
    path = inventory.links.get(requested, requested)
    for candidate in candidates:
        if candidate.path == path:
            if requested.startswith(BY_ID_PREFIX):
                return candidate.replace(by_id=requested), None
            return candidate, None
    for disk in inventory.disks:
        if any(node.path == path for node in disk.descendants()):
            return None, f"--disk {requested} is not a whole disk; name {disk.path}"
    known = "; ".join(describe(item) for item in candidates) or "none"
    return None, f"--disk {requested} is not a writable disk here; found: {known}"


def select_disk(
    lsblk: Any,
    by_id_links: Mapping[str, str],
    existing_vgs: Iterable[str],
    ram_mib: int,
    requested: str | None = None,
) -> DiskSelection:
    inventory = parse_inventory(lsblk, by_id_links)
    candidates = inventory.candidates()
    if requested is not None:
        chosen, problem = find_requested(inventory, candidates, requested)
        if chosen is None:
            return DiskSelection(None, (problem or "disk not found",), ())
    else:
        fixed = [item for item in candidates if not item.removable]
        if not fixed:
            return DiskSelection(None, ("no writable internal disk was found",), ())
        if len(fixed) > 1:
            listing = "; ".join(describe(item) for item in fixed)
            refusal = (
                f"{len(fixed)} disks are present and one would be erased; "
                f"choose it with --disk: {listing}"
            )
            return DiskSelection(None, (refusal,), ())
        chosen = fixed[0]
    return plan_disk(chosen, candidates, existing_vgs, ram_mib)


def plan_disk(
    chosen: DiskCandidate,
    candidates: tuple[DiskCandidate, ...],
    existing_vgs: Iterable[str],
    ram_mib: int,
) -> DiskSelection:
    blockers = []
    warnings = []
    disk_gib = chosen.bytes / GIB
    if chosen.by_id is None:
        blockers.append(
            f"{chosen.path} has no /dev/disk/by-id link, so it cannot be recognised safely "
            "after the restart; give the disk a serial number at the hypervisor"
        )
    elif not (chosen.serial or chosen.wwn):
        blockers.append(
            f"{chosen.path} reports neither a serial number nor a WWN, so it cannot be "
            "recognised safely after the restart"
        )
    if disk_gib < MIN_DISK_GIB:
        blockers.append(
            f"{chosen.path} has {disk_gib:.1f} GiB; t3os needs at least {MIN_DISK_GIB} GiB"
        )
    elif disk_gib < COMFORTABLE_DISK_GIB:
        warnings.append(
            f"{chosen.path} has {disk_gib:.0f} GiB; browsers, dev tools, and snapshots fill "
            f"disks below {COMFORTABLE_DISK_GIB} GiB quickly"
        )
    if chosen.removable:
        warnings.append(f"{chosen.path} is a removable disk")
    if blockers:
        return DiskSelection(None, tuple(blockers), tuple(warnings))
    swap_gib, t3_lv_gib = size_layout(chosen.bytes, ram_mib)
    try:
        plan = DiskPlan(
            selected_disk_by_id=chosen.by_id or "",
            selected_disk_path=chosen.path,
            disk_bytes=chosen.bytes,
            serial=chosen.serial,
            wwn=chosen.wwn,
            candidate_disks=candidates,
            vg_name=resolve_vg_name(existing_vgs, chosen.by_id or chosen.path),
            swap_gib=swap_gib,
            t3_lv_gib=t3_lv_gib,
            t3_fs="xfs" if t3_lv_gib is not None else None,
        )
    except ModelError as error:
        return DiskSelection(None, (f"storage plan: {error}",), tuple(warnings))
    return DiskSelection(plan, (), tuple(warnings))


def root_disk_paths(lsblk: Any) -> tuple[str, ...]:
    inventory = parse_inventory(lsblk, {})
    return tuple(
        disk.path
        for disk in inventory.disks
        if any("/" in node.mountpoints for node in disk.descendants())
    )
