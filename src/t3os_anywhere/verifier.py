from __future__ import annotations

import ipaddress
import json
import re
import socket
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any

from t3os_anywhere.models import InstallPlan
from t3os_anywhere.profiles import (
    METADATA_IPV4,
    METADATA_IPV6,
    VPS_MASKED_UNITS,
    kernel_spec,
)
from t3os_anywhere.ssh import SshClient, SshError

GIB = 1 << 30
SWAP_TARGET_BYTES = 32 * GIB
SWAP_SLACK = 0.9
DAY0_DESCRIPTION = "t3os-anywhere day-0"
GRUBENV_PATH = "/boot/efi/EFI/t3os/bootcount.grubenv"
TAILSCALE_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fd7a:115c:a1e0::/48"),
)
FIRSTBOOT_STEPS = (
    "storage",
    "name",
    "record",
    "tailscale_join",
    "packages",
    "tools",
    "desktop",
    "claude",
    "codex",
    "t3code",
)
DESKTOP_DOCTOR_CHECKS = (
    "screen.display",
    "screen.spaces",
    "screen.vnc",
    "screen.desktop-mcp",
)
EXPECTED_LISTENERS = {("udp", 41641), ("udp", 68), ("udp", 546), ("tcp", 41641)}
EXTERNAL_PROBE_TIMEOUT_SEC = 5
DOCTOR_TIMEOUT_SEC = 150
BOOT_SETTLE_SEC = 180


class CheckStatus(StrEnum):
    OK = "ok"
    WARN = "warn"
    FAIL = "fail"
    SKIP = "skip"
    DEFERRED = "deferred"


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: CheckStatus
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "status": self.status.value, "detail": self.detail}


@dataclass(frozen=True)
class Expectations:
    user: str
    network_profile: str
    kernel_profile: str
    allow_cloud_metadata: bool
    offline_firstboot: bool
    build_id: str | None = None
    previous_boot_ids: tuple[str, ...] = ()
    t3_volume: bool | None = None
    ssh_listen_port: int | None = None
    tailscale: bool = False

    @classmethod
    def from_plan(
        cls,
        plan: InstallPlan,
        previous_boot_ids: tuple[str, ...] = (),
        tailscale: bool = False,
    ) -> Expectations:
        profile = plan.profile
        return cls(
            user=profile.t3os_user,
            network_profile=profile.network_profile,
            kernel_profile=profile.kernel_profile,
            allow_cloud_metadata=profile.allow_cloud_metadata,
            offline_firstboot=profile.offline_firstboot,
            build_id=plan.plan_id,
            previous_boot_ids=previous_boot_ids,
            t3_volume=plan.storage is not None and plan.storage.t3_lv_gib is not None,
            ssh_listen_port=plan.network.ssh_listen_port if plan.network else None,
            tailscale=tailscale,
        )


@dataclass(frozen=True)
class ExternalProbe:
    outcome: str
    detail: str


@dataclass(frozen=True)
class DoctorRun:
    ran: bool
    result: list[dict[str, Any]] | None
    error: str = ""

    def checks(self) -> dict[str, dict[str, str]]:
        return self.result[0].get("checks", {}) if self.result else {}


@dataclass(frozen=True)
class VerificationReport:
    offline: bool
    checks: tuple[CheckResult, ...]
    doctor: DoctorRun
    facts: dict[str, Any] = field(default_factory=dict)

    @property
    def failed(self) -> bool:
        return any(check.status is CheckStatus.FAIL for check in self.checks)

    @property
    def status(self) -> str:
        if self.failed:
            return "failed"
        return "installed_offline_deferred" if self.offline else "verified"

    def check(self, name: str) -> CheckResult:
        return next(check for check in self.checks if check.name == name)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "checks": [check.to_dict() for check in self.checks],
            "doctor": {
                "ran": self.doctor.ran,
                "error": self.doctor.error,
                "result": self.doctor.result,
            },
        }


class VerificationFailed(RuntimeError):
    def __init__(self, report: VerificationReport) -> None:
        failures = [
            f"{check.name}: {check.detail}"
            for check in report.checks
            if check.status is CheckStatus.FAIL
        ]
        super().__init__("verification failed: " + "; ".join(failures))
        self.report = report


COLLECTOR = r"""
import json
import os
import pathlib
import pwd
import re
import socket
import subprocess

user = pwd.getpwnam(PARAMS["user"])


def read(path):
    try:
        return pathlib.Path(path).read_text(errors="replace")
    except OSError:
        return None


def run(*argv, timeout=60):
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              errors="replace", timeout=timeout)
        return {"rc": done.returncode, "out": done.stdout, "err": done.stderr}
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"rc": None, "out": "", "err": str(error)}


def unit(name):
    keys = "LoadState,ActiveState,SubState,Result,ConditionResult,UnitFileState"
    lines = run("systemctl", "show", name, "-p", keys)["out"].splitlines()
    return dict(line.partition("=")[::2] for line in lines if "=" in line)


def mount(path):
    done = run("findmnt", "-J", "-o", "TARGET,SOURCE,FSTYPE,FSROOT,OPTIONS", "--mountpoint", path)
    try:
        return json.loads(done["out"])["filesystems"][0]
    except (ValueError, KeyError, IndexError):
        return None


def meminfo(key):
    match = re.search(rf"^{key}:\s+(\d+)", read("/proc/meminfo") or "", re.M)
    return int(match.group(1)) * 1024 if match else 0


def snapper_configs():
    found = {}
    for path in sorted(pathlib.Path("/etc/snapper/configs").glob("*")):
        match = re.search(r'^SUBVOLUME="([^"]+)"', read(path) or "", re.M)
        if match:
            found[path.name] = match.group(1)
    return found


def day0():
    base = pathlib.Path("/.snapshots/1")
    info = read(base / "info.xml")
    if info is None:
        return None
    fields = dict(re.findall(r"<(description|cleanup)>([^<]*)</", info))
    return {
        "description": fields.get("description", ""),
        "cleanup": fields.get("cleanup", ""),
        "snapshot": (base / "snapshot").is_dir(),
    }


def metadata_open():
    for host in PARAMS["metadata_hosts"]:
        try:
            socket.create_connection((host, 80), timeout=3).close()
            return host
        except OSError:
            continue
    return None


LINKS = '''set -eu
cd
mkdir -p Code .cache .t3/worktrees
name=.t3os-verify-$$
trap 'rm -f "Code/$name" ".cache/$name".* ".t3/worktrees/$name".*' EXIT
head -c 1048576 /dev/urandom >"Code/$name"
for dir in .cache .t3/worktrees; do
  ln "Code/$name" "$dir/$name.hard"
  test "Code/$name" -ef "$dir/$name.hard"
  cp --reflink=always "Code/$name" "$dir/$name.clone"
  cmp -s "Code/$name" "$dir/$name.clone"
done
'''

home = user.pw_dir
t3_port = None
try:
    t3_state = json.loads(read(pathlib.Path(home, ".t3/userdata/server-runtime.json")) or "{}")
    if isinstance(t3_state, dict) and str(t3_state.get("port", "")).isdigit():
        t3_port = int(t3_state["port"])
except ValueError:
    t3_port = None
root_source = run("findmnt", "--nofsroot", "-no", "SOURCE", "/")["out"].strip()
state = pathlib.Path("/var/lib/t3os")
units = ["t3os-boot-confirm.service", "t3os-firstboot.service", "t3os-firewall.service",
         *PARAMS["masked_units"]]
paths = ["/", "/home", "/var/log", "/tmp", "/boot/efi", "/var/lib/t3",
         f"{home}/.t3/userdata", f"{home}/.t3/runtime"]
facts = {
    "boot_id": (read("/proc/sys/kernel/random/boot_id") or "").strip(),
    "build_id": (read("/etc/t3os/build-id") or "").strip(),
    "os_release": read("/etc/os-release") or "",
    "kernel_release": os.uname().release,
    "kernel_error": read("/run/t3os-kernel-error"),
    "units": {name: unit(name) for name in units},
    "grubenv": read(PARAMS["grubenv"]),
    "home": home,
    "mounts": {path: mount(path) for path in paths},
    "tmp_mode": oct(os.stat("/tmp").st_mode & 0o7777),
    "snapper_configs": snapper_configs(),
    "day0": day0(),
    "links": run("runuser", "-l", user.pw_name, "-c", LINKS),
    "root_source": root_source,
    "vg_size": run("lvs", "--noheadings", "--nosuffix", "--units", "b", "-o", "vg_size",
                   root_source)["out"].strip(),
    "swap_total": meminfo("SwapTotal"),
    "ram_total": meminfo("MemTotal"),
    "firewall": run("nft", "list", "table", "inet", "t3os"),
    "metadata_open": metadata_open(),
    "sockets": run("ss", "-H", "-lntu")["out"],
    "t3_port": t3_port,
    "stamps": sorted(path.stem for path in state.glob("*.done")),
    "firstboot_done": (state / "done").exists(),
    "tools_log": re.findall(r"^t3os: .* failed$", read(state / "tools.log") or "", re.M),
    "tailscale": run("tailscale", "status", "--json")["out"],
}
print(json.dumps(facts))
"""

LISTENER = r"""
import os
import signal
import socket
import sys

server = socket.socket(socket.AF_INET6)
server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
server.bind(("::", 0))
server.listen(4)
print(server.getsockname()[1], flush=True)
if os.fork():
    sys.exit(0)
os.setsid()
null = os.open(os.devnull, os.O_RDWR)
for descriptor in (0, 1, 2):
    os.dup2(null, descriptor)
signal.alarm(30)
while True:
    server.accept()[0].close()
"""


def collector_script(expectations: Expectations) -> str:
    params = {
        "user": expectations.user,
        "grubenv": GRUBENV_PATH,
        "masked_units": list(VPS_MASKED_UNITS),
        "metadata_hosts": [METADATA_IPV4, METADATA_IPV6],
    }
    return f"import json\nPARAMS = json.loads({json.dumps(params)!r})\n{COLLECTOR}"


def ok(name: str, detail: str) -> CheckResult:
    return CheckResult(name, CheckStatus.OK, detail)


def fail(name: str, detail: str) -> CheckResult:
    return CheckResult(name, CheckStatus.FAIL, detail)


def skip(name: str, detail: str) -> CheckResult:
    return CheckResult(name, CheckStatus.SKIP, detail)


def decide(name: str, problems: Iterable[str], detail: str) -> CheckResult:
    found = [problem for problem in problems if problem]
    return fail(name, "; ".join(found)) if found else ok(name, detail)


def parse_grubenv(text: str | None) -> dict[str, str]:
    lines = (text or "").splitlines()
    return dict(
        line.partition("=")[::2]
        for line in lines
        if "=" in line and not line.startswith("#")
    )


def swap_target(ram: int, vg_size: int | None) -> int:
    wanted = max(SWAP_TARGET_BYTES, ram)
    return min(wanted, vg_size // GIB // 8 * GIB) if vg_size else wanted


def public_ports(table: str, kind: str) -> set[int] | None:
    match = re.search(
        rf"set public_{kind} \{{[^{{}}]*?elements = \{{([^}}]*)\}}", table, re.DOTALL
    )
    if match is None:
        return None
    ports: set[int] = set()
    for item in match.group(1).split(","):
        low, _, high = item.strip().partition("-")
        if low.isdigit():
            ports.update(range(int(low), int(high or low) + 1))
    return ports


def chain_body(table: str, name: str) -> str:
    match = re.search(rf"chain {name} \{{(.*?)\n\s*\}}", table, re.DOTALL)
    return match.group(1) if match else ""


def output_rules(table: str) -> str:
    body = chain_body(table, "output")
    jumps = re.findall(r"jump (\w+)", body)
    return "\n".join([body, *(chain_body(table, name) for name in jumps)])


@dataclass(frozen=True)
class Listener:
    protocol: str
    address: str
    port: int

    @property
    def public(self) -> bool:
        host = self.address.partition("%")[0].strip("[]")
        if host in ("*", ""):
            return True
        address = ipaddress.ip_address(host)
        if address.is_loopback or address.is_link_local:
            return False
        return not any(
            address.version == item.version and address in item
            for item in TAILSCALE_NETWORKS
        )


def parse_listeners(text: str) -> tuple[Listener, ...]:
    result = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        address, _, port = fields[4].rpartition(":")
        if port.isdigit():
            result.append(Listener(fields[0], address, int(port)))
    return tuple(result)


def check_boot_id(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    name = "identity.boot_id"
    current = facts["boot_id"]
    if not want.previous_boot_ids:
        return skip(name, f"{current}; no earlier boot ID is known")
    if not current or current in want.previous_boot_ids:
        return fail(name, f"boot ID {current or 'missing'} did not change")
    return ok(name, current)


def check_build_id(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    name = "identity.build_id"
    current = facts["build_id"]
    if want.build_id is None:
        if current:
            return skip(name, f"{current}; no expected build ID is known")
        return fail(name, "/etc/t3os/build-id is missing")
    problem = (
        current != want.build_id and f"found {current!r}, expected {want.build_id}"
    )
    return decide(name, [problem or ""], current)


def check_os(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    release = dict(
        line.partition("=")[::2] for line in facts["os_release"].splitlines()
    )
    distribution = release.get("ID", "").strip('"')
    version = release.get("VERSION_ID", "").strip('"')
    expected = distribution == "ubuntu" and version == "26.04"
    return decide(
        "identity.os",
        ["" if expected else f"found {distribution} {version}, expected ubuntu 26.04"],
        f"{distribution} {version}",
    )


def check_kernel(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    release = facts["kernel_release"]
    spec = kernel_spec(want.kernel_profile)
    numbers = tuple(int(item) for item in re.findall(r"\d+", release)[:2])
    wanted = tuple(int(item) for item in spec.release_prefix.rstrip(".").split("."))
    matches = numbers == wanted if spec.profile == "lts" else numbers >= wanted
    return decide(
        "kernel.profile",
        ["" if matches else f"{release} does not fit profile {spec.profile}"],
        f"{release} ({spec.profile})",
    )


def check_kernel_error(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    error = (facts["kernel_error"] or "").strip()
    return decide(
        "kernel.health", [" ".join(error.split())], "no kernel error recorded"
    )


def check_boot_confirm(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    unit = facts["units"].get("t3os-boot-confirm.service", {})
    env = parse_grubenv(facts["grubenv"])
    problems = []
    if unit.get("ActiveState") != "active" or unit.get("Result") != "success":
        problems.append(
            f"t3os-boot-confirm.service is {unit.get('ActiveState') or 'missing'} "
            f"({unit.get('Result') or 'no result'})"
        )
    if facts["grubenv"] is None:
        problems.append(f"{GRUBENV_PATH} is missing")
    elif env.get("boot_confirmed") != "1":
        problems.append(f"boot_confirmed={env.get('boot_confirmed')} on the ESP")
    root = (facts["mounts"].get("/") or {}).get("fsroot", "")
    if root == "/@lkg":
        problems.append("the machine runs the recovery clone @lkg")
    return decide("boot.confirm", problems, "confirmed on the ESP")


def check_filesystems(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    problems = []
    for path in ("/", "/home", "/var/log", "/tmp"):
        kind = (facts["mounts"].get(path) or {}).get("fstype")
        if kind != "btrfs":
            problems.append(f"{path} is {kind or 'not a mount'}, expected btrfs")
    if (facts["mounts"].get("/boot/efi") or {}).get("fstype") != "vfat":
        problems.append("/boot/efi is not a FAT file system")
    if facts["tmp_mode"] != "0o1777":
        problems.append(f"/tmp has mode {facts['tmp_mode']}")
    return decide("storage.filesystems", problems, "Btrfs on /, /home, /var/log, /tmp")


def check_snapper(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    configs = facts["snapper_configs"]
    problems = [
        f"snapper config {name} covers {configs.get(name) or 'nothing'}, expected {path}"
        for name, path in (("root", "/"), ("home", "/home"))
        if configs.get(name) != path
    ]
    return decide("storage.snapper", problems, "configs root and home")


def check_day0(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    snapshot = facts["day0"]
    problems = []
    if snapshot is None or not snapshot["snapshot"]:
        problems.append("snapshot 1 is missing")
    else:
        if snapshot["description"] != DAY0_DESCRIPTION:
            problems.append(f"snapshot 1 is {snapshot['description']!r}")
        if snapshot["cleanup"]:
            problems.append(f"snapshot 1 expires with cleanup {snapshot['cleanup']!r}")
    return decide("storage.day0_snapshot", problems, "snapshot 1 is protected")


def check_links(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    result = facts["links"]
    problem = (
        ""
        if result["rc"] == 0
        else f"hard links or reflinks fail: {result['err'].strip() or result['rc']}"
    )
    return decide(
        "storage.links",
        [problem],
        "hard links and reflinks work across ~/Code, ~/.cache, ~/.t3/worktrees",
    )


def check_t3_volume(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    name = "storage.t3_volume"
    mount = facts["mounts"].get("/var/lib/t3")
    kind = (mount or {}).get("fstype")
    expected = want.t3_volume if want.t3_volume is not None else mount is not None
    if not expected:
        problem = f"/var/lib/t3 is a separate {kind} volume" if mount else ""
        return decide(name, [problem], "no separate volume on this disk size")
    problems = [] if kind == "xfs" else [f"/var/lib/t3 is {kind or 'not mounted'}"]
    for folder in ("userdata", "runtime"):
        path = f"{facts['home']}/.t3/{folder}"
        if facts["mounts"].get(path) is None:
            problems.append(f"{path} is not bound to the XFS volume")
    return decide(name, problems, "XFS on /var/lib/t3 with both bind mounts")


def check_swap(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    size = facts["vg_size"]
    vg_size = int(size) if str(size).isdigit() else None
    if vg_size is None:
        return fail(
            "storage.swap_lvm_btrfs",
            f"no volume group found for {facts['root_source'] or 'the root source'}",
        )
    target = swap_target(facts["ram_total"], vg_size)
    total = facts["swap_total"]
    detail = (
        f"{total / GIB:.1f} GiB swap, {target / GIB:.0f} GiB expected for this disk"
    )
    enough = total > 0 and total >= target * SWAP_SLACK
    return decide("storage.swap_lvm_btrfs", ["" if enough else detail], detail)


def protected_service_ports(facts: Mapping[str, Any]) -> set[int]:
    ports = {5999}
    t3_port = facts.get("t3_port")
    if isinstance(t3_port, int) and 1 <= t3_port <= 65535:
        ports.add(t3_port)
    for item in parse_listeners(facts.get("sockets", "")):
        if item.protocol == "tcp" and 5900 <= item.port <= 5999:
            ports.add(item.port)
    return ports


def is_protected_port(port: int, facts: Mapping[str, Any]) -> bool:
    t3_port = facts.get("t3_port")
    return 5900 <= port <= 5999 or (isinstance(t3_port, int) and port == t3_port)


def check_firewall(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    name = "network.firewall"
    result = facts["firewall"]
    table = result["out"]
    if result["rc"] != 0:
        return fail(name, f"table inet t3os is not loaded: {result['err'].strip()}")
    problems = []
    if "reject with icmpx admin-prohibited" not in table:
        problems.append("no reject rule")
    for hook in ("input", "forward"):
        if "jump guard" not in chain_body(table, hook):
            problems.append(f"chain {hook} does not use the guard")
    tcp = public_ports(table, "tcp")
    if tcp is None:
        problems.append("set public_tcp is missing")
    else:
        if want.ssh_listen_port is not None and want.ssh_listen_port not in tcp:
            problems.append(f"SSH port {want.ssh_listen_port} is not open")
        if want.network_profile == "vps":
            exposed = sorted(p for p in tcp if is_protected_port(p, facts))
            if exposed:
                problems.append(
                    "protected T3/VNC port(s) exposed in public_tcp: "
                    + ", ".join(str(p) for p in exposed)
                )
    trusted = [item for item in ("private4", "private6") if item in table]
    if want.network_profile == "vps" and trusted:
        problems.append(f"private networks are trusted ({', '.join(trusted)})")
    if want.network_profile == "lan" and len(trusted) < 2:
        problems.append("the LAN profile does not trust private networks")
    ports = " ".join(str(port) for port in sorted(tcp or ()))
    return decide(name, problems, f"{want.network_profile} profile, public TCP {ports}")


def check_metadata(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    name = "network.cloud_metadata"
    if want.network_profile != "vps":
        return skip(name, "not part of the LAN profile")
    if want.allow_cloud_metadata:
        return skip(name, "allowed by --allow-cloud-metadata")
    rules = output_rules(facts["firewall"]["out"])
    problems = [
        f"{address} is not rejected"
        for address in (METADATA_IPV4, METADATA_IPV6)
        if not re.search(rf"daddr {re.escape(address)}[^\n]*reject", rules)
    ]
    if facts["metadata_open"]:
        problems.append(f"{facts['metadata_open']} answers on port 80")
    return decide(name, problems, "both metadata addresses are rejected")


def check_masked_units(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    name = "network.masked_units"
    if want.network_profile != "vps":
        return skip(name, "not part of the LAN profile")
    problems = []
    for unit_name in VPS_MASKED_UNITS:
        unit = facts["units"].get(unit_name, {})
        if unit.get("LoadState") != "masked" or unit.get("ActiveState") == "active":
            problems.append(
                f"{unit_name} is {unit.get('LoadState')}/{unit.get('ActiveState')}"
            )
    return decide(name, problems, ", ".join(VPS_MASKED_UNITS))


def check_listeners(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    name = "network.listeners"
    public = [item for item in parse_listeners(facts["sockets"]) if item.public]
    if want.network_profile != "vps":
        return ok(name, f"{len(public)} sockets listen beyond loopback")
    problems = []
    if any(item.protocol == "udp" and item.port == 5353 for item in public):
        problems.append("mDNS listens on UDP 5353")
    ssh_port = want.ssh_listen_port
    if ssh_port is not None and not any(
        item.protocol == "tcp" and item.port == ssh_port for item in public
    ):
        problems.append(f"nothing listens on SSH port {ssh_port}")
    exposed_protected = sorted(
        {
            item.port
            for item in public
            if item.protocol == "tcp" and is_protected_port(item.port, facts)
        }
    )
    if exposed_protected:
        problems.append(
            "protected T3/VNC service listens publicly on TCP "
            + ", ".join(str(p) for p in exposed_protected)
        )
    if problems:
        return fail(name, "; ".join(problems))
    shielded = sorted(
        {
            f"{item.protocol}/{item.port}"
            for item in public
            if (item.protocol, item.port) not in EXPECTED_LISTENERS
            and not (item.protocol == "tcp" and item.port == (ssh_port or 22))
        }
    )
    if shielded:
        return CheckResult(
            name,
            CheckStatus.WARN,
            "only the firewall shields these listeners: " + ", ".join(shielded),
        )
    return ok(name, "only SSH, DHCP, and Tailscale listen beyond loopback")


def check_external_probe(
    probe: ExternalProbe, facts: Mapping[str, Any], want: Expectations
) -> CheckResult:
    name = "network.external_probe"
    if probe.outcome == "closed":
        return ok(name, probe.detail)
    if probe.outcome == "open":
        return fail(name, probe.detail)
    return skip(name, probe.detail)


def check_firstboot(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    name = "firstboot.steps"
    unit = facts["units"].get("t3os-firstboot.service", {})
    if want.offline_firstboot:
        if unit.get("ActiveState") in ("active", "activating"):
            return fail(name, "t3os-firstboot.service runs although it was deferred")
        if unit.get("UnitFileState") == "enabled":
            return fail(
                name, "t3os-firstboot.service is enabled although it was deferred"
            )
        return CheckResult(
            name,
            CheckStatus.DEFERRED,
            "not run; start it with: sudo systemctl enable --now t3os-firstboot",
        )
    problems = []
    if not facts["firstboot_done"]:
        problems.append("/var/lib/t3os/done is missing")
    elif unit.get("ConditionResult") != "no":
        problems.append("the final restart of first boot has not happened")
    missing = [step for step in FIRSTBOOT_STEPS if step not in facts["stamps"]]
    if missing:
        problems.append("unfinished steps: " + ", ".join(missing))
    problems.extend(facts["tools_log"])
    return decide(name, problems, "every step finished")


def check_tailscale(facts: Mapping[str, Any], want: Expectations) -> CheckResult:
    name = "network.tailscale"
    if not want.tailscale:
        return skip(name, "no Tailscale key was given")
    if want.offline_firstboot:
        return CheckResult(name, CheckStatus.DEFERRED, "joins at first boot")
    try:
        status = json.loads(facts["tailscale"] or "{}")
    except json.JSONDecodeError:
        status = {}
    state = status.get("BackendState", "not running")
    machine = str((status.get("Self") or {}).get("DNSName") or "").rstrip(".")
    return decide(
        name, ["" if state == "Running" else f"Tailscale is {state}"], machine
    )


def check_doctor(
    doctor: DoctorRun, facts: Mapping[str, Any], want: Expectations
) -> CheckResult:
    name = "doctor.upstream"
    checks = doctor.checks()
    counts = {
        status: sorted(key for key, item in checks.items() if item["status"] == status)
        for status in ("FAIL", "WARN")
    }
    summary = f"{len(checks)} checks"
    for status, keys in counts.items():
        if keys:
            summary += f", {status}: {', '.join(keys)}"
    if want.offline_firstboot:
        return CheckResult(
            name,
            CheckStatus.DEFERRED,
            f"not a gate before first boot; {summary if checks else doctor.error}",
        )
    if not checks:
        return fail(name, f"t3os-doctor gave no result: {doctor.error}")
    if counts["FAIL"]:
        details = [f"{key}: {checks[key]['detail']}" for key in counts["FAIL"]]
        return fail(name, "; ".join(details))
    if counts["WARN"]:
        return CheckResult(name, CheckStatus.WARN, summary)
    return ok(name, summary)


def check_desktop(
    doctor: DoctorRun, facts: Mapping[str, Any], want: Expectations
) -> CheckResult:
    name = "desktop.agent_screens"
    if want.offline_firstboot:
        return CheckResult(name, CheckStatus.DEFERRED, "set up after first boot")
    checks = doctor.checks()
    problems = []
    for key in DESKTOP_DOCTOR_CHECKS:
        item = checks.get(key, {"status": "missing", "detail": "no result"})
        if item["status"] != "ok":
            problems.append(f"{key}: {item['detail']}")
    return decide(
        name, problems, "screens, spaces, VNC, and the desktop MCP server work"
    )


FACT_CHECKS: tuple[Callable[[Mapping[str, Any], Expectations], CheckResult], ...] = (
    check_boot_id,
    check_build_id,
    check_os,
    check_kernel,
    check_kernel_error,
    check_boot_confirm,
    check_filesystems,
    check_snapper,
    check_day0,
    check_links,
    check_t3_volume,
    check_swap,
    check_firewall,
    check_metadata,
    check_masked_units,
    check_listeners,
    check_firstboot,
    check_tailscale,
)


def evaluate(
    facts: Mapping[str, Any],
    doctor: DoctorRun,
    external: ExternalProbe,
    expectations: Expectations,
) -> VerificationReport:
    if expectations.offline_firstboot and facts["firstboot_done"]:
        expectations = replace(expectations, offline_firstboot=False)
    checks = [check(facts, expectations) for check in FACT_CHECKS]
    checks.append(check_external_probe(external, facts, expectations))
    checks.append(check_doctor(doctor, facts, expectations))
    checks.append(check_desktop(doctor, facts, expectations))
    return VerificationReport(
        offline=expectations.offline_firstboot,
        checks=tuple(checks),
        doctor=doctor,
        facts=dict(facts),
    )


def run_doctor(client: SshClient) -> DoctorRun:
    try:
        result = client.run(
            "/usr/local/bin/t3os-doctor --json", timeout=DOCTOR_TIMEOUT_SEC, check=False
        )
    except SshError as error:
        return DoctorRun(False, None, str(error))
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError:
        detail = result.stderr.decode(errors="replace").strip()
        return DoctorRun(False, None, detail or f"exit {result.returncode}")
    if not isinstance(value, list) or not value or not isinstance(value[0], dict):
        return DoctorRun(False, None, "unexpected JSON shape")
    return DoctorRun(True, value, str(value[0].get("error", "")))


def resolve_addresses(host: str) -> list[str]:
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return list(dict.fromkeys(str(item[4][0]) for item in found))


def external_probe_obstacle(
    config: Mapping[str, list[str]], endpoint_port: int, want: Expectations
) -> tuple[str | None, str]:
    if want.network_profile != "vps":
        return "the LAN profile trusts private networks", ""
    if want.ssh_listen_port not in (None, endpoint_port):
        return (
            "SSH arrives through a forwarded port, so other ports cannot be tested",
            "",
        )
    for key in ("proxyjump", "proxycommand"):
        if config.get(key, ["none"])[0] != "none":
            return "SSH arrives through a proxy, so other ports cannot be tested", ""
    host = config.get("hostname", [""])[0]
    addresses = resolve_addresses(host)
    if not addresses:
        return f"{host!r} does not resolve here", ""
    for text in addresses:
        address = ipaddress.ip_address(text.partition("%")[0])
        if address.is_loopback:
            return "the target is reached through this computer's loopback address", ""
        if any(
            address.version == item.version and address in item
            for item in TAILSCALE_NETWORKS
        ):
            return "the target is reached over the tailnet, which is trusted", ""
    return None, host


def probe_external_port(
    client: SshClient,
    want: Expectations,
    connect: Callable[..., Any] = socket.create_connection,
    extra_ports: Iterable[int] = (),
) -> ExternalProbe:
    obstacle, host = external_probe_obstacle(
        client.resolved_config(), client.endpoint.port, want
    )
    if obstacle is not None:
        return ExternalProbe("skipped", obstacle)
    for port in sorted(set(extra_ports)):
        try:
            connect((host, port), timeout=EXTERNAL_PROBE_TIMEOUT_SEC).close()
            return ExternalProbe("open", f"protected TCP {port} is reachable from here")
        except OSError:
            continue
    started = client.run("python3 -", data=LISTENER.encode(), timeout=30, check=False)
    output = started.stdout.decode()
    if not output.strip().isdigit():
        return ExternalProbe("skipped", "the test listener did not start")
    port = int(output.strip())
    try:
        connect((host, port), timeout=EXTERNAL_PROBE_TIMEOUT_SEC).close()
    except OSError as error:
        reason = str(error) or type(error).__name__
        return ExternalProbe(
            "closed", f"TCP {port} listens but is not reachable: {reason}"
        )
    return ExternalProbe("open", f"TCP {port} is reachable from here")


def wait_for_boot_to_settle(client: SshClient) -> None:
    client.run(
        f"timeout {BOOT_SETTLE_SEC} systemctl is-system-running --wait",
        timeout=BOOT_SETTLE_SEC + 30,
        check=False,
    )


def verify(client: SshClient, expectations: Expectations) -> VerificationReport:
    wait_for_boot_to_settle(client)
    raw = client.python(collector_script(expectations), root=True, timeout=180)
    try:
        facts = json.loads(raw)
    except json.JSONDecodeError as error:
        raise SshError(
            f"the verification probe returned invalid JSON: {error}"
        ) from None
    external = probe_external_port(
        client, expectations, extra_ports=protected_service_ports(facts)
    )
    doctor = run_doctor(client)
    return evaluate(facts, doctor, external, expectations)
