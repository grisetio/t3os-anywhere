from __future__ import annotations

import ipaddress
import json
import re
import shlex
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from t3os_anywhere.models import (
    DOMAIN_RE,
    IFNAME_RE,
    MAC_RE,
    InterfaceSpec,
    ModelError,
    NetworkTopology,
    PolicyRuleSpec,
    RouteSpec,
)

NETPLAN_FILENAME = "60-t3os-anywhere.yaml"
NETPLAN_PATH = f"/etc/netplan/{NETPLAN_FILENAME}"
NETPLAN_MODE = 0o600
CLOUD_INIT_DISABLE_FILENAME = "99-disable-network-config.cfg"
CLOUD_INIT_DISABLE_PATH = f"/etc/cloud/cloud.cfg.d/{CLOUD_INIT_DISABLE_FILENAME}"
CLOUD_INIT_DISABLE_NETWORK = "network: {config: disabled}\n"
RFC5549_DROPIN_FILENAME = "50-t3os-rfc5549.conf"
FALLBACK_DNS = ("1.1.1.1", "9.9.9.9", "2606:4700:4700::1111", "2620:fe::fe")

MAIN_TABLE = 254
NAMED_TABLES = {"default": 253, "main": MAIN_TABLE, "local": 255}
KERNEL_ROUTE_TYPES = frozenset({"local", "broadcast", "multicast", "anycast"})
DEFAULT_RULES = frozenset({(0, 255), (32766, 254), (32767, 253)})
RULE_KEYS = frozenset(
    {"priority", "src", "srclen", "dst", "dstlen", "table", "fwmark", "protocol"}
)
TAILSCALE_RULE_PRIORITIES = range(5200, 5300)
TAILSCALE_TABLE = 52
KERNEL_NAME_RE = re.compile(r"eth\d+")
VIRTUAL_KINDS = ("vlan", "bond", "bridge")

LACP_MODES = frozenset({"802.3ad"})
HASH_MODES = frozenset({"802.3ad", "balance-xor", "balance-tlb"})
PRIMARY_MODES = frozenset({"active-backup", "balance-tlb", "balance-alb"})
BOND_OPTIONS = {
    "miimon": ("mii-monitor-interval", "MIIMonitorSec", None, "0"),
    "updelay": ("up-delay", "UpDelaySec", None, "0"),
    "downdelay": ("down-delay", "DownDelaySec", None, "0"),
    "xmit_hash_policy": (
        "transmit-hash-policy",
        "TransmitHashPolicy",
        HASH_MODES,
        "layer2",
    ),
    "ad_lacp_rate": ("lacp-rate", "LACPTransmitRate", LACP_MODES, "slow"),
    "ad_select": ("ad-select", "AdSelect", LACP_MODES, "stable"),
    "min_links": ("min-links", "MinLinks", LACP_MODES, "0"),
    "fail_over_mac": (
        "fail-over-mac-policy",
        "FailOverMACPolicy",
        frozenset({"active-backup"}),
        "none",
    ),
    "primary_reselect": (
        "primary-reselect-policy",
        "PrimaryReselectPolicy",
        PRIMARY_MODES,
        "always",
    ),
    "primary": ("primary", None, PRIMARY_MODES, ""),
}
MILLISECOND_BOND_OPTIONS = frozenset({"mii-monitor-interval", "up-delay", "down-delay"})
NETWORKD_BOND_KEYS = {
    netplan: networkd for netplan, networkd, _, _ in BOND_OPTIONS.values() if networkd
}

PLAIN_YAML_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]*")
YAML_KEYWORDS = frozenset({"y", "n", "yes", "no", "on", "off", "true", "false", "null"})

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class NetworkError(ValueError):
    pass


@dataclass(frozen=True)
class CapturedNetwork:
    topology: NetworkTopology | None
    blockers: tuple[str, ...]
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class RescueNetwork:
    networkd_files: dict[str, str]
    net_up_script: str
    resolv_conf: str


@dataclass(frozen=True)
class PathCandidate:
    network: IPNetwork
    metric: int
    dev: str
    usable: bool


@dataclass
class LinkState:
    name: str
    kind: str
    link: dict[str, Any]
    dhcp4: bool = False
    dhcp6: bool = False
    accept_ra: bool = False
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    connected: list[IPNetwork] = field(default_factory=list)
    locals: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def configured(self) -> bool:
        return bool(
            self.ipv4 or self.ipv6 or self.dhcp4 or self.dhcp6 or self.accept_ra
        )

    @property
    def supported(self) -> bool:
        return self.kind in ("physical", *VIRTUAL_KINDS)


def load_json_list(value: Any, label: str) -> list[dict[str, Any]]:
    if isinstance(value, str):
        if not value.strip():
            return []
        try:
            value = json.loads(value)
        except json.JSONDecodeError as error:
            raise NetworkError(f"{label}: invalid JSON: {error}") from None
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise NetworkError(f"{label}: expected a JSON list of objects")
    return [item for item in value if item]


def strip_zone(address: str) -> str:
    return address.partition("%")[0]


def usable_dns(servers: Iterable[str]) -> tuple[str, ...]:
    result: dict[str, None] = {}
    for server in servers:
        try:
            address = ipaddress.ip_address(strip_zone(server))
        except ValueError:
            continue
        if not (address.is_loopback or address.is_unspecified or address.is_multicast):
            result[str(address)] = None
    return tuple(result)


def usable_domains(domains: Iterable[str]) -> tuple[str, ...]:
    cleaned = (domain.strip().rstrip(".") for domain in domains)
    return tuple(dict.fromkeys(d for d in cleaned if DOMAIN_RE.fullmatch(d)))


def link_kind(link: Mapping[str, Any]) -> str:
    info = link.get("linkinfo") or {}
    kind = info.get("info_kind")
    if kind == "vlan":
        protocol = (info.get("info_data") or {}).get("protocol", "802.1Q")
        return "vlan" if protocol == "802.1Q" else f"vlan-{protocol}"
    if kind:
        return str(kind)
    if link.get("link_type") == "ether":
        return "physical"
    return str(link.get("link_type") or "unknown")


def is_eui64(address: ipaddress.IPv6Address, mac: str | None) -> bool:
    if mac is None:
        return False
    octets = bytes.fromhex(mac.replace(":", ""))
    interface_id = bytes([octets[0] ^ 2]) + octets[1:3] + b"\xff\xfe" + octets[3:]
    return address.packed[8:] == interface_id


def prefix_of(address: str, length: int | None, bits: int) -> str:
    return f"{address}/{bits if length is None else length}"


class TopologyParser:
    def __init__(self, probe: Mapping[str, Any]) -> None:
        self.probe = probe
        self.blockers: list[str] = []
        self.warnings: list[str] = []
        self.links: dict[str, LinkState] = {}
        self.routes: list[RouteSpec] = []
        self.paths: list[PathCandidate] = []

    def parse(self) -> CapturedNetwork:
        self.read_links()
        self.read_addresses()
        self.read_routes()
        topology = self.build()
        if topology is None and not self.blockers:
            self.blockers.append("the management network could not be resolved")
        return CapturedNetwork(topology, tuple(self.blockers), tuple(self.warnings))

    def read_links(self) -> None:
        for link in load_json_list(self.probe.get("ip_link_json", ""), "ip_link_json"):
            name = link.get("ifname")
            if not isinstance(name, str):
                raise NetworkError("ip_link_json: link without a name")
            self.links[name] = LinkState(name, link_kind(link), link)

    def read_addresses(self) -> None:
        for family in (4, 6):
            label = f"ip_addr{family}_json"
            for entry in load_json_list(self.probe.get(label, ""), label):
                state = self.links.get(entry.get("ifname", ""))
                if state is None or state.name == "lo":
                    continue
                for info in entry.get("addr_info") or []:
                    self.read_address(state, info, family)

    def read_address(self, state: LinkState, info: dict[str, Any], family: int) -> None:
        local, length = info.get("local"), info.get("prefixlen")
        if not local or length is None:
            return
        address = ipaddress.ip_address(local)
        state.locals[str(address)] = info
        network = ipaddress.ip_network(f"{address}/{length}", strict=False)
        if address.is_link_local or info.get("scope") in ("link", "host"):
            return
        state.connected.append(network)
        self.paths.append(PathCandidate(network, 0, state.name, True))
        dynamic = bool(info.get("dynamic"))
        if family == 4:
            if dynamic:
                state.dhcp4 = True
                return
            peer = info.get("address")
            if peer and peer != local:
                bits = address.max_prefixlen
                state.ipv4.append(f"{address}/{bits}")
                self.add_peer_route(state, f"{peer}/{length}", 4)
                return
            state.ipv4.append(f"{address}/{length}")
            return
        if info.get("dadfailed"):
            return
        if not dynamic:
            state.ipv6.append(f"{address}/{length}")
        elif length == 128:
            state.dhcp6 = state.accept_ra = True
        else:
            state.accept_ra = True

    def add_peer_route(self, state: LinkState, destination: str, family: int) -> None:
        network = ipaddress.ip_network(destination, strict=False)
        self.paths.append(PathCandidate(network, 0, state.name, True))
        self.routes.append(
            RouteSpec(str(network), family, None, None, state.name, scope="link")
        )

    def read_routes(self) -> None:
        for family in (4, 6):
            label = f"ip_route{family}_json"
            for entry in load_json_list(self.probe.get(label, ""), label):
                self.read_route(entry, family)

    def route_table(self, entry: Mapping[str, Any]) -> int | None:
        raw = entry.get("table", MAIN_TABLE)
        if isinstance(raw, int):
            return raw
        if raw in NAMED_TABLES:
            return NAMED_TABLES[raw]
        return int(raw) if str(raw).isdigit() else None

    def read_route(self, entry: dict[str, Any], family: int) -> None:
        table = self.route_table(entry)
        kind = entry.get("type", "unicast")
        dev = entry.get("dev", "")
        if kind in KERNEL_ROUTE_TYPES or table == 255 or dev == "lo":
            return
        destination = entry.get("dst", "default")
        if destination == "default":
            destination = "0.0.0.0/0" if family == 4 else "::/0"
        network = ipaddress.ip_network(destination, strict=False)
        if network.is_link_local or network.is_multicast:
            return
        metric = entry.get("metric")
        order = metric if isinstance(metric, int) else 0
        in_main = table == MAIN_TABLE
        if kind != "unicast" or entry.get("nexthops") or table is None:
            reason = (
                f"type {kind}"
                if kind != "unicast"
                else "multiple next hops"
                if entry.get("nexthops")
                else f"named table {entry.get('table')}"
            )
            self.warnings.append(f"route {network} is not preserved ({reason})")
            if in_main:
                for hop in entry.get("nexthops") or [{"dev": dev}]:
                    self.paths.append(
                        PathCandidate(network, order, hop.get("dev", dev), False)
                    )
            return
        state = self.links.get(dev)
        if state is None:
            return
        if in_main:
            self.paths.append(PathCandidate(network, order, dev, state.supported))
        protocol = entry.get("protocol")
        if protocol == "dhcp":
            if family == 4:
                state.dhcp4 = True
            else:
                state.dhcp6 = state.accept_ra = True
            return
        if protocol in ("ra", "kernel_ra"):
            state.accept_ra = True
            return
        if protocol == "kernel":
            return
        self.routes.append(self.make_route(entry, network, family, state, table))

    def make_route(
        self,
        entry: dict[str, Any],
        network: IPNetwork,
        family: int,
        state: LinkState,
        table: int,
    ) -> RouteSpec:
        via = entry.get("via") or {}
        raw_gateway = entry.get("gateway") or via.get("host")
        gateway = ipaddress.ip_address(strip_zone(raw_gateway)) if raw_gateway else None
        onlink = "onlink" in (entry.get("flags") or [])
        if gateway is not None and not gateway.is_link_local:
            reachable = any(
                gateway.version == item.version and gateway in item
                for item in state.connected
            )
            onlink = onlink or not reachable
        scope = entry.get("scope")
        return RouteSpec(
            dst=str(network),
            dst_family=family,
            gateway=str(gateway) if gateway is not None else None,
            gw_family=gateway.version if gateway is not None else None,
            dev=state.name,
            onlink=onlink,
            scope=scope if scope in ("link", "host", "site") else None,
            metric=entry.get("metric"),
            table=None if table == MAIN_TABLE else table,
            prefsrc=entry.get("prefsrc"),
        )

    def build(self) -> NetworkTopology | None:
        peer, local, port = self.management_endpoint()
        if local is None:
            return None
        management = next(
            (state for state in self.links.values() if local in state.locals), None
        )
        if management is None:
            self.blockers.append(
                f"no interface owns {local}, the address that received this SSH connection"
            )
            return None
        self.pin_management_address(management, local)
        kept = self.kept_interfaces()
        if management.name not in kept:
            self.blockers.append(
                f"SSH runs over {management.name} ({management.kind}), which a fresh install "
                "cannot recreate; connect through a physical, VLAN, bond, or bridge interface"
            )
            return None
        self.check_management_path(peer, kept)
        self.report_dropped(kept)
        macs = {name: self.permanent_mac(self.links[name]) for name in kept}
        self.check_unique_macs(kept, macs)
        self.check_mixed_family_routes(kept, management.name)
        routes = tuple(
            dict.fromkeys(route for route in self.routes if route.dev in kept)
        )
        rules = self.read_rules(kept, routes, management.name)
        dns = usable_dns(self.probe.get("dns_servers") or [])
        domains = usable_domains(self.probe.get("search_domains") or [])
        if not dns:
            self.warnings.append(
                "no usable DNS server was captured; the install uses public resolvers "
                + ", ".join(FALLBACK_DNS)
            )
            dns = FALLBACK_DNS
        dns_by_link: dict[str, list[str]] = {}
        for server in dns:
            egress = self.best_path(ipaddress.ip_address(server), kept)
            owner = egress.dev if egress else management.name
            dns_by_link.setdefault(owner, []).append(server)
        if self.blockers:
            return None
        interfaces = tuple(
            self.interface_spec(
                self.links[name],
                macs[name],
                kept,
                tuple(dns_by_link.get(name, ())),
                domains if name == management.name else (),
            )
            for name in kept
        )
        try:
            return NetworkTopology(
                management_iface=management.name,
                management_peer_ip=peer,
                ssh_listen_port=port,
                interfaces=interfaces,
                routes=routes,
                policy_rules=rules,
                dns_servers=dns,
                search_domains=domains,
                cloud_init_managed=bool(self.probe.get("cloud_init_network")),
            )
        except ModelError as error:
            self.blockers.append(f"the captured network is not valid: {error}")
            return None

    def management_endpoint(self) -> tuple[str, str | None, int]:
        fields = str(self.probe.get("ssh_connection") or "").split()
        if len(fields) != 4 or not fields[3].isdigit():
            self.blockers.append(
                "the target did not report SSH_CONNECTION, so the management interface is unknown"
            )
            return "", None, 0
        peer, local = (strip_zone(fields[0]), strip_zone(fields[2]))
        normalized = []
        for value in (peer, local):
            address = ipaddress.ip_address(value)
            mapped = getattr(address, "ipv4_mapped", None)
            normalized.append(str(mapped or address))
        port = self.probe.get("ssh_listen_port") or int(fields[3])
        return normalized[0], normalized[1], int(port)

    def pin_management_address(self, state: LinkState, local: str) -> None:
        info = state.locals[local]
        address = ipaddress.ip_address(local)
        if address.version == 4 or not info.get("dynamic"):
            return
        if info.get("temporary"):
            self.blockers.append(
                f"SSH uses the temporary IPv6 address {local}, which will not exist after the "
                "install; connect to a stable address"
            )
            return
        if info["prefixlen"] == 128 or is_eui64(address, self.permanent_mac(state)[0]):
            return
        pinned = f"{address}/{info['prefixlen']}"
        state.ipv6.append(pinned)
        self.warnings.append(
            f"{pinned} on {state.name} is autoconfigured with a private identifier; it is "
            "pinned as a static address so that SSH stays reachable"
        )

    def members(self, name: str) -> tuple[str, ...]:
        return tuple(
            state.name
            for state in self.links.values()
            if state.link.get("master") == name and state.supported
        )

    def rooted_in_hardware(self, name: str, seen: frozenset[str] = frozenset()) -> bool:
        state = self.links.get(name)
        if state is None or not state.supported or name in seen:
            return False
        if state.kind == "physical":
            return True
        below = (
            (state.link.get("link", ""),)
            if state.kind == "vlan"
            else self.members(name)
        )
        return any(self.rooted_in_hardware(item, seen | {name}) for item in below)

    def kept_interfaces(self) -> tuple[str, ...]:
        kept: set[str] = set()
        routed = {route.dev for route in self.routes}
        pending = [
            state.name
            for state in self.links.values()
            if (state.configured or state.name in routed)
            and self.rooted_in_hardware(state.name)
        ]
        while pending:
            name = pending.pop()
            if name in kept or not self.rooted_in_hardware(name):
                continue
            kept.add(name)
            state = self.links[name]
            if state.kind == "vlan":
                pending.append(state.link["link"])
            elif state.kind in ("bond", "bridge"):
                pending.extend(self.members(name))
        return tuple(name for name in self.links if name in kept)

    def report_dropped(self, kept: tuple[str, ...]) -> None:
        dropped = [
            f"{state.name} ({state.kind})"
            for state in self.links.values()
            if state.name not in kept and state.name != "lo" and state.connected
        ]
        if dropped:
            self.warnings.append("interfaces not preserved: " + ", ".join(dropped))

    def best_path(
        self,
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
        kept: tuple[str, ...],
    ) -> PathCandidate | None:
        matches = [
            path
            for path in self.paths
            if path.network.version == address.version and address in path.network
        ]
        if not matches:
            return None
        best = min(matches, key=lambda path: (-path.network.prefixlen, path.metric))
        return best if best.usable and best.dev in kept else None

    def check_management_path(self, peer: str, kept: tuple[str, ...]) -> None:
        if self.best_path(ipaddress.ip_address(peer), kept) is None:
            self.blockers.append(
                f"the route back to {peer} cannot be preserved, so the machine would be unreachable"
            )

    def permanent_mac(self, state: LinkState) -> tuple[str | None, str]:
        slave = (state.link.get("linkinfo") or {}).get("info_slave_data") or {}
        declared = (self.probe.get("perm_macs") or {}).get(state.name)
        permaddr = state.link.get("permaddr") or slave.get("perm_hwaddr")
        sources = (
            (permaddr, "permaddr"),
            (declared, "ethtool"),
            (state.link.get("address"), "sysfs"),
        )
        if state.kind in VIRTUAL_KINDS:
            sources = ((state.link.get("address"), "sysfs"),)
        for value, provenance in sources:
            mac = str(value or "").lower()
            if MAC_RE.fullmatch(mac) and mac != "00:00:00:00:00:00":
                return mac, provenance
        return None, "sysfs"

    def check_unique_macs(
        self, kept: tuple[str, ...], macs: Mapping[str, tuple[str | None, str]]
    ) -> None:
        physical = {
            state.name: self.permanent_mac(state)[0]
            for state in self.links.values()
            if state.kind == "physical"
        }
        counts = Counter(mac for mac in physical.values() if mac)
        for name in kept:
            if self.links[name].kind != "physical":
                continue
            mac = macs[name][0]
            if mac is None:
                self.blockers.append(f"{name} has no usable hardware address")
            elif counts[mac] > 1:
                twins = sorted(item for item, value in physical.items() if value == mac)
                self.blockers.append(
                    f"network cards {', '.join(twins)} share the hardware address {mac}, so "
                    "the install cannot tell them apart"
                )
                return

    def check_mixed_family_routes(self, kept: tuple[str, ...], management: str) -> None:
        elsewhere = sorted(
            {
                route.dev
                for route in self.routes
                if route.mixed_family and route.dev in kept and route.dev != management
            }
        )
        if elsewhere:
            self.blockers.append(
                f"{', '.join(elsewhere)} routes IPv4 through an IPv6 gateway; the install "
                f"supports that only on the management interface {management}"
            )

    def read_rules(
        self, kept: tuple[str, ...], routes: tuple[RouteSpec, ...], management: str
    ) -> tuple[PolicyRuleSpec, ...]:
        rules = []
        table_devs = {route.table: route.dev for route in reversed(routes)}
        for family, bits in ((4, 32), (6, 128)):
            label = f"ip_rule{family}_json"
            for entry in load_json_list(self.probe.get(label, ""), label):
                table = self.route_table(entry)
                priority = int(entry.get("priority", 0))
                if (priority, table) in DEFAULT_RULES:
                    continue
                if priority in TAILSCALE_RULE_PRIORITIES and (
                    "fwmark" in entry or table == TAILSCALE_TABLE
                ):
                    continue
                unknown = sorted(set(entry) - RULE_KEYS)
                owner = table_devs.get(table)
                if table is None or unknown or (owner is None and table != MAIN_TABLE):
                    reason = (
                        f"selectors {', '.join(unknown)}"
                        if unknown
                        else f"table {entry.get('table')} has no preserved route"
                    )
                    self.warnings.append(
                        f"policy rule {priority} is not preserved ({reason})"
                    )
                    continue
                rules.append(
                    self.make_rule(entry, family, bits, table, owner or management)
                )
        return tuple(rules)

    def make_rule(
        self, entry: Mapping[str, Any], family: int, bits: int, table: int, dev: str
    ) -> PolicyRuleSpec:
        def selector(key: str) -> str | None:
            value = entry.get(key)
            if value in (None, "all"):
                return None
            return prefix_of(str(value), entry.get(f"{key}len"), bits)

        mark = entry.get("fwmark")
        return PolicyRuleSpec(
            family=family,
            priority=int(entry.get("priority", 0)),
            table=table,
            dev=dev,
            from_prefix=selector("src"),
            to_prefix=selector("dst"),
            fwmark=int(str(mark), 0) if mark is not None else None,
        )

    def interface_spec(
        self,
        state: LinkState,
        mac: tuple[str | None, str],
        kept: tuple[str, ...],
        dns: tuple[str, ...],
        domains: tuple[str, ...],
    ) -> InterfaceSpec:
        info = (state.link.get("linkinfo") or {}).get("info_data") or {}
        perm_mac, provenance = mac
        members = tuple(name for name in self.members(state.name) if name in kept)
        parent = state.link.get("link") if state.kind == "vlan" else None
        if parent and self.links[parent].link.get("address") == perm_mac:
            perm_mac = None
        physical = [s for s in self.links.values() if s.kind == "physical"]
        rename_safe = (
            state.kind == "physical"
            and IFNAME_RE.fullmatch(state.name) is not None
            and (len(physical) == 1 or not KERNEL_NAME_RE.fullmatch(state.name))
        )
        return InterfaceSpec(
            name=state.name,
            perm_mac=perm_mac,
            mac_provenance=provenance,
            mtu=int(state.link.get("mtu", 1500)),
            kind=state.kind,
            vlan_id=info.get("id") if state.kind == "vlan" else None,
            parent=parent,
            bond_mode=info.get("mode") if state.kind == "bond" else None,
            bond_slaves=members if state.kind == "bond" else (),
            bond_params=bond_params(info) if state.kind == "bond" else {},
            bridge_ports=members if state.kind == "bridge" else (),
            dhcp4=state.dhcp4,
            dhcp6=state.dhcp6,
            dhcp_identifier="mac",
            accept_ra=state.accept_ra,
            ipv4_addrs=tuple(dict.fromkeys(state.ipv4)),
            ipv6_addrs=tuple(dict.fromkeys(state.ipv6)),
            dns_servers=dns,
            search_domains=domains,
            rename_safe=rename_safe,
        )


def bond_params(info: Mapping[str, Any]) -> dict[str, str]:
    mode = info.get("mode")
    params = {}
    for source, (name, _, modes, default) in BOND_OPTIONS.items():
        value = info.get(source)
        if value is None or str(value) == default or (modes and mode not in modes):
            continue
        params[name] = str(value)
    return params


def parse_network(probe: Mapping[str, Any]) -> CapturedNetwork:
    try:
        return TopologyParser(probe).parse()
    except (NetworkError, ModelError, KeyError, TypeError, ValueError) as error:
        return CapturedNetwork(
            None, (f"the network state could not be parsed: {error}",), ()
        )


def yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    text = str(value)
    if PLAIN_YAML_RE.fullmatch(text) and text.lower() not in YAML_KEYWORDS:
        return text
    return json.dumps(text)


def yaml_lines(value: Any, indent: int) -> list[str]:
    pad = " " * indent
    lines = []
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(item, (Mapping, list, tuple)) and item:
                lines.append(f"{pad}{yaml_scalar(key)}:")
                lines.extend(yaml_lines(item, indent + 2))
            else:
                lines.append(f"{pad}{yaml_scalar(key)}: {yaml_inline(item)}")
        return lines
    for item in value:
        if isinstance(item, Mapping) and item:
            nested = yaml_lines(item, indent + 2)
            lines.append(f"{pad}- {nested[0].lstrip()}")
            lines.extend(nested[1:])
        else:
            lines.append(f"{pad}- {yaml_inline(item)}")
    return lines


def yaml_inline(value: Any) -> str:
    if isinstance(value, Mapping):
        return "{}"
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(yaml_inline(item) for item in value) + "]"
    return yaml_scalar(value)


def render_yaml(value: Mapping[str, Any]) -> str:
    return "\n".join(yaml_lines(value, 0)) + "\n"


def bonded_or_bridged(topology: NetworkTopology) -> dict[str, str]:
    return {
        member: item.name
        for item in topology.interfaces
        for member in (*item.bond_slaves, *item.bridge_ports)
    }


def netplan_route(route: RouteSpec) -> dict[str, Any]:
    entry: dict[str, Any] = {"to": route.dst}
    if route.gateway is not None:
        entry["via"] = route.gateway
        if route.onlink:
            entry["on-link"] = True
    else:
        entry["scope"] = route.scope or "link"
    if route.metric is not None:
        entry["metric"] = route.metric
    if route.table is not None:
        entry["table"] = route.table
    if route.prefsrc is not None:
        entry["from"] = route.prefsrc
    return entry


def netplan_rule(rule: PolicyRuleSpec) -> dict[str, Any]:
    anywhere = "0.0.0.0/0" if rule.family == 4 else "::/0"
    entry: dict[str, Any] = {}
    if rule.from_prefix or not rule.to_prefix:
        entry["from"] = rule.from_prefix or anywhere
    if rule.to_prefix:
        entry["to"] = rule.to_prefix
    entry["table"] = rule.table
    entry["priority"] = rule.priority
    if rule.fwmark is not None:
        entry["mark"] = rule.fwmark
    return entry


def router_advertisements(item: InterfaceSpec) -> bool | None:
    if item.accept_ra:
        return True
    return False if item.ipv6_addrs else None


def netplan_interface(topology: NetworkTopology, item: InterfaceSpec) -> dict[str, Any]:
    entry: dict[str, Any] = {}
    if item.kind == "physical":
        entry["match"] = {"macaddress": item.perm_mac}
        if item.rename_safe:
            entry["set-name"] = item.name
    elif item.perm_mac is not None:
        entry["macaddress"] = item.perm_mac
    if item.kind == "vlan":
        entry["id"] = item.vlan_id
        entry["link"] = item.parent
    if item.kind == "bond":
        entry["interfaces"] = list(item.bond_slaves)
        entry["parameters"] = {
            "mode": item.bond_mode,
            **{
                key: int(value) if value.isdigit() else value
                for key, value in item.bond_params.items()
            },
        }
    if item.kind == "bridge":
        entry["interfaces"] = list(item.bridge_ports)
        entry["parameters"] = {"stp": False, "forward-delay": 0}
    entry["mtu"] = item.mtu
    if item.name in bonded_or_bridged(topology):
        entry["dhcp4"] = entry["dhcp6"] = False
        return entry
    entry["dhcp4"] = item.dhcp4
    entry["dhcp6"] = item.dhcp6
    if item.dhcp4:
        entry["dhcp-identifier"] = item.dhcp_identifier
    accept_ra = router_advertisements(item)
    if accept_ra is not None:
        entry["accept-ra"] = accept_ra
    if addresses := [*item.ipv4_addrs, *item.ipv6_addrs]:
        entry["addresses"] = addresses
    nameservers = {
        key: list(value)
        for key, value in (
            ("addresses", item.dns_servers),
            ("search", item.search_domains),
        )
        if value
    }
    if nameservers:
        entry["nameservers"] = nameservers
    routes = [r for r in topology.routes_for(item.name) if not r.mixed_family]
    if routes:
        entry["routes"] = [netplan_route(route) for route in routes]
    if rules := topology.rules_for(item.name):
        entry["routing-policy"] = [netplan_rule(rule) for rule in rules]
    if item.name != topology.management_iface:
        entry["optional"] = True
    return entry


def render_netplan(topology: NetworkTopology) -> str:
    sections = {
        "physical": "ethernets",
        "bond": "bonds",
        "bridge": "bridges",
        "vlan": "vlans",
    }
    network: dict[str, Any] = {"version": 2, "renderer": "networkd"}
    for kind, section in sections.items():
        entries = {
            item.name: netplan_interface(topology, item)
            for item in topology.interfaces
            if item.kind == kind
        }
        if entries:
            network[section] = entries
    return render_yaml({"network": network})


def ini_section(name: str, pairs: Iterable[tuple[str, Any]]) -> str:
    lines = [f"{key}={value}" for key, value in pairs if value is not None]
    return "\n".join([f"[{name}]", *lines]) + "\n"


def networkd_route(route: RouteSpec) -> str:
    return ini_section(
        "Route",
        (
            ("Destination", route.dst),
            ("Gateway", route.gateway),
            ("GatewayOnLink", "yes" if route.gateway and route.onlink else None),
            (
                "Scope",
                "link" if route.gateway is None and route.dst_family == 4 else None,
            ),
            ("Metric", route.metric),
            ("Table", route.table),
            ("PreferredSource", route.prefsrc),
        ),
    )


def networkd_rule(rule: PolicyRuleSpec) -> str:
    selectors = rule.from_prefix or rule.to_prefix
    return ini_section(
        "RoutingPolicyRule",
        (
            ("Family", None if selectors else f"ipv{rule.family}"),
            ("From", rule.from_prefix),
            ("To", rule.to_prefix),
            ("FirewallMark", rule.fwmark),
            ("Table", rule.table),
            ("Priority", rule.priority),
        ),
    )


def rfc5549_dropin_path(interface: str) -> str:
    return f"/etc/systemd/network/10-netplan-{interface}.network.d/{RFC5549_DROPIN_FILENAME}"


def render_rfc5549_dropins(topology: NetworkTopology) -> dict[str, str]:
    result = {}
    for item in topology.interfaces:
        routes = [
            route for route in topology.routes_for(item.name) if route.mixed_family
        ]
        if routes:
            result[rfc5549_dropin_path(item.name)] = "\n".join(
                networkd_route(route.replace(onlink=True)) for route in routes
            )
    return result


def networkd_match(item: InterfaceSpec, member: bool) -> str:
    if item.kind != "physical":
        return ini_section("Match", (("Name", item.name),))
    key = "PermanentMACAddress" if member else "MACAddress"
    return ini_section(
        "Match", ((key, item.perm_mac), ("Type", "ether"), ("Kind", "!*"))
    )


def networkd_network(topology: NetworkTopology, item: InterfaceSpec) -> str:
    masters = bonded_or_bridged(topology)
    master = topology.interface(masters[item.name]) if item.name in masters else None
    link = [("MTUBytes", item.mtu)]
    if item.name != topology.management_iface:
        link.append(("RequiredForOnline", "no"))
    sections = [networkd_match(item, master is not None), ini_section("Link", link)]
    network: list[tuple[str, Any]] = [
        ("VLAN", child.name)
        for child in topology.interfaces
        if child.parent == item.name
    ]
    if master is not None:
        network.append(("Bond" if master.kind == "bond" else "Bridge", master.name))
        if master.bond_params.get("primary") == item.name:
            network.append(("PrimarySlave", "yes"))
        network.append(("LinkLocalAddressing", "no"))
        return "\n".join([*sections, ini_section("Network", network)])
    dhcp = {
        (True, True): "yes",
        (True, False): "ipv4",
        (False, True): "ipv6",
        (False, False): "no",
    }[item.dhcp4, item.dhcp6]
    accept_ra = router_advertisements(item)
    network.extend(
        [
            ("DHCP", dhcp),
            ("LinkLocalAddressing", "ipv6"),
            (
                "IPv6AcceptRA",
                None if accept_ra is None else "yes" if accept_ra else "no",
            ),
            *(("Address", value) for value in (*item.ipv4_addrs, *item.ipv6_addrs)),
            *(("DNS", value) for value in item.dns_servers),
            ("Domains", " ".join(item.search_domains) or None),
        ]
    )
    sections.append(ini_section("Network", network))
    if item.dhcp4:
        sections.append(
            ini_section("DHCPv4", (("ClientIdentifier", item.dhcp_identifier),))
        )
    sections.extend(networkd_route(route) for route in topology.routes_for(item.name))
    sections.extend(networkd_rule(rule) for rule in topology.rules_for(item.name))
    return "\n".join(sections)


def networkd_netdev(item: InterfaceSpec) -> str:
    sections = [
        ini_section(
            "NetDev",
            (("Name", item.name), ("Kind", item.kind), ("MACAddress", item.perm_mac)),
        )
    ]
    if item.kind == "vlan":
        sections.append(ini_section("VLAN", (("Id", item.vlan_id),)))
    if item.kind == "bond":
        options = [("Mode", item.bond_mode)]
        for key, value in item.bond_params.items():
            if key in NETWORKD_BOND_KEYS:
                suffix = "ms" if key in MILLISECOND_BOND_OPTIONS else ""
                options.append((NETWORKD_BOND_KEYS[key], value + suffix))
        sections.append(ini_section("Bond", options))
    if item.kind == "bridge":
        sections.append(
            ini_section("Bridge", (("STP", "no"), ("ForwardDelaySec", "0")))
        )
    return "\n".join(sections)


def render_networkd_files(topology: NetworkTopology) -> dict[str, str]:
    files = {}
    for item in topology.interfaces:
        stem = f"10-t3os-{item.name}"
        if item.kind != "physical":
            files[f"{stem}.netdev"] = networkd_netdev(item)
        files[f"{stem}.network"] = networkd_network(topology, item)
    return files


NET_UP_PRELUDE = """#!/bin/sh
set -u
find_dev() {
  tries=0
  while [ "$tries" -lt 20 ]; do
    for path in /sys/class/net/*; do
      [ -e "$path/device" ] || continue
      mac=$(cat "$path/address" 2>/dev/null) || continue
      if [ "$mac" = "$1" ]; then
        printf '%s\\n' "${path##*/}"
        return 0
      fi
    done
    tries=$((tries + 1))
    sleep 1
  done
  echo "t3os-kexec: no network card with address $1" >&2
  return 1
}
"""


def ip_route_command(route: RouteSpec) -> str:
    words = ["ip", f"-{route.dst_family}", "route", "replace", route.dst]
    if route.gateway is not None:
        words += ["via", *(["inet6"] if route.mixed_family else []), route.gateway]
    command = shlex.join(words) + ' dev "$dev"'
    options: list[str] = []
    if route.gateway is not None and (route.onlink or route.mixed_family):
        options.append("onlink")
    if route.gateway is None and route.dst_family == 4:
        options += ["scope", "link"]
    for key, value in (
        ("metric", route.metric),
        ("table", route.table),
        ("src", route.prefsrc),
    ):
        if value is not None:
            options += [key, str(value)]
    return " ".join([command, *options])


def render_net_up_script(topology: NetworkTopology) -> str:
    members = bonded_or_bridged(topology)
    blocks = [NET_UP_PRELUDE]
    for item in topology.interfaces:
        addresses = [(4, a) for a in item.ipv4_addrs] + [
            (6, a) for a in item.ipv6_addrs
        ]
        if item.kind != "physical" or item.name in members or not addresses:
            continue
        lines = [f"if dev=$(find_dev {shlex.quote(item.perm_mac or '')}); then"]
        lines.append(f'  ip link set dev "$dev" mtu {item.mtu} up')
        lines += [
            f'  ip -{family} addr replace {address} dev "$dev"'
            for family, address in addresses
        ]
        routes = sorted(
            topology.routes_for(item.name), key=lambda route: route.gateway is not None
        )
        lines += [f"  {ip_route_command(route)}" for route in routes]
        lines.append("fi")
        blocks.append("\n".join(lines) + "\n")
    blocks.append("exit 0\n")
    return "".join(blocks)


def render_resolv_conf(topology: NetworkTopology) -> str:
    lines = [f"nameserver {server}" for server in topology.dns_servers]
    if topology.search_domains:
        lines.append("search " + " ".join(topology.search_domains))
    return "\n".join(lines) + "\n"


def render_rescue_network(topology: NetworkTopology) -> RescueNetwork:
    return RescueNetwork(
        networkd_files=render_networkd_files(topology),
        net_up_script=render_net_up_script(topology),
        resolv_conf=render_resolv_conf(topology),
    )
