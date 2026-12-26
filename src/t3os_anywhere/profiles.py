from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict, dataclass

from t3os_anywhere.models import (
    IFNAME_RE,
    KernelProfile,
    NetworkProfile,
    NetworkTopology,
)
from t3os_anywhere.network import (
    CLOUD_INIT_DISABLE_NETWORK,
    CLOUD_INIT_DISABLE_PATH,
    render_yaml,
)

SSH_PORT = 22
TAILSCALE_PORT = 41641
METADATA_IPV4 = "169.254.169.254"
METADATA_IPV6 = "fd00:ec2::254"
FIREWALL_PATH = "/etc/t3os/firewall.nft"
FIRSTBOOT_PATH = "/usr/local/sbin/t3os-firstboot"
AGENTS_PATH = "/etc/t3os/AGENTS.md"
CLOUDIMG_CONFIG_PATH = "/etc/cloud/cloud.cfg.d/99-t3os-cloudimg.cfg"
UPSTREAM_CLOUD_CONFIG_PATH = "/etc/cloud/cloud.cfg.d/99-t3os.cfg"
VPS_MASKED_UNITS = (
    "t3os-wifi.service",
    "avahi-daemon.service",
    "avahi-daemon.socket",
)

FIREWALL_HEADER = """#!/usr/sbin/nft -f
# The t3os firewall. A new connection from the internet reaches only the ports in
# public_tcp and public_udp. {trust}
# Replies always pass.
#
# To open a port to the internet, add it to a set below, then run:
#   sudo systemctl reload t3os-firewall
# To see how much it refused: sudo nft list table inet t3os
#
# ufw stays off. It does not cover the ports that Docker publishes.
destroy table inet t3os
table inet t3os {{
  set public_tcp {{ type inet_service; flags interval; elements = {{ {tcp} }} }}     # SSH, keys only
  set public_udp {{ type inet_service; flags interval; elements = {{ {udp} }} }}  # Tailscale
"""

LAN_BODY = """  # If devices on your own network have public addresses, add that network here.
  set private4 { type ipv4_addr; flags interval; elements = { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } }
  set private6 { type ipv6_addr; flags interval; elements = { fc00::/7 } }

  chain guard {
    ct state established,related accept
    iifname { "lo", "tailscale0" } accept
    ip saddr @private4 accept
    ip6 saddr @private6 accept
    # Link-local addresses, only for DHCPv6 and mDNS. A rented server has strangers as neighbours.
    ip6 saddr fe80::/10 udp dport { 546, 5353 } accept
    meta l4proto { icmp, ipv6-icmp } accept
    # The port that the sender asked for, before Docker changes it.
    meta l4proto tcp ct original proto-dst @public_tcp accept
    meta l4proto udp ct original proto-dst @public_udp accept
    counter reject with icmpx admin-prohibited
  }
  chain input { type filter hook input priority filter; policy accept; jump guard; }
  chain forward { type filter hook forward priority filter; policy accept; jump guard; } # containers
}
"""

VPS_GUARD = """
  chain guard {{
    ct state established,related accept
    iifname {{ "lo", "tailscale0" }} accept
    # Containers and VMs on this machine's own bridges. Not the provider's network.
    {bridges} accept
    # DHCP leases for this machine.
    meta nfproto ipv4 udp sport 67 udp dport 68 accept
    ip6 saddr fe80::/10 udp dport 546 accept
    meta l4proto {{ icmp, ipv6-icmp }} accept
    # The port that the sender asked for, before Docker changes it.
    meta l4proto tcp ct original proto-dst @public_tcp accept
    meta l4proto udp ct original proto-dst @public_udp accept
    counter reject with icmpx admin-prohibited
  }}
"""

VPS_METADATA = f"""  # The cloud metadata service can hand out credentials of the cloud account. Some clouds
  # answer DNS and DHCP on the same address, so those two stay open.
  chain metadata {{
    ip daddr {METADATA_IPV4} udp dport {{ 53, 67 }} return
    ip daddr {METADATA_IPV4} tcp dport 53 return
    ip daddr {METADATA_IPV4} counter reject with icmpx admin-prohibited
    ip6 daddr {METADATA_IPV6} counter reject with icmpx admin-prohibited
  }}
  chain output {{ type filter hook output priority filter; policy accept; jump metadata; }}
"""

VPS_HOOKS = """  chain input {{ type filter hook input priority filter; policy accept; jump guard; }}
  chain forward {{ type filter hook forward priority filter; policy accept; {metadata}jump guard; }} # containers
}}
"""


class ProfileError(ValueError):
    pass


@dataclass(frozen=True)
class FilePatch:
    path: str
    old_line: str
    new_line: str

    def apply(self, text: str) -> str:
        lines = text.split("\n")
        patched = lines.count(self.new_line)
        matches = lines.count(self.old_line)
        if matches == 0 and patched == 1:
            return text
        if matches != 1 or patched:
            raise ProfileError(
                f"{self.path}: expected exactly one line {self.old_line!r}, "
                f"found {matches} (already patched: {patched})"
            )
        lines[lines.index(self.old_line)] = self.new_line
        return "\n".join(lines)

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class KernelSpec:
    profile: KernelProfile
    package: str
    release_prefix: str
    removed_files: tuple[str, ...]
    purged_packages: tuple[str, ...]


KERNELS: dict[str, KernelSpec] = {
    "lts": KernelSpec(
        profile="lts",
        package="linux-image-generic",
        release_prefix="7.0.",
        removed_files=(
            "/etc/apt/sources.list.d/t3os-kernel.sources",
            "/etc/apt/preferences.d/t3os-kernel",
            "/etc/apt/apt.conf.d/52t3os-kernel",
        ),
        purged_packages=("linux-image-generic-hwe-26.04-edge", "linux-*-7.3.*"),
    ),
    "hardware-edge": KernelSpec(
        profile="hardware-edge",
        package="linux-image-generic-hwe-26.04-edge",
        release_prefix="7.3.",
        removed_files=(),
        purged_packages=(),
    ),
}

FIRSTBOOT_NO_LAN_PATCH = FilePatch(
    path=FIRSTBOOT_PATH,
    old_line="  as_user 't3 up --lan --yes'",
    new_line="  as_user 't3 service install'",
)
FIRSTBOOT_LTS_PATCH = FilePatch(
    path=FIRSTBOOT_PATH,
    old_line='  "${apt[@]}" install "$kernel_package"',
    new_line=f'  "${{apt[@]}}" install {KERNELS["lts"].package}',
)
AGENTS_VPS_PATCH = FilePatch(
    path=AGENTS_PATH,
    old_line=(
        "- A port that you open is reachable from the local network and the tailnet, not from "
        "the internet. To open it to the internet, ask your user first, add it to `public_tcp` "
        "in `/etc/t3os/firewall.nft`, and run `sudo systemctl reload t3os-firewall`."
    ),
    new_line=(
        "- The VPS firewall blocks unsolicited public and private network access except for "
        "allowed ports. T3 listens locally. Ask before adding public_tcp or public_udp ports in "
        "/etc/t3os/firewall.nft and reloading t3os-firewall."
    ),
)


def kernel_spec(profile: str) -> KernelSpec:
    try:
        return KERNELS[profile]
    except KeyError:
        raise ProfileError(f"unknown kernel profile {profile!r}") from None


def file_patches(
    network_profile: NetworkProfile, kernel_profile: KernelProfile
) -> tuple[FilePatch, ...]:
    network = (
        (FIRSTBOOT_NO_LAN_PATCH, AGENTS_VPS_PATCH) if network_profile == "vps" else ()
    )
    kernel = (FIRSTBOOT_LTS_PATCH,) if kernel_profile == "lts" else ()
    return network + kernel


def masked_units(network_profile: NetworkProfile) -> tuple[str, ...]:
    return VPS_MASKED_UNITS if network_profile == "vps" else ()


def public_tcp_ports(ssh_port: int) -> tuple[int, ...]:
    if not 1 <= ssh_port <= 65535:
        raise ProfileError(f"SSH port {ssh_port} is not a TCP port")
    return tuple(sorted({SSH_PORT, ssh_port}))


def local_bridge_match(uplink_bridges: Iterable[str]) -> str:
    names = sorted(set(uplink_bridges))
    for name in names:
        if not IFNAME_RE.fullmatch(name):
            raise ProfileError(f"invalid bridge name {name!r}")
    if not names:
        return 'meta iifkind "bridge"'
    quoted = ", ".join(f'"{name}"' for name in names)
    return f'meta iifkind "bridge" iifname != {{ {quoted} }}'


def render_firewall(
    network_profile: NetworkProfile,
    ssh_port: int = SSH_PORT,
    allow_cloud_metadata: bool = False,
    uplink_bridges: Iterable[str] = (),
) -> str:
    if network_profile not in ("vps", "lan"):
        raise ProfileError(f"unknown network profile {network_profile!r}")
    trust = {
        "vps": "The tailnet reaches every port. The provider's private\n# network does not.",
        "lan": "Private networks and the tailnet reach every port.",
    }[network_profile]
    header = FIREWALL_HEADER.format(
        trust=trust,
        tcp=", ".join(str(port) for port in public_tcp_ports(ssh_port)),
        udp=TAILSCALE_PORT,
    )
    if network_profile == "lan":
        return header + LAN_BODY
    guard = VPS_GUARD.format(bridges=local_bridge_match(uplink_bridges))
    if allow_cloud_metadata:
        return header + guard + VPS_HOOKS.format(metadata="")
    return header + guard + VPS_METADATA + VPS_HOOKS.format(metadata="jump metadata; ")


def topology_firewall(
    topology: NetworkTopology,
    network_profile: NetworkProfile,
    allow_cloud_metadata: bool,
) -> str:
    return render_firewall(
        network_profile,
        topology.ssh_listen_port,
        allow_cloud_metadata,
        (item.name for item in topology.interfaces if item.kind == "bridge"),
    )


def render_cloudimg_config(user: str) -> str:
    return render_yaml(
        {
            "preserve_hostname": False,
            "ssh_deletekeys": True,
            "ssh_genkeytypes": ["ed25519"],
            "system_info": {
                "default_user": {
                    "name": user,
                    "lock_passwd": True,
                    "shell": "/bin/bash",
                    "groups": ["sudo", "render", "video", "kvm"],
                    "sudo": ["ALL=(ALL) NOPASSWD:ALL"],
                }
            },
        }
    )


@dataclass(frozen=True)
class CloudInitFiles:
    written: dict[str, str]
    removed: tuple[str, ...]


def cloud_init_files(mode: str, user: str) -> CloudInitFiles:
    if mode == "remote":
        return CloudInitFiles(
            written={CLOUD_INIT_DISABLE_PATH: CLOUD_INIT_DISABLE_NETWORK},
            removed=(CLOUDIMG_CONFIG_PATH,),
        )
    if mode == "image":
        return CloudInitFiles(
            written={CLOUDIMG_CONFIG_PATH: render_cloudimg_config(user)},
            removed=(CLOUD_INIT_DISABLE_PATH, UPSTREAM_CLOUD_CONFIG_PATH),
        )
    raise ProfileError(f"unknown install mode {mode!r}")
