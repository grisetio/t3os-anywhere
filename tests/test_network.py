from __future__ import annotations

import json
import subprocess
import unittest

from t3os_anywhere.network import (
    FALLBACK_DNS,
    parse_network,
    render_net_up_script,
    render_netplan,
    render_networkd_files,
    render_rescue_network,
    render_resolv_conf,
    render_rfc5549_dropins,
    render_yaml,
)

MAC = "00:16:3e:5e:6c:00"
MAC2 = "00:16:3e:5e:6c:01"
DROPIN = "/etc/systemd/network/10-netplan-ens3.network.d/50-t3os-rfc5549.conf"


def link(name, mac=MAC, kind=None, **changes):
    entry = {
        "ifname": name,
        "link_type": "ether",
        "address": mac,
        "mtu": 1500,
        "operstate": "UP",
    }
    if kind is not None:
        entry["linkinfo"] = {"info_kind": kind, "info_data": changes.pop("data", {})}
    return entry | changes


def address(name, value, **changes):
    local, _, length = value.partition("/")
    info = {"local": local, "prefixlen": int(length), "scope": "global"}
    return {"ifname": name, "addr_info": [info | changes]}


def probe(**changes):
    fields = {
        "ssh_connection": "198.51.100.7 51234 203.0.113.9 22",
        "ssh_listen_port": 22,
        "ip_link_json": [{"ifname": "lo", "link_type": "loopback"}, link("ens3")],
        "ip_addr4_json": [address("ens3", "203.0.113.9/24")],
        "ip_addr6_json": [],
        "ip_route4_json": [
            {"dst": "default", "gateway": "203.0.113.1", "dev": "ens3"},
            {"dst": "203.0.113.0/24", "dev": "ens3", "protocol": "kernel"},
        ],
        "ip_route6_json": [],
        "ip_rule4_json": [
            {"priority": 0, "src": "all", "table": "local"},
            {"priority": 32766, "src": "all", "table": "main"},
            {"priority": 32767, "src": "all", "table": "default"},
        ],
        "ip_rule6_json": [
            {"priority": 0, "src": "all", "table": "local"},
            {"priority": 32766, "src": "all", "table": "main"},
        ],
        "perm_macs": {"ens3": MAC},
        "dns_servers": ["127.0.0.53", "9.9.9.9"],
        "search_domains": ["example.net."],
        "cloud_init_network": True,
    }
    fields |= changes
    return {
        key: json.dumps(value) if key.endswith("_json") else value
        for key, value in fields.items()
    }


def capture(**changes):
    return parse_network(probe(**changes))


SLASH32 = {
    "ip_addr4_json": [address("ens3", "203.0.113.9/32")],
    "ip_route4_json": [
        {
            "dst": "default",
            "gateway": "203.0.113.1",
            "dev": "ens3",
            "flags": ["onlink"],
            "protocol": "static",
        }
    ],
}
RFC5549 = {
    "ip_addr4_json": [address("ens3", "203.0.113.9/32")],
    "ip_route4_json": [
        {
            "dst": "default",
            "via": {"family": "inet6", "host": "fe80::1"},
            "dev": "ens3",
        }
    ],
}
IPV6_ONLY = {
    "ssh_connection": "2001:db8:1::7 51234 2001:db8:5::9 22",
    "ip_addr4_json": [],
    "ip_route4_json": [],
    "ip_addr6_json": [
        address("ens3", "2001:db8:5::9/128"),
        address("ens3", "fe80::216:3eff:fe5e:6c00/64", scope="link"),
    ],
    "ip_route6_json": [
        {"dst": "2001:db8:5::9", "dev": "ens3", "protocol": "kernel"},
        {"dst": "fe80::/64", "dev": "ens3", "protocol": "kernel"},
        {
            "dst": "default",
            "gateway": "fe80::1",
            "dev": "ens3",
            "protocol": "static",
            "metric": 1024,
        },
    ],
    "dns_servers": ["2620:fe::fe"],
}

RA_ROUTES = [{"dst": "default", "gateway": "fe80::1", "dev": "ens3", "protocol": "ra"}]
BOND_VLAN = {
    "ip_link_json": [
        link("eno1", MAC, master="bond0", permaddr=MAC),
        link(
            "eno2",
            MAC,
            master="bond0",
            linkinfo={
                "info_slave_kind": "bond",
                "info_slave_data": {"perm_hwaddr": MAC2},
            },
        ),
        link(
            "bond0",
            MAC,
            "bond",
            data={
                "mode": "802.3ad",
                "miimon": 100,
                "updelay": 0,
                "xmit_hash_policy": "layer3+4",
                "ad_lacp_rate": "fast",
                "primary_reselect": "always",
            },
        ),
        link(
            "bond0.4000",
            MAC,
            "vlan",
            link="bond0",
            mtu=1400,
            data={"protocol": "802.1Q", "id": 4000},
        ),
    ],
    "ip_addr4_json": [address("bond0.4000", "203.0.113.9/24")],
    "ip_route4_json": [
        {"dst": "default", "gateway": "203.0.113.1", "dev": "bond0.4000"}
    ],
    "perm_macs": {},
}


class NetworkCase(unittest.TestCase):
    def topology(self, **changes):
        captured = capture(**changes)
        self.assertEqual(captured.blockers, ())
        self.assertIsNotNone(captured.topology)
        return captured.topology

    def assert_blocked(self, message, **changes):
        captured = capture(**changes)
        self.assertIsNone(captured.topology)
        self.assertRegex(" | ".join(captured.blockers), message)

    def assert_lines(self, text, *lines):
        present = [line.strip() for line in text.splitlines()]
        for line in lines:
            with self.subTest(line):
                self.assertIn(line, present)


class SingleInterface(NetworkCase):
    def test_a_static_address_is_kept_exactly(self):
        topology = self.topology()
        self.assertEqual(
            render_netplan(topology),
            """network:
  version: 2
  renderer: networkd
  ethernets:
    ens3:
      match:
        macaddress: "00:16:3e:5e:6c:00"
      set-name: ens3
      mtu: 1500
      dhcp4: false
      dhcp6: false
      addresses:
        - "203.0.113.9/24"
      nameservers:
        addresses:
          - "9.9.9.9"
        search:
          - "example.net"
      routes:
        - to: "0.0.0.0/0"
          via: "203.0.113.1"
""",
        )
        self.assertTrue(topology.cloud_init_managed)

    def test_a_lease_stays_a_lease(self):
        topology = self.topology(
            ip_addr4_json=[address("ens3", "203.0.113.9/24", dynamic=True)],
            ip_route4_json=[
                {
                    "dst": "default",
                    "gateway": "203.0.113.1",
                    "dev": "ens3",
                    "protocol": "dhcp",
                    "metric": 100,
                }
            ],
        )
        nic = topology.interface("ens3")
        self.assertTrue(nic.dhcp4)
        self.assertEqual((nic.ipv4_addrs, topology.routes), ((), ()))
        text = render_netplan(topology)
        self.assert_lines(text, "dhcp4: true", "dhcp-identifier: mac")
        self.assertNotIn("addresses:\n        - ", text)
        rescue = render_networkd_files(topology)["10-t3os-ens3.network"]
        self.assert_lines(rescue, "DHCP=ipv4", "ClientIdentifier=mac")

    def test_a_slash32_address_reaches_its_gateway_on_link(self):
        for flags in (["onlink"], []):
            with self.subTest(flags=flags):
                route = SLASH32["ip_route4_json"][0] | {"flags": flags}
                topology = self.topology(**(SLASH32 | {"ip_route4_json": [route]}))
                self.assertTrue(topology.routes[0].onlink)
                self.assert_lines(
                    render_netplan(topology),
                    '- "203.0.113.9/32"',
                    'via: "203.0.113.1"',
                    "on-link: true",
                )
        rescue = render_rescue_network(topology)
        self.assert_lines(
            rescue.networkd_files["10-t3os-ens3.network"],
            "Address=203.0.113.9/32",
            "Gateway=203.0.113.1",
            "GatewayOnLink=yes",
        )
        self.assert_lines(
            rescue.net_up_script,
            'ip -4 addr replace 203.0.113.9/32 dev "$dev"',
            'ip -4 route replace 0.0.0.0/0 via 203.0.113.1 dev "$dev" onlink',
        )

    def test_a_link_route_to_the_gateway_comes_before_the_default_route(self):
        topology = self.topology(
            ip_addr4_json=[address("ens3", "203.0.113.9/32")],
            ip_route4_json=[
                {"dst": "default", "gateway": "172.31.1.1", "dev": "ens3"},
                {"dst": "172.31.1.1", "dev": "ens3", "scope": "link"},
            ],
        )
        self.assertIn(
            '- to: "172.31.1.1/32"\n          scope: link', render_netplan(topology)
        )
        script = render_net_up_script(topology)
        self.assertLess(
            script.index("replace 172.31.1.1/32"), script.index("via 172.31.1.1")
        )

    def test_a_peer_address_keeps_a_route_to_the_peer(self):
        topology = self.topology(
            ip_addr4_json=[address("ens3", "203.0.113.9/32", address="10.0.0.1")],
            ip_route4_json=[{"dst": "default", "gateway": "10.0.0.1", "dev": "ens3"}],
        )
        self.assertEqual(
            [(route.dst, route.scope) for route in topology.routes],
            [("10.0.0.1/32", "link"), ("0.0.0.0/0", None)],
        )

    def test_ipv6_only_with_a_link_local_gateway(self):
        topology = self.topology(**IPV6_ONLY)
        self.assertEqual(topology.management_peer_ip, "2001:db8:1::7")
        nic = topology.interface("ens3")
        self.assertEqual(nic.ipv6_addrs, ("2001:db8:5::9/128",))
        self.assertFalse(nic.accept_ra or nic.dhcp6)
        self.assert_lines(
            render_netplan(topology),
            '- "2001:db8:5::9/128"',
            '- to: "::/0"',
            'via: "fe80::1"',
            "metric: 1024",
            "accept-ra: false",
        )
        rescue = render_rescue_network(topology)
        self.assert_lines(
            rescue.networkd_files["10-t3os-ens3.network"],
            "IPv6AcceptRA=no",
            "Address=2001:db8:5::9/128",
            "Destination=::/0",
            "Gateway=fe80::1",
        )
        self.assertIn(
            'ip -6 route replace ::/0 via fe80::1 dev "$dev" metric 1024',
            rescue.net_up_script,
        )
        self.assertEqual(
            rescue.resolv_conf, "nameserver 2620:fe::fe\nsearch example.net\n"
        )

    def test_a_static_address_without_a_preferred_lifetime_is_kept(self):
        addresses = [
            address("ens3", "2001:db8:5::9/128", deprecated=True),
            address("ens3", "2001:db8:5::bad/128", dadfailed=True),
        ]
        topology = self.topology(**(IPV6_ONLY | {"ip_addr6_json": addresses}))
        self.assertEqual(topology.interface("ens3").ipv6_addrs, ("2001:db8:5::9/128",))

    def test_ipv4_over_an_ipv6_gateway_uses_a_networkd_dropin(self):
        topology = self.topology(**RFC5549)
        self.assertTrue(topology.routes[0].mixed_family)
        self.assertNotIn("fe80::1", render_netplan(topology))
        dropins = render_rfc5549_dropins(topology)
        self.assertEqual(
            dropins,
            {
                DROPIN: (
                    "[Route]\nDestination=0.0.0.0/0\nGateway=fe80::1\n"
                    "GatewayOnLink=yes\n"
                )
            },
        )
        self.assertIn(
            'ip -4 route replace 0.0.0.0/0 via inet6 fe80::1 dev "$dev" onlink',
            render_net_up_script(topology),
        )
        self.assertEqual(render_rfc5549_dropins(self.topology()), {})

    def test_a_missing_resolver_is_replaced_and_reported(self):
        captured = capture(dns_servers=["127.0.0.53", "::1", "bogus"])
        self.assertEqual(captured.topology.dns_servers, FALLBACK_DNS)
        self.assertRegex(captured.warnings[0], "no usable DNS server")
        self.assertIn("nameserver 1.1.1.1\n", render_resolv_conf(captured.topology))

    def test_ipv4_clients_of_a_dual_stack_socket_are_normalized(self):
        topology = self.topology(
            ssh_connection="::ffff:198.51.100.7 51234 ::ffff:203.0.113.9 22"
        )
        self.assertEqual(topology.management_peer_ip, "198.51.100.7")


class AutoconfiguredIpv6(NetworkCase):
    def ipv6(self, value, **info):
        return {
            "ssh_connection": f"2001:db8:1::7 51234 {value} 22",
            "ip_addr6_json": [
                address("ens3", f"{value}/64", dynamic=True, **info),
                address("ens3", "2001:db8:5::5555/64", dynamic=True, temporary=True),
            ],
            "ip_route6_json": RA_ROUTES,
        }

    def test_a_hardware_derived_address_returns_by_itself(self):
        topology = self.topology(**self.ipv6("2001:db8:5:0:216:3eff:fe5e:6c00"))
        nic = topology.interface("ens3")
        self.assertTrue(nic.accept_ra)
        self.assertEqual(nic.ipv6_addrs, ())
        self.assert_lines(render_netplan(topology), "accept-ra: true")

    def test_a_private_identifier_is_pinned(self):
        captured = capture(**self.ipv6("2001:db8:5::abcd"))
        nic = captured.topology.interface("ens3")
        self.assertEqual(nic.ipv6_addrs, ("2001:db8:5::abcd/64",))
        self.assertTrue(nic.accept_ra)
        self.assertRegex(captured.warnings[0], "pinned as a static address")

    def test_a_temporary_address_cannot_carry_the_install(self):
        self.assert_blocked(
            "temporary IPv6 address", **self.ipv6("2001:db8:5::5555", temporary=True)
        )


class LayeredInterfaces(NetworkCase):
    def test_vlan_over_bond_uses_permanent_hardware_addresses(self):
        topology = self.topology(**BOND_VLAN)
        self.assertEqual(topology.management_iface, "bond0.4000")
        self.assertEqual(
            {
                item.name: (item.kind, item.perm_mac, item.mac_provenance)
                for item in topology.interfaces
            },
            {
                "eno1": ("physical", MAC, "permaddr"),
                "eno2": ("physical", MAC2, "permaddr"),
                "bond0": ("bond", MAC, "sysfs"),
                "bond0.4000": ("vlan", None, "sysfs"),
            },
        )
        self.assertEqual(
            topology.interface("bond0").bond_params,
            {
                "mii-monitor-interval": "100",
                "transmit-hash-policy": "layer3+4",
                "lacp-rate": "fast",
            },
        )
        text = render_netplan(topology)
        self.assertIn(
            """  bonds:
    bond0:
      macaddress: "00:16:3e:5e:6c:00"
      interfaces:
        - eno1
        - eno2
      parameters:
        mode: "802.3ad"
        mii-monitor-interval: 100
        transmit-hash-policy: "layer3+4"
        lacp-rate: fast
""",
            text,
        )
        self.assertIn(
            """  vlans:
    "bond0.4000":
      id: 4000
      link: bond0
      mtu: 1400
""",
            text,
        )

    def test_the_rescue_system_builds_the_same_layers(self):
        files = render_networkd_files(self.topology(**BOND_VLAN))
        self.assertEqual(
            sorted(files),
            [
                "10-t3os-bond0.4000.netdev",
                "10-t3os-bond0.4000.network",
                "10-t3os-bond0.netdev",
                "10-t3os-bond0.network",
                "10-t3os-eno1.network",
                "10-t3os-eno2.network",
            ],
        )
        self.assert_lines(
            files["10-t3os-eno2.network"],
            f"PermanentMACAddress={MAC2}",
            "Bond=bond0",
        )
        self.assert_lines(files["10-t3os-bond0.network"], "VLAN=bond0.4000")
        self.assert_lines(
            files["10-t3os-bond0.netdev"],
            f"MACAddress={MAC}",
            "Mode=802.3ad",
            "MIIMonitorSec=100ms",
            "TransmitHashPolicy=layer3+4",
        )
        self.assert_lines(files["10-t3os-bond0.4000.netdev"], "Id=4000")

    def test_a_bridge_uplink_answers_without_a_forwarding_delay(self):
        topology = self.topology(
            ip_link_json=[
                link("ens3", master="br0"),
                link("br0", MAC, "bridge"),
                link("tap1", MAC2, "tun", master="br0"),
            ],
            ip_addr4_json=[address("br0", "203.0.113.9/24")],
            ip_route4_json=[{"dst": "default", "gateway": "203.0.113.1", "dev": "br0"}],
        )
        self.assertEqual(topology.interface("br0").bridge_ports, ("ens3",))
        self.assert_lines(
            render_netplan(topology), "stp: false", "forward-delay: 0", "- ens3"
        )
        files = render_networkd_files(topology)
        self.assert_lines(files["10-t3os-br0.netdev"], "STP=no", "ForwardDelaySec=0")
        self.assert_lines(files["10-t3os-ens3.network"], "Bridge=br0")

    def test_container_networks_are_dropped_and_named(self):
        captured = capture(
            ip_link_json=[
                link("ens3"),
                link("docker0", MAC2, "bridge"),
                link("veth1", MAC2, "veth", master="docker0"),
                {"ifname": "tailscale0", "link_type": "none"},
            ],
            ip_addr4_json=[
                address("ens3", "203.0.113.9/24"),
                address("docker0", "172.17.0.1/16"),
                address("tailscale0", "100.100.1.1/32"),
            ],
        )
        self.assertEqual([i.name for i in captured.topology.interfaces], ["ens3"])
        self.assertRegex(captured.warnings[0], r"docker0 \(bridge\), tailscale0")


class SeveralInterfaces(NetworkCase):
    def two(self, first="eth0", second="eth1", **changes):
        fields = {
            "ip_link_json": [link(first), link(second, MAC2)],
            "perm_macs": {},
            "ip_addr4_json": [
                address(first, "203.0.113.9/24"),
                address(second, "10.0.0.5/16"),
            ],
            "ip_route4_json": [
                {"dst": "default", "gateway": "203.0.113.1", "dev": first},
                {"dst": "10.0.0.0/8", "gateway": "10.0.0.1", "dev": second},
            ],
            "dns_servers": ["10.0.0.2", "9.9.9.9"],
        }
        return fields | changes

    def test_each_resolver_belongs_to_the_link_that_reaches_it(self):
        topology = self.topology(**self.two())
        self.assertEqual(topology.interface("eth0").dns_servers, ("9.9.9.9",))
        self.assertEqual(topology.interface("eth1").dns_servers, ("10.0.0.2",))
        self.assertEqual(topology.interface("eth1").search_domains, ())
        self.assert_lines(render_netplan(topology), "optional: true")

    def test_kernel_names_are_never_forced_onto_two_cards(self):
        self.assertNotIn("set-name", render_netplan(self.topology(**self.two())))
        named = render_netplan(self.topology(**self.two("ens3", "ens4")))
        self.assert_lines(named, "set-name: ens3", "set-name: ens4")

    def test_policy_routing_is_kept_and_foreign_rules_are_reported(self):
        routes = self.two()["ip_route4_json"]
        captured = capture(
            **self.two(
                ip_route4_json=[
                    *routes,
                    {
                        "dst": "default",
                        "gateway": "10.0.0.1",
                        "dev": "eth1",
                        "table": "100",
                    },
                ],
                ip_rule4_json=[
                    {"priority": 0, "src": "all", "table": "local"},
                    {"priority": 100, "src": "10.0.0.5", "table": "100"},
                    {"priority": 200, "src": "all", "fwmark": "0x7", "table": "100"},
                    {"priority": 5270, "src": "all", "table": "52"},
                    {"priority": 300, "src": "all", "iif": "eth1", "table": "100"},
                    {"priority": 400, "src": "all", "table": "77"},
                    {"priority": 32766, "src": "all", "table": "main"},
                ],
            )
        )
        rules = captured.topology.rules_for("eth1")
        self.assertEqual(
            [(rule.priority, rule.from_prefix, rule.fwmark) for rule in rules],
            [(100, "10.0.0.5/32", None), (200, None, 7)],
        )
        self.assertEqual(
            captured.warnings,
            (
                "policy rule 300 is not preserved (selectors iif)",
                "policy rule 400 is not preserved (table 77 has no preserved route)",
            ),
        )
        self.assertIn(
            """      routing-policy:
        - from: "10.0.0.5/32"
          table: 100
          priority: 100
        - from: "0.0.0.0/0"
          table: 100
          priority: 200
          mark: 7
""",
            render_netplan(captured.topology),
        )


class RefusedNetworks(NetworkCase):
    def test_ssh_over_a_vpn_cannot_be_recreated(self):
        self.assert_blocked(
            "SSH runs over tailscale0",
            ssh_connection="100.100.1.7 51234 100.100.1.1 22",
            ip_link_json=[link("ens3"), {"ifname": "tailscale0", "link_type": "none"}],
            ip_addr4_json=[
                address("ens3", "203.0.113.9/24"),
                address("tailscale0", "100.100.1.1/32"),
            ],
        )

    def test_the_way_back_must_survive(self):
        self.assert_blocked(
            "route back to 198.51.100.7",
            ip_route4_json=[
                {
                    "dst": "default",
                    "nexthops": [
                        {"gateway": "203.0.113.1", "dev": "ens3"},
                        {"gateway": "203.0.113.2", "dev": "ens3"},
                    ],
                }
            ],
        )
        self.assert_blocked("route back to", ip_route4_json=[])

    def test_twin_hardware_addresses_are_ambiguous(self):
        self.assert_blocked(
            "ens3, ens4 share the hardware address",
            ip_link_json=[link("ens3"), link("ens4")],
        )

    def test_mixed_families_work_only_on_the_management_interface(self):
        self.assert_blocked(
            "ens4 routes IPv4 through an IPv6 gateway",
            ip_link_json=[link("ens3"), link("ens4", MAC2)],
            ip_addr4_json=[
                address("ens3", "203.0.113.9/24"),
                address("ens4", "10.0.0.5/32"),
            ],
            ip_route4_json=[
                {"dst": "default", "gateway": "203.0.113.1", "dev": "ens3"},
                {
                    "dst": "10.0.0.0/8",
                    "via": {"family": "inet6", "host": "fe80::2"},
                    "dev": "ens4",
                },
            ],
        )

    def test_unreadable_state_is_a_blocker_and_not_a_crash(self):
        self.assert_blocked("SSH_CONNECTION", ssh_connection="")
        self.assert_blocked(
            "no interface owns 192.0.2.1",
            ssh_connection="198.51.100.7 51234 192.0.2.1 22",
        )
        broken = probe() | {"ip_addr4_json": "{"}
        for value in (broken, probe() | {"ip_link_json": '{"a": 1}'}, {}):
            captured = parse_network(value)
            self.assertIsNone(captured.topology)
            self.assertTrue(captured.blockers)


class Rendering(NetworkCase):
    def test_yaml_quotes_what_a_parser_could_misread(self):
        text = render_yaml(
            {
                "no": "off",
                "mac": "00:16:3e:00:00:01",
                "octal": "0600",
                "flag": True,
                "count": 3,
                "empty": [],
                "word": "ens3",
                "items": [{"a": 1, "b": "x y"}, "- z"],
            }
        )
        self.assertEqual(
            text,
            '"no": "off"\n'
            'mac: "00:16:3e:00:00:01"\n'
            'octal: "0600"\n'
            "flag: true\n"
            "count: 3\n"
            "empty: []\n"
            "word: ens3\n"
            "items:\n"
            "  - a: 1\n"
            '    b: "x y"\n'
            '  - "- z"\n',
        )

    def test_the_fallback_script_is_valid_shell(self):
        for changes in ({}, SLASH32, RFC5549, IPV6_ONLY, BOND_VLAN):
            script = render_net_up_script(self.topology(**changes))
            result = subprocess.run(
                ["sh", "-n"], input=script, text=True, capture_output=True, check=False
            )
            self.assertEqual((result.returncode, result.stderr), (0, ""))


if __name__ == "__main__":
    unittest.main()
