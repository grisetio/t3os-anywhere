from __future__ import annotations

import hashlib
import re
import unittest
from importlib.resources import files

from test_models import interface, topology

from t3os_anywhere.profiles import (
    AGENTS_VPS_PATCH,
    CLOUDIMG_CONFIG_PATH,
    FIRSTBOOT_LTS_PATCH,
    FIRSTBOOT_NO_LAN_PATCH,
    UPSTREAM_CLOUD_CONFIG_PATH,
    VPS_MASKED_UNITS,
    ProfileError,
    cloud_init_files,
    file_patches,
    kernel_spec,
    masked_units,
    public_tcp_ports,
    render_firewall,
    topology_firewall,
)

UPSTREAM_FIREWALL_SHA256 = (
    "c1dedc526a031b83facf3b02a436c8948bd52d17d136bfddbdbb5f742c815479"
)


def worker_script():
    asset = files("t3os_anywhere.assets").joinpath("scripts", "target_worker.sh")
    return asset.read_text()


def rules(text):
    return "\n".join(re.sub(r"\s*#.*", "", line) for line in text.splitlines())


def chain(text, name):
    match = re.search(rf"chain {name} \{{(.*?)\n  \}}", rules(text), re.DOTALL)
    return match.group(1) if match else ""


class Firewall(unittest.TestCase):
    def test_the_lan_profile_is_upstreams_file_byte_for_byte(self):
        text = render_firewall("lan")
        self.assertEqual(
            hashlib.sha256(text.encode()).hexdigest(), UPSTREAM_FIREWALL_SHA256
        )

    def test_the_vps_profile_trusts_no_private_network(self):
        text = rules(render_firewall("vps"))
        for network in ("private4", "private6", "10.0.0.0/8", "fc00::/7", "5353"):
            with self.subTest(network):
                self.assertNotIn(network, text)
        guard = chain(text, "guard")
        for rule in (
            "ct state established,related accept",
            'iifname { "lo", "tailscale0" } accept',
            'meta iifkind "bridge" accept',
            "ip6 saddr fe80::/10 udp dport 546 accept",
            "meta l4proto { icmp, ipv6-icmp } accept",
        ):
            with self.subTest(rule):
                self.assertIn(rule, guard)
        self.assertTrue(
            guard.rstrip().endswith("counter reject with icmpx admin-prohibited")
        )

    def test_metadata_is_blocked_for_the_machine_and_its_containers(self):
        text = rules(render_firewall("vps"))
        metadata = chain(text, "metadata")
        self.assertIn("ip daddr 169.254.169.254 counter reject", metadata)
        self.assertIn("ip6 daddr fd00:ec2::254 counter reject", metadata)
        self.assertLess(
            metadata.index("dport { 53, 67 } return"), metadata.index("reject")
        )
        self.assertRegex(text, r"hook output [^}]*jump metadata;")
        self.assertRegex(text, r"hook forward [^}]*jump metadata; jump guard;")
        allowed = rules(render_firewall("vps", allow_cloud_metadata=True))
        self.assertNotIn("169.254.169.254", allowed)
        self.assertNotIn("hook output", allowed)
        self.assertRegex(allowed, r"hook forward [^}]*accept; jump guard;")

    def test_a_captured_ssh_port_opens_next_to_22(self):
        self.assertEqual(public_tcp_ports(22), (22,))
        self.assertEqual(public_tcp_ports(2222), (22, 2222))
        for name in ("vps", "lan"):
            with self.subTest(name):
                self.assertIn("elements = { 22, 2222 }", render_firewall(name, 2222))
        with self.assertRaises(ProfileError):
            render_firewall("vps", 0)

    def test_a_bridge_towards_the_provider_is_not_trusted(self):
        text = render_firewall("vps", uplink_bridges=("br0", "vmbr1"))
        self.assertIn(
            'meta iifkind "bridge" iifname != { "br0", "vmbr1" } accept', text
        )
        with self.assertRaises(ProfileError):
            render_firewall("vps", uplink_bridges=('x" } accept; #',))

    def test_the_topology_decides_port_and_uplink_bridges(self):
        bridge = interface(
            name="br0", kind="bridge", bridge_ports=("ens3",), perm_mac=None
        )
        network = topology(
            management_iface="br0",
            ssh_listen_port=2222,
            interfaces=(interface(dhcp4=False), bridge),
        )
        self.assertEqual(
            topology_firewall(network, "vps", False),
            render_firewall("vps", 2222, False, ("br0",)),
        )

    def test_unknown_profiles_are_refused(self):
        for call in (
            lambda: render_firewall("wan"),
            lambda: kernel_spec("edge"),
            lambda: cloud_init_files("iso", "t3os"),
        ):
            with self.assertRaises(ProfileError):
                call()


class UpstreamPatches(unittest.TestCase):
    def test_a_patch_changes_one_line_and_is_idempotent(self):
        for patch in (FIRSTBOOT_NO_LAN_PATCH, FIRSTBOOT_LTS_PATCH, AGENTS_VPS_PATCH):
            with self.subTest(patch.path):
                text = f"before\n{patch.old_line}\nafter\n"
                patched = patch.apply(text)
                self.assertEqual(patched, f"before\n{patch.new_line}\nafter\n")
                self.assertEqual(patch.apply(patched), patched)

    def test_a_changed_upstream_file_stops_the_patch(self):
        patch = FIRSTBOOT_NO_LAN_PATCH
        for text in (
            "as_user 't3 up'\n",
            f"{patch.old_line}\n{patch.old_line}\n",
            f"{patch.old_line}\n{patch.new_line}\n",
        ):
            with self.subTest(text), self.assertRaises(ProfileError):
                patch.apply(text)

    def test_each_profile_changes_only_what_it_needs(self):
        vps = (FIRSTBOOT_NO_LAN_PATCH, AGENTS_VPS_PATCH)
        for network, kernel, patches in (
            ("vps", "lts", (*vps, FIRSTBOOT_LTS_PATCH)),
            ("vps", "hardware-edge", vps),
            ("lan", "lts", (FIRSTBOOT_LTS_PATCH,)),
            ("lan", "hardware-edge", ()),
        ):
            with self.subTest(network=network, kernel=kernel):
                self.assertEqual(file_patches(network, kernel), patches)
        self.assertIn(kernel_spec("lts").package, FIRSTBOOT_LTS_PATCH.new_line)
        self.assertEqual(masked_units("vps"), VPS_MASKED_UNITS)
        self.assertEqual(masked_units("lan"), ())

    def test_the_target_worker_applies_the_same_profile(self):
        worker = worker_script()
        for text in (
            *VPS_MASKED_UNITS,
            *kernel_spec("lts").removed_files,
            kernel_spec("lts").package,
            kernel_spec("hardware-edge").package,
        ):
            with self.subTest(text):
                self.assertIn(text.removeprefix("/"), worker)


class KernelAndCloudInit(unittest.TestCase):
    def test_kernel_profiles(self):
        self.assertEqual(kernel_spec("lts").package, "linux-image-generic")
        self.assertEqual(kernel_spec("lts").release_prefix, "7.0.")
        self.assertEqual(kernel_spec("hardware-edge").release_prefix, "7.3.")
        self.assertEqual(kernel_spec("hardware-edge").removed_files, ())

    def test_a_remote_install_keeps_cloud_init_away_from_the_network(self):
        chosen = cloud_init_files("remote", "t3os")
        self.assertEqual(
            chosen.written,
            {
                "/etc/cloud/cloud.cfg.d/99-disable-network-config.cfg": (
                    "network: {config: disabled}\n"
                )
            },
        )
        self.assertEqual(chosen.removed, (CLOUDIMG_CONFIG_PATH,))

    def test_an_image_lets_cloud_init_create_the_same_user(self):
        chosen = cloud_init_files("image", "agent")
        text = chosen.written[CLOUDIMG_CONFIG_PATH]
        for line in (
            "ssh_deletekeys: true",
            "    name: agent",
            "    lock_passwd: true",
            '      - "ALL=(ALL) NOPASSWD:ALL"',
        ):
            with self.subTest(line):
                self.assertIn(line, text.splitlines())
        self.assertIn(UPSTREAM_CLOUD_CONFIG_PATH, chosen.removed)


if __name__ == "__main__":
    unittest.main()
