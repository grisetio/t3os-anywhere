from __future__ import annotations

import copy
import http.server
import json
import tempfile
import threading
import unittest
from functools import partial
from importlib.resources import files
from pathlib import Path

from t3os_anywhere import upstream
from t3os_anywhere.models import (
    ArtifactSpec,
    DiskCandidate,
    DiskPlan,
    InstallPlan,
    InterfaceSpec,
    ModelError,
    NetworkTopology,
    PolicyRuleSpec,
    ProfileSpec,
    Reachability,
    ReachabilityResult,
    RouteSpec,
    TargetSpec,
    canonical_json,
)

GIB = 1 << 30
MAC = "52:54:00:12:34:56"
BOOT_ID = "0b0c4a1e-6f2d-4c3b-9a51-1f2e3d4c5b6a"
REACHABLE = ReachabilityResult(True, 206, "Partial Content")
PINS_FILE = files("t3os_anywhere.assets").joinpath("releases.json")


def interface(**changes):
    fields = {
        "name": "ens3",
        "perm_mac": MAC,
        "mac_provenance": "sysfs",
        "mtu": 1500,
        "kind": "physical",
        "dhcp4": True,
    }
    return InterfaceSpec(**(fields | changes))


def topology(**changes):
    fields = {
        "management_iface": "ens3",
        "management_peer_ip": "198.51.100.7",
        "ssh_listen_port": 22,
        "interfaces": (interface(),),
        "routes": (),
        "policy_rules": (),
        "dns_servers": ("9.9.9.9",),
        "search_domains": ("example.net",),
        "cloud_init_managed": True,
    }
    return NetworkTopology(**(fields | changes))


def disk_plan(**changes):
    link = "/dev/disk/by-id/virtio-root"
    fields = {
        "selected_disk_by_id": link,
        "selected_disk_path": "/dev/vda",
        "disk_bytes": 40 * GIB,
        "serial": "root",
        "wwn": None,
        "candidate_disks": (
            DiskCandidate(link, "/dev/vda", 40 * GIB, "root", None, None, False, True),
        ),
        "vg_name": "t3os-vg",
        "swap_gib": 5,
        "t3_lv_gib": None,
        "t3_fs": None,
    }
    return DiskPlan(**(fields | changes))


def target(**changes):
    fields = {
        "host": "203.0.113.9",
        "ssh_user": "root",
        "port": 22,
        "original_boot_id": BOOT_ID,
        "arch": "amd64",
        "ram_mib": 3900,
        "free_tmpfs_mib": 780,
        "firmware": "uefi",
        "secure_boot": False,
        "lockdown": "none",
        "kexec_load_disabled": 0,
        "kexec_file_load_supported": True,
        "kexec_load_supported": True,
        "in_rescue_mode": False,
        "effective_skip_kexec": False,
    }
    return TargetSpec(**(fields | changes))


def profile(**changes):
    fields = {
        "network_profile": "vps",
        "kernel_profile": "lts",
        "allow_cloud_metadata": False,
        "t3os_user": "t3os",
        "hostname": None,
        "hostname_prefix": "t3os",
        "t3code_channel": "stable",
        "t3os_install_ping": True,
        "deadman_timeout_sec": 300,
        "offline_firstboot": False,
    }
    return ProfileSpec(**(fields | changes))


def install_plan(**changes):
    fields = {
        "plan_id": "20261225T120000Z-0a1b2c3d",
        "created_at": "2026-12-25T12:00:00Z",
        "target": target(),
        "artifacts": ArtifactSpec(
            upstream.UPSTREAM_TAG,
            upstream.UPSTREAM_COMMIT,
            "cloudimg",
            None,
            upstream.pinned_digests("cloudimg", "amd64"),
            False,
        ),
        "reachability": Reachability(*(REACHABLE,) * 5),
        "network": topology(),
        "storage": disk_plan(),
        "profile": profile(),
        "blockers": (),
        "warnings": (),
    }
    return InstallPlan(**(fields | changes))


class PlanSerialization(unittest.TestCase):
    def test_a_plan_survives_json(self):
        plan = install_plan(
            network=topology(
                interfaces=(
                    interface(dhcp4=False, ipv4_addrs=("203.0.113.9/32",)),
                    interface(
                        name="vlan7",
                        kind="vlan",
                        vlan_id=7,
                        parent="ens3",
                        perm_mac=None,
                    ),
                ),
                routes=(
                    RouteSpec("0.0.0.0/0", 4, "203.0.113.1", 4, "ens3", onlink=True),
                ),
                policy_rules=(
                    PolicyRuleSpec(4, 100, 7, "ens3", from_prefix="203.0.113.9/32"),
                ),
            )
        )
        self.assertEqual(InstallPlan.from_json(plan.to_json()), plan)
        self.assertTrue(plan.ready)

    def test_changed_content_breaks_the_digests(self):
        value = install_plan().to_dict()
        value["storage"]["selected_disk_path"] = "/dev/vdb"
        with self.assertRaisesRegex(ModelError, "plan_digest"):
            InstallPlan.from_dict(value)
        value = topology().to_dict()
        value["ssh_listen_port"] = 2222
        with self.assertRaisesRegex(ModelError, "topology_digest"):
            NetworkTopology.from_dict(value)

    def test_a_new_ssh_port_gets_a_new_digest(self):
        before = topology()
        after = before.with_ssh_port(2222)
        self.assertEqual(after.ssh_listen_port, 2222)
        self.assertNotEqual(after.topology_digest, before.topology_digest)

    def test_foreign_shapes_are_refused_with_their_path(self):
        cases = (
            (lambda v: v.pop("target"), "missing fields"),
            (lambda v: v.update(extra=1), "unknown fields"),
            (lambda v: v["target"].update(port="22"), "target.port: expected int"),
            (lambda v: v["target"].update(port=True), "target.port: expected int"),
            (lambda v: v["target"].update(secure_boot=0), "secure_boot: expected bool"),
            (lambda v: v["profile"].update(network_profile="wan"), "network_profile"),
            (lambda v: v.update(schema_version=2), "schema_version"),
            (lambda v: v.update(plan_id="../x"), "plan_id"),
            (lambda v: v["storage"].update(subvolumes=["@"]), "subvolumes"),
        )
        for change, message in cases:
            with self.subTest(message):
                value = install_plan().to_dict()
                change(value)
                value["plan_digest"] = ""
                with self.assertRaisesRegex(ModelError, message):
                    InstallPlan.from_dict(value)
        with self.assertRaisesRegex(ModelError, "not valid JSON"):
            InstallPlan.from_json("{")

    def test_an_incomplete_plan_must_name_a_blocker(self):
        with self.assertRaisesRegex(ModelError, "must say why"):
            install_plan(storage=None)
        plan = install_plan(storage=None, blockers=("two disks",))
        self.assertFalse(plan.ready)
        self.assertEqual(InstallPlan.from_json(plan.to_json()), plan)

    def test_canonical_json_ignores_key_order(self):
        self.assertEqual(
            canonical_json({"b": 1, "a": [2]}), canonical_json({"a": [2], "b": 1})
        )


class FieldRules(unittest.TestCase):
    def assert_refused(self, make, cases):
        for changes, message in cases:
            with (
                self.subTest(changes=changes),
                self.assertRaisesRegex(ModelError, message),
            ):
                make(**changes)

    def test_interfaces(self):
        self.assert_refused(
            interface,
            (
                ({"perm_mac": None}, "perm_mac"),
                ({"perm_mac": "52:54"}, "perm_mac"),
                ({"name": "eth0 up"}, "name"),
                ({"mtu": 20}, "mtu"),
                ({"kind": "vlan"}, "vlan_id"),
                ({"vlan_id": 7}, "vlan_id"),
                ({"kind": "bond"}, "bond_mode"),
                ({"kind": "bridge"}, "bridge_ports"),
                ({"ipv4_addrs": ("203.0.113.9",)}, "ipv4_addrs"),
                ({"ipv4_addrs": ("2001:db8::1/64",)}, "ipv4_addrs"),
                ({"ipv6_addrs": ("fe80::1%eth0/64",)}, "ipv6_addrs"),
                ({"dns_servers": ("resolver",)}, "dns_servers"),
                ({"search_domains": ("a b",)}, "search_domains"),
            ),
        )

    def test_routes_allow_ipv4_over_ipv6_but_not_the_reverse(self):
        route = RouteSpec("0.0.0.0/0", 4, "fe80::1", 6, "ens3")
        self.assertTrue(route.mixed_family and route.is_default)
        self.assertFalse(RouteSpec("::/0", 6, "fe80::1", 6, "ens3").mixed_family)

        def make(**changes):
            fields = {
                "dst": "0.0.0.0/0",
                "dst_family": 4,
                "gateway": "203.0.113.1",
                "gw_family": 4,
                "dev": "ens3",
            }
            return RouteSpec(**(fields | changes))

        self.assert_refused(
            make,
            (
                ({"dst": "::/0", "dst_family": 6}, "other family"),
                ({"gw_family": None}, "gw_family"),
                ({"gw_family": 6}, "gateway"),
                ({"dst": "203.0.113.9/24"}, "dst"),
                ({"dst_family": 6}, "dst"),
                ({"prefsrc": "2001:db8::1"}, "prefsrc"),
                ({"table": 0}, "table"),
            ),
        )

    def test_topology_references_must_exist(self):
        self.assert_refused(
            topology,
            (
                ({"management_iface": "eth9"}, "management_iface"),
                ({"interfaces": (interface(), interface())}, "duplicate name"),
                (
                    {"interfaces": (interface(), interface(name="ens4"))},
                    "duplicate permanent MAC",
                ),
                ({"routes": (RouteSpec("::/0", 6, None, None, "x0"),)}, "routes"),
                ({"policy_rules": (PolicyRuleSpec(4, 1, 7, "x0"),)}, "policy_rules"),
                ({"management_peer_ip": "peer"}, "management_peer_ip"),
            ),
        )

    def test_disks_must_be_whole_and_recognisable(self):
        self.assert_refused(
            disk_plan,
            (
                (
                    {"selected_disk_by_id": "/dev/disk/by-id/virtio-root-part1"},
                    "whole disk",
                ),
                ({"selected_disk_by_id": "/dev/vda"}, "selected_disk_by_id"),
                ({"serial": None}, "serial or WWN"),
                ({"t3_lv_gib": 32}, "t3_fs"),
                ({"t3_lv_gib": 16, "t3_fs": "xfs"}, "t3_lv_gib"),
                ({"swap_gib": 0}, "swap_gib"),
                ({"vg_name": "a/b"}, "vg_name"),
            ),
        )

    def test_profile_and_target(self):
        self.assert_refused(
            profile,
            (
                ({"t3os_user": "root"}, "reserves"),
                ({"t3os_user": "T3"}, "t3os_user"),
                ({"hostname": "a_b"}, "hostname"),
                ({"deadman_timeout_sec": 5}, "deadman_timeout_sec"),
            ),
        )
        self.assert_refused(
            target,
            (
                ({"host": "-oProxyCommand=x"}, "host"),
                ({"original_boot_id": ""}, "original_boot_id"),
                ({"port": 0}, "port"),
                ({"arch": "riscv64"}, "arch"),
            ),
        )


def pinned_value():
    return json.loads(PINS_FILE.read_text(encoding="utf-8"))


class PinnedReleases(unittest.TestCase):
    def test_the_constants_describe_the_default_release(self):
        value = pinned_value()
        release = value["releases"][value["default"]]
        assets = release["assets"]
        iso = value["ubuntu"]["iso"]
        for constant, expected in (
            ("UPSTREAM_VERSION", value["default"]),
            ("UPSTREAM_TAG", release["tag"]),
            ("UPSTREAM_STAGE", release["stage"]),
            ("UPSTREAM_COMMIT", release["commit"]),
            ("T3OS_TARBALL_URL", assets["t3os.tar.gz"]["url"]),
            ("T3OS_TARBALL_SHA256", assets["t3os.tar.gz"]["sha256"]),
            ("T3OS_LAYER_URL", assets["t3os-packages.squashfs"]["url"]),
            ("T3OS_LAYER_SHA256", assets["t3os-packages.squashfs"]["sha256"]),
            ("UBUNTU_ISO_URL", iso["url"]),
            ("UBUNTU_ISO_ARCHIVE_URL", iso["archive_url"]),
            ("UBUNTU_ISO_SHA256", iso["sha256"]),
            ("CLOUDIMG_SHA256", value["ubuntu"]["cloudimg"]["sha256"]),
        ):
            with self.subTest(constant):
                self.assertEqual(getattr(upstream, constant), expected)

    def test_a_published_release_stays_pinned_as_it_was(self):
        release = upstream.PINS.releases["0.0.4"]
        self.assertEqual(release.commit[:7], "dcbf156")
        self.assertEqual(
            release.assets[upstream.TARBALL_NAME].sha256,
            "406905cae9e15f3673722ec57b18cadcb776491c4b72a0608a6750a1f96430d9",
        )

    def test_unusable_pins_are_refused_with_their_place(self):
        def reverse_releases(pins):
            pins["releases"] = dict(reversed(pins["releases"].items()))

        def set_release(name, value):
            return lambda pins: pins["releases"]["0.0.4"].update({name: value})

        def set_asset(name, value):
            asset = "t3os.tar.gz"
            return lambda pins: pins["releases"]["0.0.4"]["assets"][asset].update(
                {name: value}
            )

        def set_ubuntu(part, name, value):
            return lambda pins: pins["ubuntu"][part].update({name: value})

        other = "https://github.com/pingdotgg/t3os/releases/download/v0.0.5/t3os.tar.gz"
        for change, message in (
            (lambda pins: pins.update(default="9.9.9"), "'9.9.9' is not a pinned"),
            (lambda pins: pins.update(default=["0.0.4"]), "default has the invalid"),
            (lambda pins: pins.update(releases=[]), "releases must be an object"),
            (lambda pins: pins.update(extra=1), "the top level needs exactly"),
            (lambda pins: pins["releases"].update(latest={}), "a version in releases"),
            (reverse_releases, "from oldest to newest"),
            (set_release("tag", "v0.0.5"), r"releases\.0\.0\.4\.tag"),
            (set_release("commit", "dcbf156"), r"releases\.0\.0\.4\.commit"),
            (set_release("published_at", "2026-02-30T00:00:00Z"), "published_at"),
            (set_release("assets", {}), r"0\.4\.assets needs exactly"),
            (set_asset("url", other), r"t3os\.tar\.gz\.url"),
            (set_asset("sha256", "A" * 64), r"t3os\.tar\.gz\.sha256"),
            (set_ubuntu("iso", "url", "http://example.test/x"), r"iso\.url"),
            (set_ubuntu("cloudimg", "serial", "20200101"), "serial_base_url"),
            (set_ubuntu("cloudimg", "sha256", {"amd64": {}}), "'arm64'"),
        ):
            with self.subTest(message):
                pins = copy.deepcopy(pinned_value())
                change(pins)
                with self.assertRaisesRegex(upstream.ArtifactError, message):
                    upstream.parse_pins(json.dumps(pins))
        with self.assertRaisesRegex(upstream.ArtifactError, "releases.json: "):
            upstream.parse_pins("{")


class QuietFileHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *arguments):
        return None


class PinnedArtifacts(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.site = self.root / "site"
        self.cache = self.root / "cache"
        self.site.mkdir()
        server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), partial(QuietFileHandler, directory=str(self.site))
        )
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_port}"
        (self.site / "good.img").write_bytes(b"good")
        self.digest = upstream.sha256_file(self.site / "good.img")

    def artifact(self, **changes):
        fields = {
            "name": "sample",
            "url": f"{self.url}/good.img",
            "sha256": self.digest,
            "size_mib": 1,
        }
        return upstream.Artifact(**(fields | changes))

    def test_every_digest_and_url_matches_the_contract(self):
        digests = upstream.pinned_digests("cloudimg", "amd64")
        value = pinned_value()
        self.assertEqual(
            digests["cloudimg_squashfs"],
            value["ubuntu"]["cloudimg"]["sha256"]["amd64"]["squashfs"],
        )
        self.assertEqual(
            digests["t3os_tarball"],
            value["releases"][value["default"]]["assets"]["t3os.tar.gz"]["sha256"],
        )
        for arch in upstream.ARCHES:
            with self.subTest(arch):
                squashfs = upstream.cloudimg_artifact("squashfs", arch)
                self.assertTrue(
                    squashfs.url.endswith(
                        f"/ubuntu-26.04-server-cloudimg-{arch}.squashfs"
                    )
                )
                self.assertIn("/release-", squashfs.candidate_urls()[0])
                self.assertEqual(squashfs.candidate_urls()[-1], squashfs.url)
        names = [item.name for item in upstream.install_artifacts("layer", "x86_64")]
        self.assertEqual(names, ["t3os_tarball", "t3os_layer", "ubuntu_iso"])

    def test_unsupported_choices_are_refused(self):
        for call, message in (
            (lambda: upstream.install_artifacts("layer", "arm64"), "only for amd64"),
            (lambda: upstream.install_artifacts("iso", "amd64"), "unknown artifact"),
            (lambda: upstream.normalize_arch("riscv64"), "unsupported architecture"),
            (lambda: upstream.cloudimg_artifact("vhd", "amd64"), "unknown cloud image"),
        ):
            with (
                self.subTest(message),
                self.assertRaisesRegex(upstream.ArtifactError, message),
            ):
                call()

    def test_a_mirror_keeps_file_names_and_takes_no_credentials(self):
        artifact = upstream.cloudimg_artifact("vmlinuz", "amd64")
        self.assertEqual(
            artifact.candidate_urls("http://mirror.test/t3/"),
            (f"http://mirror.test/t3/{artifact.filename}",),
        )
        for url in (
            "ftp://mirror.test",
            "http://user:secret@mirror.test",
            "http://mirror.test/?token=1",
            "http://mirror.test/$(id)",
        ):
            with self.subTest(url), self.assertRaises(upstream.ArtifactError):
                upstream.validate_base_url(url)

    def test_downloads_are_cached_only_with_the_pinned_digest(self):
        path = upstream.fetch_verified(self.artifact(), self.cache)
        self.assertEqual(path.read_bytes(), b"good")
        path.write_bytes(b"corrupt")
        self.assertEqual(
            upstream.fetch_verified(self.artifact(), self.cache).read_bytes(), b"good"
        )
        (self.site / "good.img").unlink()
        self.assertEqual(upstream.fetch_verified(self.artifact(), self.cache), path)

    def test_a_bad_source_falls_through_to_the_next(self):
        (self.site / "old").mkdir()
        (self.site / "old/good.img").write_bytes(b"other build")
        artifact = self.artifact(
            alternate_urls=(f"{self.url}/old/good.img", f"{self.url}/gone/good.img")
        )
        path = upstream.fetch_verified(artifact, self.cache)
        self.assertEqual(path.read_bytes(), b"good")

    def test_a_wrong_digest_leaves_nothing_behind(self):
        with self.assertRaisesRegex(upstream.ArtifactUnavailable, "pinned SHA-256"):
            upstream.fetch_verified(self.artifact(sha256="0" * 64), self.cache)
        self.assertEqual(list(self.cache.iterdir()), [])

    def test_the_plan_records_every_digest_as_json(self):
        value = json.loads(install_plan().to_json())
        self.assertEqual(
            value["artifacts"]["digests"], upstream.pinned_digests("cloudimg", "amd64")
        )


if __name__ == "__main__":
    unittest.main()
