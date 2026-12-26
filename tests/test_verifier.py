from __future__ import annotations

import ast
import copy
import json
import subprocess
import unittest

from test_kexec import FakeClient
from test_models import disk_plan, install_plan, profile

from t3os_anywhere.profiles import VPS_MASKED_UNITS, render_firewall
from t3os_anywhere.ssh import SshError
from t3os_anywhere.verifier import (
    FIRSTBOOT_STEPS,
    LISTENER,
    CheckStatus,
    DoctorRun,
    Expectations,
    ExternalProbe,
    VerificationFailed,
    collector_script,
    evaluate,
    external_probe_obstacle,
    parse_listeners,
    probe_external_port,
    public_ports,
    run_doctor,
    swap_target,
    verify,
)

GIB = 1 << 30
OLD_BOOT = "0b0c4a1e-6f2d-4c3b-9a51-1f2e3d4c5b6a"
NEW_BOOT = "99999999-8888-4777-8666-555555555555"
CLOSED = ExternalProbe("closed", "TCP 40001 listens but is not reachable")
SOCKETS = """udp UNCONN 0 0 0.0.0.0%ens3:68 0.0.0.0:*
udp UNCONN 0 0 0.0.0.0:41641 0.0.0.0:*
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*
tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*
tcp LISTEN 0 128 [::]:22 [::]:*
tcp LISTEN 0 5 127.0.0.1:5999 0.0.0.0:*
tcp LISTEN 0 5 100.100.1.1:443 0.0.0.0:*
tcp LISTEN 0 5 [fe80::1]%ens3:9000 [::]:*
"""


def loaded_firewall(name="vps", port=22, metadata=False):
    lines = []
    for raw in render_firewall(name, port, metadata).splitlines():
        line = raw.partition("#")[0].rstrip()
        if not line or line.startswith("destroy"):
            continue
        head, brace, body = line.partition(" { ")
        if brace and body.endswith("}") and head.strip().startswith(("set", "chain")):
            inner = body.removesuffix("}").strip().replace("; ", ";\n\t\t")
            lines += [f"\t{head.strip()} {{", f"\t\t{inner}", "\t}"]
        else:
            lines.append(line)
    return {"rc": 0, "out": "\n".join(lines) + "\n", "err": ""}


def healthy(**changes):
    active = {"LoadState": "loaded", "ActiveState": "active", "Result": "success"}
    facts = {
        "boot_id": NEW_BOOT,
        "build_id": install_plan().plan_id,
        "os_release": 'NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="26.04"\n',
        "kernel_release": "7.0.0-48-generic",
        "kernel_error": None,
        "units": {
            "t3os-boot-confirm.service": active,
            "t3os-firewall.service": active,
            "t3os-firstboot.service": {
                "ActiveState": "inactive",
                "ConditionResult": "no",
                "UnitFileState": "enabled",
            },
            **{
                name: {"LoadState": "masked", "ActiveState": "inactive"}
                for name in VPS_MASKED_UNITS
            },
        },
        "grubenv": "# GRUB Environment Block\nboot_left=3\nboot_confirmed=1\n####",
        "home": "/home/t3os",
        "mounts": {
            "/": {"fstype": "btrfs", "fsroot": "/@"},
            "/home": {"fstype": "btrfs"},
            "/var/log": {"fstype": "btrfs"},
            "/tmp": {"fstype": "btrfs"},
            "/boot/efi": {"fstype": "vfat"},
            "/var/lib/t3": None,
            "/home/t3os/.t3/userdata": None,
            "/home/t3os/.t3/runtime": None,
        },
        "tmp_mode": "0o1777",
        "snapper_configs": {"root": "/", "home": "/home"},
        "day0": {"description": "t3os-anywhere day-0", "cleanup": "", "snapshot": True},
        "links": {"rc": 0, "out": "", "err": ""},
        "root_source": "/dev/mapper/t3os--vg-root",
        "vg_size": str(39 * GIB),
        "swap_total": 5 * GIB - 4096,
        "ram_total": 4 * GIB,
        "firewall": loaded_firewall(),
        "metadata_open": None,
        "sockets": SOCKETS,
        "stamps": sorted(FIRSTBOOT_STEPS),
        "firstboot_done": True,
        "tools_log": [],
        "tailscale": "",
    }
    return copy.deepcopy(facts) | changes


def doctor(**statuses):
    checks = {
        name: {"status": "ok", "detail": "fine"}
        for name in (
            "storage.swap",
            "screen.display",
            "screen.spaces",
            "screen.vnc",
            "screen.desktop-mcp",
        )
    }
    for name, status in statuses.items():
        checks[name.replace("__", ".")] = {"status": status, "detail": f"{name} broke"}
    return DoctorRun(True, [{"host": "local", "checks": checks}])


def expectations(**changes):
    offline = changes.pop("offline_firstboot", False)
    plan = install_plan(
        profile=profile(offline_firstboot=offline),
        storage=changes.pop("storage", disk_plan()),
    )
    base = Expectations.from_plan(plan, (OLD_BOOT,))
    return Expectations(**(vars(base) | changes))


def report(facts=None, run=None, external=CLOSED, **want):
    return evaluate(facts or healthy(), run or doctor(), external, expectations(**want))


class VerifierCase(unittest.TestCase):
    def assert_check(self, result, name, status, detail="."):
        found = result.check(name)
        self.assertEqual(found.status, CheckStatus(status), found.detail)
        self.assertRegex(found.detail, detail)

    def assert_fails(self, name, detail, facts, **want):
        result = report(facts, **want)
        self.assert_check(result, name, "fail", detail)
        failed = [item.name for item in result.checks if item.status == "fail"]
        self.assertEqual(failed, [name])
        self.assertEqual(result.status, "failed")


class Gate(VerifierCase):
    def test_a_healthy_machine_is_verified(self):
        result = report()
        problems = [item for item in result.checks if item.status in ("fail", "warn")]
        self.assertEqual(problems, [])
        self.assertEqual(result.status, "verified")
        value = json.loads(json.dumps(result.to_dict()))
        self.assertEqual(value["status"], "verified")
        self.assertEqual(value["doctor"]["result"][0]["host"], "local")

    def test_each_defect_fails_its_own_check(self):
        masked = healthy()["units"]
        masked["avahi-daemon.socket"] = {"LoadState": "loaded", "ActiveState": "active"}
        unconfirmed = healthy()["units"]
        unconfirmed["t3os-boot-confirm.service"] = {
            "ActiveState": "failed",
            "Result": "exit-code",
        }
        fallback = healthy()["mounts"] | {"/": {"fstype": "btrfs", "fsroot": "/@lkg"}}
        ext4 = healthy()["mounts"] | {"/home": {"fstype": "ext4"}}
        cleaned = {"description": "x", "cleanup": "number", "snapshot": True}
        cases = (
            ("identity.boot_id", "did not change", {"boot_id": OLD_BOOT}),
            ("identity.build_id", "expected 2026", {"build_id": "other"}),
            ("identity.os", "expected ubuntu 26.04", {"os_release": "ID=debian\n"}),
            ("kernel.profile", "does not fit", {"kernel_release": "7.3.1-9-generic"}),
            ("kernel.health", "no btrfs", {"kernel_error": "no\nbtrfs\n"}),
            ("boot.confirm", "failed .exit-code", {"units": unconfirmed}),
            ("boot.confirm", "boot_confirmed=0", {"grubenv": "boot_confirmed=0"}),
            ("boot.confirm", "is missing", {"grubenv": None}),
            ("boot.confirm", "recovery clone", {"mounts": fallback}),
            ("storage.filesystems", "/home is ext4", {"mounts": ext4}),
            ("storage.filesystems", "mode 0o755", {"tmp_mode": "0o755"}),
            (
                "storage.snapper",
                "home covers nothing",
                {"snapper_configs": {"root": "/"}},
            ),
            ("storage.day0_snapshot", "missing", {"day0": None}),
            ("storage.day0_snapshot", "expires with cleanup", {"day0": cleaned}),
            ("storage.links", "EXDEV", {"links": {"rc": 1, "err": "EXDEV"}}),
            ("network.masked_units", "avahi-daemon.socket", {"units": masked}),
            ("firstboot.steps", "done is missing", {"firstboot_done": False}),
            (
                "firstboot.steps",
                "steps: codex",
                {"stamps": sorted(FIRSTBOOT_STEPS[:7]) + ["claude", "t3code"]},
            ),
            ("firstboot.steps", "bun failed", {"tools_log": ["t3os: bun failed"]}),
        )
        for name, detail, changes in cases:
            with self.subTest(name=name, detail=detail):
                self.assert_fails(name, detail, healthy(**changes))

    def test_unknown_expectations_are_skipped_and_not_passed(self):
        result = report(build_id=None, previous_boot_ids=())
        self.assert_check(result, "identity.boot_id", "skip")
        self.assert_check(result, "identity.build_id", "skip")
        self.assert_check(result, "network.tailscale", "skip")
        missing = report(healthy(build_id=""), build_id=None)
        self.assert_check(missing, "identity.build_id", "fail")

    def test_the_newer_kernel_profile_accepts_later_releases(self):
        for release, status in (
            ("7.3.0-9-generic", "ok"),
            ("7.4.1-1", "ok"),
            ("7.0.0-48-generic", "fail"),
        ):
            with self.subTest(release):
                result = report(
                    healthy(kernel_release=release), kernel_profile="hardware-edge"
                )
                self.assert_check(result, "kernel.profile", status)

    def test_a_failed_report_names_every_failure(self):
        failure = VerificationFailed(report(healthy(day0=None, tmp_mode="0o755")))
        self.assertIn("storage.day0_snapshot: snapshot 1 is missing", str(failure))
        self.assertIn("storage.filesystems", str(failure))


class SwapCompatibility(VerifierCase):
    def test_the_target_scales_with_the_volume_group(self):
        self.assertEqual(swap_target(4 * GIB, 23 * GIB), 2 * GIB)
        self.assertEqual(swap_target(4 * GIB, 255 * GIB), 31 * GIB)
        self.assertEqual(swap_target(64 * GIB, 1000 * GIB), 64 * GIB)
        self.assertEqual(swap_target(4 * GIB, None), 32 * GIB)

    def test_capped_swap_on_lvm_below_btrfs_passes(self):
        for vg, swap, status in (
            (39 * GIB, 5 * GIB - 4096, "ok"),
            (23 * GIB, 3 * GIB, "ok"),
            (39 * GIB, 2 * GIB, "fail"),
            (39 * GIB, 0, "fail"),
        ):
            with self.subTest(vg=vg // GIB, swap=swap // GIB):
                result = report(healthy(vg_size=str(vg), swap_total=swap))
                self.assert_check(result, "storage.swap_lvm_btrfs", status)

    def test_an_unknown_volume_group_is_not_a_pass(self):
        self.assert_fails(
            "storage.swap_lvm_btrfs", "no volume group", healthy(vg_size="")
        )


class T3Volume(VerifierCase):
    def mounted(self, **changes):
        bound = {"fstype": "xfs"}
        return healthy(
            mounts=healthy()["mounts"]
            | {
                "/var/lib/t3": bound,
                "/home/t3os/.t3/userdata": bound,
                "/home/t3os/.t3/runtime": bound,
            }
            | changes
        )

    def test_the_volume_exists_exactly_when_planned(self):
        large = disk_plan(t3_lv_gib=55, t3_fs="xfs", swap_gib=32)
        self.assert_check(
            report(self.mounted(), storage=large), "storage.t3_volume", "ok"
        )
        self.assert_check(report(), "storage.t3_volume", "ok", "no separate volume")
        self.assert_fails("storage.t3_volume", "separate xfs volume", self.mounted())
        self.assert_fails("storage.t3_volume", "not mounted", healthy(), storage=large)
        unbound = self.mounted(**{"/home/t3os/.t3/runtime": None})
        self.assert_fails(
            "storage.t3_volume", "runtime is not bound", unbound, storage=large
        )


class NetworkPolicy(VerifierCase):
    def test_ports_are_read_from_the_loaded_table(self):
        table = (
            "set public_tcp {\n\ttype inet_service\n\telements = { 22, 8000-8002 }\n}"
        )
        self.assertEqual(public_ports(table, "tcp"), {22, 8000, 8001, 8002})
        self.assertIsNone(public_ports(table, "udp"))

    def test_the_firewall_must_match_the_profile(self):
        lan = loaded_firewall("lan")
        result = report(healthy(firewall=lan))
        self.assert_check(result, "network.firewall", "fail", "private4, private6")
        self.assert_check(
            report(healthy(firewall=lan), network_profile="lan"),
            "network.firewall",
            "ok",
        )
        self.assert_check(
            report(network_profile="lan"), "network.firewall", "fail", "does not trust"
        )
        gone = {"rc": 1, "out": "", "err": "No such file or directory"}
        self.assert_check(
            report(healthy(firewall=gone)), "network.firewall", "fail", "not loaded"
        )
        self.assert_check(
            report(healthy(firewall=loaded_firewall(port=2222)), ssh_listen_port=2200),
            "network.firewall",
            "fail",
            "SSH port 2200",
        )
        exposed_vnc = loaded_firewall()
        exposed_vnc["out"] = exposed_vnc["out"].replace(
            "elements = { 22 }", "elements = { 22, 5999 }"
        )
        self.assert_check(
            report(healthy(firewall=exposed_vnc)),
            "network.firewall",
            "fail",
            "5999",
        )
        exposed_t3 = loaded_firewall()
        exposed_t3["out"] = exposed_t3["out"].replace(
            "elements = { 22 }", "elements = { 22, 3773 }"
        )
        self.assert_check(
            report(healthy(firewall=exposed_t3, t3_port=3773)),
            "network.firewall",
            "fail",
            "3773",
        )

    def test_metadata_must_be_closed_unless_allowed(self):
        open_table = healthy(firewall=loaded_firewall(metadata=True))
        self.assert_fails(
            "network.cloud_metadata", "169.254.169.254 is not rejected", open_table
        )
        self.assert_check(
            report(open_table, allow_cloud_metadata=True),
            "network.cloud_metadata",
            "skip",
        )
        self.assert_fails(
            "network.cloud_metadata",
            "answers on port 80",
            healthy(metadata_open="169.254.169.254"),
        )

    def test_listeners_are_judged_by_their_address(self):
        public = {
            (item.protocol, item.port)
            for item in parse_listeners(SOCKETS)
            if item.public
        }
        self.assertEqual(public, {("udp", 68), ("udp", 41641), ("tcp", 22)})
        web = f"{SOCKETS}tcp LISTEN 0 5 *:3000 *:*\n"
        self.assert_check(
            report(healthy(sockets=web)), "network.listeners", "warn", "tcp/3000"
        )
        mdns = f"{SOCKETS}udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:*\n"
        self.assert_fails("network.listeners", "mDNS", healthy(sockets=mdns))
        self.assert_check(
            report(healthy(firewall=loaded_firewall(port=2222)), ssh_listen_port=2222),
            "network.listeners",
            "fail",
            "nothing listens on SSH port 2222",
        )
        public_vnc = f"{SOCKETS}tcp LISTEN 0 5 0.0.0.0:5999 0.0.0.0:*\n"
        self.assert_fails("network.listeners", "5999", healthy(sockets=public_vnc))
        public_t3 = f"{SOCKETS}tcp LISTEN 0 5 *:3773 *:*\n"
        self.assert_fails(
            "network.listeners", "3773", healthy(sockets=public_t3, t3_port=3773)
        )

    def test_the_outside_view_decides(self):
        opened = report(external=ExternalProbe("open", "TCP 40001 is reachable"))
        self.assert_check(opened, "network.external_probe", "fail")
        skipped = report(external=ExternalProbe("skipped", "loopback"))
        self.assert_check(skipped, "network.external_probe", "skip")
        self.assertEqual(skipped.status, "verified")

    def test_when_an_outside_probe_would_prove_nothing(self):
        want = expectations()
        cases = (
            ({"hostname": ["127.0.0.1"]}, 22, "loopback"),
            ({"hostname": ["100.100.1.1"]}, 22, "tailnet"),
            ({"hostname": ["203.0.113.9"], "proxyjump": ["bastion"]}, 22, "proxy"),
            ({"hostname": ["203.0.113.9"]}, 40022, "forwarded port"),
            ({"hostname": ["203.0.113.9"]}, 22, None),
        )
        for config, port, reason in cases:
            with self.subTest(config=config, port=port):
                obstacle, host = external_probe_obstacle(config, port, want)
                if reason is None:
                    self.assertEqual((obstacle, host), (None, "203.0.113.9"))
                else:
                    self.assertIn(reason, obstacle)

    def test_the_probe_connects_to_a_listener_on_the_target(self):
        class Client(FakeClient):
            def resolved_config(self):
                return {"hostname": ["203.0.113.9"]}

        attempts = []

        def refused(where, timeout):
            attempts.append(where)
            raise TimeoutError("timed out")

        client = Client(((r"python3 -", "40001\n"),))
        result = probe_external_port(
            client, expectations(), refused, extra_ports=[5999]
        )
        self.assertEqual(
            (result.outcome, attempts),
            ("closed", [("203.0.113.9", 5999), ("203.0.113.9", 40001)]),
        )
        opened = probe_external_port(
            client,
            expectations(),
            lambda where, timeout: type("S", (), {"close": lambda self: None})(),
            extra_ports=[5999],
        )
        self.assertEqual(opened.outcome, "open")
        self.assertIn("5999", opened.detail)
        silent = Client(((r"python3 -", (1, "", "no python")),))
        self.assertEqual(
            probe_external_port(silent, expectations(), refused).outcome, "skipped"
        )


class DeferredFirstBoot(VerifierCase):
    def offline(self, **changes):
        units = healthy()["units"]
        units["t3os-firstboot.service"] = {
            "ActiveState": "inactive",
            "UnitFileState": "disabled",
        }
        return healthy(firstboot_done=False, stamps=[], units=units, **changes)

    def test_an_offline_install_never_claims_to_be_verified(self):
        broken = doctor(screen__display="FAIL", tools__bun="FAIL")
        result = report(self.offline(), broken, offline_firstboot=True)
        self.assertFalse(result.failed)
        self.assertEqual(result.status, "installed_offline_deferred")
        for name in ("firstboot.steps", "doctor.upstream", "desktop.agent_screens"):
            with self.subTest(name):
                self.assert_check(result, name, "deferred")
        self.assertEqual(
            result.to_dict()["doctor"]["result"], broken.result, "raw doctor output"
        )

    def test_deferral_hides_no_other_defect(self):
        result = report(self.offline(day0=None), offline_firstboot=True)
        self.assertEqual(result.status, "failed")

    def test_a_deferred_service_must_really_wait(self):
        for unit in (
            {"ActiveState": "activating", "UnitFileState": "disabled"},
            {"ActiveState": "inactive", "UnitFileState": "enabled"},
        ):
            facts = self.offline()
            facts["units"]["t3os-firstboot.service"] = unit
            with self.subTest(unit):
                self.assert_check(
                    report(facts, offline_firstboot=True), "firstboot.steps", "fail"
                )

    def test_a_finished_first_boot_ends_the_deferral(self):
        result = report(healthy(), offline_firstboot=True)
        self.assertEqual(result.status, "verified")
        broken = report(healthy(stamps=[]), offline_firstboot=True)
        self.assertEqual(broken.status, "failed")


class UpstreamDoctor(VerifierCase):
    def test_its_failures_gate_and_its_warnings_do_not(self):
        failed = report(run=doctor(tools__bun="FAIL"))
        self.assert_check(
            failed, "doctor.upstream", "fail", "tools.bun: tools__bun broke"
        )
        warned = report(run=doctor(network__speed="WARN"))
        self.assert_check(warned, "doctor.upstream", "warn", "network.speed")
        self.assertEqual(warned.status, "verified")

    def test_agent_screens_need_every_desktop_check(self):
        for name in ("display", "spaces", "vnc", "desktop-mcp"):
            with self.subTest(name):
                result = report(run=doctor(**{f"screen__{name}": "WARN"}))
                self.assert_check(result, "desktop.agent_screens", "fail", name)
                self.assertEqual(result.status, "failed")

    def test_a_silent_doctor_is_a_failure(self):
        result = report(run=DoctorRun(False, None, "not found"))
        self.assert_check(result, "doctor.upstream", "fail", "not found")
        self.assert_check(result, "desktop.agent_screens", "fail")

    def test_its_output_is_kept_raw(self):
        raw = [{"host": "x", "checks": {"a.b": {"status": "ok", "detail": ""}}}]
        run = run_doctor(
            FakeClient(((r"t3os-doctor --json", (1, json.dumps(raw), "")),))
        )
        self.assertTrue(run.ran)
        self.assertEqual(run.result, raw)
        for reply in ("garbage", "{}", (255, "", "lost")):
            with self.subTest(reply):
                run = run_doctor(FakeClient(((r"t3os-doctor", reply),)))
                self.assertFalse(run.ran)
                self.assertEqual(run.checks(), {})


class RemoteCollection(VerifierCase):
    def test_the_remote_programs_are_valid(self):
        ast.parse(collector_script(expectations()))
        ast.parse(LISTENER)
        links = collector_script(expectations()).split("'''")[1]
        subprocess.run(["sh", "-n"], input=links, text=True, check=True)

    def test_parameters_cannot_break_out_of_the_program(self):
        hostile = expectations(user="x'); import os; ('")
        tree = ast.parse(collector_script(hostile))
        imported = [node for node in tree.body if isinstance(node, ast.Import)]
        self.assertEqual(imported[0].names[0].name, "json")
        self.assertIsInstance(tree.body[1], ast.Assign)

    def test_the_whole_path_over_one_client(self):
        class Client(FakeClient):
            def resolved_config(self):
                return {"hostname": ["127.0.0.1"]}

        client = Client(
            (
                (r"is-system-running", (1, "degraded\n", "")),
                (r"PARAMS", json.dumps(healthy())),
                (r"t3os-doctor", json.dumps(doctor().result)),
            )
        )
        self.assertEqual(verify(client, expectations()).status, "verified")
        broken = Client(((r"is-system-running", ""), (r"PARAMS", "Traceback")))
        with self.assertRaisesRegex(SshError, "invalid JSON"):
            verify(broken, expectations())


if __name__ == "__main__":
    unittest.main()
