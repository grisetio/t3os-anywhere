from __future__ import annotations

import signal
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from t3os_anywhere import image_builder, vm_test
from t3os_anywhere.profiles import file_patches


class VMTest(unittest.TestCase):
    def test_complete_matrix_and_selection(self):
        self.assertEqual(
            [s.name for s in vm_test.select_scenarios([])],
            [
                "uefi-dhcp",
                "bios-static-slash32",
                "ipv6-only",
                "small-disk",
                "large-disk",
                "multi-disk-refusal",
                "deadman-fallback",
                "snapshot-rollback",
                "cloud-image-clones",
            ],
        )
        self.assertEqual(
            [
                s.disk_gib
                for s in vm_test.select_scenarios(
                    ["small-disk,large-disk", "small-disk"], True
                )
            ],
            [24, 128],
        )
        self.assertEqual(
            vm_test.select_scenarios(["uefi-dhcp"], True)[-1].name, "large-disk"
        )
        with self.assertRaises(ValueError):
            vm_test.select_scenarios(["missing"])

    def test_qemu_hardware_network_and_disk_args(self):
        for name, scenario in vm_test.SCENARIOS.items():
            with self.subTest(scenario=name):
                cmd = vm_test.qemu_command(
                    scenario,
                    Path("dir,escaped"),
                    2929,
                    2222,
                    ("firmware.fd", "variables.fd"),
                )
                args = " ".join(cmd)
                self.assertIn("q35,accel=kvm", args)
                self.assertIn("dir,,escaped", args)
                self.assertEqual("serial=untouched" in args, scenario.second_disk)
                self.assertEqual("readonly=on,file=firmware.fd" in args, scenario.uefi)
                self.assertEqual(
                    "hostfwd=tcp:127.0.0.1:2929-:2222" in args,
                    scenario.network != "ipv6",
                )
                self.assertNotIn("sudo", cmd)
                self.assertIn("serial=t3os-target", args)

    def test_static_slash32_and_ipv6_have_no_dhcp(self):
        for name, addr in [
            ("bios-static-slash32", "10.0.2.15/32"),
            ("ipv6-only", "fec0::15/128"),
        ]:
            doc = vm_test.net_config(vm_test.SCENARIOS[name])["ethernets"]["uplink"]
            self.assertFalse(doc["dhcp4"] or doc["dhcp6"])
            self.assertEqual(doc["addresses"], [addr])
            self.assertTrue(doc["routes"][0]["on-link"])

    def test_cli_separates_forwarded_ssh_port_and_guest_port(self):
        guest = SimpleNamespace(
            scenario=vm_test.SCENARIOS["bios-static-slash32"],
            host="127.0.0.1",
            port=49153,
            guest_port=2222,
            identity=Path("identity"),
            hosts=Path("known_hosts"),
            directory=Path("guest"),
        )
        opts = SimpleNamespace(online=False, cache_dir=Path("cache"))

        def cli():
            return vm_test.cli_args(guest, opts, "http://10.0.2.2:49222", "initrd.img")

        args = cli()
        self.assertIn("apply", args)
        self.assertEqual(args[args.index("--port") + 1], "49153")
        self.assertEqual(args[args.index("--ssh-port") + 1], "2222")
        self.assertEqual(
            args[args.index("--disk") + 1], "/dev/disk/by-id/virtio-t3os-target"
        )
        self.assertIn("--offline-firstboot", args)
        guest.scenario = vm_test.SCENARIOS["ipv6-only"]
        guest.host = "::1"
        self.assertFalse(guest.scenario.image)
        v6_args = vm_test.cli_args(guest, opts, "http://[fec0::2]:49222", "initrd.img")
        self.assertIn("apply", v6_args)
        self.assertIn("ubuntu@::1", v6_args)
        guest.scenario = vm_test.SCENARIOS["multi-disk-refusal"]
        guest.host = "127.0.0.1"
        opts.online = True
        args = cli()
        self.assertIn("plan", args)
        self.assertNotIn("--disk", args)
        self.assertNotIn("--offline-firstboot", args)

    def test_benchmark_uses_its_own_scratch_disk(self):
        guest = SimpleNamespace(directory=Path("guest"), argv=[])
        with patch.object(vm_test, "command") as command:
            vm_test.attach_benchmark_disk(guest)
            command.assert_called_once_with(
                "qemu-img",
                "create",
                "-q",
                "-f",
                "qcow2",
                Path("guest/ext4.qcow2"),
                "1G",
            )
        self.assertIn("serial=t3os-bench-ext4", " ".join(guest.argv))
        self.assertNotIn("serial=t3os-target", " ".join(guest.argv))

    def test_find_ovmf_prefers_env_override(self):
        with tempfile.TemporaryDirectory() as work:
            code = Path(work, "OVMF_CODE.fd")
            vars_fd = Path(work, "OVMF_VARS.fd")
            code.write_bytes(b"code")
            vars_fd.write_bytes(b"vars")
            with patch.dict("os.environ", {"T3OS_OVMF_DIR": work}, clear=False):
                self.assertEqual(vm_test.find_ovmf(), (code, vars_fd))

    def test_image_guest_and_builder_share_disk_identity(self):
        args = vm_test.image_options(
            SimpleNamespace(cache_dir=Path("cache"), online=False), Path("x.qcow2")
        )
        cfg = image_builder.image_config(args, "http://10.0.2.2:2345")
        self.assertTrue(cfg["profile"]["offline_firstboot"])
        self.assertIsNone(cfg["storage"]["t3_lv_gib"])
        self.assertNotIn("authorized_keys", str(cfg))
        self.assertEqual(cfg["mode"], "image")
        self.assertEqual(
            cfg["patches"],
            [
                item.to_dict()
                for item in file_patches(args.network_profile, args.kernel_profile)
            ],
        )
        self.assertTrue(cfg["patches"])
        self.assertTrue(
            all(len(item["sha256"]) == 64 for item in cfg["artifacts"].values())
        )
        cmd = image_builder.builder_command(
            Path("kernel"), Path("initrd"), args.output, "qcow2"
        )
        self.assertIn("serial=" + cfg["storage"]["serial"], " ".join(cmd))
        self.assertIn("rd.systemd.unit=t3os-kexec-rescue.target", " ".join(cmd))
        self.assertIn("-no-reboot", cmd)
        args.disk_size_gib = 128
        self.assertEqual(
            image_builder.image_config(args, "")["storage"]["t3_lv_gib"], 32
        )
        args.disk_size_gib = 8
        with self.assertRaises(ValueError):
            image_builder.image_config(args, "")

    def test_image_layer_starts_the_installer_without_ssh(self):
        raw = image_builder.image_layer({"mode": "image"}, "firewall")
        self.assertIn(b"t3os-kexec-rescue.target.wants/t3os-image.service", raw)
        self.assertIn(b'./target_worker.sh "$run/config.json"', raw)
        self.assertNotIn(b"ssh_host_ed25519_key", raw)
        self.assertNotIn(b"authorized_keys", raw)
        self.assertIn(b"T3OS_IMAGE_COMPLETE", raw)

    def test_only_allowlisted_artifacts_are_served(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work, "kernel")
            path.write_bytes(b"contents")
            with image_builder.artifact_server({"kernel": path}) as port:
                url = f"http://127.0.0.1:{port}/"
                with urllib.request.urlopen(url + "kernel", timeout=5) as response:
                    self.assertEqual(response.read(), b"contents")
                probe = urllib.request.Request(
                    url + "kernel", headers={"Range": "bytes=0-0"}
                )
                with urllib.request.urlopen(probe, timeout=5) as response:
                    self.assertEqual(response.status, 206)
                    self.assertEqual(response.read(), b"c")
                for name in ["", "../kernel", "unrelated", "%2fkernel"]:
                    with self.assertRaises(urllib.error.HTTPError) as error:
                        urllib.request.urlopen(url + name, timeout=5)
                    error.exception.close()
                    self.assertEqual(error.exception.code, 404)

    def test_failed_vm_is_not_success(self):
        with tempfile.TemporaryDirectory() as work:
            args = SimpleNamespace(
                scenarios=["small-disk"],
                benchmark_sqlite=False,
                work_dir=Path(work),
                json=True,
                keep_vms=False,
            )
            with (
                patch.object(
                    vm_test,
                    "run_suite",
                    return_value=[{"ok": False, "error": "failed"}],
                ),
                patch("builtins.print"),
            ):
                self.assertEqual(vm_test.run_vm_test(args), 1)
            self.assertEqual(list(Path(work).iterdir()), [])

    def test_interrupted_suite_cleans_up_and_preserves_signal_exit(self):
        previous = signal.getsignal(signal.SIGTERM)
        with tempfile.TemporaryDirectory() as work:
            args = SimpleNamespace(
                scenarios=["small-disk"],
                benchmark_sqlite=False,
                work_dir=Path(work),
                json=True,
                keep_vms=False,
            )

            def interrupted(args, scenarios, root):
                (root / "disk.qcow2").touch()
                handler = signal.getsignal(signal.SIGTERM)
                self.assertIsNot(handler, previous)
                handler(signal.SIGTERM, None)

            with (
                patch.object(vm_test, "run_suite", interrupted),
                self.assertRaises(SystemExit) as exit,
            ):
                vm_test.run_vm_test(args)
            self.assertEqual(exit.exception.code, 143)
            self.assertIs(signal.getsignal(signal.SIGTERM), previous)
            self.assertEqual(list(Path(work).iterdir()), [])
