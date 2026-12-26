from __future__ import annotations

import json
import unittest

from t3os_anywhere.storage import (
    StorageError,
    preferred_by_id,
    resolve_vg_name,
    root_disk_paths,
    select_disk,
    size_layout,
)

GIB = 1 << 30
BY_ID = "/dev/disk/by-id/"


def disk(path, gib, **changes):
    fields = {
        "path": path,
        "name": path.removeprefix("/dev/"),
        "type": "disk",
        "size": int(gib * GIB),
        "serial": f"serial-{path[-1]}",
        "wwn": None,
        "model": "QEMU HARDDISK",
        "ro": False,
        "rm": False,
        "mountpoints": [None],
        "fstype": None,
    }
    return fields | changes


def lsblk(*devices):
    return json.dumps({"blockdevices": list(devices)})


def links(*paths):
    result = {}
    for path in paths:
        result[f"{BY_ID}virtio-serial-{path[-1]}"] = path
        result[f"{BY_ID}virtio-serial-{path[-1]}-part1"] = f"{path}1"
    return result


def select(*devices, by_id=None, vgs=(), ram=3900, requested=None):
    known = links(*(item["path"] for item in devices)) if by_id is None else by_id
    return select_disk(lsblk(*devices), known, vgs, ram, requested)


class DiskSelection(unittest.TestCase):
    def test_the_only_disk_is_chosen_by_its_stable_name(self):
        noise = (
            disk("/dev/sr0", 1, type="rom"),
            disk("/dev/zram0", 2),
            disk("/dev/loop3", 4, type="loop"),
            disk("/dev/nbd0", 0),
            disk("/dev/sdr", 20, ro=True),
            disk("/dev/sdu", 30, rm=True),
        )
        selection = select(disk("/dev/vda", 40), *noise)
        self.assertEqual(selection.blockers, ())
        plan = selection.plan
        self.assertEqual(plan.selected_disk_by_id, f"{BY_ID}virtio-serial-a")
        self.assertEqual(plan.selected_disk_path, "/dev/vda")
        self.assertEqual(
            [item.path for item in plan.candidate_disks], ["/dev/vda", "/dev/sdu"]
        )
        self.assertEqual((plan.vg_name, plan.serial), ("t3os-vg", "serial-a"))

    def test_several_disks_are_refused_until_one_is_named(self):
        devices = (disk("/dev/vda", 40), disk("/dev/vdb", 500))
        selection = select(*devices)
        self.assertIsNone(selection.plan)
        self.assertEqual(len(selection.blockers), 1)
        for text in ("2 disks", "--disk", "virtio-serial-a", "virtio-serial-b"):
            self.assertIn(text, selection.blockers[0])
        for requested in (f"{BY_ID}virtio-serial-b", "/dev/vdb"):
            with self.subTest(requested):
                plan = select(*devices, requested=requested).plan
                self.assertEqual(plan.selected_disk_path, "/dev/vdb")
                self.assertEqual(plan.selected_disk_by_id, f"{BY_ID}virtio-serial-b")

    def test_a_named_disk_must_be_a_whole_existing_disk(self):
        child = disk("/dev/vda1", 39, type="part", mountpoints=["/"])
        device = disk("/dev/vda", 40, children=[child])
        for requested, message in (
            (f"{BY_ID}virtio-serial-a-part1", "is a partition"),
            ("/dev/vda1", "not a whole disk"),
            ("/dev/vdz", "found: .*virtio-serial-a"),
        ):
            with self.subTest(requested):
                selection = select(device, requested=requested)
                self.assertIsNone(selection.plan)
                self.assertRegex(selection.blockers[0], message)

    def test_a_disk_must_be_recognisable_after_the_restart(self):
        for selection, message in (
            (select(disk("/dev/vda", 40), by_id={}), "no /dev/disk/by-id link"),
            (select(disk("/dev/vda", 40, serial=None)), "neither a serial"),
            (select(disk("/dev/vda", 12)), "at least 16 GiB"),
            (select(), "no writable internal disk"),
            (select(disk("/dev/sdu", 40, rm=True)), "no writable internal disk"),
        ):
            with self.subTest(message):
                self.assertIsNone(selection.plan)
                self.assertRegex(selection.blockers[0], message)
        wwn_only = select(disk("/dev/sda", 40, serial="", wwn="0x5000c5"))
        self.assertEqual(wwn_only.plan.wwn, "0x5000c5")
        self.assertIsNone(wwn_only.plan.serial)

    def test_risky_but_allowed_disks_carry_warnings(self):
        self.assertRegex(select(disk("/dev/vda", 20)).warnings[0], "below 32 GiB")
        removable = select(disk("/dev/sdu", 64, rm=True), requested="/dev/sdu")
        self.assertIsNotNone(removable.plan)
        self.assertRegex(removable.warnings[0], "removable")

    def test_hardware_names_win_over_bus_names(self):
        known = {
            f"{BY_ID}google-persistent-disk-0": "/dev/nvme0n1",
            f"{BY_ID}nvme-Samsung_990_S1": "/dev/nvme0n1",
            f"{BY_ID}nvme-eui.0025385b21404f1e": "/dev/nvme0n1",
            f"{BY_ID}nvme-eui.0025385b21404f1e-part1": "/dev/nvme0n1p1",
            f"{BY_ID}wwn-0x5000": "/dev/sda",
        }
        self.assertEqual(
            preferred_by_id(known, "/dev/nvme0n1"),
            f"{BY_ID}nvme-eui.0025385b21404f1e",
        )
        self.assertIsNone(preferred_by_id(known, "/dev/nvme0n1p1"))

    def test_malformed_inventories_are_refused(self):
        for value in ("{", "[]", '{"blockdevices": [{}]}', '{"blockdevices": [1]}'):
            with self.subTest(value), self.assertRaises(StorageError):
                select_disk(value, {}, (), 2048)

    def test_the_root_disk_is_found_below_lvm(self):
        volume = disk("/dev/mapper/vg-root", 30, type="lvm", mountpoints=["/"])
        part = disk("/dev/sda2", 39, type="part", children=[volume])
        inventory = lsblk(disk("/dev/sda", 40, children=[part]), disk("/dev/sdb", 9))
        self.assertEqual(root_disk_paths(inventory), ("/dev/sda",))


class LayoutSizing(unittest.TestCase):
    def test_swap_and_t3_volume_follow_the_disk(self):
        cases = (
            (16, 2, (2, None)),
            (24, 4, (3, None)),
            (40, 4, (5, None)),
            (64, 4, (8, None)),
            (73, 4, (9, None)),
            (75, 4, (9, 32)),
            (120, 8, (15, 32)),
            (256, 8, (32, 55)),
            (500, 64, (62, 109)),
            (1000, 16, (32, 128)),
            (4000, 256, (256, 128)),
        )
        for disk_gib, ram_gib, expected in cases:
            with self.subTest(disk_gib=disk_gib, ram_gib=ram_gib):
                self.assertEqual(size_layout(disk_gib * GIB, ram_gib * 1024), expected)

    def test_root_is_never_squeezed_by_swap_and_t3(self):
        for disk_gib in range(16, 3000, 7):
            swap, t3 = size_layout(disk_gib * GIB, 4096)
            root = disk_gib - 1 - swap - (t3 or 0)
            with self.subTest(disk_gib=disk_gib):
                self.assertGreaterEqual(root, max(t3 or 0, disk_gib * 2 // 5))

    def test_the_plan_states_the_file_system_of_the_t3_volume(self):
        small = select(disk("/dev/vda", 24)).plan
        self.assertEqual((small.t3_lv_gib, small.t3_fs), (None, None))
        large = select(disk("/dev/vda", 256)).plan
        self.assertEqual((large.t3_lv_gib, large.t3_fs), (55, "xfs"))

    def test_a_taken_volume_group_name_is_avoided(self):
        self.assertEqual(resolve_vg_name(("ubuntu-vg",), "x"), "t3os-vg")
        first = resolve_vg_name(("t3os-vg",), "x")
        self.assertRegex(first, r"\At3os-vg-[0-9a-f]{6}\Z")
        self.assertEqual(first, resolve_vg_name(("t3os-vg",), "x"))
        second = resolve_vg_name(("t3os-vg", first), "x")
        self.assertNotIn(second, ("t3os-vg", first))
        plan = select(disk("/dev/vda", 40), vgs=("t3os-vg",)).plan
        self.assertNotEqual(plan.vg_name, "t3os-vg")


if __name__ == "__main__":
    unittest.main()
