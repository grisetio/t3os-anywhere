from __future__ import annotations

import hashlib
import io
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from t3os_anywhere import kexec_builder as builder


def unpack_newc(data):
    offset = 0
    entries = {}
    while True:
        assert data[offset : offset + 6] == b"070701"
        words = [int(data[i : i + 8], 16) for i in range(offset + 6, offset + 110, 8)]
        mode, size, namesize = words[1], words[6], words[11]
        offset += 110
        name = data[offset : offset + namesize - 1].decode()
        assert data[offset + namesize - 1] == 0
        offset = (offset + namesize + 3) & ~3
        if name == "TRAILER!!!":
            assert not any(data[offset:])
            return entries
        assert words[2:4] == [0, 0]
        assert words[5] == 0
        assert name not in entries
        entries[name] = (mode, data[offset : offset + size])
        offset = (offset + size + 3) & ~3


class KexecBuilderTest(unittest.TestCase):
    def test_archive_deterministic_paths_modes_and_content(self):
        def archive(paths):
            data = builder.Archive()
            for name in paths:
                data.add(name, b"12345", 0o600)
            return data.render()

        paths = ["/a/b/c", "testfile", "a/b/d"]
        raw = archive(paths)
        self.assertEqual(raw, archive(reversed(paths)))
        self.assertEqual(len(raw) % 512, 0)
        entries = unpack_newc(raw)
        self.assertEqual(list(entries), ["a", "a/b", "a/b/c", "a/b/d", "testfile"])
        self.assertTrue(stat.S_ISDIR(entries["a/b"][0]))
        self.assertEqual(entries["a/b/c"], (stat.S_IFREG | 0o600, b"12345"))
        for name in ["..", "/a/../etc", "/", "bad\0path"]:
            with self.assertRaises(ValueError):
                archive([name])

    def test_units_select_rescue_and_order_deadman(self):
        archive = builder.Archive()
        builder.add_units(archive)
        contents = unpack_newc(archive.render())
        units = "etc/systemd/system/"
        self.assertIn(b"--unit=t3os-kexec-rescue.target", contents["init"][1])
        deadman = contents[units + "t3os-kexec-deadman.service"][1]
        self.assertIn(
            b"Before=t3os-kexec-net.service systemd-networkd.service", deadman
        )
        self.assertIn(
            b"ConditionPathExists=/t3os-kexec/authorized_keys",
            contents[units + "t3os-kexec-sshd.service"][1],
        )
        for script in ("kexec_deadman", "kexec_net", "kexec_sshd", "target_worker"):
            self.assertEqual(
                stat.S_IMODE(contents["t3os-kexec/" + script + ".sh"][0]), 0o755
            )
        self.assertNotIn("t3os-kexec/authorized_keys", contents)
        self.assertNotIn("t3os-kexec/ssh_host_ed25519_key", contents)

    def test_collects_interpreter_and_nix_libraries(self):
        lines = """linux-vdso.so.1 (0x1234)
libc.so.6 => /nix/store/glibc/lib/libc.so.6 (0x1000)
/nix/store/glibc/lib/ld.so => /nix/store/glibc/lib64/ld.so (0x2000)
"""
        result = subprocess.CompletedProcess([], 0, stdout=lines, stderr="")
        with patch.object(builder.subprocess, "run", return_value=result):
            libs = builder.libraries(Path("program"))
            self.assertEqual(
                libs,
                {
                    Path("/nix/store/glibc") / p
                    for p in ("lib/libc.so.6", "lib/ld.so", "lib64/ld.so")
                },
            )
            result.stdout = "libbad.so => not found"
            with self.assertRaises(OSError):
                builder.libraries(Path("program"))

    def test_verified_base_and_atomic_combination(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            base = folder / "base"
            base.write_bytes(b"abcdef")
            output = folder / "t3os-kexec-initrd.img"
            args = SimpleNamespace(
                cache_dir=folder,
                arch="amd64",
                base_initrd=base,
                output=output,
                json=True,
            )
            with redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(builder.run_build_kexec(args), 1)
            self.assertIn("SHA-256 mismatch", errors.getvalue())
            self.assertFalse(output.exists())
            with (
                patch.dict(
                    builder.CLOUDIMG_SHA256["amd64"],
                    initrd=hashlib.sha256(base.read_bytes()).hexdigest(),
                ),
                patch.object(builder, "rescue_layer", return_value=b"tools"),
                redirect_stdout(io.StringIO()) as stdout,
            ):
                self.assertEqual(builder.run_build_kexec(args), 0)
                self.assertIn(builder.sha256_file(output), stdout.getvalue())
                self.assertEqual(output.read_bytes(), b"abcdef\0\0tools")
                self.assertEqual(
                    (folder / "t3os-kexec-tools.cpio.zst").read_bytes(), b"tools"
                )
                with self.assertRaises(ValueError):
                    builder.build_initrd(folder, "amd64", base, base)

    def test_native_architecture_required(self):
        with (
            patch.object(builder.platform, "machine", return_value="x86_64"),
            self.assertRaisesRegex(ValueError, "native Linux"),
        ):
            builder.rescue_layer("arm64")
