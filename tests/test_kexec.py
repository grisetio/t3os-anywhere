from __future__ import annotations

import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_models import target

from t3os_anywhere.kexec import (
    CPIO_ALIGNMENT,
    FIRE_KEXEC_SCRIPT,
    LOCATE_KEXEC_SCRIPT,
    CpioEntry,
    KexecError,
    RescueSession,
    assess_kexec,
    build_cmdline,
    build_session_cpio,
    load_rescue_kernel,
    locate_kexec,
    may_fall_back_to_legacy_load,
    new_install_token,
    write_newc,
)
from t3os_anywhere.models import ModelError
from t3os_anywhere.network import RescueNetwork
from t3os_anywhere.ssh import (
    Endpoint,
    HostKeyPolicy,
    KeyPair,
    SshClient,
    SshConnectionError,
    SshError,
    generate_keypair,
)

OPERATOR_KEY = (
    "ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAIJ2Vb0lq3xkq4p9nYw0m7m4rXb1T1mJ0dFq7xw2yQ3aB operator"
)


class FakeClient(SshClient):
    def __init__(self, replies=(), user="root"):
        super().__init__(Endpoint(user, "203.0.113.9", 22), HostKeyPolicy())
        self.replies = list(replies)
        self.calls = []

    def run(
        self, remote, *, data=None, source=None, root=False, timeout=60, check=True
    ):
        payload = source.read() if source is not None else data
        self.calls.append((remote, payload, root))
        text = f"{remote}\n{(payload or b'').decode(errors='replace')}"
        for pattern, reply in self.replies:
            if re.search(pattern, text):
                break
        else:
            raise AssertionError(f"unexpected remote command: {remote}")
        if callable(reply):
            reply = reply(remote, payload)
        if isinstance(reply, Exception):
            raise reply
        code, out, err = reply if isinstance(reply, tuple) else (0, reply, "")
        if code == 255:
            raise SshConnectionError(err, 255, err)
        if code and check:
            raise SshError(err, code, err)
        return subprocess.CompletedProcess(remote, code, out.encode(), err.encode())

    def commands(self):
        return [remote for remote, _, _ in self.calls]


def read_newc(data):
    members = {}
    offset = 0
    while True:
        assert data[offset : offset + 6] == b"070701"
        header = data[offset + 6 : offset + 110]
        fields = [int(header[i : i + 8], 16) for i in range(0, 104, 8)]
        mode, size, name_size = fields[1], fields[6], fields[11]
        start = offset + 110
        name = data[start : start + name_size - 1].decode()
        body = (start + name_size + 3) & ~3
        if name == "TRAILER!!!":
            return members, data[body:]
        members[name] = (mode, data[body : body + size])
        offset = (body + size + 3) & ~3


class RescueArchive(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        private, public = root / "key", root / "key.pub"
        private.write_bytes(b"PRIVATE KEY\n")
        public.write_text(f"{OPERATOR_KEY}\n")
        self.key = KeyPair(private, public)

    def session(self, **changes):
        fields = {
            "install_token": "ab" * 32,
            "ssh_port": 2222,
            "deadman_timeout_sec": 300,
            "authorized_keys": (OPERATOR_KEY,),
            "host_key": self.key,
            "network": RescueNetwork(
                {"10-t3os-ens3.network": "[Match]\n"},
                "#!/bin/sh\nexit 0\n",
                "nameserver 9.9.9.9\n",
            ),
        }
        return RescueSession(**(fields | changes))

    def test_the_overlay_follows_the_contract(self):
        members, rest = read_newc(build_session_cpio(self.session()))
        self.assertEqual(rest.strip(b"\0"), b"")
        files = {
            name.removeprefix("t3os-kexec/"): (stat.S_IMODE(mode), data)
            for name, (mode, data) in members.items()
            if stat.S_ISREG(mode)
        }
        self.assertEqual(
            files,
            {
                "deadman.conf": (0o644, b"DEADMAN_TIMEOUT=300\n"),
                "install-token": (0o600, b"ab" * 32 + b"\n"),
                "ssh-port": (0o644, b"2222\n"),
                "authorized_keys": (0o600, f"{OPERATOR_KEY}\n".encode()),
                "ssh_host_ed25519_key": (0o600, b"PRIVATE KEY\n"),
                "ssh_host_ed25519_key.pub": (0o644, f"{OPERATOR_KEY}\n".encode()),
                "net-up.sh": (0o755, b"#!/bin/sh\nexit 0\n"),
                "resolv.conf": (0o644, b"nameserver 9.9.9.9\n"),
                "networkd/10-t3os-ens3.network": (0o644, b"[Match]\n"),
            },
        )
        folders = [name for name, (mode, _) in members.items() if stat.S_ISDIR(mode)]
        self.assertEqual(folders, ["t3os-kexec", "t3os-kexec/networkd"])

    def test_folders_come_before_their_files(self):
        names = list(read_newc(build_session_cpio(self.session()))[0])
        self.assertLess(
            names.index("t3os-kexec/networkd"),
            names.index("t3os-kexec/networkd/10-t3os-ens3.network"),
        )

    def test_the_archive_ends_on_a_block_and_is_reproducible(self):
        archive = build_session_cpio(self.session())
        self.assertEqual(len(archive) % CPIO_ALIGNMENT, 0)
        self.assertEqual(archive, build_session_cpio(self.session()))

    def test_every_payload_length_keeps_the_alignment(self):
        for size in range(9):
            entries = [
                CpioEntry("a" * (size + 1), stat.S_IFREG | 0o600, b"x" * size),
                CpioEntry("end", stat.S_IFREG | 0o600, b"tail"),
            ]
            with self.subTest(size=size):
                members, _ = read_newc(write_newc(entries))
                self.assertEqual(members["a" * (size + 1)][1], b"x" * size)
                self.assertEqual(members["end"][1], b"tail")

    def test_cpio_reads_the_archive(self):
        if shutil.which("cpio") is None:
            self.skipTest("cpio is not installed")
        listing = subprocess.run(
            ["cpio", "-t", "--quiet"],
            input=build_session_cpio(self.session()),
            capture_output=True,
            check=True,
        ).stdout.decode()
        self.assertIn("t3os-kexec/ssh_host_ed25519_key\n", listing)

    def test_unsafe_archive_paths_are_refused(self):
        file = stat.S_IFREG | 0o600
        for names in (("/etc/passwd",), ("a/../b",), ("a//b",), ("",), ("a", "a")):
            with self.subTest(names), self.assertRaises(KexecError):
                write_newc([CpioEntry(name, file) for name in names])

    def test_a_session_needs_every_safety_value(self):
        for changes, error in (
            ({"install_token": "short"}, KexecError),
            ({"authorized_keys": ()}, KexecError),
            ({"deadman_timeout_sec": 5}, ModelError),
            ({"ssh_port": 0}, ModelError),
        ):
            with self.subTest(changes), self.assertRaises(error):
                build_session_cpio(self.session(**changes))

    def test_tokens_are_long_and_random(self):
        first, second = new_install_token(), new_install_token()
        self.assertRegex(first, r"\A[0-9a-f]{64}\Z")
        self.assertNotEqual(first, second)


class KernelCommandLine(unittest.TestCase):
    def test_both_systemd_stages_start_the_rescue_target(self):
        words = build_cmdline("amd64").split()
        self.assertIn("rd.systemd.unit=t3os-kexec-rescue.target", words)
        self.assertIn("systemd.unit=t3os-kexec-rescue.target", words)
        self.assertIn("panic=10", words)
        self.assertEqual(words[-2:], ["console=ttyS0,115200n8", "console=tty0"])
        self.assertIn("console=ttyAMA0,115200n8", build_cmdline("arm64"))
        self.assertTrue(build_cmdline(extra=("debug",)).endswith(" debug"))

    def test_words_cannot_smuggle_further_words(self):
        for extra in ("a b", "", "a'b"):
            with self.subTest(extra), self.assertRaises(KexecError):
                build_cmdline(extra=(extra,))
        with self.assertRaises(KexecError):
            build_cmdline("riscv64")


class KexecPolicy(unittest.TestCase):
    def test_capabilities(self):
        cases = (
            ((0, "none", False), (True, True), None),
            ((0, "none", True), (True, False), None),
            ((0, "integrity", True), (False, False), "Secure Boot"),
            ((0, "confidentiality", False), (False, False), "a kernel setting"),
            ((1, "none", False), (False, False), "until a reboot"),
        )
        for arguments, expected, reason in cases:
            with self.subTest(arguments):
                capability = assess_kexec(*arguments)
                self.assertEqual(
                    (capability.file_load, capability.legacy_load), expected
                )
                self.assertEqual(capability.usable, expected[0])
                if reason:
                    self.assertIn(reason, capability.reason)

    def test_the_legacy_call_is_only_for_technical_failures(self):
        technical = (
            "kexec_file_load failed: Function not implemented",
            "syscall kexec_file_load not available.",
            "Cannot determine the file type of /x/vmlinuz",
        )
        policy = (
            "kexec_file_load failed: Operation not permitted",
            "kexec_file_load failed: Required key not available",
            "kexec_file_load failed: Key was rejected by service",
            "kexec_file_load failed: Permission denied",
            "kexec_file_load failed: Bad message",
            "Lockdown: kexec: kexec of unsigned images is restricted",
        )
        for text in technical:
            with self.subTest(text):
                self.assertTrue(may_fall_back_to_legacy_load(target(), text))
        for text in policy:
            with self.subTest(text):
                self.assertFalse(may_fall_back_to_legacy_load(target(), text))
        for changes in (
            {"lockdown": "integrity"},
            {"secure_boot": True},
            {"kexec_load_disabled": 1},
            {"kexec_load_supported": False},
        ):
            with self.subTest(changes):
                self.assertFalse(
                    may_fall_back_to_legacy_load(target(**changes), technical[0])
                )

    def load(self, client, **changes):
        return load_rescue_kernel(
            client, target(**changes), "/sbin/kexec", "/s/vmlinuz", "/s/boot.img", "a b"
        )

    def test_the_file_call_is_tried_first(self):
        client = FakeClient(((r"kexec -s -l", ""), (r"kexec_loaded", "1\n")))
        self.assertEqual(self.load(client), "kexec_file_load")
        self.assertEqual(
            client.commands()[0],
            "/sbin/kexec -s -l /s/vmlinuz --initrd=/s/boot.img '--command-line=a b'",
        )
        self.assertTrue(all(root for _, _, root in client.calls))

    def test_a_missing_system_call_uses_the_legacy_one(self):
        client = FakeClient(
            (
                (r"kexec -s -l", (1, "", "Function not implemented")),
                (r"kexec -c -l", ""),
                (r"kexec_loaded", "1"),
            )
        )
        self.assertEqual(self.load(client), "kexec_load")

    def test_a_signature_failure_stops_the_install(self):
        client = FakeClient(((r"kexec -s -l", (1, "", "Required key not available")),))
        with self.assertRaisesRegex(KexecError, "policy forbids"):
            self.load(client)
        self.assertEqual(len(client.calls), 1)

    def test_success_without_a_loaded_kernel_is_a_failure(self):
        client = FakeClient(((r"kexec -[sc] -l", ""), (r"kexec_loaded", "0")))
        with self.assertRaisesRegex(KexecError, "nothing loaded"):
            self.load(client)

    def test_no_permitted_call_means_no_attempt(self):
        client = FakeClient()
        with self.assertRaisesRegex(KexecError, "no permitted"):
            self.load(
                client, kexec_file_load_supported=False, kexec_load_supported=False
            )
        self.assertEqual(client.calls, [])


class RemoteScripts(unittest.TestCase):
    def test_kexec_tools_come_from_the_package_without_installing_it(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            tools, scratch = root / "bin", root / "scratch"
            tools.mkdir()
            scratch.mkdir()
            stubs = {
                "apt-get": '[ "$1" = download ] && : >kexec-tools_1_amd64.deb',
                "dpkg-deb": (
                    'mkdir -p "$3/usr/sbin" && printf "#!/bin/sh\\n" '
                    '>"$3/usr/sbin/kexec" && chmod +x "$3/usr/sbin/kexec"'
                ),
            }
            for name, body in stubs.items():
                (tools / name).write_text(f"#!/bin/sh\n{body}\n")
                (tools / name).chmod(0o755)
            for name in ("sh", "mkdir", "chmod"):
                (tools / name).symlink_to(shutil.which(name))
            result = subprocess.run(
                ["sh", "-s", "--", str(scratch)],
                input=LOCATE_KEXEC_SCRIPT,
                capture_output=True,
                text=True,
                check=False,
                env={"PATH": str(tools)},
            )
            self.assertEqual(
                (result.returncode, result.stdout.strip()),
                (0, f"{scratch}/kexec-tools/usr/sbin/kexec"),
                result.stderr,
            )

    def test_only_a_plain_path_is_accepted(self):
        client = FakeClient(((r"find_kexec", "notice\n/usr/sbin/kexec\n"),))
        self.assertEqual(locate_kexec(client, "/run/x"), "/usr/sbin/kexec")
        for reply in ("", "kexec: aliased to $(id)\n", (1, "", "no network")):
            with self.subTest(reply), self.assertRaises(KexecError):
                locate_kexec(FakeClient(((r"find_kexec", reply),)), "/run/x")

    def test_scripts_are_valid_shell(self):
        for script in (LOCATE_KEXEC_SCRIPT, FIRE_KEXEC_SCRIPT):
            subprocess.run(["sh", "-n"], input=script, text=True, check=True)


class HostKeys(unittest.TestCase):
    def test_a_generated_pair_is_kept_and_private(self):
        with tempfile.TemporaryDirectory() as folder:
            first = generate_keypair(Path(folder) / "state", "rescue", "t3os rescue")
            again = generate_keypair(Path(folder) / "state", "rescue", "t3os rescue")
            self.assertEqual(first.public_line, again.public_line)
            self.assertTrue(first.public_line.startswith("ssh-ed25519 AAAA"))
            self.assertEqual(stat.S_IMODE(first.private_path.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
