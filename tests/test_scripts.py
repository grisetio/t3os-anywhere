from __future__ import annotations

import hashlib
import io
import json
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fake_upstream import NEW, commit_of, needs_worker_tools, release_files

from t3os_anywhere.kexec_builder import SCRIPTS
from t3os_anywhere.profiles import file_patches
from t3os_anywhere.upstream import T3OS_TARBALL_URL

UPSTREAM_SSHD = "00-t3os.conf"
CLOUD_INIT_SSHD = "50-cloud-init.conf"


def script(name):
    return SCRIPTS.joinpath(name + ".sh").read_text()


def section(name, start, end):
    return script(name).split(start, 1)[1].split(end, 1)[0]


def run_bash(code, *args, check=True):
    return subprocess.run(
        ["bash", "-ec", code, "test", *args],
        capture_output=True,
        text=True,
        check=check,
    )


class ScriptsTest(unittest.TestCase):
    def test_syntax(self):
        for entry in SCRIPTS.iterdir():
            if entry.name.endswith(".sh"):
                with self.subTest(script=entry.name):
                    shell = (
                        "sh" if entry.read_text().startswith("#!/bin/sh") else "bash"
                    )
                    subprocess.run([shell, "-n", str(entry)], check=True)
        compile(section("preflight_probe", "<<'PY'\n", "\nPY\n"), "preflight", "exec")

    def test_preflight_splits_routes_mac_and_resolver_state(self):
        body = section("preflight_probe", "<<'PY'\n", "\nPY\n")
        probe_path = Path(self.enterContext(tempfile.TemporaryDirectory()), "probe.py")
        probe_path.write_text(body)
        observed = []
        files = {
            "/proc/meminfo": "MemTotal: 4194304 kB",
            "/sys/kernel/security/lockdown": "none [integrity] confidentiality",
            "/proc/sys/kernel/kexec_load_disabled": "0",
            "/run/systemd/resolve/resolv.conf": "nameserver 192.0.2.3\nsearch lab.test",
            "/etc/resolv.conf": "nameserver 127.0.0.53\nsearch lab.test",
            "/sys/class/net/eth1/address": "02:00:00:00:00:02",
        }

        def fake_run(argv, **kwargs):
            observed.append(argv)
            result = {
                "findmnt": "tmpfs",
                "lsblk": '{"blockdevices": []}',
                "vgs": "vg0\n vg1",
                "ethtool": "Permanent address: 02:00:00:00:00:01"
                if argv[-1] == "eth0"
                else "",
                "ip": '[{"ifname":"eth0"},{"ifname":"eth1"}]'
                if "link" in argv
                else "[]",
            }
            return SimpleNamespace(stdout=result[argv[0]])

        with (
            patch("os.environ", {"SSH_CONNECTION": "192.0.2.1 34567 192.0.2.2 2200"}),
            patch.object(Path, "read_text", lambda path: files.get(str(path), "")),
            patch.object(Path, "glob", return_value=[]),
            patch.object(Path, "is_file", return_value=False),
            patch("shutil.which", return_value="/usr/bin/stub"),
            patch("shutil.disk_usage", return_value=SimpleNamespace(free=2**30)),
            patch("subprocess.run", side_effect=fake_run),
            patch("urllib.request.urlopen", side_effect=OSError("offline")) as opened,
            patch.object(sys, "argv", ["-", T3OS_TARBALL_URL]),
            redirect_stdout(io.StringIO()) as out,
        ):
            runpy.run_path(str(probe_path))
        probe = json.loads(out.getvalue())
        self.assertEqual(probe["dns_servers"], ["192.0.2.3"])
        self.assertEqual(probe["search_domains"], ["lab.test"])
        self.assertEqual(probe["lockdown"], "integrity")
        self.assertEqual(probe["ram_mib"], 4096)
        self.assertEqual(probe["free_tmpfs_mib"], 1024)
        self.assertTrue(probe["in_rescue_mode"])
        self.assertEqual(probe["ssh_listen_port"], 2200)
        self.assertEqual(probe["existing_vgs"], ["vg0", "vg1"])
        self.assertEqual(
            probe["perm_macs"],
            {"eth0": "02:00:00:00:00:01", "eth1": "02:00:00:00:00:02"},
        )
        for family in ("4", "6"):
            self.assertIn(
                ("ip", "-j", "-" + family, "route", "show", "table", "all"), observed
            )
            for kind in ("addr", "route", "rule"):
                self.assertEqual(probe[f"ip_{kind}{family}_json"], "[]")
        self.assertEqual(
            set(probe["reachability"]),
            {
                "ubuntu_archive",
                "github_releases",
                "claude_downloads",
                "chatgpt_codex",
                "t3_codes",
            },
        )
        requested = {call.args[0].full_url for call in opened.call_args_list}
        self.assertIn(T3OS_TARBALL_URL, requested)
        self.assertEqual(len(requested), 5)
        for row in probe["reachability"].values():
            self.assertEqual(row, {"ok": False, "status_code": 0, "detail": "offline"})

    def test_preflight_needs_the_release_url(self):
        failure = subprocess.run(
            ["sh", "-s"],
            input=script("preflight_probe"),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(failure.returncode, 0)
        self.assertIn("missing t3os release URL", failure.stderr)

    def test_rescue_order_and_key_only(self):
        script_text = script("kexec_sshd")
        self.assertIn("dropbearconvert openssh dropbear", script_text)
        self.assertIn("dropbear -F -E -s", script_text)
        self.assertIn("AuthenticationMethods=publickey", script_text)
        self.assertIn("PasswordAuthentication=no", script_text)
        self.assertIn('cp "$file" /run/systemd/network/', script("kexec_net"))
        self.assertIn("flock 9", script("kexec_deadman"))

    def test_disarmed_deadman_exits_without_reboot(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "deadman.conf").write_text("DEADMAN_TIMEOUT=15\n")
            (root / "disarmed").touch()
            code = (
                script("kexec_deadman")
                .replace("/run/t3os-kexec", work)
                .replace("/t3os-kexec", work)
            )
            code = code.replace(
                "reboot -f || echo b >/proc/sysrq-trigger", "exit 12"
            ).replace("/dev/console", work + "/console")
            subprocess.run(["sh", "-ec", code], check=True, timeout=3)
            self.assertFalse((root / "expired").exists())

    def test_worker_stage_order(self):
        code = script("target_worker")
        for marker in (
            "check_disk",
            "/proc/self/mountinfo",
            "/proc/swaps",
            "holders",
            "VG name collision",
        ):
            self.assertLess(code.index(marker), code.index('mv -f "$guard/disarming"'))
        self.assertIn(
            'mv -f "$guard/disarming" "$guard/disarmed"\n  sgdisk --zap-all', code
        )
        order = [
            "stage partition",
            "stage rootfs",
            "stage configure",
            "stage bootloader",
            "stage snapshot",
            "stage finalize",
        ]
        self.assertEqual(sorted(order, key=code.index), order)
        self.assertNotIn("mask tmp.mount", code)
        self.assertIn("update-initramfs -c -k", code)
        self.assertIn("lowerdir=$dir/t3os:$dir/server:$dir/minimal", code)
        self.assertIn("rsync -aHAX", code)
        self.assertIn('overlay_release "$dir/t3os"\n  patch_files\n', code)
        self.assertIn("--removable --no-nvram", code)
        self.assertIn("--target=i386-pc", code)
        self.assertLess(code.index("cloud-init clean"), code.index("day-0"))
        self.assertLess(
            code.index("day-0"), code.index('btrfs subvolume snapshot "$top/@"')
        )
        self.assertLess(
            code.index('btrfs subvolume snapshot "$top/@"'),
            code.index("ch update-grub"),
        )

    def test_the_ssh_settings_sort_before_cloud_init(self):
        name = section("target_worker", "sshd_config.d/", '"')
        ordered = sorted([UPSTREAM_SSHD, CLOUD_INIT_SSHD, name])
        self.assertEqual(ordered, [name, UPSTREAM_SSHD, CLOUD_INIT_SSHD])
        line = f'printf \'Port %s\\n\' "$port" >"$target/etc/ssh/sshd_config.d/{name}"'
        self.assertIn(line, script("target_worker"))

    @unittest.skipUnless(shutil.which("sshd"), "sshd not installed")
    def test_passwords_stay_off_and_both_ports_listen(self):
        ours = section("target_worker", "sshd_config.d/", '"')
        for upstream_name, passwords in (
            (UPSTREAM_SSHD, "no"),
            ("90-t3os.conf", "yes"),
        ):
            with self.subTest(upstream_name), tempfile.TemporaryDirectory() as work:
                folder = Path(work)
                (folder / ours).write_text("Port 2222\n")
                (folder / upstream_name).write_text("PasswordAuthentication no\n")
                (folder / CLOUD_INIT_SSHD).write_text("PasswordAuthentication yes\n")
                config = folder / "sshd_config"
                config.write_text(f"Include {folder}/*.conf\nPort 22\n")
                result = subprocess.run(
                    [shutil.which("sshd"), "-G", "-f", str(config)],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                settings = result.stdout.lower().splitlines()
                self.assertIn(f"passwordauthentication {passwords}", settings)
                self.assertIn("port 22", settings)
                self.assertIn("port 2222", settings)

    def overlay(self, files, patches):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, text in files.items():
            path = root / "source" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        for name in ("target", "state"):
            (root / name).mkdir()
        config = {
            "upstream_tag": f"v{NEW}",
            "upstream_commit": commit_of(NEW),
            "patches": [item.to_dict() for item in patches],
        }
        (root / "config").write_text(json.dumps(config))
        functions = "".join(
            f"{name}() {{"
            + section("target_worker", f"\n{name}() {{", "\n}\n")
            + "\n}\n"
            for name in ("overlay_release", "patch_files")
        )
        code = f"""
set -Eeuo pipefail
fail() {{ echo "$*" >&2; exit 42; }}
target=$1/target state=$1/state config=$1/config
get() {{ jq -er "$1" "$config"; }}
tag=$(get .upstream_tag)
commit=$(get .upstream_commit)
{functions}
overlay_release "$1/source"
patch_files
patch_files
"""
        return root / "target", run_bash(code, root, check=False)

    @needs_worker_tools
    def test_the_worker_patches_files_like_the_profile_says(self):
        files = release_files(NEW, b"")
        for network, kernel in (
            ("vps", "lts"),
            ("lan", "lts"),
            ("lan", "hardware-edge"),
        ):
            with self.subTest(network=network, kernel=kernel):
                patches = file_patches(network, kernel)
                target, result = self.overlay(files, patches)
                self.assertEqual(result.returncode, 0, result.stderr)
                for path in {item.path for item in file_patches("vps", "lts")}:
                    expected = files[f"stick/root{path}"]
                    for item in patches:
                        if item.path == path:
                            expected = item.apply(expected)
                    self.assertEqual(Path(f"{target}{path}").read_text(), expected)
                firstboot = target / "usr/local/sbin/t3os-firstboot"
                self.assertEqual(firstboot.stat().st_mode & 0o777, 0o755)

    @needs_worker_tools
    def test_the_worker_stops_when_upstream_changed_a_patched_line(self):
        patches = file_patches("vps", "lts")
        for item in patches:
            name = f"stick/root{item.path}"
            files = release_files(NEW, b"")
            for text in (
                files[name].replace(item.old_line, "changed"),
                f"{files[name]}{item.old_line}\n",
                f"{files[name]}{item.new_line}\n",
            ):
                with self.subTest(path=item.path, text=text):
                    _, result = self.overlay(files | {name: text}, patches)
                    self.assertEqual(result.returncode, 42, result.stderr)
                    self.assertIn("does not have exactly one line", result.stderr)

    @needs_worker_tools
    def test_the_worker_refuses_another_release(self):
        files = release_files(NEW, b"")
        for old, new in ((NEW, "9.9.9"), (commit_of(NEW), "f" * 40)):
            with self.subTest(old):
                version = files["VERSION"].replace(old, new)
                target, result = self.overlay(files | {"VERSION": version}, ())
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(list(target.iterdir()), [])

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_artifacts_verified_before_publishing(self):
        body = """
set -euo pipefail
upload=$1
config=$1/config
fail() { exit 24; }
curl() { exit 25; }
"""
        body += (
            "artifact() {"
            + section("target_worker", "artifact() {", "\n}")
            + '\n}\nartifact payload "$upload/rootfs"'
        )
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)
            source = path / "release"
            output = path / "rootfs"
            data = b"trusted"
            record = {
                "filename": source.name,
                "url": "https://example.invalid/release",
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            (path / "config").write_text(json.dumps({"artifacts": {"payload": record}}))
            source.write_bytes(b"tampered")
            failure = run_bash(body, work, check=False)
            self.assertNotEqual(failure.returncode, 0)
            self.assertIn("FAILED", failure.stdout)
            self.assertFalse(output.exists())
            source.write_bytes(data)
            run_bash(body, work)
            self.assertEqual(output.read_bytes(), data)

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_disk_mismatch_is_rejected(self):
        code = """
set -eu
identity=/dev/test
disk=/dev/test
size=12345
serial=expected
wwn=0x1234
fail() { echo "$*"; exit 42; }
realpath() { echo "$1"; }
udevadm() { printf 'ID_SERIAL=expected\\nID_WWN=0x1234\\n'; }
lsblk() { echo "$info_json"; }
info_json=$1
"""
        code += (
            "check_disk() {"
            + section("target_worker", "check_disk() {", "\n}")
            + "\n}\ncheck_disk"
        )
        good = {"type": "disk", "size": 12345, "path": "/dev/test", "ro": False}
        for change in (
            {},
            {"type": "part"},
            {"size": 0},
            {"serial": "wrong"},
            {"wwn": "wrong"},
            {"ro": True},
        ):
            with self.subTest(change=change):
                data = json.dumps({"blockdevices": [good | change]})
                proc = run_bash(code, data, check=False)
                self.assertEqual(proc.returncode, 42 if change else 0, proc.stderr)

    def test_bootcount_grub(self):
        result = run_bash("findmnt() { echo A30E-FF20; }\n" + script("grub_bootcount"))
        code = result.stdout
        self.assertIn("search --no-floppy --fs-uuid --set=esp A30E-FF20", code)
        for verb in ("load_env", "save_env"):
            self.assertIn(verb + " -f ($esp)/EFI/t3os/bootcount.grubenv", code)
        self.assertIn('set default="t3os-fallback"', code)
        self.assertIn('set default="t3os-rollback"', code)
        for left in (2, 1, 0):
            self.assertIn(f"set boot_left={left}", code)
        self.assertNotEqual(
            run_bash(
                "findmnt() { echo bad/uuid; }\n" + script("grub_bootcount"), check=False
            ).returncode,
            0,
        )

    def test_snapshot_grub_uses_independent_kernel(self):
        code = """
findmnt() { echo 1234-aaaa; }
mountpoint() { return 1; }
mount() {
  mkdir "$6/boot"
  for v in 7.0.0-9 7.0.0-10; do
    echo test >"$6/boot/initrd.img-$v"
    echo test >"$6/boot/vmlinuz-$v"
  done
}
"""
        with tempfile.TemporaryDirectory() as work:
            body = (
                script("grub_snapshots")
                .replace("dir=$(mktemp -d)", 'dir="$1"')
                .replace('rmdir "$dir"', ":")
            )
            result = run_bash(code + body, work)
            self.assertIn("/@lkg/boot/vmlinuz-7.0.0-10", result.stdout)
            self.assertIn("/@lkg/boot/initrd.img-7.0.0-10", result.stdout)
            self.assertIn("rootflags=subvol=@lkg", result.stdout)
            self.assertIn("/$rollback_root/boot/vmlinuz ", result.stdout)
            self.assertIn(
                "/$rollback_root/boot/vmlinuz-$rollback_kernel", result.stdout
            )
            self.assertNotIn("/@/boot", result.stdout)

    def test_rollback_rejects_bad_snapshot_before_mount(self):
        for args in (
            [],
            ["0"],
            ["../1"],
            ["1", "--home-snapshot", "x"],
            ["1", "--home", "2"],
        ):
            with self.subTest(args=args):
                proc = run_bash(script("t3os_rollback"), *args, check=False)
                self.assertEqual(proc.returncode, 2)
                self.assertIn("usage:", proc.stderr)

    def test_rollback_updates_only_selected_mounts(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work, "fstab")
            path.write_text(
                "UUID=x / btrfs defaults,subvol=@ 0 0\nUUID=x /home btrfs subvol=@home 0 0\nUUID=y /var/lib/t3 xfs noatime 0 0\n"
            )
            code = (
                "fstab=$1\nreplace_subvol() {"
                + section("t3os_rollback", "replace_subvol() {", "\n}")
                + "\n}\n"
            )
            run_bash(code + "replace_subvol / @rollback-1-123", path)
            self.assertIn("subvol=@rollback-1-123 ", path.read_text())
            self.assertIn("subvol=@home ", path.read_text())
            run_bash(code + "replace_subvol /home @home-rollback-2-123", path)
            self.assertIn("subvol=@home-rollback-2-123 ", path.read_text())
            self.assertIn("UUID=y /var/lib/t3 xfs noatime 0 0", path.read_text())

    def test_snapper_apt_pairs_and_low_disk(self):
        with tempfile.TemporaryDirectory() as work:
            config = Path(work, "config")
            config.touch()
            code = (
                script("apt_snapper_hook")
                .replace("/run/t3os-apt-pre", work + "/pre")
                .replace("/etc/snapper/configs/root", str(config))
            )
            prefix = """snapper() { echo "$*" >&2; echo 42; }
df() { echo "$2 100"; }
"""
            low = run_bash(prefix.replace("$2", "14") + code, "pre")
            self.assertEqual(low.stderr, "")
            prefix = prefix.replace("$2", "15")
            pre = run_bash(prefix + code, "pre")
            self.assertIn("--type pre", pre.stderr)
            post = run_bash(prefix + code, "post")
            self.assertIn("--pre-number 42", post.stderr)
            self.assertEqual(run_bash(prefix + code, "post").stderr, "")

    def test_sqlite_bench(self):
        script_path = str(SCRIPTS.joinpath("sqlite_bench.py"))
        with tempfile.TemporaryDirectory() as work:
            result = subprocess.run(
                [sys.executable, script_path, "--dir", work, "--ops", "25", "--json"],
                check=True,
                capture_output=True,
            )
            data = json.loads(result.stdout)
            self.assertEqual(data["ops"], 25)
            self.assertEqual(data["journal_mode"], "wal")
            self.assertEqual(data["synchronous"], "FULL")
            self.assertGreater(data["commits_per_second"], 0)
            self.assertLessEqual(data["p50_ms"], data["p99_ms"])
            self.assertEqual(list(Path(work).iterdir()), [])
