from __future__ import annotations

import io
import json
import os
import shutil
import signal
import stat
import subprocess
import tarfile
import tempfile
import time
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

from test_kexec import OPERATOR_KEY, FakeClient
from test_models import BOOT_ID, GIB, install_plan, profile, topology
from test_network import RFC5549
from test_network import probe as network_probe
from test_storage import disk, links, lsblk

from t3os_anywhere import installer, upstream, verifier
from t3os_anywhere.installer import (
    ApplySettings,
    Installer,
    InstallError,
    KeySource,
    Phase,
    PlanDrift,
    Reporter,
    StateStore,
    TailscaleCredential,
    build_payload,
    build_worker_config,
    build_workspace_archive,
    deb_digests,
    installed_external_port,
    options_from_plan,
    parse_worker_poll,
    plan_drift,
    rescue_listen_port,
)
from t3os_anywhere.models import ModelError
from t3os_anywhere.planner import (
    PlanOptions,
    PreflightError,
    SiteFacts,
    build_plan,
    preflight,
    script_asset,
    validate_probe,
)
from t3os_anywhere.profiles import file_patches
from t3os_anywhere.ssh import Endpoint, HostKeyMismatch

NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=UTC)
RESCUE_BOOT = "11111111-2222-4333-8444-555555555555"
NEW_BOOT = "99999999-8888-4777-8666-555555555555"
ENDPOINT = Endpoint("root", "203.0.113.9", 22)
REACHABLE = {"ok": True, "status_code": 206, "detail": "Partial Content"}
UNREACHABLE = {"ok": False, "status_code": 0, "detail": "timed out"}


def machine_probe(**changes):
    fields = network_probe() | {
        "arch": "x86_64",
        "boot_id": BOOT_ID,
        "ram_mib": 3900,
        "free_tmpfs_mib": 780,
        "firmware": "uefi",
        "secure_boot": False,
        "lockdown": "none",
        "kexec_load_disabled": 0,
        "kexec_bin": False,
        "root_fstype": "ext4",
        "root_source": "/dev/vda1",
        "in_rescue_mode": False,
        "lsblk_json": lsblk(disk("/dev/vda", 40)),
        "by_id_links": links("/dev/vda"),
        "netplan_files": ["/etc/netplan/50-cloud-init.yaml"],
        "existing_vgs": [],
        "authorized_keys_present": True,
        "reachability": {
            name: dict(REACHABLE)
            for name in (
                "ubuntu_archive",
                "github_releases",
                "claude_downloads",
                "chatgpt_codex",
                "t3_codes",
            )
        },
    }
    return fields | changes


def site_facts(**changes):
    fields = {
        "scratch_mib": {"/var/tmp": 30000, "/run": 780},
        "artifact_urls": {
            item.name: item.candidate_urls()[0]
            for item in upstream.install_artifacts("cloudimg", "amd64")
        },
        "missing_rescue_commands": (),
    }
    return SiteFacts(**(fields | changes))


def make_plan(options=None, facts=None, **changes):
    return build_plan(
        ENDPOINT,
        options or PlanOptions(),
        machine_probe(**changes),
        facts or site_facts(),
        NOW,
    )


def older_plan():
    plan = make_plan()
    digests = plan.artifacts.digests | {"t3os_tarball": "0" * 64}
    return plan.replace(
        artifacts=plan.artifacts.replace(upstream_tag="v0.0.1", digests=digests),
        plan_digest="",
    )


class Planning(unittest.TestCase):
    def assert_blocked(self, plan, message):
        self.assertFalse(plan.ready)
        self.assertRegex(" | ".join(plan.blockers), message)

    def test_an_ordinary_server_is_ready(self):
        plan = make_plan()
        self.assertEqual(plan.blockers, ())
        self.assertRegex(plan.plan_id, r"\A20261225T120000Z-[0-9a-f]{8}\Z")
        self.assertEqual(plan.created_at, "2026-12-25T12:00:00Z")
        self.assertEqual(plan.target.arch, "amd64")
        self.assertEqual(plan.storage.selected_disk_path, "/dev/vda")
        self.assertEqual(
            plan.artifacts.digests, upstream.pinned_digests("cloudimg", "amd64")
        )
        self.assertFalse(plan.target.effective_skip_kexec)
        self.assertRegex(" ".join(plan.warnings), "--allow-cloud-metadata")

    def test_kernel_and_firmware_policy(self):
        for changes, message in (
            ({"kexec_load_disabled": 1}, "until a reboot; boot the provider's rescue"),
            ({"lockdown": "integrity"}, "lockdown is integrity"),
            ({"secure_boot": True}, "Secure Boot, and the installed GRUB"),
        ):
            with self.subTest(changes):
                self.assert_blocked(make_plan(**changes), message)

    def test_skip_kexec_needs_a_root_in_memory(self):
        options = PlanOptions(skip_kexec=True)
        mounted = disk("/dev/vda", 40, mountpoints=["/"])
        self.assert_blocked(
            make_plan(options, lsblk_json=lsblk(mounted)),
            r"\(ext4 on /dev/vda1\) lives on /dev/vda",
        )
        rescue = {"in_rescue_mode": True, "root_fstype": "overlay"}
        plan = make_plan(options, **rescue)
        self.assertTrue(plan.ready and plan.target.effective_skip_kexec)
        self.assert_blocked(
            make_plan(options, site_facts(missing_rescue_commands=("jq",)), **rescue),
            "lacks jq; .*apt-get install",
        )
        self.assert_blocked(
            make_plan(options, free_tmpfs_mib=8, **rescue), "/run has 8 MiB"
        )

    def test_a_locked_rescue_system_installs_without_kexec(self):
        plan = make_plan(kexec_load_disabled=1, in_rescue_mode=True)
        self.assertTrue(plan.ready)
        self.assertTrue(plan.target.effective_skip_kexec)
        usable = make_plan(in_rescue_mode=True)
        self.assertFalse(usable.target.effective_skip_kexec)
        self.assertRegex(" ".join(usable.warnings), "already runs from memory")

    def test_memory_and_staging_space(self):
        self.assert_blocked(make_plan(ram_mib=1000), "needs 1800 MiB")
        self.assertRegex(" ".join(make_plan(ram_mib=2000).warnings), "is little")
        cramped = site_facts(scratch_mib={"/run": 50})
        self.assert_blocked(make_plan(facts=cramped, free_tmpfs_mib=50), "staging")

    def test_downloads_that_the_target_cannot_make(self):
        facts = site_facts(artifact_urls={"t3os_tarball": None})
        self.assert_blocked(
            make_plan(facts=facts),
            "cannot download cloudimg_squashfs, t3os_tarball; use --upload-artifacts",
        )
        plan = make_plan(PlanOptions(upload_artifacts=True), facts)
        self.assertTrue(plan.ready)
        self.assertTrue(plan.artifacts.requires_upload_fallback)
        self.assert_blocked(
            make_plan(
                PlanOptions(upload_artifacts=True, artifact_mode="layer"),
                facts,
                ram_mib=4096,
            ),
            "keeps 4001 MiB in memory",
        )

    def test_a_missing_package_archive_needs_a_deb_cache(self):
        sources = machine_probe()["reachability"] | {"ubuntu_archive": UNREACHABLE}
        self.assert_blocked(make_plan(reachability=sources), "use --deb-cache")
        self.assertTrue(
            make_plan(PlanOptions(deb_cache=True), reachability=sources).ready
        )

    def test_blocked_installers_are_announced_unless_first_boot_is_deferred(self):
        sources = machine_probe()["reachability"] | {"chatgpt_codex": UNREACHABLE}
        warned = make_plan(reachability=sources)
        self.assertTrue(warned.ready)
        self.assertRegex(" ".join(warned.warnings), "installers of Codex")
        deferred = make_plan(PlanOptions(offline_firstboot=True), reachability=sources)
        self.assertNotRegex(" ".join(deferred.warnings), "installers of")

    def test_architecture_limits(self):
        facts = site_facts()
        plan = make_plan(arch="aarch64")
        self.assertEqual(plan.target.arch, "arm64")
        self.assert_blocked(plan, "not yet supported for destructive installs")
        self.assert_blocked(
            make_plan(PlanOptions(artifact_mode="layer"), facts, arch="aarch64"),
            "only for amd64",
        )
        self.assert_blocked(
            make_plan(PlanOptions(kernel_profile="hardware-edge"), arch="aarch64"),
            "hardware-edge exists only for amd64",
        )
        with self.assertRaisesRegex(PreflightError, "unsupported architecture"):
            make_plan(arch="riscv64")

    def test_rescue_command_list_includes_unsquashfs_for_cloudimg(self):
        from t3os_anywhere.planner import required_rescue_commands

        self.assertIn("unsquashfs", required_rescue_commands("cloudimg"))
        self.assertNotIn("unsquashfs", required_rescue_commands("layer"))

    def test_network_and_storage_refusals_reach_the_plan(self):
        two = lsblk(disk("/dev/vda", 40), disk("/dev/vdb", 40))
        plan = make_plan(
            lsblk_json=two, by_id_links=links("/dev/vda", "/dev/vdb"), ssh_connection=""
        )
        self.assertIsNone(plan.storage)
        self.assertIsNone(plan.network)
        self.assert_blocked(plan, "SSH_CONNECTION.*choose it with --disk")

    def test_a_requested_ssh_port_warns_only_when_forwarding_must_change(self):
        same, forwarded = (
            build_plan(
                Endpoint("root", "203.0.113.9", 40022),
                PlanOptions(ssh_port=port),
                machine_probe(),
                site_facts(),
            )
            for port in (22, 2222)
        )
        self.assertNotRegex(" ".join(same.warnings), "forwarded")
        self.assertEqual(forwarded.network.ssh_listen_port, 2222)
        self.assertRegex(" ".join(forwarded.warnings), "2222 must be forwarded too")

    def test_the_probe_contract_is_enforced(self):
        self.assertEqual(validate_probe(machine_probe())["arch"], "x86_64")
        for changes, message in (
            ({"ram_mib": "3900"}, "ram_mib has type str"),
            ({"ram_mib": True}, "ram_mib has type bool"),
            ({"reachability": {}}, "missing reachability.t3_codes"),
        ):
            with (
                self.subTest(changes),
                self.assertRaisesRegex(PreflightError, message),
            ):
                validate_probe(machine_probe(**changes))
        with self.assertRaisesRegex(PreflightError, "missing arch"):
            validate_probe({})

    def test_preflight_asks_the_target_and_changes_nothing(self):
        squashfs = upstream.cloudimg_artifact("squashfs", "amd64")

        def answer_urls(remote, payload):
            text = payload.decode()
            self.assertIn(
                f"check cloudimg_squashfs {squashfs.candidate_urls()[0]}", text
            )
            return (
                f"t3os_tarball {upstream.T3OS_TARBALL_URL}\n"
                f"cloudimg_squashfs {squashfs.url}\n"
            )

        client = FakeClient(
            (
                (r"check cloudimg", answer_urls),
                (r"df -Pm", "/var/tmp 9000\n/run 700\n/etc 5\n"),
                (r"preflight|reachability", json.dumps(machine_probe())),
            )
        )
        check = preflight(client, PlanOptions())
        self.assertTrue(check.plan.ready)
        self.assertTrue(
            any(upstream.T3OS_TARBALL_URL in remote for remote in client.commands())
        )
        self.assertEqual(check.facts.scratch_mib, {"/var/tmp": 9000, "/run": 700})
        self.assertEqual(check.facts.best_scratch(), ("/var/tmp", 9000))
        self.assertEqual(check.facts.artifact_urls["cloudimg_squashfs"], squashfs.url)
        self.assertEqual(check.facts.missing_rescue_commands, ())

    def test_missing_sudo_is_explained(self):
        client = FakeClient(
            ((r".", (1, "", "sudo: a password is required")),), user="ubuntu"
        )
        with self.assertRaisesRegex(PreflightError, "ubuntu needs passwordless sudo"):
            preflight(client, PlanOptions())


class Handoff(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def key(self):
        return installer.generate_keypair(self.root, "installed", "t3os")

    def test_the_worker_configuration_matches_the_worker(self):
        plan = make_plan()
        mirror = "http://mirror.test/x"
        config = build_worker_config(
            plan, {"cloudimg_squashfs": mirror}, {"a.deb": "0" * 64}
        )
        self.assertEqual(config["mode"], "remote")
        self.assertEqual(config["build_id"], plan.plan_id)
        self.assertEqual(config["artifacts"]["cloudimg_squashfs"]["url"], mirror)
        self.assertEqual(
            config["artifacts"]["t3os_tarball"],
            {
                "url": upstream.T3OS_TARBALL_URL,
                "sha256": upstream.T3OS_TARBALL_SHA256,
                "filename": "t3os.tar.gz",
            },
        )
        self.assertEqual(
            config["storage"]["selected_disk_by_id"][:16], "/dev/disk/by-id/"
        )
        self.assertEqual(config["profile"]["t3os_user"], "t3os")
        self.assertEqual(config["installed_port"], 22)
        self.assertEqual(config["deb_digests"], {"a.deb": "0" * 64})
        self.assertEqual(
            config["patches"],
            [patch.to_dict() for patch in file_patches("vps", "lts")],
        )
        worker = script_asset("target_worker.sh").decode()
        for name in (
            *("storage", "profile", "build_id", "artifacts", "upload_dir"),
            "patches",
        ):
            with self.subTest(name):
                self.assertIn(f".{name}", worker)

    def test_the_payload_holds_private_files_with_private_modes(self):
        key = self.key()
        payload = build_payload(make_plan(), (OPERATOR_KEY,), key)
        self.assertEqual(
            {name: oct(mode) for name, (mode, _) in payload.items()},
            {
                "60-t3os-anywhere.yaml": "0o600",
                "99-disable-network-config.cfg": "0o644",
                "firewall.nft": "0o644",
                "authorized_keys": "0o600",
                "ssh_host_ed25519_key": "0o600",
                "ssh_host_ed25519_key.pub": "0o644",
            },
        )
        self.assertEqual(payload["authorized_keys"][1].decode(), f"{OPERATOR_KEY}\n")
        self.assertEqual(payload["ssh_host_ed25519_key"][1], key.private_bytes)
        mixed = build_payload(
            make_plan(**{k: json.dumps(v) for k, v in RFC5549.items()}),
            (OPERATOR_KEY,),
            key,
        )
        self.assertIn(b"Gateway=fe80::1", mixed["rfc5549.conf"][1])

    def test_a_plan_for_other_artifacts_cannot_be_handed_over(self):
        saved = older_plan()
        with self.assertRaisesRegex(PlanDrift, r"t3os v0\.0\.1\).*make a new plan"):
            build_worker_config(saved, {})
        self.assertEqual(
            plan_drift(saved, make_plan()), ["the pinned artifact t3os_tarball changed"]
        )

    def test_a_blocked_plan_cannot_be_handed_over(self):
        plan = install_plan(storage=None, network=None, blockers=("x",))
        with self.assertRaises(ModelError):
            build_worker_config(plan, {})
        with self.assertRaises(ModelError):
            build_payload(plan, (OPERATOR_KEY,), self.key())

    def test_the_archive_unpacks_to_the_expected_folder(self):
        data = build_workspace_archive({"mode": "remote"}, {"x": (0o600, b"1")})
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            members = {item.name: item for item in archive.getmembers()}
            config = json.load(archive.extractfile("config.json"))
        self.assertEqual(config, {"mode": "remote"})
        self.assertEqual(members["payload/x"].mode, 0o600)
        self.assertEqual(members["scripts/target_worker.sh"].mode, 0o700)
        self.assertTrue(members["payload"].isdir() and members["scripts"].isdir())

    def test_ports_follow_the_forwarding(self):
        plan = install_plan()
        self.assertEqual(installed_external_port(plan, 22), 22)
        moved = install_plan(network=topology(ssh_listen_port=2222))
        self.assertEqual(installed_external_port(moved, 22), 2222)
        self.assertEqual(rescue_listen_port(40022, 22, None), (40022, 22))
        self.assertEqual(rescue_listen_port(40022, 22, 40022), (40022, 22))
        self.assertEqual(rescue_listen_port(22, 22, 2200), (2200, 2200))

    def test_drift_between_plan_and_target(self):
        saved = make_plan()
        self.assertEqual(plan_drift(saved, make_plan()), [])
        peer = "198.51.100.99 1 203.0.113.9 22"
        self.assertEqual(plan_drift(saved, make_plan(ssh_connection=peer)), [])
        for changes, message in (
            ({"boot_id": NEW_BOOT}, "restarted"),
            ({"firmware": "bios"}, "target.firmware"),
            ({"lsblk_json": lsblk(disk("/dev/vda", 80))}, "storage.disk_bytes"),
            ({"dns_servers": ["1.1.1.1"]}, "network configuration"),
            ({"kexec_load_disabled": 1}, "new blocker"),
        ):
            with self.subTest(changes):
                self.assertRegex(
                    " ".join(plan_drift(saved, make_plan(**changes))), message
                )

    def test_a_saved_plan_gives_back_its_options(self):
        options = PlanOptions(
            ssh_port=2222,
            network_profile="lan",
            user="agent",
            hostname="box",
            install_ping=False,
            deadman_timeout_sec=600,
            offline_firstboot=True,
        )
        plan = make_plan(options)
        restored = options_from_plan(plan, False, False)
        self.assertEqual(restored.profile(), plan.profile)
        self.assertEqual(restored.ssh_port, 2222)
        self.assertEqual(restored.disk, plan.storage.selected_disk_by_id)
        self.assertEqual(plan_drift(plan, make_plan(restored)), [])

    def test_deb_files_are_hashed_and_named_safely(self):
        with self.assertRaisesRegex(ModelError, "holds no .deb"):
            deb_digests(self.root)
        (self.root / "grub-pc_2.14-1_amd64.deb").write_bytes(b"x")
        self.assertEqual(list(deb_digests(self.root)), ["grub-pc_2.14-1_amd64.deb"])
        (self.root / "a b.deb").write_bytes(b"x")
        with self.assertRaisesRegex(ModelError, "unsupported file name"):
            deb_digests(self.root)


class Credentials(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def load(self, text, tags=None):
        path = self.root / "key"
        path.write_text(text)
        return TailscaleCredential.load(path, tags)

    def test_an_auth_key_keeps_its_tags_and_never_prints(self):
        credential = self.load("tskey-auth-example-NotARealKey\n")
        self.assertEqual(credential.tags, None)
        self.assertNotIn("NotARealKey", repr(credential))
        self.assertNotIn("NotARealKey", f"{credential}")

    def test_an_oauth_secret_gets_a_tag(self):
        credential = self.load("tskey-client-example-NotARealKey")
        self.assertEqual(credential.tags, "tag:box")
        self.assertTrue(credential.key.endswith("?ephemeral=false&preauthorized=true"))

    def test_other_content_is_refused_without_repeating_it(self):
        with self.assertRaises(ModelError) as caught:
            self.load("hunter2-wrong-file")
        self.assertNotIn("hunter2", str(caught.exception))

    def test_exactly_one_key_source(self):
        for arguments in ({}, {"github_user": "a", "copy_authorized_keys": True}):
            with self.subTest(arguments), self.assertRaises(ModelError):
                KeySource(**arguments)

    def test_copied_keys_drop_restricted_entries(self):
        text = f'# me\n{OPERATOR_KEY}\ncommand="x" {OPERATOR_KEY}\n'
        client = FakeClient(((r"authorized_keys", text),))
        stream = io.StringIO()
        source = KeySource(copy_authorized_keys=True)
        self.assertEqual(source.load(client, Reporter(True, stream)), (OPERATOR_KEY,))
        self.assertIn("skipped 1", stream.getvalue())


class WorkerProtocol(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "scripts").mkdir()
        (self.root / "config.json").write_text("{}")

    def shell(self, script, *arguments):
        return subprocess.run(
            ["sh", "-s", "--", str(self.root), *arguments],
            input=script.encode(),
            capture_output=True,
            timeout=20,
            check=True,
        ).stdout

    def poll(self, offset=1):
        return parse_worker_poll(self.shell(installer.POLL_SCRIPT, str(offset)))

    def wait_for(self, accept):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            snapshot = self.poll()
            if accept(snapshot):
                return snapshot
            time.sleep(0.05)
        self.fail(f"the worker never reached the state: {snapshot}")

    def launch(self, body):
        (self.root / "scripts/target_worker.sh").write_text(body)
        return self.shell(installer.LAUNCH_SCRIPT).decode().strip()

    @unittest.skipUnless(shutil.which("setsid"), "setsid is not installed")
    def test_a_worker_survives_its_ssh_session_and_reports(self):
        gate = self.root / "gate"
        body = (
            'dir=$(dirname "$1")\n'
            """printf '{"phase": "rootfs",\\n "state": "running"}' >"$dir/status.json"\n"""
            f'echo "first grün"\nwhile [ ! -e {gate} ]; do sleep 0.05; done\n'
            """printf '{"phase": "finalize", "state": "done"}' >"$dir/status.json"\n"""
            "echo last\n"
        )
        self.assertEqual(self.launch(body), "started")
        running = self.wait_for(
            lambda item: item.status.get("state") == "running" and item.log
        )
        self.assertTrue(running.alive)
        self.assertEqual(running.exit_code, None)
        self.assertEqual(running.log.decode(), "first grün\n")
        self.assertEqual(self.shell(installer.LAUNCH_SCRIPT).decode().strip(), "live")
        gate.touch()
        done = self.wait_for(lambda item: not item.alive and item.exit_code is not None)
        self.assertEqual((done.exit_code, done.status["state"]), (0, "done"))
        self.assertEqual(self.poll(len(running.log) + 1).log, b"last\n")

    @unittest.skipUnless(shutil.which("setsid"), "setsid is not installed")
    def test_a_restart_forgets_the_old_failure(self):
        self.assertEqual(self.launch("exit 3"), "started")
        failed = self.wait_for(lambda item: item.exit_code is not None)
        self.assertEqual(failed.exit_code, 3)
        (self.root / "status.json").write_text('{"state": "failed"}')
        self.assertEqual(self.launch("sleep 30"), "started")
        snapshot = self.poll()
        pid = int((self.root / "worker.pid").read_text())
        self.addCleanup(os.killpg, pid, signal.SIGKILL)
        self.assertEqual((snapshot.exit_code, snapshot.status), (None, {}))

    def test_a_lost_working_directory_is_visible(self):
        shutil.rmtree(self.root / "scripts")
        script = installer.POLL_SCRIPT.replace("dir=$1", "dir=$1/gone")
        self.assertFalse(parse_worker_poll(self.shell(script, "1")).present)

    def test_garbage_is_not_mistaken_for_progress(self):
        for output in (b"", b"bash: no such file\n", b"present 1\n"):
            with self.subTest(output), self.assertRaises(InstallError):
                parse_worker_poll(output)
        torn = parse_worker_poll(b'present 1 - 0 4\n{"ph\nlog')
        self.assertEqual((torn.status, torn.log), ({}, b"log"))


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class ScriptedInstaller(Installer):
    machines = None

    def client(self, role):
        return self.machines[role]


def poll_reply(phase, state, alive=True, disarmed=True, log="", rc="-"):
    status = json.dumps({"phase": phase, "state": state, "error": "boom"})
    header = f"present {int(alive)} {rc} {int(disarmed)} {len(status)}"
    return f"{header}\n{status}\n{log}"


class InstallFlow(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.clock = FakeClock()
        self.stores = 0
        self.stream = io.StringIO()

    def installer(self, plan=None, facts=None, **machines):
        plan = plan or install_plan(profile=profile(offline_firstboot=True))
        settings = ApplySettings(
            original_known_hosts=None,
            identity=None,
            ssh_options=(),
            rescue_port=22,
            rescue_listen_port=22,
            installed_port=22,
            upload_artifacts=False,
            deb_cache=None,
            kexec_initrd=None,
            cache_dir=str(self.root / "cache"),
            tailscale_authkey_file=None,
            tailscale_tags=None,
            tailscale_preboot_key=False,
        )
        self.stores += 1
        store = StateStore(self.root / f"state-{self.stores}")
        state = store.create(plan, settings)
        result = ScriptedInstaller(
            state,
            plan,
            settings,
            (OPERATOR_KEY,),
            facts or site_facts(),
            Reporter(True, self.stream),
            self.clock.sleep,
            self.clock,
        )
        result.machines = machines
        return result

    def follow(self, *replies, **changes):
        remaining = list(replies)

        def poll(remote, payload):
            self.offsets.append(int(remote.rsplit(" ", 1)[1]))
            return remaining.pop(0)

        self.offsets = []
        flow = self.installer(**changes)
        flow.follow_worker(FakeClient(((r"worker\.log", poll),)))
        return flow

    def test_the_log_is_followed_through_a_broken_connection(self):
        flow = self.follow(
            poll_reply("partition", "running", log="one\n"),
            (255, "", "connection reset"),
            poll_reply("rootfs", "running", log="two\n"),
            poll_reply("finalize", "done", alive=False, rc="0"),
        )
        self.assertEqual(self.offsets, [1, 5, 5, 9])
        self.assertEqual(flow.state.worker_log.read_text(), "one\ntwo\n")
        self.assertEqual(flow.state.read()["worker_phase"], "finalize")

    def test_a_failure_says_whether_the_disk_was_touched(self):
        for disarmed, message in (
            (True, r"phase rootfs: boom; the disk is partly written.*--resume 2026"),
            (False, "nothing was erased and the machine returns"),
        ):
            with (
                self.subTest(disarmed=disarmed),
                self.assertRaisesRegex(InstallError, message),
            ):
                self.follow(
                    poll_reply("rootfs", "failed", alive=False, disarmed=disarmed)
                )

    def test_a_vanished_worker_is_a_failure(self):
        with self.assertRaisesRegex(InstallError, "working directory is gone"):
            self.follow("missing 0 - 0 0\n")
        with self.assertRaisesRegex(InstallError, "boom"):
            self.follow(poll_reply("rootfs", "running", alive=False, rc="137"))

    def test_a_long_outage_ends_with_a_way_back(self):
        silence = [(255, "", "timed out")] * 400
        with self.assertRaisesRegex(InstallError, "lost the machine.*--resume"):
            self.follow(*silence)
        self.assertLess(self.clock.now, 700)

    def test_a_rejected_kexec_uses_a_complete_rescue_system(self):
        rescue = install_plan(
            target=install_plan().target.replace(in_rescue_mode=True),
            profile=profile(offline_firstboot=True),
        )
        original = FakeClient(((r"boot_id", BOOT_ID),))

        def refuse(client):
            raise installer.kexec.KexecError("signature")

        flow = self.installer(rescue, original=original)
        flow.start_kexec = refuse
        self.assertIs(flow.enter_rescue(), original)
        self.assertTrue(flow.state.read()["skip_kexec"])
        lacking = self.installer(
            rescue, site_facts(missing_rescue_commands=("jq",)), original=original
        )
        lacking.start_kexec = refuse
        with self.assertRaisesRegex(InstallError, "lacks jq, so nothing was changed"):
            lacking.enter_rescue()
        ordinary = self.installer(original=original)
        ordinary.start_kexec = refuse
        with self.assertRaises(installer.kexec.KexecError):
            ordinary.enter_rescue()

    def test_a_plan_for_other_artifacts_stops_before_the_rescue_system(self):
        original = FakeClient()
        flow = self.installer(older_plan())
        with (
            mock.patch.object(flow, "prepare_boot_files") as prepare,
            self.assertRaisesRegex(PlanDrift, "the plan pins other artifacts"),
        ):
            flow.start_kexec(original)
        prepare.assert_not_called()
        self.assertEqual(original.calls, [])

    def test_a_cached_stale_worker_config_is_refused_and_running_worker_still_reattaches(
        self,
    ):
        original = FakeClient()
        flow = self.installer(older_plan())
        (flow.state.directory / "worker-config.json").write_text(
            json.dumps(
                {
                    "mode": "remote",
                    "upstream_tag": "v0.0.1",
                    "upstream_commit": "0" * 40,
                    "artifacts": {},
                }
            )
        )
        with (
            mock.patch.object(flow, "prepare_boot_files") as prepare,
            self.assertRaisesRegex(PlanDrift, "the plan pins other artifacts"),
        ):
            flow.start_kexec(original)
        prepare.assert_not_called()
        drifted_rescue = make_plan()
        drifted_rescue = drifted_rescue.replace(
            artifacts=drifted_rescue.artifacts.replace(
                digests={
                    **drifted_rescue.artifacts.digests,
                    "cloudimg_vmlinuz": "0" * 64,
                },
            ),
            plan_digest="",
        )
        rescue_flow = self.installer(drifted_rescue)
        with (
            mock.patch.object(rescue_flow, "prepare_boot_files") as prepare,
            self.assertRaisesRegex(PlanDrift, "the plan pins other artifacts"),
        ):
            rescue_flow.start_kexec(original)
        prepare.assert_not_called()
        cached_old_schema = self.installer()
        (cached_old_schema.state.directory / "worker-config.json").write_text(
            json.dumps(
                {
                    "mode": "remote",
                    "upstream_tag": cached_old_schema.plan.artifacts.upstream_tag,
                    "upstream_commit": cached_old_schema.plan.artifacts.upstream_commit,
                    "artifacts": {},
                }
            )
        )
        with self.assertRaisesRegex(PlanDrift, "cached worker configuration"):
            cached_old_schema.worker_config()
        live = FakeClient(((r"worker\.pid", "present 1 - 1 2\n{}\n"),))
        flow.start_worker(live)
        self.assertEqual(len(live.calls), 1)

    def test_the_rescue_system_proves_itself_with_the_token(self):
        flow = self.installer()
        token = flow.state.secret("install-token", lambda: "ab" * 32)
        good = FakeClient(((r"install-token", f"{token}\n"), (r"boot_id", RESCUE_BOOT)))
        self.assertTrue(flow.is_rescue(good))
        with self.assertRaisesRegex(InstallError, "another install token"):
            flow.is_rescue(FakeClient(((r"install-token", "cd" * 32),)))
        flow.machines = {"rescue": good}
        self.assertIs(flow.wait_for_rescue(FakeClient()), good)
        self.assertEqual(flow.state.phase, Phase.RESCUE_READY)

    def test_a_dead_rescue_system_ends_in_the_original_one(self):
        silent = FakeClient(((r".", (255, "", "timed out")),))
        original = FakeClient(((r"boot_id", NEW_BOOT),))
        flow = self.installer(rescue=silent)
        with self.assertRaisesRegex(InstallError, "returned the machine.*nothing was"):
            flow.wait_for_rescue(original)
        self.assertTrue(flow.state.read()["returned_to_original"])
        with self.assertRaisesRegex(InstallError, "start a new apply"):
            self.save_and_resume(flow)
        lost = self.installer(rescue=silent)
        with self.assertRaisesRegex(InstallError, "did not return"):
            lost.wait_for_rescue(silent)

    def save_and_resume(self, flow):
        installer.save_facts(flow.state, flow.facts)
        (flow.state.directory / "authorized_keys").write_text(f"{OPERATOR_KEY}\n")
        return installer.resume(
            flow.state.directory.parent, "latest", Reporter(True, self.stream)
        )

    def test_the_new_system_must_be_this_build(self):
        plan = install_plan()

        def answer(boot, build):
            return FakeClient(((r"build-id", f"{boot}\n{build}\n"),))

        flow = self.installer(plan)
        self.assertTrue(flow.is_installed_system(answer(NEW_BOOT, plan.plan_id)))
        self.assertFalse(flow.is_installed_system(answer(BOOT_ID, plan.plan_id)))
        flow.state.record(None, last_rescue_boot_id=RESCUE_BOOT)
        self.assertFalse(flow.is_installed_system(answer(RESCUE_BOOT, plan.plan_id)))
        with self.assertRaisesRegex(InstallError, "not this install"):
            flow.is_installed_system(answer(NEW_BOOT, "20250101T000000Z-00000000"))

    def test_first_boot_ends_with_its_final_restart(self):
        plan = install_plan()
        replies = [
            (255, "", "connection refused"),
            f"{plan.plan_id}\nInstalling packages\nrunning\n",
            f"{plan.plan_id}\nReady\nrunning\n",
            (255, "", "restarting"),
            f"{plan.plan_id}\nReady\nrestarted\n",
        ]
        flow = self.installer(plan)
        flow.wait_for_firstboot(FakeClient(((r"build-id", lambda *_: replies.pop(0)),)))
        self.assertEqual(replies, [])
        self.assertEqual(flow.state.phase, Phase.FIRSTBOOT_DONE)
        self.assertEqual(self.stream.getvalue().count("first boot: Ready"), 1)

    def test_a_tailscale_key_travels_on_standard_input_only(self):
        secret = "tskey-auth-example-NotARealKey"
        path = self.root / "key"
        path.write_text(secret)
        running = json.dumps(
            {"BackendState": "Running", "Self": {"DNSName": "box.tail.ts.net."}}
        )
        client = FakeClient(
            (
                (r"tailscale up", running),
                (r"tailscale status", '{"BackendState": "NeedsLogin"}'),
            )
        )
        flow = self.installer(install_plan())
        flow.settings = flow.settings.replace(
            tailscale_authkey_file=str(path), tailscale_tags="tag:box"
        )
        flow.join_tailscale(client)
        self.assertNotIn(secret, " ".join(client.commands()))
        self.assertEqual(client.calls[-1][1], f"{secret}\n".encode())
        self.assertIn("--advertise-tags=tag:box ", client.commands()[-1])
        self.assertEqual(flow.state.read()["tailscale_name"], "box.tail.ts.net")
        for file in flow.state.directory.rglob("*"):
            if file.is_file():
                self.assertNotIn(secret.encode(), file.read_bytes(), file)
        self.assertNotIn(secret, self.stream.getvalue())

    def test_each_system_is_reached_with_its_own_pinned_key(self):
        flow = self.installer()
        flow.settings = flow.settings.replace(rescue_port=2200, installed_port=2222)
        plan_id = flow.plan.plan_id
        for role, user, port in (("rescue", "root", 2200), ("installed", "t3os", 2222)):
            with self.subTest(role):
                client = Installer.client(flow, role)
                self.assertEqual(client.endpoint, Endpoint(user, "203.0.113.9", port))
                self.assertEqual(client.policy.alias, f"t3os-{role}-{plan_id}")
                self.assertEqual(client.policy.algorithms, "ssh-ed25519")
        original = Installer.client(flow, "original")
        self.assertEqual(
            (original.policy.alias, original.policy.algorithms), (None, None)
        )
        lines = flow.state.known_hosts.read_text().splitlines()
        self.assertEqual(
            [line.split()[0] for line in lines],
            [
                f"t3os-rescue-{plan_id}",
                f"t3os-installed-{plan_id},[203.0.113.9]:2222",
            ],
        )
        self.assertNotEqual(lines[0].split()[2], lines[1].split()[2])

    def test_resume_repeats_a_restart_that_never_happened(self):
        plan = install_plan(profile=profile(offline_firstboot=True))
        provider = plan.replace(
            target=plan.target.replace(in_rescue_mode=True, effective_skip_kexec=True),
            plan_digest="",
        )
        mismatch = HostKeyMismatch("another host key", 255, "")
        for chosen, role in ((plan, "rescue"), (provider, "original")):
            for running, expected in ((True, 1), (False, 0)):
                with self.subTest(role=role, running=running):
                    flow = self.installer(chosen)
                    token = flow.state.secret("install-token", lambda: "ab" * 32)
                    boot = BOOT_ID if role == "original" else RESCUE_BOOT
                    replies = (
                        (r"systemctl reboot", ""),
                        (r"install-token", token),
                        (r"boot_id", boot),
                    )
                    client = FakeClient(replies if running else ((r".", mismatch),))
                    flow.machines = {role: client}
                    flow.state.record(Phase.REBOOT_REQUESTED)
                    flow.repeat_lost_reboot()
                    restarts = [
                        payload
                        for _, payload, _ in client.calls
                        if payload and b"systemctl reboot" in payload
                    ]
                    self.assertEqual(len(restarts), expected)

    def test_private_host_keys_are_deleted_once_the_new_system_answers(self):
        flow = self.installer()
        pinned = flow.state.host_key("installed").public_line
        flow.state.host_key("rescue")
        client = FakeClient(
            (
                (r"build-id", f"{NEW_BOOT}\n{flow.plan.plan_id}\n"),
                (r"boot_id", NEW_BOOT),
            )
        )
        flow.machines = {"installed": client}
        flow.wait_for_installed_system()
        private = [
            item.name
            for item in flow.state.directory.iterdir()
            if b"PRIVATE KEY" in item.read_bytes()
        ]
        self.assertEqual(private, [])
        Installer.client(flow, "installed")
        self.assertIn(
            pinned.split()[1], flow.state.known_hosts.read_text(), "the pin is kept"
        )

    def test_the_result_tells_how_to_log_in(self):
        flow = self.installer()
        verified = verifier.VerificationReport(
            True, (), verifier.DoctorRun(False, None)
        )
        client = FakeClient()
        with mock.patch.object(verifier, "verify", return_value=verified):
            result = flow.finish(client, Phase.DEFERRED)
        self.assertEqual(result.status, "installed_offline_deferred")
        self.assertEqual(flow.state.phase, Phase.DEFERRED)
        self.assertEqual(
            result.ssh_command,
            f"ssh -p 22 -o UserKnownHostsFile={flow.state.known_hosts} "
            "-o HostKeyAlgorithms=ssh-ed25519 root@203.0.113.9",
        )
        failed = verifier.VerificationReport(
            True,
            (verifier.CheckResult("x", verifier.CheckStatus.FAIL, "broken"),),
            verifier.DoctorRun(False, None),
        )
        with (
            mock.patch.object(verifier, "verify", return_value=failed),
            self.assertRaises(verifier.VerificationFailed),
        ):
            self.installer().finish(client, Phase.DEFERRED)

    def test_a_finished_disk_is_not_written_twice(self):
        flow = self.installer()
        flow.state.record(Phase.DISK_WRITTEN)
        flow.write_disk(FakeClient())
        worker_done = FakeClient(
            ((r"worker\.log", poll_reply("finalize", "done", alive=False, rc="0")),)
        )
        flow.state.record(Phase.WORKER_STARTED)
        flow.write_disk(worker_done)
        self.assertEqual(flow.state.phase, Phase.DISK_WRITTEN)
        self.assertFalse(any("tar -xf" in item for item in worker_done.commands()))

    def test_uploads_extend_the_dead_man_timer(self):
        flow = self.installer()
        self.assertEqual(flow.deadman_seconds(10 * 1024 * 1024), 300)
        debs = self.root / "debs"
        debs.mkdir()
        with (debs / "a.deb").open("wb") as stream:
            stream.truncate(GIB)
        flow.settings = flow.settings.replace(deb_cache=str(debs))
        self.assertEqual(flow.deadman_seconds(2 * 1024 * 1024), 300 + 1024)
        self.assertEqual(flow.deadman_seconds(1), 300 + 4096)


class InstallRecords(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = StateStore(Path(folder.name) / "state")
        self.settings = ApplySettings(
            *(None, None, ()), 22, 22, 22, False, *(None, None), "/c", None, None, False
        )

    def test_records_are_private_and_found_again(self):
        plan = install_plan()
        state = self.store.create(plan, self.settings)
        self.assertEqual(stat.S_IMODE(state.directory.stat().st_mode), 0o700)
        for file in state.directory.iterdir():
            if file.name != "journal.jsonl":
                self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600, file)
        self.assertEqual(self.store.open("latest").load_plan(), plan)
        self.assertEqual(self.store.open(plan.plan_id).load_settings(), self.settings)
        for name in ("missing", "../state"):
            with self.subTest(name), self.assertRaises(ModelError):
                self.store.open(name)

    def test_verify_finds_the_newest_install_that_restarted(self):
        self.assertIsNone(self.store.for_host("203.0.113.9"))
        older = install_plan(plan_id="20261224T120000Z-0a1b2c3d")
        self.store.create(older, self.settings).record(Phase.VERIFIED)
        self.store.create(install_plan(), self.settings)
        found = self.store.for_host("203.0.113.9")
        self.assertEqual(found.load_plan().plan_id, older.plan_id)
        self.assertIsNone(self.store.for_host("203.0.113.10"))

    def test_one_install_has_one_operator(self):
        state = self.store.create(install_plan(), self.settings)
        with (
            state.lock(),
            self.assertRaisesRegex(InstallError, "another t3os-anywhere"),
            state.lock(),
        ):
            pass

    def test_a_relative_state_folder_becomes_absolute(self):
        self.assertEqual(StateStore(Path("state")).root, Path.cwd() / "state")

    def test_phases_are_ordered(self):
        self.assertTrue(Phase.INSTALLED.reached(Phase.REBOOT_REQUESTED))
        self.assertFalse(Phase.RESCUE_READY.reached(Phase.DISK_WRITTEN))

    def test_tailscale_settings_need_a_key(self):
        for changes in (
            {"tailscale_tags": "tag:box"},
            {"tailscale_preboot_key": True},
            {"tailscale_authkey_file": "/k", "tailscale_tags": "box; id"},
        ):
            with self.subTest(changes), self.assertRaises(ModelError):
                self.settings.replace(**changes)


if __name__ == "__main__":
    unittest.main()
