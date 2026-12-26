from __future__ import annotations

import contextlib
import getpass
import io
import json
import os
import pwd
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import ModuleType
from unittest import mock

from test_kexec import OPERATOR_KEY, FakeClient
from test_models import install_plan, profile
from test_planner import machine_probe, make_plan, site_facts
from test_storage import disk, links, lsblk
from test_verifier import doctor, healthy, report

from t3os_anywhere import cli, installer, planner, upstream, verifier
from t3os_anywhere.models import InstallPlan, ModelError
from t3os_anywhere.ssh import (
    PINNED_KEY_ALGORITHM,
    Endpoint,
    HostKeyMismatch,
    HostKeyPolicy,
    SshClient,
    SshConnectionError,
    SshError,
    generate_keypair,
    install_command,
    operator_key_identities,
    parse_authorized_keys,
    parse_target,
    permitted_key_type,
    pin_host_key,
    require_operator_access,
    validate_ssh_options,
)


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


class TemporaryFolder(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def file(self, name, text=""):
        path = self.root / name
        path.write_text(text)
        return path


class CommandLine(TemporaryFolder):
    def test_the_specification_lists_every_command_and_default(self):
        spec = cli.get_cli_spec()
        self.assertEqual(
            json.loads(json.dumps(spec["subcommands"])), spec["subcommands"]
        )
        commands = spec["subcommands"]
        self.assertEqual(
            list(commands),
            ["plan", "apply", "verify", "build-kexec", "build-image", "vm-test"],
        )
        self.assertEqual(commands["verify"]["aliases"], ["doctor"])
        self.assertEqual(spec["exit_codes"].keys(), {0, 1, 2})
        defaults = {
            ("plan", "--port"): 22,
            ("apply", "--user"): "t3os",
            ("apply", "--deadman-timeout"): 300,
            ("apply", "--network-profile"): "vps",
            ("apply", "--kernel-profile"): "lts",
            ("apply", "--artifact-mode"): "cloudimg",
            ("apply", "--hostname-prefix"): "t3os",
            ("build-image", "--disk-size-gib"): 32,
            ("build-image", "--format"): "qcow2",
            ("build-kexec", "--arch"): "amd64",
        }
        for (command, flag), default in defaults.items():
            with self.subTest(command=command, flag=flag):
                self.assertEqual(commands[command]["flags"][flag]["default"], default)
        for name, command in commands.items():
            with self.subTest(name):
                self.assertIn("--json", command["flags"])
                for flag, entry in command["flags"].items():
                    self.assertTrue(entry["help"], flag)
        option = commands["apply"]["flags"]["--ssh-option"]
        self.assertTrue(option["repeatable"] and option["takes_value"])
        self.assertFalse(commands["apply"]["flags"]["--json"]["takes_value"])
        self.assertEqual(
            commands["plan"]["positionals"][0] | {"help": ""},
            {"name": "target", "required": True, "repeatable": False, "help": ""},
        )

    def test_plan_and_apply_share_every_install_option(self):
        commands = cli.get_cli_spec()["subcommands"]
        shared = set(commands["plan"]["flags"]) - {"--output"}
        self.assertLessEqual(shared, set(commands["apply"]["flags"]))

    def test_wrong_usage_exits_with_2(self):
        for argv in (
            (),
            ("install", "host"),
            ("plan",),
            ("plan", "host", "--port", "0"),
            ("plan", "host", "--deadman", "60"),
            ("plan", "host", "--deadman-timeout", "3"),
            ("plan", "host", "--network-profile", "wan"),
            ("build-image", "--disk-size-gib", "-1"),
        ):
            with self.subTest(argv):
                code, out, err = run_cli(*argv)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("usage: t3os-anywhere", err)

    def test_settings_are_checked_before_any_connection(self):
        keys = self.file("keys", OPERATOR_KEY)
        apply = ("apply", "root@203.0.113.9", "--ssh-keys-file", str(keys))
        cases = (
            (("plan", "-oProxyCommand=x@h"), "unrecognized|required|invalid"),
            (("plan", "host", "--user", "root"), "Ubuntu reserves"),
            (("plan", "host", "--artifact-base-url", "ftp://x"), "http or https"),
            (("plan", "host", "--ssh-option", "ProxyCommand=x"), "not allowed"),
            (("plan", "host", "--known-hosts", "/none"), "does not exist"),
            (("apply",), "needs a target"),
            (("apply", "host"), "choose exactly one"),
            ((*apply, "--github-user", "x"), "choose exactly one"),
            ((*apply, "--tailscale-tags", "tag:a"), "need --tailscale-authkey-file"),
            ((*apply, "--plan", "/none"), "--plan"),
            (("apply", "--resume", "latest", "--plan", "x"), "exclude each other"),
            (("apply", "--resume", "latest"), "no install is recorded"),
            (("verify", "host"), "pass --known-hosts"),
        )
        state = ("--state-dir", str(self.root / "state"))
        with mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no command may run")
        ):
            for argv, message in cases:
                with self.subTest(argv):
                    code, _, err = run_cli(argv[0], *state, *argv[1:])
                    self.assertEqual(code, 2, err)
                    self.assertRegex(err, message)

    def test_errors_are_json_on_standard_output_with_json(self):
        code, out, err = run_cli(
            "verify", "host", "--json", "--state-dir", str(self.root)
        )
        value = json.loads(out)
        self.assertEqual((code, value["exit_code"], value["status"]), (2, 2, "error"))
        self.assertEqual(value["kind"], "ModelError")
        self.assertIn(value["error"], err)

    def test_operational_errors_exit_with_1(self):
        for error in (
            SshConnectionError("lost", 255, ""),
            planner.PreflightError("bad probe"),
            installer.InstallError("stopped"),
            installer.PlanDrift("changed"),
            upstream.ArtifactUnavailable("no source"),
            OSError("disk full"),
            KeyboardInterrupt(),
        ):
            with (
                self.subTest(type(error).__name__),
                mock.patch.object(planner, "preflight", side_effect=error),
            ):
                code, out, _ = run_cli("plan", "host", "--json")
                self.assertEqual(code, 1)
                self.assertEqual(json.loads(out)["status"], "error")

    def test_the_module_runs_as_a_program(self):
        result = subprocess.run(
            [sys.executable, "-m", "t3os_anywhere", "--version"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertRegex(result.stdout, r"\At3os-anywhere \d+\.\d+\.\d+\n\Z")


class PlanCommand(TemporaryFolder):
    def run_plan(self, plan, *argv):
        self.options = []

        def preflight(client, options):
            self.options.append(options)
            return planner.Preflight(plan, machine_probe(), site_facts())

        with mock.patch.object(planner, "preflight", preflight):
            return run_cli("plan", "root@203.0.113.9", *argv)

    def test_the_plan_is_printed_and_saved(self):
        plan = make_plan()
        path = self.root / "deep/plan.json"
        code, out, _ = self.run_plan(plan, "--json", "--output", str(path))
        self.assertEqual(code, 0)
        self.assertEqual(InstallPlan.from_json(out), plan)
        self.assertEqual(InstallPlan.from_json(path.read_text()), plan)
        code, out, _ = self.run_plan(plan)
        self.assertEqual(code, 0)
        for text in ("erases    /dev/disk/by-id/", "SSH on port 22", "ready to apply"):
            with self.subTest(text):
                self.assertIn(text, out)

    def test_a_blocked_plan_exits_with_1_and_names_the_way_out(self):
        two = lsblk(disk("/dev/vda", 40), disk("/dev/vdb", 40))
        plan = make_plan(lsblk_json=two, by_id_links=links("/dev/vda", "/dev/vdb"))
        code, out, _ = self.run_plan(plan)
        self.assertEqual(code, 1)
        self.assertRegex(out, "BLOCKED .*choose it with --disk")
        self.assertTrue(out.endswith("not ready\n"))
        code, out, _ = self.run_plan(plan, "--json")
        self.assertEqual((code, len(json.loads(out)["blockers"])), (1, 1))

    def test_flags_reach_the_planner(self):
        environment = {"DO_NOT_TRACK": "1"}
        with mock.patch.dict(os.environ, environment):
            self.run_plan(
                make_plan(),
                *("--disk", "/dev/vdb", "--skip-kexec", "--ssh-port", "2222"),
                *("--network-profile", "lan", "--kernel-profile", "hardware-edge"),
                *("--deb-cache", str(self.root), "--offline-firstboot"),
                *("--hostname", "box", "--user", "agent"),
            )
        self.assertEqual(
            self.options[0],
            planner.PlanOptions(
                disk="/dev/vdb",
                deb_cache=True,
                skip_kexec=True,
                ssh_port=2222,
                network_profile="lan",
                kernel_profile="hardware-edge",
                user="agent",
                hostname="box",
                install_ping=False,
                offline_firstboot=True,
            ),
        )
        with mock.patch.dict(os.environ, {"DO_NOT_TRACK": "0"}):
            self.run_plan(make_plan())
            self.assertTrue(self.options[0].install_ping)
            self.run_plan(make_plan(), "--no-install-ping")
            self.assertFalse(self.options[0].install_ping)


class ApplyCommand(TemporaryFolder):
    RESULT = installer.InstallResult(
        "verified",
        "20261225T120000Z-0a1b2c3d",
        "203.0.113.9",
        "t3os",
        22,
        "20261225T120000Z-0a1b2c3d",
        "/state/known_hosts",
        "/state",
        "/state/vnc-password",
        "ssh -p 22 t3os@203.0.113.9",
        (),
        {"status": "verified", "checks": []},
    )

    def setUp(self):
        super().setUp()
        self.keys = self.file("keys", OPERATOR_KEY)
        self.argv = ("apply", "root@203.0.113.9", "--ssh-keys-file", str(self.keys))

    def test_a_request_is_complete(self):
        identity = self.file("id")
        with mock.patch.object(installer, "apply", return_value=self.RESULT) as apply:
            code, out, _ = run_cli(
                *self.argv,
                *("--identity", str(identity), "--rescue-port", "2200", "--json"),
                *("--state-dir", str(self.root / "s"), "--cache-dir", "/c"),
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), self.RESULT.to_dict())
        request = apply.call_args.args[0]
        self.assertEqual(str(request.client.endpoint), "root@203.0.113.9:22")
        self.assertEqual(request.client.identity, identity)
        self.assertEqual((request.rescue_port, request.plan), (2200, None))
        self.assertEqual(request.cache_dir, Path("/c"))
        self.assertEqual(request.state_dir, self.root / "s")

    def test_a_saved_plan_brings_its_own_settings(self):
        plan = make_plan(planner.PlanOptions(user="agent", network_profile="lan"))
        path = self.file("plan.json", plan.to_json())
        with mock.patch.object(installer, "apply", return_value=self.RESULT) as apply:
            code, _, err = run_cli(*self.argv, "--plan", str(path))
            self.assertEqual(code, 0, err)
            request = apply.call_args.args[0]
            self.assertEqual(request.plan, plan)
            self.assertEqual(request.options.user, "agent")
            self.assertEqual(request.options.network_profile, "lan")
            code, _, err = run_cli(
                *("apply", "root@203.0.113.10", "--plan", str(path)),
                *("--ssh-keys-file", str(self.keys)),
            )
        self.assertEqual(code, 2)
        self.assertIn("was made for root@203.0.113.9:22", err)

    def test_an_offline_install_is_not_called_verified(self):
        deferred = installer.InstallResult(
            **(vars(self.RESULT) | {"status": "installed_offline_deferred"})
        )
        with mock.patch.object(installer, "apply", return_value=deferred):
            code, out, _ = run_cli(*self.argv)
        self.assertEqual(code, 0)
        self.assertNotIn("verified", out)
        self.assertIn("first boot has not run", out)

    def test_failures_carry_their_evidence(self):
        blocked = make_plan(ssh_connection="")
        failed = verifier.VerificationFailed(report(healthy(day0=None)))
        for error, key in (
            (installer.BlockedPlan(blocked), "plan"),
            (failed, "verification"),
        ):
            with (
                self.subTest(key),
                mock.patch.object(installer, "apply", side_effect=error),
            ):
                code, out, _ = run_cli(*self.argv, "--json")
                self.assertEqual(code, 1)
                self.assertIn(key, json.loads(out))
                code, _, err = run_cli(*self.argv)
                self.assertEqual(code, 1)
        self.assertIn("storage.day0_snapshot", err)

    def test_apply_refuses_a_target_that_changed_since_the_plan(self):
        saved = make_plan()
        live = make_plan(firmware="bios")
        check = planner.Preflight(live, machine_probe(), site_facts())
        path = self.file("plan.json", saved.to_json())
        with mock.patch.object(planner, "preflight", return_value=check):
            code, _, err = run_cli(
                *self.argv,
                *("--plan", str(path), "--state-dir", str(self.root / "s")),
            )
        self.assertEqual(code, 1)
        self.assertIn("target.firmware changed", err)
        self.assertFalse((self.root / "s").exists())

    def test_apply_refuses_keys_that_would_lock_the_operator_out(self):
        check = planner.Preflight(make_plan(), machine_probe(), site_facts())
        own = generate_keypair(self.root, "own", "me").private_path
        with mock.patch.object(planner, "preflight", return_value=check):
            code, _, err = run_cli(
                *self.argv,
                *("--identity", str(own), "--state-dir", str(self.root / "s")),
                *("--ssh-option", "PubkeyAcceptedAlgorithms=ssh-ed25519"),
            )
        self.assertEqual(code, 2)
        self.assertIn("would lock you out", err)
        self.assertFalse((self.root / "s").exists())

    def test_resume_checks_that_the_target_matches(self):
        plan = install_plan()
        settings = installer.ApplySettings(
            *(None, None, ()), 22, 22, 22, False, *(None, None), "/c", None, None, False
        )
        installer.StateStore(self.root).create(plan, settings)
        state = ("--state-dir", str(self.root), "--resume", "latest")
        with mock.patch.object(installer, "resume", return_value=self.RESULT) as resume:
            self.assertEqual(run_cli("apply", *state)[0], 0)
            self.assertEqual(run_cli("apply", "root@203.0.113.9", *state)[0], 0)
            code, _, err = run_cli("apply", "root@203.0.113.10", *state)
        self.assertEqual((code, resume.call_count), (2, 2))
        self.assertIn("belongs to 203.0.113.9", err)


class VerifyCommand(TemporaryFolder):
    def verify(self, *argv, facts=None):
        self.seen = []

        def fake(client, expectations):
            self.seen.append((client, expectations))
            return verifier.evaluate(
                facts or healthy(),
                doctor(),
                verifier.ExternalProbe("skipped", "test"),
                expectations,
            )

        with mock.patch.object(verifier, "verify", fake):
            return run_cli(*argv, "--state-dir", str(self.root / "state"))

    def test_a_recorded_install_supplies_everything(self):
        plan = install_plan(profile=profile(t3os_user="agent"))
        settings = installer.ApplySettings(
            *(None, "/keys/id", ("Compression=yes",)),
            *(22, 22, 2222, False, None, None, "/c", None, None, False),
        )
        store = installer.StateStore(self.root / "state")
        state = store.create(plan, settings)
        state.record(installer.Phase.VERIFIED, last_rescue_boot_id="old-rescue")
        code, out, _ = self.verify("doctor", "203.0.113.9")
        self.assertEqual(code, 0)
        self.assertTrue(out.endswith("verified\n"))
        client, want = self.seen[0]
        self.assertEqual(client.endpoint, Endpoint("agent", "203.0.113.9", 2222))
        self.assertEqual(
            client.policy,
            HostKeyPolicy(
                state.known_hosts,
                f"t3os-installed-{plan.plan_id}",
                PINNED_KEY_ALGORITHM,
            ),
        )
        self.assertEqual(client.identity, Path("/keys/id"))
        self.assertEqual(want.build_id, plan.plan_id)
        self.assertEqual(
            want.previous_boot_ids, (plan.target.original_boot_id, "old-rescue")
        )

    def test_an_unknown_machine_needs_its_host_key(self):
        hosts = self.file("known_hosts")
        code, out, _ = self.verify(
            "verify", "203.0.113.9", "--known-hosts", str(hosts), "--json"
        )
        self.assertEqual(code, 0)
        checks = {item["name"]: item["status"] for item in json.loads(out)["checks"]}
        self.assertEqual(checks["identity.build_id"], "skip")
        client = self.seen[0][0]
        self.assertEqual(client.endpoint.user, "t3os")
        self.assertEqual(client.policy.algorithms, "ssh-ed25519")

    def test_a_failed_check_exits_with_1(self):
        hosts = self.file("known_hosts")
        code, out, _ = self.verify(
            *("verify", "203.0.113.9", "--known-hosts", str(hosts)),
            facts=healthy(tmp_mode="0o755"),
        )
        self.assertEqual(code, 1)
        self.assertRegex(out, r"fail +storage.filesystems +/tmp has mode 0o755")


class Delegation(TemporaryFolder):
    def delegate(self, module, function, *argv):
        seen = []

        def handler(args):
            seen.append(args)
            return 7

        stub = ModuleType(f"t3os_anywhere.{module}")
        setattr(stub, function, handler)
        import t3os_anywhere

        with (
            mock.patch.dict(sys.modules, {stub.__name__: stub}),
            mock.patch.object(t3os_anywhere, module, stub, create=True),
        ):
            self.assertEqual(run_cli(*argv)[0], 7)
        return seen[0]

    def test_build_kexec(self):
        args = self.delegate(
            "kexec_builder",
            "run_build_kexec",
            *("build-kexec", "--output", "x.img", "--arch", "arm64", "--json"),
        )
        self.assertEqual((args.output, args.arch), (Path("x.img"), "arm64"))
        self.assertEqual((args.base_initrd, args.json), (None, True))
        self.assertEqual(args.cache_dir, Path("~/.cache/t3os-anywhere").expanduser())

    def test_build_image(self):
        args = self.delegate("image_builder", "run_build_image", "build-image")
        self.assertEqual(args.output, Path("t3os-amd64.qcow2"))
        self.assertEqual(
            (args.format, args.disk_size_gib, args.arch), ("qcow2", 32, "amd64")
        )
        self.assertEqual(
            (args.network_profile, args.kernel_profile, args.user),
            ("vps", "lts", "t3os"),
        )
        self.assertEqual(args.t3code_channel, "stable")
        self.assertEqual(
            (args.allow_cloud_metadata, args.offline_firstboot, args.json),
            (False, False, False),
        )

    def test_vm_test(self):
        args = self.delegate("vm_test", "run_vm_test", "vm-test")
        self.assertEqual(args.scenarios, [])
        self.assertFalse(args.keep_vms or args.benchmark_sqlite or args.online)
        self.assertFalse(args.verbose)
        named = self.delegate(
            *("vm_test", "run_vm_test", "vm-test", "uefi-dhcp"),
            *("--scenarios", "small-disk,ipv6-only", "--work-dir", "w", "--verbose"),
        )
        self.assertEqual(named.scenarios, ["uefi-dhcp", "small-disk", "ipv6-only"])
        self.assertEqual((named.work_dir, named.verbose), (Path("w"), True))


class SshSettings(TemporaryFolder):
    def test_targets(self):
        for text, expected in (
            ("203.0.113.9", Endpoint("root", "203.0.113.9", 22)),
            ("ubuntu@host.test", Endpoint("ubuntu", "host.test", 22)),
            ("root@[2001:db8::1]", Endpoint("root", "2001:db8::1", 22)),
        ):
            with self.subTest(text):
                self.assertEqual(parse_target(text), expected)
        for text in ("@host", "a b@host", "root@", "root@-oX", "root@h;id"):
            with self.subTest(text), self.assertRaises(ModelError):
                parse_target(text)

    def test_options_cannot_weaken_the_host_key_check(self):
        self.assertEqual(
            validate_ssh_options(("Compression = yes", "ProxyJump bastion")),
            ("Compression=yes", "ProxyJump=bastion"),
        )
        for name in (
            "StrictHostKeyChecking",
            "stricthostkeychecking",
            "UserKnownHostsFile",
            "GlobalKnownHostsFile",
            "BatchMode",
            "ProxyCommand",
            "HostKeyAlias",
            "KnownHostsCommand",
        ):
            for option in (f"{name}=x", f"{name} x", f" {name} = x"):
                with self.subTest(option), self.assertRaises(ModelError):
                    validate_ssh_options((option,))
        for option in ("Compression", "=x", "A=b\nProxyCommand=x"):
            with self.subTest(option), self.assertRaises(ModelError):
                validate_ssh_options((option,))

    def test_ssh_itself_resolves_the_strict_settings(self):
        hosts = self.root / "known hosts%h"
        client = SshClient(
            Endpoint("root", "203.0.113.9", 2222),
            HostKeyPolicy(hosts, "t3os-rescue-x", PINNED_KEY_ALGORITHM),
            options=("Compression=yes",),
        )
        config = client.resolved_config()
        for key, value in (
            ("stricthostkeychecking", "true"),
            ("batchmode", "yes"),
            ("userknownhostsfile", str(hosts)),
            ("globalknownhostsfile", "/dev/null"),
            ("hostkeyalias", "t3os-rescue-x"),
            ("hostkeyalgorithms", "ssh-ed25519"),
            ("updatehostkeys", "false"),
            ("forwardagent", "no"),
            ("compression", "yes"),
            ("port", "2222"),
        ):
            with self.subTest(key):
                self.assertEqual(config[key], [value])

    def test_root_commands_use_sudo_without_a_prompt(self):
        ubuntu = SshClient(Endpoint("ubuntu", "h.test", 22))
        self.assertEqual(
            ubuntu.as_root("echo 'a b'"),
            'sudo -n -- env "SSH_CONNECTION=$SSH_CONNECTION" sh -c '
            "'echo '\"'\"'a b'\"'\"''",
        )
        self.assertEqual(SshClient(Endpoint("root", "h.test", 22)).as_root("id"), "id")

    def test_authorized_keys_are_checked_line_by_line(self):
        other = OPERATOR_KEY.replace("operator", "laptop")
        self.assertEqual(
            parse_authorized_keys(f"# c\n\n{OPERATOR_KEY}\n{other}\n"), (OPERATOR_KEY,)
        )
        for text, message in (
            ("", "nobody could log in"),
            (f'from="1.2.3.4" {OPERATOR_KEY}', "line 1.*without options"),
            ("ssh-ed25519 AAAA", "line 1"),
            (OPERATOR_KEY.replace("ssh-ed25519 ", "ssh-rsa "), "does not match"),
        ):
            with self.subTest(text), self.assertRaisesRegex(ModelError, message):
                parse_authorized_keys(text)

    def test_the_operator_must_hold_an_authorized_key(self):
        own = generate_keypair(self.root, "own", "me")
        permit = "PubkeyAcceptedAlgorithms={}".format
        client = SshClient(
            Endpoint("root", "h.test", 22),
            identity=own.private_path,
            options=(permit("ssh-ed25519"),),
        )
        self.assertIn(
            tuple(own.public_line.split()[:2]), operator_key_identities(client)
        )
        require_operator_access(client, (OPERATOR_KEY, own.public_line))
        with self.assertRaisesRegex(ModelError, "would lock you out"):
            require_operator_access(client, (OPERATOR_KEY,))
        client.options = (permit("rsa-sha2-512"),)
        with self.assertRaisesRegex(ModelError, "configuration permits"):
            require_operator_access(client, (own.public_line,))
        self.assertTrue(permitted_key_type("ssh-rsa", ("rsa-sha2-512",)))
        self.assertFalse(permitted_key_type("ssh-rsa", ("ssh-rsa", "ssh-ed25519")))

    def test_an_upload_is_installed_only_with_the_right_digest(self):
        source = self.file("source", "content")
        destination = self.root / "a dir/file"
        digest = upstream.sha256_file(source)
        for expected, code in (("0" * 64, 1), (digest, 0)):
            result = subprocess.run(
                ["sh", "-c", install_command(str(destination), 0o600, expected)],
                input=b"content",
                capture_output=True,
                check=False,
            )
            with self.subTest(expected=expected[:4]):
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(destination.exists(), code == 0)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)

    def test_an_existing_upload_is_not_sent_again(self):
        source = self.file("source", "content")
        present = FakeClient(((r"sha256sum -c -$", ""),))
        present.upload(source, "/run/x", "0" * 64)
        self.assertEqual(len(present.calls), 1)
        absent = FakeClient(((r"cat >", ""), (r"sha256sum -c -$", (1, "", "FAILED"))))
        absent.upload(source, "/run/x", "0" * 64)
        self.assertEqual(absent.calls[-1][1], b"content")


@unittest.skipUnless(shutil.which("sshd"), "sshd is not installed")
class PinnedHostKeys(TemporaryFolder):
    def setUp(self):
        super().setUp()
        self.host = generate_keypair(self.root, "host", "host")
        self.operator = generate_keypair(self.root, "operator", "operator")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        config = self.file(
            "sshd_config",
            f"ListenAddress 127.0.0.1:{port}\n"
            f"HostKey {self.host.private_path}\n"
            f"AuthorizedKeysFile {self.operator.public_path}\n"
            f"PidFile {self.root / 'sshd.pid'}\n"
            "StrictModes no\nPasswordAuthentication no\nUsePAM no\n",
        )
        server = subprocess.Popen(
            [shutil.which("sshd"), "-D", "-e", "-f", str(config)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self.addCleanup(server.stderr.close)
        self.addCleanup(server.wait)
        self.addCleanup(server.send_signal, signal.SIGTERM)
        self.endpoint = Endpoint(getpass.getuser(), "127.0.0.1", port)
        self.hosts = self.root / "known_hosts"
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return
            time.sleep(0.05)
        self.fail("sshd did not start")

    def client(self, alias="t3os-rescue-x"):
        return SshClient(
            self.endpoint,
            HostKeyPolicy(self.hosts, alias, PINNED_KEY_ALGORITHM),
            self.operator.private_path,
            ("PubkeyAcceptedAlgorithms=ssh-ed25519",),
        )

    @unittest.skipUnless(
        os.access(pwd.getpwuid(os.getuid()).pw_shell, os.X_OK),
        "sshd refuses an account without a login shell",
    )
    def test_the_pinned_key_connects_and_input_stays_off_the_command_line(self):
        pin_host_key(self.hosts, (), "t3os-rescue-x", self.host.public_line)
        client = self.client()
        result = client.run("cat", data=b"secret on standard input")
        self.assertEqual(result.stdout, b"secret on standard input")
        self.assertNotIn("secret", " ".join(client.command("cat")))
        script = client.script("printf '%s|' \"$@\"", "a b", "$(id)")
        self.assertEqual(script.stdout, b"a b|$(id)|")
        with self.assertRaises(SshError) as caught:
            client.run("echo why >&2; exit 3")
        self.assertEqual(caught.exception.returncode, 3)
        self.assertNotIsInstance(caught.exception, SshConnectionError)

    def test_an_unknown_key_is_refused_and_never_learned(self):
        self.hosts.write_text("")
        with self.assertRaises(HostKeyMismatch):
            self.client().run("true")
        self.assertEqual(self.hosts.read_text(), "")

    def test_another_systems_key_is_refused(self):
        original = generate_keypair(self.root, "original", "original")
        pin_host_key(self.hosts, (), "t3os-rescue-x", original.public_line)
        with self.assertRaises(HostKeyMismatch):
            self.client().run("true")
        pin_host_key(self.hosts, (), "t3os-original-x", self.host.public_line)
        with self.assertRaises(HostKeyMismatch):
            self.client().run("true")

    def test_a_policy_conflict_is_explained(self):
        self.hosts.write_text(f"127.0.0.1 {self.host.public_line}\n")
        client = SshClient(
            self.endpoint,
            HostKeyPolicy(self.hosts),
            options=("HostKeyAlgorithms=rsa-sha2-512",),
        )
        with self.assertRaisesRegex(SshConnectionError, "no matching host key type"):
            client.run("true")

    def test_waiting_ends_with_the_reason(self):
        pin_host_key(self.hosts, (), "t3os-rescue-x", self.host.public_line)
        answers = iter((False, True))
        self.client().wait_ready(
            lambda client: next(answers), timeout=30, sleep=lambda seconds: None
        )
        ticks = iter(range(0, 100, 20))
        with self.assertRaisesRegex(SshConnectionError, "not the expected system"):
            self.client().wait_ready(
                lambda client: False,
                timeout=30,
                sleep=lambda seconds: None,
                clock=lambda: next(ticks),
            )

    def test_a_closed_port_is_a_connection_error(self):
        pin_host_key(self.hosts, (), "t3os-rescue-x", self.host.public_line)
        closed = SshClient(
            Endpoint(self.endpoint.user, "127.0.0.1", 1),
            HostKeyPolicy(self.hosts, "t3os-rescue-x"),
        )
        with self.assertRaises(SshConnectionError) as caught:
            closed.run("true")
        self.assertNotIsInstance(caught.exception, HostKeyMismatch)


if __name__ == "__main__":
    unittest.main()
