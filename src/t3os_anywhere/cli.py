from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from t3os_anywhere import __version__, installer, kexec, planner, upstream, verifier
from t3os_anywhere.models import (
    MAX_DEADMAN_SEC,
    MIN_DEADMAN_SEC,
    InstallPlan,
    ModelError,
)
from t3os_anywhere.planner import PlanOptions, PreflightError
from t3os_anywhere.ssh import (
    PINNED_KEY_ALGORITHM,
    Endpoint,
    HostKeyPolicy,
    SshClient,
    SshError,
    parse_target,
    validate_ssh_options,
)

PROG = "t3os-anywhere"
EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2
EXIT_CODES = {
    EXIT_OK: "success",
    EXIT_FAILURE: "the operation or verification failed, or the target is not ready",
    EXIT_USAGE: "invalid command line, plan, or setting",
}
DEFAULT_STATE_DIR = "~/.local/state/t3os-anywhere"
DEFAULT_CACHE_DIR = "~/.cache/t3os-anywhere"
DEFAULT_WORK_DIR = ".run/t3os-vm"
DEFAULT_KEXEC_OUTPUT = "t3os-kexec-initrd.img"
CHANNELS = ("stable", "nightly", "preview")
NETWORK_PROFILES = ("vps", "lan")
KERNEL_PROFILES = ("lts", "hardware-edge")


def tcp_port(text: str) -> int:
    value = int(text) if text.isdigit() else 0
    if not 1 <= value <= 65535:
        raise argparse.ArgumentTypeError(f"{text!r} is not a TCP port")
    return value


def deadman_seconds(text: str) -> int:
    value = int(text) if text.isdigit() else 0
    if not MIN_DEADMAN_SEC <= value <= MAX_DEADMAN_SEC:
        raise argparse.ArgumentTypeError(
            f"{text!r} is not between {MIN_DEADMAN_SEC} and {MAX_DEADMAN_SEC} seconds"
        )
    return value


def positive_int(text: str) -> int:
    value = int(text) if text.isdigit() else 0
    if value < 1:
        raise argparse.ArgumentTypeError(f"{text!r} is not a positive number")
    return value


def user_path(text: str) -> Path:
    return Path(text).expanduser()


def add_json(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json", action="store_true", help="print one JSON object on standard output"
    )


def add_connection(parser: argparse.ArgumentParser, port_default: int | None) -> None:
    group = parser.add_argument_group("connection")
    group.add_argument(
        "--port",
        type=tcp_port,
        default=port_default,
        metavar="PORT",
        help="SSH port of the target",
    )
    group.add_argument(
        "--identity",
        type=user_path,
        metavar="PATH",
        help="SSH private key; without it, ssh uses your configuration and agent",
    )
    group.add_argument(
        "--known-hosts",
        type=user_path,
        metavar="PATH",
        help="file with the target's host key; host keys are always checked",
    )
    group.add_argument(
        "--ssh-option",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="extra ssh option, repeatable; options that weaken host key checks are refused",
    )
    parser.add_argument(
        "--state-dir",
        type=user_path,
        default=DEFAULT_STATE_DIR,
        metavar="PATH",
        help="where installs keep their plan, journal, and pinned keys",
    )


def add_profiles(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--network-profile",
        choices=NETWORK_PROFILES,
        default="vps",
        help="firewall policy: vps trusts only the tailnet, lan also trusts private networks",
    )
    parser.add_argument(
        "--kernel-profile",
        choices=KERNEL_PROFILES,
        default="lts",
        help="lts is Ubuntu 26.04's stock kernel, hardware-edge is upstream's newer one",
    )
    parser.add_argument(
        "--allow-cloud-metadata",
        action="store_true",
        help="let programs on the machine reach the cloud metadata service",
    )
    parser.add_argument(
        "--t3code-channel",
        choices=CHANNELS,
        default="stable",
        help="T3 Code release channel",
    )
    parser.add_argument(
        "--offline-firstboot",
        action="store_true",
        help="do not run first boot; the result is installed_offline_deferred",
    )


def add_install_options(parser: argparse.ArgumentParser) -> None:
    storage = parser.add_argument_group("storage and boot")
    storage.add_argument(
        "--disk",
        metavar="PATH",
        help="whole disk to erase, best as /dev/disk/by-id/...; required with several disks",
    )
    storage.add_argument(
        "--skip-kexec",
        action="store_true",
        help="install from the provider's rescue system that already runs from memory",
    )
    storage.add_argument(
        "--deadman-timeout",
        type=deadman_seconds,
        default=planner.DEFAULT_DEADMAN_SEC,
        metavar="SECONDS",
        help="return to the original system if the install has not started by then",
    )
    sources = parser.add_argument_group("artifacts")
    sources.add_argument(
        "--artifact-mode",
        choices=upstream.ARTIFACT_MODES,
        default="cloudimg",
        help="cloudimg installs packages with apt, layer uses upstream's package layer",
    )
    sources.add_argument(
        "--artifact-base-url",
        metavar="URL",
        help="mirror that serves the pinned files under their original names",
    )
    sources.add_argument(
        "--upload-artifacts",
        action="store_true",
        help="send the pinned files over SSH instead of downloading them on the target",
    )
    sources.add_argument(
        "--deb-cache",
        type=user_path,
        metavar="PATH",
        help="folder with .deb files to use instead of the Ubuntu archive",
    )
    system = parser.add_argument_group("new system")
    system.add_argument(
        "--user", default="t3os", metavar="NAME", help="login name on the new system"
    )
    system.add_argument("--hostname", metavar="NAME", help="fixed host name")
    system.add_argument(
        "--hostname-prefix",
        default="t3os",
        metavar="NAME",
        help="host name prefix when no host name is given",
    )
    system.add_argument(
        "--ssh-port",
        type=tcp_port,
        metavar="PORT",
        help="SSH port of the new system; by default it keeps the current one",
    )
    system.add_argument(
        "--no-install-ping",
        action="store_true",
        help="do not send upstream's anonymous install count; DO_NOT_TRACK=1 does the same",
    )
    add_profiles(parser)


def add_plan(subparsers: Any) -> None:
    parser = subparsers.add_parser(
        "plan",
        help="check a target without changing it",
        description="Check a target over SSH and print the install plan. Changes nothing.",
    )
    parser.add_argument("target", help="[user@]host of the machine")
    add_connection(parser, 22)
    add_install_options(parser)
    parser.add_argument(
        "--output",
        type=user_path,
        metavar="PATH",
        help="also write the plan to this file",
    )
    add_json(parser)
    parser.set_defaults(handler=run_plan)


def add_apply(subparsers: Any) -> None:
    parser = subparsers.add_parser(
        "apply",
        help="erase a target and install t3os on it",
        description="Erase the target's disk, install t3os, and verify the result.",
    )
    parser.add_argument(
        "target", nargs="?", help="[user@]host of the machine; optional with --resume"
    )
    add_connection(parser, 22)
    add_install_options(parser)
    parser.add_argument(
        "--plan",
        type=user_path,
        metavar="PATH",
        help="saved plan; its settings replace the install options",
    )
    parser.add_argument(
        "--resume",
        metavar="PLAN_ID",
        help="continue an install, by plan ID or `latest`",
    )
    keys = parser.add_argument_group("who may log in (choose one)")
    keys.add_argument(
        "--ssh-keys-file", type=user_path, metavar="PATH", help="authorized_keys file"
    )
    keys.add_argument(
        "--github-user", metavar="NAME", help="public keys of this GitHub account"
    )
    keys.add_argument(
        "--copy-authorized-keys",
        action="store_true",
        help="keys of the login user on the target",
    )
    boot = parser.add_argument_group("rescue system")
    boot.add_argument(
        "--rescue-port",
        type=tcp_port,
        metavar="PORT",
        help="SSH port of the rescue system; by default the same as --port",
    )
    boot.add_argument(
        "--kexec-initrd",
        type=user_path,
        metavar="PATH",
        help="initrd from build-kexec; by default it is built when needed",
    )
    add_cache(boot)
    tailscale = parser.add_argument_group("Tailscale")
    tailscale.add_argument(
        "--tailscale-authkey-file",
        type=user_path,
        metavar="PATH",
        help="file with an auth key or OAuth client secret; sent only after the restart",
    )
    tailscale.add_argument(
        "--tailscale-tags", metavar="TAGS", help="tags such as tag:box,tag:agents"
    )
    tailscale.add_argument(
        "--tailscale-preboot-key",
        action="store_true",
        help="store the key on the new root file system before the restart",
    )
    add_json(parser)
    parser.set_defaults(handler=run_apply)


def add_verify(subparsers: Any) -> None:
    parser = subparsers.add_parser(
        "verify",
        aliases=["doctor"],
        help="check an installed machine from the outside",
        description="Check an installed machine over SSH with its pinned host key.",
    )
    parser.add_argument("target", help="[user@]host of the machine")
    add_connection(parser, None)
    parser.add_argument(
        "--plan-id",
        metavar="PLAN_ID",
        help="install to compare with; by default the newest one for this host",
    )
    add_profiles(parser)
    add_json(parser)
    parser.set_defaults(handler=run_verify)


def add_cache(parser: Any) -> None:
    parser.add_argument(
        "--cache-dir",
        type=user_path,
        default=DEFAULT_CACHE_DIR,
        metavar="PATH",
        help="folder for verified downloads",
    )


def add_arch(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--arch", choices=upstream.ARCHES, default="amd64", help="CPU architecture"
    )


def add_build_kexec(subparsers: Any) -> None:
    parser = subparsers.add_parser(
        "build-kexec",
        help="build the rescue initrd",
        description="Build the rescue initrd that apply starts with kexec. Needs Linux.",
    )
    parser.add_argument(
        "--output",
        type=user_path,
        default=DEFAULT_KEXEC_OUTPUT,
        metavar="PATH",
        help="file for the combined initrd",
    )
    add_arch(parser)
    add_cache(parser)
    parser.add_argument(
        "--base-initrd",
        type=user_path,
        metavar="PATH",
        help="local copy of the pinned Ubuntu initrd",
    )
    add_json(parser)
    parser.set_defaults(handler=run_build_kexec)


def add_build_image(subparsers: Any) -> None:
    parser = subparsers.add_parser(
        "build-image",
        help="build a reusable cloud image",
        description="Build a bootable image for clouds and Proxmox. Holds no keys or secrets.",
    )
    parser.add_argument(
        "--output",
        type=user_path,
        metavar="PATH",
        help="image file; by default t3os-<arch>.<format>",
    )
    parser.add_argument(
        "--format", choices=("qcow2", "raw"), default="qcow2", help="image format"
    )
    parser.add_argument(
        "--disk-size-gib",
        type=positive_int,
        default=32,
        metavar="GIB",
        help="virtual disk size",
    )
    add_arch(parser)
    add_profiles(parser)
    parser.add_argument(
        "--user", default="t3os", metavar="NAME", help="login name on the new system"
    )
    add_cache(parser)
    add_json(parser)
    parser.set_defaults(handler=run_build_image)


def add_vm_test(subparsers: Any) -> None:
    parser = subparsers.add_parser(
        "vm-test",
        help="test installs in QEMU virtual machines",
        description="Run the QEMU/KVM scenarios. Without names, all of them run.",
    )
    parser.add_argument("names", nargs="*", metavar="scenario", help="scenario to run")
    parser.add_argument(
        "--scenarios",
        action="append",
        default=[],
        metavar="NAMES",
        help="comma-separated scenarios, repeatable",
    )
    add_cache(parser)
    parser.add_argument(
        "--work-dir",
        type=user_path,
        default=DEFAULT_WORK_DIR,
        metavar="PATH",
        help="folder for disks and logs",
    )
    parser.add_argument(
        "--keep-vms", action="store_true", help="keep disks and logs after a success"
    )
    parser.add_argument(
        "--benchmark-sqlite",
        action="store_true",
        help="also measure SQLite commits on Btrfs, XFS, and ext4",
    )
    parser.add_argument(
        "--online", action="store_true", help="also run first boot against the internet"
    )
    parser.add_argument("--verbose", action="store_true", help="show the VM consoles")
    add_json(parser)
    parser.set_defaults(handler=run_vm_test)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Install t3os on a remote machine over SSH.",
        epilog="exit codes: "
        + ", ".join(f"{code} {meaning}" for code, meaning in EXIT_CODES.items()),
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"{PROG} {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="command")
    for add in (
        add_plan,
        add_apply,
        add_verify,
        add_build_kexec,
        add_build_image,
        add_vm_test,
    ):
        add(subparsers)
    for subparser in subparsers.choices.values():
        subparser.allow_abbrev = False
    return parser


def subparser_action(parser: argparse.ArgumentParser) -> argparse._SubParsersAction:
    return next(
        action
        for action in parser._actions
        if isinstance(action, argparse._SubParsersAction)
    )


def describe_flag(action: argparse.Action) -> dict[str, Any]:
    names = [name for name in action.option_strings if name.startswith("--")]
    return {
        "aliases": [name for name in action.option_strings if name != names[0]],
        "default": action.default,
        "choices": list(action.choices) if action.choices else None,
        "required": action.required,
        "takes_value": action.nargs != 0,
        "repeatable": isinstance(action, argparse._AppendAction),
        "metavar": action.metavar,
        "help": action.help,
    }


def get_cli_spec() -> dict[str, Any]:
    action = subparser_action(build_parser())
    names: dict[int, list[str]] = {}
    for name, subparser in action.choices.items():
        names.setdefault(id(subparser), []).append(name)
    subcommands = {}
    for aliases in names.values():
        subparser = action.choices[aliases[0]]
        flags = {}
        positionals = []
        for item in subparser._actions:
            if isinstance(item, argparse._HelpAction):
                continue
            if item.option_strings:
                long_name = next(n for n in item.option_strings if n.startswith("--"))
                flags[long_name] = describe_flag(item)
            else:
                positionals.append(
                    {
                        "name": item.metavar or item.dest,
                        "required": item.required,
                        "repeatable": item.nargs in ("*", "+"),
                        "help": item.help,
                    }
                )
        subcommands[aliases[0]] = {
            "aliases": aliases[1:],
            "description": subparser.description,
            "positionals": positionals,
            "flags": flags,
        }
    return {
        "prog": PROG,
        "version": __version__,
        "exit_codes": dict(EXIT_CODES),
        "subcommands": subcommands,
    }


def print_json(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def install_ping_wanted(args: argparse.Namespace) -> bool:
    do_not_track = os.environ.get("DO_NOT_TRACK", "0") not in ("", "0", "false")
    return not (args.no_install_ping or do_not_track)


def plan_options(args: argparse.Namespace) -> PlanOptions:
    if args.artifact_base_url is not None:
        upstream.validate_base_url(args.artifact_base_url)
    options = PlanOptions(
        disk=args.disk,
        artifact_mode=args.artifact_mode,
        artifact_base_url=args.artifact_base_url,
        upload_artifacts=args.upload_artifacts,
        deb_cache=args.deb_cache is not None,
        skip_kexec=args.skip_kexec,
        ssh_port=args.ssh_port,
        network_profile=args.network_profile,
        kernel_profile=args.kernel_profile,
        allow_cloud_metadata=args.allow_cloud_metadata,
        user=args.user,
        hostname=args.hostname,
        hostname_prefix=args.hostname_prefix,
        t3code_channel=args.t3code_channel,
        install_ping=install_ping_wanted(args),
        deadman_timeout_sec=args.deadman_timeout,
        offline_firstboot=args.offline_firstboot,
    )
    options.profile()
    return options


def target_client(args: argparse.Namespace) -> SshClient:
    if args.known_hosts is not None and not args.known_hosts.is_file():
        raise ModelError(f"--known-hosts {args.known_hosts} does not exist")
    if args.identity is not None and not args.identity.is_file():
        raise ModelError(f"--identity {args.identity} does not exist")
    return SshClient(
        parse_target(args.target, args.port),
        HostKeyPolicy(args.known_hosts),
        args.identity,
        tuple(args.ssh_option),
    )


def describe_plan(plan: InstallPlan) -> str:
    target = plan.target
    lines = [
        f"plan {plan.plan_id} for {target.ssh_user}@{target.host}:{target.port}",
        f"  machine   {target.arch}, {target.ram_mib} MiB RAM, {target.firmware}",
    ]
    if plan.storage is not None:
        storage = plan.storage
        t3 = (
            f"{storage.t3_lv_gib} GiB XFS for T3 Code"
            if storage.t3_lv_gib
            else "one volume"
        )
        lines.append(
            f"  erases    {storage.selected_disk_by_id} ({storage.disk_bytes >> 30} GiB)"
        )
        lines.append(
            f"  layout    {storage.swap_gib} GiB swap, Btrfs root and home, {t3}"
        )
    if plan.network is not None:
        network = plan.network
        lines.append(
            f"  network   {', '.join(item.name for item in network.interfaces)}, SSH on "
            f"port {network.ssh_listen_port} through {network.management_iface}"
        )
    lines.append(
        f"  profile   {plan.profile.network_profile} firewall, "
        f"{plan.profile.kernel_profile} kernel, user {plan.profile.t3os_user}"
    )
    lines += [f"  warning   {item}" for item in plan.warnings]
    lines += [f"  BLOCKED   {item}" for item in plan.blockers]
    lines.append("not ready" if plan.blockers else "ready to apply")
    return "\n".join(lines)


def run_plan(args: argparse.Namespace) -> int:
    plan = planner.preflight(target_client(args), plan_options(args)).plan
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(plan.to_json())
    if args.json:
        print(plan.to_json(), end="")
    else:
        print(describe_plan(plan))
    return EXIT_OK if plan.ready else EXIT_FAILURE


def load_saved_plan(args: argparse.Namespace) -> InstallPlan | None:
    if args.plan is None:
        return None
    try:
        plan = InstallPlan.from_json(args.plan.read_text())
    except OSError as error:
        raise ModelError(f"--plan: {error}") from None
    endpoint = parse_target(args.target, args.port)
    if endpoint != Endpoint(plan.target.ssh_user, plan.target.host, plan.target.port):
        raise ModelError(
            f"--plan was made for {plan.target.ssh_user}@{plan.target.host}:"
            f"{plan.target.port}, not {endpoint}"
        )
    return plan


def print_result(args: argparse.Namespace, result: installer.InstallResult) -> int:
    if args.json:
        print_json(result.to_dict())
        return EXIT_OK
    print(f"{result.status}: {result.user}@{result.host}:{result.port}")
    print(f"  log in     {result.ssh_command}")
    if result.vnc_password_file:
        print(f"  VNC        password in {result.vnc_password_file}")
    if result.status == "installed_offline_deferred":
        print(
            "  first boot has not run; tools, agents, and screens are not installed yet"
        )
    return EXIT_OK


def run_apply(args: argparse.Namespace) -> int:
    reporter = installer.Reporter()
    if args.resume is not None:
        if args.plan is not None:
            raise ModelError("--resume and --plan exclude each other")
        state = installer.StateStore(args.state_dir).open(args.resume)
        if args.target is not None:
            recorded = state.load_plan().target.host
            if parse_target(args.target).host != recorded:
                raise ModelError(f"install {args.resume} belongs to {recorded}")
        return print_result(
            args, installer.resume(args.state_dir, args.resume, reporter)
        )
    if args.target is None:
        raise ModelError("apply needs a target or --resume")
    source = installer.KeySource(
        args.ssh_keys_file, args.github_user, args.copy_authorized_keys
    )
    plan = load_saved_plan(args)
    options = (
        plan_options(args)
        if plan is None
        else installer.options_from_plan(
            plan, plan.target.effective_skip_kexec, args.deb_cache is not None
        )
    )
    settings_error = args.tailscale_authkey_file is None and (
        args.tailscale_tags or args.tailscale_preboot_key
    )
    if settings_error:
        raise ModelError("Tailscale options need --tailscale-authkey-file")
    request = installer.ApplyRequest(
        client=target_client(args),
        options=options,
        key_source=source,
        state_dir=args.state_dir,
        cache_dir=args.cache_dir,
        plan=plan,
        rescue_port=args.rescue_port,
        kexec_initrd=args.kexec_initrd,
        deb_cache=args.deb_cache,
        tailscale_authkey_file=args.tailscale_authkey_file,
        tailscale_tags=args.tailscale_tags,
        tailscale_preboot_key=args.tailscale_preboot_key,
    )
    return print_result(args, installer.apply(request, reporter))


def verification_target(
    args: argparse.Namespace,
) -> tuple[SshClient, verifier.Expectations]:
    user, _, _ = args.target.rpartition("@")
    host = parse_target(args.target).host
    store = installer.StateStore(args.state_dir)
    state = store.open(args.plan_id) if args.plan_id else store.for_host(host)
    options = validate_ssh_options(args.ssh_option)
    if state is None:
        if args.known_hosts is None:
            raise ModelError(
                f"no install of {host} is recorded in {args.state_dir}; pass --known-hosts "
                "with its pinned host key"
            )
        endpoint = parse_target(args.target, args.port or 22, default_user="t3os")
        client = SshClient(
            endpoint,
            HostKeyPolicy(args.known_hosts, None, PINNED_KEY_ALGORITHM),
            args.identity,
            options,
        )
        return client, verifier.Expectations(
            user=endpoint.user,
            network_profile=args.network_profile,
            kernel_profile=args.kernel_profile,
            allow_cloud_metadata=args.allow_cloud_metadata,
            offline_firstboot=args.offline_firstboot,
        )
    plan = state.load_plan()
    settings = state.load_settings()
    if plan.target.host != host:
        raise ModelError(f"install {plan.plan_id} belongs to {plan.target.host}")
    identity = args.identity or (Path(settings.identity) if settings.identity else None)
    known_hosts, alias = (
        (args.known_hosts, None)
        if args.known_hosts is not None
        else (state.known_hosts, f"t3os-installed-{plan.plan_id}")
    )
    client = SshClient(
        Endpoint(
            user or plan.profile.t3os_user, host, args.port or settings.installed_port
        ),
        HostKeyPolicy(known_hosts, alias, PINNED_KEY_ALGORITHM),
        identity,
        (*settings.ssh_options, *options),
    )
    return client, installer.expectations_for(plan, state, settings)


def describe_report(report: verifier.VerificationReport) -> str:
    lines = [
        f"  {check.status.value.ljust(8)} {check.name.ljust(26)} {check.detail}"
        for check in report.checks
    ]
    return "\n".join([*lines, report.status])


def run_verify(args: argparse.Namespace) -> int:
    client, expectations = verification_target(args)
    report = verifier.verify(client, expectations)
    if args.json:
        print_json(report.to_dict())
    else:
        print(describe_report(report))
    return EXIT_FAILURE if report.failed else EXIT_OK


def run_build_kexec(args: argparse.Namespace) -> int:
    from t3os_anywhere.kexec_builder import run_build_kexec as build

    return build(args)


def run_build_image(args: argparse.Namespace) -> int:
    from t3os_anywhere.image_builder import run_build_image as build

    if args.output is None:
        args.output = Path(f"t3os-{args.arch}.{args.format}")
    return build(args)


def run_vm_test(args: argparse.Namespace) -> int:
    from t3os_anywhere.vm_test import run_vm_test as run

    args.scenarios = [
        name
        for part in (*args.names, *args.scenarios)
        for name in part.split(",")
        if name
    ]
    return run(args)


def report_error(
    args: argparse.Namespace, error: BaseException, code: int, **details: Any
) -> int:
    print(f"{PROG}: {error}", file=sys.stderr)
    if args.json:
        print_json(
            {
                "status": "error",
                "error": str(error),
                "kind": type(error).__name__,
                "exit_code": code,
                **details,
            }
        )
    return code


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handler: Callable[[argparse.Namespace], int] = args.handler
    try:
        return handler(args)
    except verifier.VerificationFailed as error:
        if not args.json:
            print(describe_report(error.report), file=sys.stderr)
        return report_error(
            args, error, EXIT_FAILURE, verification=error.report.to_dict()
        )
    except installer.BlockedPlan as error:
        return report_error(args, error, EXIT_FAILURE, plan=error.plan.to_dict())
    except (
        installer.InstallError,
        kexec.KexecError,
        PreflightError,
        SshError,
        upstream.ArtifactUnavailable,
        OSError,
    ) as error:
        return report_error(args, error, EXIT_FAILURE)
    except ValueError as error:
        return report_error(args, error, EXIT_USAGE)
    except KeyboardInterrupt:
        message = InterruptedError(
            "interrupted; an install that runs on the machine goes on, use --resume latest"
        )
        return report_error(args, message, EXIT_FAILURE)
