#!/bin/sh
set -eu
exec python3 - <<'PY'
import concurrent.futures
import json
import os
import pathlib
import platform
import pwd
import re
import shutil
import subprocess
import urllib.error
import urllib.request

Path = pathlib.Path


def read(name, default=""):
    try:
        return Path(name).read_text().strip()
    except OSError:
        return default


def run(*argv, optional=False):
    try:
        return subprocess.run(argv, check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, timeout=15).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        if not optional:
            raise
        return ""


def probe(url):
    try:
        request = urllib.request.Request(
            url, headers={"Range": "bytes=0-0", "User-Agent": "curl/8.0"}
        )
        with urllib.request.urlopen(request, timeout=6) as response:
            status = response.status
            detail = response.reason
    except urllib.error.HTTPError as error:
        status, detail = error.code, error.reason
    except OSError as error:
        status, detail = 0, str(error)
    return dict(ok=200 <= status < 400, status_code=status, detail=str(detail))


def macs(links):
    result = {}
    for link in links:
        iface = link["ifname"]
        perm = run("ethtool", "-P", iface, optional=True).rpartition(" ")[-1]
        for mac in (perm, link.get("permaddr"), read(f"/sys/class/net/{iface}/address")):
            if mac and re.fullmatch(r"(?i)([a-f0-9]{2}:){5}[a-f0-9]{2}", mac) and mac != "00:00:00:00:00:00":
                result[iface] = mac.lower()
                break
    return result


endpoints = {
    "ubuntu_archive": "https://archive.ubuntu.com/ubuntu/dists/resolute/InRelease",
    "github_releases": "https://github.com/pingdotgg/t3os/releases/download/v0.0.4/t3os.tar.gz",
    "claude_downloads": "https://downloads.claude.ai/claude-code-releases/bootstrap.sh",
    "chatgpt_codex": "https://chatgpt.com/codex/install.sh",
    "t3_codes": "https://t3.codes/install.sh",
}
ip = {"ip_link_json": run("ip", "-j", "-d", "link", "show")}
for family in ("4", "6"):
    for kind in ("addr", "route", "rule"):
        extra = ("table", "all") if kind == "route" else ()
        ip[f"ip_{kind}{family}_json"] = run("ip", "-j", "-" + family, kind, "show", *extra)
dns, domains = [], []
for name in ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"):
    for line in read(name).splitlines():
        fields = line.partition("#")[0].split()
        if len(fields) < 2:
            continue
        if fields[0] == "nameserver" and fields[1] not in ("127.0.0.53", "127.0.0.54"):
            dns.append(fields[1])
        if fields[0] in ("search", "domain"):
            domains.extend(fields[1:])
efi = Path("/sys/firmware/efi")
secure_boot = False
for path in efi.glob("efivars/SecureBoot-*"):
    secure_boot = path.read_bytes()[4:5] == b"\x01"
lockdown = re.search(r"\[(none|integrity|confidentiality)\]", read("/sys/kernel/security/lockdown"))
ssh = os.environ.get("SSH_CONNECTION", "")
login = pwd.getpwnam(os.environ["SUDO_USER"]) if os.environ.get("SUDO_USER") else pwd.getpwuid(os.getuid())
keys = Path(login.pw_dir, ".ssh/authorized_keys")
root = run("findmnt", "-n", "-o", "FSTYPE", "/")
source = run("findmnt", "-n", "-o", "SOURCE", "/")
netplan = sorted(str(path) for path in Path("/etc/netplan").glob("*.yaml"))
columns = "NAME,KNAME,PATH,TYPE,SIZE,RO,RM,MODEL,SERIAL,WWN,FSTYPE,MOUNTPOINTS,PKNAME,TRAN"
volumes = run("vgs", "--readonly", "--noheadings", "-o", "vg_name").split() if shutil.which("vgs") else []
with concurrent.futures.ThreadPoolExecutor(max_workers=len(endpoints)) as pool:
    reachability = dict(zip(endpoints, pool.map(probe, endpoints.values())))
print(json.dumps(dict(
    arch=platform.machine(),
    boot_id=read("/proc/sys/kernel/random/boot_id"),
    ram_mib=int(re.search(r"MemTotal:\s+(\d+)", read("/proc/meminfo"))[1]) // 1024,
    free_tmpfs_mib=shutil.disk_usage("/run").free // 2**20,
    firmware="uefi" if efi.exists() else "bios",
    secure_boot=secure_boot,
    lockdown=lockdown[1] if lockdown else "none",
    kexec_load_disabled=int(read("/proc/sys/kernel/kexec_load_disabled", "1")),
    kexec_bin=bool(shutil.which("kexec")),
    root_fstype=root, root_source=source,
    in_rescue_mode=root in ("tmpfs", "ramfs", "rootfs", "squashfs", "overlay", "nfs", "nfs4"),
    ssh_connection=ssh, ssh_listen_port=int(ssh.split()[3]) if len(ssh.split()) == 4 else 22,
    lsblk_json=json.loads(run("lsblk", "--json", "--bytes", "-o", columns)),
    by_id_links={str(link): str(link.resolve()) for link in Path("/dev/disk/by-id").glob("*") if link.is_symlink()},
    perm_macs=macs(json.loads(ip["ip_link_json"])),
    dns_servers=list(dict.fromkeys(dns)), search_domains=list(dict.fromkeys(domains)),
    cloud_init_network=any("cloud-init" in name for name in netplan) or Path("/run/cloud-init/network-config.json").is_file(),
    netplan_files=netplan, existing_vgs=volumes,
    authorized_keys_present=keys.is_file() and keys.stat().st_size > 0,
    reachability=reachability, **ip,
)))
PY
