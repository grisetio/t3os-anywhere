from __future__ import annotations

import contextlib
import hashlib
import io
import json
import re
import shutil
import tarfile
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
import bump_upstream

from t3os_anywhere import upstream
from t3os_anywhere.profiles import file_patches

OLD = "1.2.9"
NEW = "1.2.10"
PUBLISHED = "2026-12-26T04:05:10Z"
WORKER_TOOLS = ("awk", "bash", "jq", "rsync")
SBIN = (
    *("t3os-firstboot", "net-watchdog", "t3os-wifi", "t3os-tailscale-join"),
    *("t3os-kernel-check", "t3os-desktop-setup"),
)
BIN = ("t3os", "t3os-space", "t3os-update-agents", "google-chrome")
needs_worker_tools = unittest.skipUnless(
    all(map(shutil.which, WORKER_TOOLS)), f"needs {', '.join(WORKER_TOOLS)}"
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def commit_of(version):
    return hashlib.sha1(version.encode(), usedforsecurity=False).hexdigest()


def release_files(version, layer):
    root = "stick/root"
    files = {
        "VERSION": f"version={version}\nstage=alpha\ncommit={commit_of(version)}\n",
        "README.md": "t3os\n",
        "UPDATING.md": "update\n",
        "docs/catches.md": "catches\n",
        "bin/t3os-doctor": "#!/bin/sh\n",
        "stick/layer.sha256": f"{sha256(layer)}  {upstream.LAYER_NAME}\n",
        "stick/late.sh": "late\n",
        "stick/layer.sh": "layer\n",
        "stick/desktop.sh": "desktop\n",
        "stick/install-linux-user.sh": "user\n",
        f"{root}/etc/ssh/sshd_config.d/00-t3os.conf": "PasswordAuthentication no\n",
        f"{root}/etc/systemd/system/t3os-firstboot.service": "[Unit]\n",
        f"{root}/etc/t3os/firewall.nft": "table inet t3os {}\n",
        f"{root}/etc/networkd-dispatcher/routable.d/50-t3os-wifi-powersave": "wifi\n",
        f"{root}/etc/update-motd.d/01-t3os": "motd\n",
        f"{root}/usr/local/lib/t3os/desktop_mcp.py": "mcp\n",
    }
    files |= {f"{root}/usr/local/sbin/{name}": f"{name}\n" for name in SBIN}
    files |= {f"{root}/usr/local/bin/{name}": f"{name}\n" for name in BIN}
    files |= {
        f"{root}/usr/local/lib/t3os/{name}": f"{name}\n"
        for name in ("release", "console", "panel")
    }
    for item in file_patches("vps", "lts"):
        path = f"{root}{item.path}"
        files[path] = files.get(path, "") + f"{item.old_line}\n"
    return files


def pack(files):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        for name, text in files.items():
            member = tarfile.TarInfo(f"t3os/{name}")
            member.size = len(text.encode())
            member.mode = 0o644
            archive.addfile(member, io.BytesIO(text.encode()))
    return data.getvalue()


class Response(io.BytesIO):
    status = 200


class FakeUpstream:
    def __init__(self):
        self.pages = {}
        self.requests = []
        self.failures = {}

    def urlopen(self, request, timeout=None):
        url = request.full_url
        self.requests.append((request.get_method(), url))
        if pending := self.failures.get(url):
            failure = pending.pop(0)
            if isinstance(failure, int):
                raise urllib.error.HTTPError(url, failure, "failed", {}, None)
            raise failure
        if url not in self.pages:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        return Response(b"" if request.get_method() == "HEAD" else self.pages[url])

    def api(self, path):
        return f"{bump_upstream.API}/repos/{upstream.UPSTREAM_REPO}/{path}"

    def publish(self, version, *, changes=None, packages=None, assets=None):
        layer = f"layer {version}".encode()
        files = release_files(version, layer) | (changes or {})
        files = {name: text for name, text in files.items() if text is not None}
        rows = packages or {"grub-common": "2.14", "nano": "8.4"}
        tarball = pack(files)
        contents = {
            upstream.TARBALL_NAME: tarball,
            upstream.LAYER_NAME: layer,
            upstream.PACKAGE_LIST_NAME: "".join(
                f"{name}\t{number}\t{name}\t{number}\n" for name, number in rows.items()
            ).encode(),
            upstream.VERSION_NAME: files.get("VERSION", "").encode(),
            bump_upstream.CHECKSUM_NAME: (
                f"{sha256(tarball)}  {upstream.TARBALL_NAME}\n"
            ).encode(),
        } | (assets or {})
        contents = {name: data for name, data in contents.items() if data is not None}
        release = {
            "tag_name": f"v{version}",
            "draft": False,
            "prerelease": False,
            "published_at": PUBLISHED,
            "assets": [
                {
                    "name": name,
                    "digest": f"sha256:{sha256(data)}",
                    "browser_download_url": upstream.release_asset_url(version, name),
                }
                for name, data in contents.items()
            ],
        }
        for name, data in contents.items():
            self.pages[upstream.release_asset_url(version, name)] = data
        self.set_release(version, release)
        self.pages[self.api(f"commits/v{version}")] = json.dumps(
            {"sha": commit_of(version)}
        ).encode()
        return release

    def set_release(self, version, release, latest=True):
        page = json.dumps(release).encode()
        self.pages[self.api(f"releases/tags/v{version}")] = page
        if latest:
            self.pages[self.api("releases/latest")] = page

    def entry(self, version):
        page = self.pages[self.api(f"releases/tags/v{version}")]
        release = json.loads(page)
        digests = {
            item["name"]: item["digest"].removeprefix("sha256:")
            for item in release["assets"]
        }
        return {
            "tag": f"v{version}",
            "stage": "alpha",
            "commit": commit_of(version),
            "published_at": release["published_at"],
            "assets": {
                name: {
                    "url": upstream.release_asset_url(version, name),
                    "sha256": digests[name],
                }
                for name in upstream.RELEASE_ASSETS
            },
        }


def real_pins():
    return json.loads((REPO_ROOT / bump_upstream.PINS_PATH).read_text(encoding="utf-8"))


class UpstreamCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.upstream = FakeUpstream()
        self.enterContext(patch("urllib.request.urlopen", self.upstream.urlopen))
        self.sleep = self.enterContext(patch("time.sleep"))
        self.upstream.publish(OLD)
        self.pins_path = self.root / bump_upstream.PINS_PATH
        self.pins_path.parent.mkdir(parents=True)
        self.write_pins(OLD)

    def write_pins(self, *versions, default=None):
        value = real_pins() | {
            "default": default or versions[-1],
            "releases": {version: self.upstream.entry(version) for version in versions},
        }
        self.pins_path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")

    def pins(self):
        return upstream.parse_pins(self.pins_path.read_text(encoding="utf-8"))

    def run_script(self, module, *arguments):
        with (
            contextlib.redirect_stdout(io.StringIO()) as output,
            contextlib.redirect_stderr(io.StringIO()) as errors,
        ):
            status = module.main([str(item) for item in arguments])
        return status, output.getvalue(), errors.getvalue()

    def assert_script_fails(self, module, message, *arguments):
        status, output, errors = self.run_script(module, *arguments)
        self.assertEqual((status, output), (1, ""), errors)
        self.assertRegex(errors, re.compile(message))
