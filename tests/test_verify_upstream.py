from __future__ import annotations

import copy
import json
import unittest
from unittest.mock import patch

import verify_upstream
from fake_upstream import (
    NEW,
    OLD,
    REPO_ROOT,
    UpstreamCase,
    needs_worker_tools,
    real_pins,
    sha256,
)

from t3os_anywhere import upstream

IMAGE = b"image"


@needs_worker_tools
class VerifyUpstream(UpstreamCase):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(verify_upstream, "ROOT", self.root))
        self.upstream.publish(NEW)
        ubuntu = copy.deepcopy(real_pins()["ubuntu"])
        ubuntu["iso"]["sha256"] = sha256(IMAGE)
        for kinds in ubuntu["cloudimg"]["sha256"].values():
            kinds.update(dict.fromkeys(kinds, sha256(IMAGE)))
        self.write_pins(OLD, NEW)
        value = json.loads(self.pins_path.read_text()) | {"ubuntu": ubuntu}
        self.pins_path.write_text(json.dumps(value))
        self.targets = list(verify_upstream.pinned_targets(self.pins()))
        for target in self.targets:
            for url in target.urls:
                self.upstream.pages.setdefault(url, IMAGE)
        self.upstream.requests.clear()

    def verify(self, *arguments):
        return self.run_script(verify_upstream, *arguments)

    def requested(self, method):
        return {url for used, url in self.upstream.requests if used == method}

    def test_every_url_is_probed_and_only_the_small_files_are_downloaded(self):
        status, output, errors = self.verify()
        self.assertEqual((status, errors), (0, ""))
        self.assertEqual(
            self.requested("HEAD"), {target.urls[0] for target in self.targets}
        )
        self.assertEqual(
            self.requested("GET"),
            {
                upstream.release_asset_url(NEW, name)
                for name in (upstream.VERSION_NAME, upstream.TARBALL_NAME)
            },
        )
        total = len(self.targets) + 1
        self.assertIn(f"{total} of {total} upstream checks passed", output)

    def test_all_downloads_each_file_that_an_install_can_use(self):
        status, output, errors = self.verify("--all", "--quiet")
        self.assertEqual((status, errors), (0, ""))
        self.assertEqual(len(output.splitlines()), 1)
        images = {
            url
            for url in self.requested("HEAD")
            if url.startswith(upstream.CLOUDIMG_SERIAL_BASE_URL)
        }
        self.assertEqual(
            len(images), len(upstream.ARCHES) * len(upstream.CLOUDIMG_KINDS)
        )
        assets = {
            upstream.release_asset_url(NEW, name) for name in upstream.RELEASE_ASSETS
        }
        expected = images | assets | {upstream.UBUNTU_ISO_URL}
        self.assertEqual(self.requested("GET"), expected)

    def test_each_defect_is_reported_and_fails_the_run(self):
        serial = upstream.CLOUDIMG_SERIAL_BASE_URL
        layer = upstream.release_asset_url(NEW, upstream.LAYER_NAME)
        tarball = upstream.release_asset_url(NEW, upstream.TARBALL_NAME)
        missing = next(url for url in self.upstream.pages if url.startswith(serial))
        for name, url, data, arguments in (
            ("404", missing, None, ()),
            ("SHA-256", tarball, b"tampered", ()),
            ("SHA-256", layer, b"tampered", ("--all",)),
            ("SHA-256", missing, b"tampered", ("--all",)),
        ):
            with (
                self.subTest(url),
                patch.dict(self.upstream.pages, {url: data or b""}),
            ):
                if data is None:
                    del self.upstream.pages[url]
                status, output, errors = self.verify(*arguments)
                self.assertEqual(status, 1)
                self.assertRegex(errors, f"^FAIL .*{name}")
                self.assertNotRegex(output, r"\b(\d+) of \1 upstream")

    def test_a_replaced_large_file_needs_all(self):
        layer = upstream.release_asset_url(NEW, upstream.LAYER_NAME)
        self.upstream.pages[layer] = b"tampered"
        self.assertEqual(self.verify()[0], 0)

    def test_the_archive_url_can_replace_the_iso_url(self):
        iso = upstream.UBUNTU_ISO_URL
        archive = upstream.UBUNTU_ISO_ARCHIVE_URL
        del self.upstream.pages[iso]
        self.assertEqual(self.verify("--all")[0], 0)
        del self.upstream.pages[archive]
        status, _, errors = self.verify()
        self.assertEqual(status, 1)
        self.assertIn("FAIL Ubuntu ISO", errors)

    def test_a_pin_that_disagrees_with_the_release_is_reported(self):
        value = json.loads(self.pins_path.read_text())
        value["releases"][NEW]["commit"] = "0" * 40
        self.pins_path.write_text(json.dumps(value))
        status, _, errors = self.verify()
        self.assertEqual(status, 1)
        self.assertIn("contents: VERSION says", errors)

    def test_unusable_pins_are_reported(self):
        self.pins_path.write_text("{}")
        self.assert_script_fails(verify_upstream, "releases.json: the top level")

    def test_every_artifact_of_the_installer_is_covered(self):
        pins = upstream.parse_pins(
            (REPO_ROOT / verify_upstream.PINS_PATH).read_text(encoding="utf-8")
        )
        covered = {
            url: target.sha256
            for target in verify_upstream.pinned_targets(pins)
            for url in target.urls
        }
        for artifact in (
            *upstream.install_artifacts("layer", "amd64"),
            *(
                upstream.cloudimg_artifact(kind, arch)
                for kind in upstream.CLOUDIMG_KINDS
                for arch in upstream.ARCHES
            ),
        ):
            for url in artifact.candidate_urls():
                with self.subTest(url):
                    self.assertEqual(covered[url], artifact.sha256)


if __name__ == "__main__":
    unittest.main()
