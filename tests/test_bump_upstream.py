from __future__ import annotations

import json
import os
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import bump_upstream
from fake_upstream import (
    NEW,
    OLD,
    PUBLISHED,
    REPO_ROOT,
    UpstreamCase,
    commit_of,
    needs_worker_tools,
)

from t3os_anywhere import upstream
from t3os_anywhere.profiles import AGENTS_PATH, FIRSTBOOT_PATH

README = (
    f'<a href="src/t3os_anywhere/assets/releases.json"><img src="https://img.shields.io/badge/t3os-v{OLD}-c829a8?style=flat&labelColor=090909" alt="Pinned t3os release"></a>\n'
    f"[t3os](https://github.com/pingdotgg/t3os) `v{OLD}`, commit `{commit_of(OLD)[:7]}`\n"
    f"badge/t3os-v{OLD}-762671 alt t3os release v{OLD}\n"
    "github:grisetio/t3os-anywhere/v0.1.0 installs t3os, unlike Ubuntu v1.2.3\n"
)


class Versions(unittest.TestCase):
    def test_versions_and_tags_are_accepted_and_ordered(self):
        self.assertEqual(bump_upstream.parse_version("v0.0.6"), "0.0.6")
        found = sorted(
            ["1.0.0", "0.0.10", "0.2.0", "0.0.9"], key=bump_upstream.version_order
        )
        self.assertEqual(found, ["0.0.9", "0.0.10", "0.2.0", "1.0.0"])

    def test_text_that_could_change_a_url_is_refused(self):
        for text in ("", "latest", "1.2", "../1.2.3", "1.2.3?x", "1.2.3\n", "01.2.3"):
            with (
                self.subTest(text),
                self.assertRaisesRegex(bump_upstream.BumpError, "not a release"),
            ):
                bump_upstream.parse_version(text)


class Network(UpstreamCase):
    URL = "https://example.test/file"

    def test_a_passing_failure_is_retried_and_a_lasting_one_is_not(self):
        self.upstream.pages[self.URL] = b"data"
        self.upstream.failures[self.URL] = [503, OSError("reset")]
        self.assertEqual(bump_upstream.fetch_bytes(self.URL), b"data")
        self.assertEqual(self.sleep.call_count, 2)
        self.upstream.requests.clear()
        self.upstream.failures[self.URL] = [404]
        with self.assertRaisesRegex(bump_upstream.BumpError, "HTTP 404"):
            bump_upstream.fetch_bytes(self.URL)
        self.assertEqual(len(self.upstream.requests), 1)

    def test_retries_end(self):
        self.upstream.failures[self.URL] = [503] * 10
        with self.assertRaisesRegex(bump_upstream.TransientError, "HTTP 503"):
            bump_upstream.fetch_bytes(self.URL)
        self.assertEqual(len(self.upstream.requests), bump_upstream.ATTEMPTS)

    def test_the_token_goes_only_to_the_github_api(self):
        sent = []

        def urlopen(request, timeout):
            sent.append(request.get_header("Authorization"))
            return self.upstream.urlopen(request)

        api = self.upstream.api("releases/latest")
        asset = upstream.release_asset_url(OLD, upstream.VERSION_NAME)
        with (
            patch.dict(os.environ, {"GH_TOKEN": "token"}),
            patch("urllib.request.urlopen", urlopen),
        ):
            for url in (api, asset, f"{bump_upstream.API}.example.test/"):
                with self.subTest(url):
                    self.upstream.pages.setdefault(url, b"")
                    bump_upstream.fetch_bytes(url)
        self.assertEqual(sent, ["Bearer token", None, None])


@needs_worker_tools
class Bump(UpstreamCase):
    def setUp(self):
        super().setUp()
        (self.root / "README.md").write_text(README, encoding="utf-8")

    def bump(self, *arguments):
        status, output, errors = self.run_script(
            bump_upstream, "--json", "--root", self.root, *arguments
        )
        self.assertEqual((status, errors), (0, ""))
        return json.loads(output)

    def assert_refused(self, message, *arguments):
        before = self.pins_path.read_bytes()
        self.assert_script_fails(
            bump_upstream, message, "--root", self.root, *arguments
        )
        self.assertEqual(self.pins_path.read_bytes(), before)
        self.assertEqual((self.root / "README.md").read_text(), README)

    def test_the_latest_release_becomes_the_default(self):
        self.upstream.publish(NEW)
        result = self.bump()
        files = [str(bump_upstream.README_PATH), str(bump_upstream.PINS_PATH)]
        self.assertEqual(
            result,
            {"previous": OLD, "default": NEW, "pinned": NEW, "changed": files},
        )
        value = json.loads(self.pins_path.read_text())
        self.assertEqual(list(value["releases"]), [OLD, NEW])
        self.assertEqual(value["releases"][NEW], self.upstream.entry(NEW))
        self.assertEqual(self.pins().current.commit, commit_of(NEW))
        expected = README.replace(OLD, NEW).replace(
            commit_of(OLD)[:7], commit_of(NEW)[:7]
        )
        self.assertEqual((self.root / "README.md").read_text(), expected)
        self.assertEqual(self.bump()["changed"], [])

    def test_a_release_can_be_pinned_without_becoming_the_default(self):
        self.upstream.publish(NEW)
        result = self.bump(f"v{NEW}", "--no-default")
        self.assertEqual((result["default"], result["pinned"]), (OLD, NEW))
        self.assertEqual(result["changed"], [str(bump_upstream.PINS_PATH)])
        self.assertEqual(set(self.pins().releases), {OLD, NEW})

    def test_a_pinned_release_never_changes(self):
        self.upstream.publish(OLD, changes={"README.md": "replaced\n"})
        self.assert_refused("already pins v1.2.9 with another assets", OLD)

    def test_a_withdrawn_release_does_not_move_the_default_back(self):
        self.upstream.publish("1.2.8")
        self.assert_refused("older than the default v1.2.9.*name a version")
        self.assertEqual(self.bump("1.2.8")["default"], "1.2.8")

    def test_every_statement_about_the_release_must_agree(self):
        version = f"version={NEW}\nstage=alpha\ncommit={commit_of(NEW)}\n"
        checksum = bump_upstream.CHECKSUM_NAME
        for message, arguments in (
            (
                "does not match t3os.tar.gz",
                {"assets": {checksum: b"0" * 64 + b"  t3os.tar.gz"}},
            ),
            ("is not '<sha256>  t3os.tar.gz'", {"assets": {checksum: b"<html>"}}),
            (
                "holds another VERSION",
                {"assets": {"VERSION": version.replace("alpha", "beta").encode()}},
            ),
            (
                "VERSION of v1.2.10 says '1.2.9'",
                {"changes": {"VERSION": version.replace(NEW, OLD)}},
            ),
            (
                "names commit f{40}, but the tag is at",
                {"changes": {"VERSION": version.replace(commit_of(NEW), "f" * 40)}},
            ),
            ("has the fields", {"changes": {"VERSION": version + "extra=1\n"}}),
            (
                "expects another t3os-packages.squashfs",
                {
                    "changes": {
                        "stick/layer.sha256": "0" * 64 + "  t3os-packages.squashfs\n"
                    }
                },
            ),
            (
                "v1.2.10 has no t3os-packages.squashfs",
                {"assets": {"t3os-packages.squashfs": None}},
            ),
            (
                "cannot be unpacked",
                {"assets": {"t3os.tar.gz": b"no archive", checksum: None}},
            ),
        ):
            with self.subTest(message):
                if (arguments.get("assets") or {}).get("t3os.tar.gz"):
                    data = arguments["assets"]["t3os.tar.gz"]
                    line = f"{bump_upstream.hashlib.sha256(data).hexdigest()}  t3os.tar.gz\n"
                    arguments["assets"][checksum] = line.encode()
                self.upstream.publish(NEW, **arguments)
                self.assert_refused(message)

    def test_downloads_must_match_the_digest_from_the_api(self):
        self.upstream.publish(NEW)
        url = upstream.release_asset_url(NEW, upstream.TARBALL_NAME)
        self.upstream.pages[url] += b"tampered"
        self.assert_refused("t3os.tar.gz of v1.2.10 has SHA-256 .* expected")

    def test_unusable_release_metadata_is_refused(self):
        release = self.upstream.publish(NEW)
        first, *others = release["assets"]
        for message, changes in (
            ("draft or a prerelease", {"prerelease": True}),
            ("draft or a prerelease", {"draft": True}),
            ("no usable published_at", {"published_at": None}),
            (
                "gives no SHA-256 digest",
                {"assets": [first | {"digest": None}, *others]},
            ),
            (
                "not at its usual URL",
                {
                    "assets": [
                        first | {"browser_download_url": "https://example.test/x"},
                        *others,
                    ]
                },
            ),
        ):
            with self.subTest(changes):
                self.upstream.set_release(NEW, release | changes)
                self.assert_refused(message)

    def test_a_release_that_the_worker_cannot_install_is_refused(self):
        root = "stick/root"
        guide = f"{root}{AGENTS_PATH}"
        firstboot = f"{root}{FIRSTBOOT_PATH}"
        for message, changes in (
            ("AGENTS.md does not have exactly one line", {guide: "moved\n"}),
            ("t3os-firstboot does not have exactly one line", {firstboot: "t3 up\n"}),
            (
                "first boot would open T3 Code to the local network",
                {
                    firstboot: "\n".join(
                        [
                            *(
                                item.old_line
                                for item in bump_upstream.file_patches("vps", "lts")
                                if item.path == FIRSTBOOT_PATH
                            ),
                            "  as_user 't3 up --lan --extra'",
                            "",
                        ]
                    )
                },
            ),
            ("UPDATING.md", {"UPDATING.md": None}),
            ("t3os-wifi", {f"{root}/usr/local/sbin/t3os-wifi": None}),
        ):
            with self.subTest(message):
                self.upstream.publish(NEW, changes=changes)
                self.assert_refused(f"the installer cannot use t3os v{NEW}.*{message}")

    def test_no_default_and_check_exclude_each_other(self):
        with self.assertRaises(SystemExit) as raised:
            self.run_script(bump_upstream, "--check", "--no-default")
        self.assertEqual(raised.exception.code, 2)


class Check(UpstreamCase):
    def plan(self, *arguments):
        status, output, errors = self.run_script(
            bump_upstream, "--check", "--json", "--root", self.root, *arguments
        )
        self.assertEqual((status, errors), (0, ""))
        return json.loads(output)

    def test_it_reports_without_writing(self):
        before = self.pins_path.read_bytes()
        self.assertFalse(self.plan()["update"])
        self.upstream.publish(NEW)
        plan = self.plan()
        self.assertEqual((plan["current"], plan["target"]), (OLD, NEW))
        self.assertTrue(plan["update"])
        self.assertFalse(self.plan(OLD)["update"])
        self.assertEqual(self.pins_path.read_bytes(), before)

    def test_an_incomplete_release_waits(self):
        self.upstream.publish(NEW, assets={upstream.LAYER_NAME: None})
        plan = self.plan()
        self.assertEqual(plan["missing_assets"], [upstream.LAYER_NAME])
        self.assertFalse(plan["update"])

    def test_an_update_is_overdue_after_a_day(self):
        release = self.upstream.publish(NEW)
        published = datetime.fromisoformat(PUBLISHED)
        for hours, overdue in ((23, False), (25, True)):
            with self.subTest(hours):
                now = published.astimezone(UTC) + timedelta(hours=hours)
                plan = bump_upstream.plan_update(self.pins(), release, False, now)
                self.assertEqual(plan["overdue"], overdue)

    def test_an_older_release_is_an_update_only_by_name(self):
        self.upstream.publish("1.2.8")
        self.assertFalse(self.plan()["update"])
        self.assertTrue(self.plan("1.2.8")["update"])


class Citations(unittest.TestCase):
    def test_only_t3os_releases_are_citations(self):
        found = [
            (item.kind, item.value) for item in bump_upstream.find_citations(README)
        ]
        self.assertEqual(
            found,
            [
                ("badge", f"v{OLD}"),
                ("tag", OLD),
                ("commit", commit_of(OLD)[:7]),
                ("tag", OLD),
                ("tag", OLD),
            ],
        )

    def test_static_release_badge_escapes_and_syncs_hyphens(self):
        self.assertEqual(
            bump_upstream.shields_badge_value("1.2.10-rc.1"), "v1.2.10--rc.1"
        )
        self.assertEqual(
            bump_upstream.shields_badge_value("1.2.10-beta_1"), "v1.2.10--beta__1"
        )
        badge_line = '<img src="https://img.shields.io/badge/t3os-v1.2.9-c829a8?style=flat&labelColor=090909">\n'
        prerelease_pins = upstream.Pins(
            "1.2.10-rc.1", upstream.PINS.releases, upstream.PINS.ubuntu
        )
        updated = bump_upstream.sync_citations(badge_line, prerelease_pins)
        self.assertEqual(
            updated,
            '<img src="https://img.shields.io/badge/t3os-v1.2.10--rc.1-c829a8?style=flat&labelColor=090909">\n',
        )
        restored = bump_upstream.sync_citations(updated, upstream.PINS)
        self.assertEqual(
            restored,
            f'<img src="https://img.shields.io/badge/t3os-v{upstream.PINS.default}-c829a8?style=flat&labelColor=090909">\n',
        )

    def test_the_readme_cites_the_default_release(self):
        text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertEqual(bump_upstream.sync_citations(text, upstream.PINS), text)
        self.assertTrue(
            any(item.kind == "badge" for item in bump_upstream.find_citations(text))
        )


if __name__ == "__main__":
    unittest.main()
