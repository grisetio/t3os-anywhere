from __future__ import annotations

import unittest
from unittest.mock import patch

import upstream_diff
from fake_upstream import NEW, OLD, UpstreamCase

from t3os_anywhere import upstream
from t3os_anywhere.profiles import AGENTS_PATH

SSH = "stick/root/etc/ssh/sshd_config.d"


class DiffCase(UpstreamCase):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(upstream_diff, "ROOT", self.root))

    def output(self, *arguments):
        status, output, errors = self.run_script(upstream_diff, *arguments)
        self.assertEqual((status, errors), (0, ""))
        return output

    def pin_both(self, **changes):
        self.upstream.publish(NEW, **changes)
        self.write_pins(OLD, NEW)


class Plan(DiffCase):
    def test_a_new_default_is_compared_with_the_one_it_replaced(self):
        before = self.root / "before.json"
        before.write_bytes(self.pins_path.read_bytes())
        self.pin_both()
        self.assertEqual(self.output("plan", "--before", before), f"{OLD} {NEW}\n")
        self.assertEqual(self.output("plan"), f"{OLD} {NEW}\n")

    def test_nothing_is_compared_when_the_default_did_not_advance(self):
        before = self.root / "before.json"
        self.upstream.publish(NEW)
        for old, new in ((OLD, OLD), (NEW, OLD), (NEW, NEW)):
            with self.subTest(old=old, new=new):
                self.write_pins(OLD, NEW, default=old)
                before.write_bytes(self.pins_path.read_bytes())
                self.write_pins(OLD, NEW, default=new)
                self.assertEqual(self.output("plan", "--before", before), "")

    def test_unusable_choices_are_refused(self):
        self.pin_both()
        for message, arguments in (
            ("no release older than t3os 1.2.9", ("--version", OLD)),
            ("does not pin t3os 1.2.11", ("--version", "1.2.11")),
            ("is not older than", ("--version", OLD, "--previous", NEW)),
            ("not a release version", ("--previous", "latest")),
        ):
            with self.subTest(message):
                self.assert_script_fails(upstream_diff, message, "plan", *arguments)


class Report(DiffCase):
    def test_it_is_empty_when_no_watched_file_changed(self):
        self.pin_both(
            changes={"docs/catches.md": "reworded\n"},
            packages={"grub-common": "2.14", "nano": "8.5"},
        )
        self.assertEqual(self.output("report"), "")

    def test_it_names_each_change_and_our_counterpart(self):
        guide = f"stick/root{AGENTS_PATH}"
        self.pin_both(
            changes={
                f"{SSH}/00-t3os.conf": None,
                f"{SSH}/90-t3os.conf": "PasswordAuthentication no\n",
                "bin/t3os-doctor": "#!/bin/sh\nexit 0\n",
                guide: "- Another rule.\n",
                "docs/new.md": "new\n",
            },
            packages={"grub-common": "2.15", "vim": "9.2"},
            assets={"t3os.iso": b"iso"},
        )
        report = self.output("report")
        for text in (
            f"/compare/v{OLD}...v{NEW}",
            (
                "### SSH (review configure_user in target_worker.sh)\n\n"
                f"- Added `{SSH}/90-t3os.conf`\n- Removed `{SSH}/00-t3os.conf`\n"
            ),
            "- Changed `bin/t3os-doctor` (+1 -0 lines)",
            (
                "### Agent instructions (review AGENTS_VPS_PATCH in profiles.py)\n\n"
                f"- Changed `{guide}` (+1 -1 lines)"
            ),
            "### Release assets\n\n- Added `t3os.iso`",
            "### Other files in the release\n\n- Added `docs/new.md`",
            (
                "### Packages in the layer\n\n- Added `vim`\n- Removed `nano`\n"
                "- `grub-common` went from `2.14` to `2.15`"
            ),
        ):
            with self.subTest(text):
                self.assertIn(text, report)
        self.assertNotIn("Firewall", report)

    def test_a_watched_file_that_moved_away_stops_the_report(self):
        self.pin_both(changes={"bin/t3os-doctor": None})
        self.assert_script_fails(
            upstream_diff, "no file for Doctor, so upstream moved it", "report"
        )

    def test_a_replaced_download_stops_the_report(self):
        self.pin_both()
        url = upstream.release_asset_url(OLD, upstream.PACKAGE_LIST_NAME)
        self.upstream.pages[url] = b"nano\t9\tnano\t9\n"
        self.assert_script_fails(upstream_diff, "has SHA-256", "report")

    def test_an_unknown_package_list_stops_the_report(self):
        for text, message in ((b"nano 8.4\n", "line 1"), (b"", "is empty")):
            with (
                self.subTest(message),
                self.assertRaisesRegex(upstream_diff.UpstreamDiffError, message),
            ):
                upstream_diff.parse_packages(text, NEW)

    def test_upstream_names_cannot_add_markdown(self):
        self.assertEqual(upstream_diff.code_span("a`\n# b"), "`a??# b`")


if __name__ == "__main__":
    unittest.main()
