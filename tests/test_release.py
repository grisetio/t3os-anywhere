from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest
from datetime import date
from unittest.mock import patch

import bump_upstream
import release
from fake_upstream import NEW, OLD, UpstreamCase

DAY = date(2026, 12, 26)
INTRO = "# Changelog\n\nIntro.\n\n"
RELEASED = "## 0.3.0 - 2026-12-25\n\n### Added\n\n- Third.\n\n## 0.2.0 - 2026-12-24\n\n- Second.\n"
ENTRY = f"- The default release is t3os `v{NEW}`."
FIXED = "### Fixed\n\n- A bug."
BOT = "bot@example.com"


def changelog(unreleased=""):
    body = f"{unreleased}\n\n" if unreleased else ""
    return f"{INTRO}## Unreleased\n\n{body}{RELEASED}"


def dated(notes, version="0.4.0", day=DAY):
    return f"{INTRO}## Unreleased\n\n## {version} - {day}\n\n{notes}\n\n{RELEASED}"


class ParseChangelog(unittest.TestCase):
    def test_it_reads_the_unreleased_changes_and_every_release(self):
        parsed = release.parse_changelog(changelog(FIXED))
        self.assertEqual((parsed.preamble, parsed.unreleased), (INTRO, FIXED))
        self.assertEqual(parsed.released, RELEASED)
        self.assertEqual(
            parsed.releases,
            (
                release.Release("0.3.0", "### Added\n\n- Third."),
                release.Release("0.2.0", "- Second."),
            ),
        )
        self.assertEqual(release.parse_changelog(INTRO + RELEASED).unreleased, "")

    def test_headings_that_would_never_be_released_are_refused(self):
        for heading in (
            "0.3.1",
            "[0.3.1] - 2026-12-26",
            "v0.3.1 - 2026-12-26",
            "0.03.1 - 2026-12-26",
            "0.3.1-rc.1 - 2026-12-26",
            "Unreleased",
        ):
            text = f"{INTRO}## Unreleased\n\n## {heading}\n\n- Fix.\n\n{RELEASED}"
            with (
                self.subTest(heading),
                self.assertRaisesRegex(release.ReleaseError, "belongs"),
            ):
                release.parse_changelog(text)

    def test_other_unusable_changelogs_are_refused(self):
        for text, message in (
            (INTRO, "no dated release"),
            (f"## 0.3.1 - 2026-02-30\n\n- Fix.\n\n{RELEASED}", "dates 0.3.1"),
            (f"## 0.3.1 - 2026-12-26\n\n{RELEASED}", "no notes for 0.3.1"),
            (f"## 0.2.9 - 2026-12-26\n\n- Fix.\n\n{RELEASED}", "newest first"),
            (f"## 0.3.0 - 2026-12-26\n\n- Fix.\n\n{RELEASED}", "newest first"),
        ):
            with (
                self.subTest(message),
                self.assertRaisesRegex(release.ReleaseError, message),
            ):
                release.parse_changelog(text)

    def test_the_package_version_follows_the_changelog(self):
        package = '"""Doc."""\n\n__version__ = "0.3.0"\n'
        self.assertEqual(release.check_package_version(changelog(), package), "0.3.0")
        for text, message in (
            (package.replace("0.3.0", "0.2.0"), "set __version__ to 0.3.0"),
            ("version = 1\n", "has no __version__"),
        ):
            with (
                self.subTest(message),
                self.assertRaisesRegex(release.ReleaseError, message),
            ):
                release.check_package_version(changelog(), text)

    def test_only_release_tags_count(self):
        tags = ["v0.9.0", "v0.10.0", "v0.11.0-rc.1", "v1", "0.12.0", "x-v0.13.0"]
        self.assertEqual(release.latest_version(tags), "0.10.0")
        self.assertIsNone(release.latest_version(["nightly"]))


class ProposeRelease(unittest.TestCase):
    def propose(self, unreleased, default=NEW, latest="0.3.0"):
        proposal = release.propose_release(
            changelog(unreleased), latest, OLD, default, DAY
        )
        return proposal and proposal.changelog

    def test_the_notes_state_the_new_default_once(self):
        stale = f"- The default release is t3os `v{OLD}`."
        for before, after in (
            ("", f"### Changed\n\n{ENTRY}"),
            (
                f"### Changed\n\n- A.\n{ENTRY} Fast.",
                f"### Changed\n\n- A.\n{ENTRY} Fast.",
            ),
            (f"### Changed\n\n- A.\n{stale}", f"### Changed\n\n- A.\n{ENTRY}"),
            ("### Changed\n\n- A.", f"### Changed\n\n{ENTRY}\n- A."),
            (FIXED, f"### Changed\n\n{ENTRY}\n\n{FIXED}"),
            (
                f"### Added\n\n- New.\n\n{FIXED}",
                f"### Added\n\n- New.\n\n### Changed\n\n{ENTRY}\n\n{FIXED}",
            ),
            ("- No heading.", f"- No heading.\n\n### Changed\n\n{ENTRY}"),
        ):
            with self.subTest(before):
                self.assertEqual(self.propose(before), dated(after))

    def test_nothing_is_proposed_without_a_newer_default(self):
        for default in (OLD, "1.2.8"):
            with self.subTest(default):
                self.assertIsNone(self.propose(FIXED, default))

    def test_nothing_is_proposed_while_a_dated_release_waits_for_its_tag(self):
        text = dated("- Fix.", "0.3.1")
        self.assertIsNone(release.propose_release(text, "0.3.0", OLD, NEW, DAY))

    def test_the_minor_version_rises(self):
        for latest, version in (("0.3.0", "0.4.0"), ("0.9.4", "0.10.0")):
            with self.subTest(latest):
                proposal = release.propose_release(changelog(), latest, OLD, NEW, DAY)
                self.assertEqual(proposal.version, version)


@unittest.skipUnless(shutil.which("git"), "git not installed")
class Commands(UpstreamCase):
    def setUp(self):
        super().setUp()
        people = {
            f"GIT_{role}_{field}": value
            for role in ("AUTHOR", "COMMITTER")
            for field, value in (("NAME", "A"), ("EMAIL", "a@example.com"))
        }
        isolation = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        self.enterContext(patch.dict(os.environ, people | isolation))
        self.upstream.publish(NEW)
        self.git("init", "--quiet", "--initial-branch=main")
        self.first = self.commit(changelog(), "0.3.0", OLD)

    def git(self, *arguments):
        return subprocess.run(
            ["git", "-C", self.root, *arguments],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def commit(self, text, version, default, email="a@example.com"):
        (self.root / release.CHANGELOG).write_text(text)
        (self.root / release.VERSION_FILE).write_text(f'__version__ = "{version}"\n')
        self.write_pins(*dict.fromkeys((OLD, default)))
        self.git("add", "--all")
        with patch.dict(os.environ, {"GIT_COMMITTER_EMAIL": email}):
            self.git("commit", "--quiet", "--message", "change")
        return self.git("rev-parse", "HEAD")

    def advance(self, unreleased=FIXED):
        self.git("tag", "--annotate", "v0.3.0", "--message", "v0.3.0", self.first)
        return self.commit(changelog(unreleased), "0.3.0", NEW)

    def plan(self, *arguments):
        status, output, errors = self.run_script(
            release, "--root", self.root, *arguments
        )
        self.assertEqual((status, errors), (0, ""))
        return json.loads(output)

    def prepare(self, *arguments):
        plan = self.plan("prepare", "--committer-email", BOT, *arguments)
        changed = self.git("diff", "--name-only").splitlines()
        files = [str(path) for path in release.RELEASE_FILES]
        self.assertEqual(changed, files if plan["action"] == "update" else [])
        return plan

    def open_pull_request(self, day=DAY):
        self.git("switch", "--quiet", "--create", "release/prepare")
        notes = f"### Changed\n\n{ENTRY}\n\n{FIXED}"
        self.commit(dated(notes, day=day), "0.4.0", NEW, BOT)
        self.git("switch", "--quiet", "main")

    def assert_refused(self, message, *arguments):
        self.assert_script_fails(release, message, "--root", self.root, *arguments)

    def test_a_new_default_dates_the_changelog_and_sets_the_version(self):
        self.advance()
        self.assertEqual(
            self.prepare(),
            {
                "action": "update",
                "tag": "v0.4.0",
                "message": f"v0.4.0 moves the default release from t3os v{OLD} to v{NEW}",
            },
        )
        newest = release.check_package_version(
            (self.root / release.CHANGELOG).read_text(),
            (self.root / release.VERSION_FILE).read_text(),
        )
        self.assertEqual(newest, "0.4.0")

    def test_the_prepared_release_is_tagged_once(self):
        self.advance()
        self.prepare()
        self.git("commit", "--quiet", "--all", "--message", "release")
        commit = self.git("rev-parse", "HEAD")
        plan = self.plan("tag")
        self.assertEqual(
            plan,
            {
                "tag": "v0.4.0",
                "commit": commit,
                "should_tag": True,
                "notes": f"### Changed\n\n{ENTRY}\n\n{FIXED}",
            },
        )
        self.assertEqual(self.prepare()["action"], "none")
        self.git("tag", "--annotate", "v0.4.0", "--message", "v0.4.0")
        self.assertEqual(self.plan("tag"), plan | {"should_tag": False})
        self.assertEqual(self.prepare()["action"], "none")

    def test_the_first_release_needs_no_older_tag(self):
        self.assertRegex(self.prepare()["message"], "no release tag yet")
        plan = self.plan("tag")
        self.assertEqual(
            (plan["tag"], plan["commit"], plan["should_tag"]),
            ("v0.3.0", self.first, True),
        )

    def test_a_late_tag_still_marks_the_commit_that_dated_the_release(self):
        self.advance()
        commit = self.commit(dated("- Fix.", "0.3.1"), "0.3.1", NEW)
        later = dated("- Fix.", "0.3.1").replace(
            "## Unreleased\n", "## Unreleased\n\n- Later.\n"
        )
        self.commit(later, "0.3.1", NEW)
        plan = self.plan("tag")
        self.assertEqual((plan["commit"], plan["notes"]), (commit, "- Fix."))

    def test_the_notes_of_a_tag_come_from_the_tag(self):
        self.git("tag", "--annotate", "v0.3.0", "--message", "v0.3.0")
        self.commit(changelog().replace("Third", "Edited"), "0.3.0", OLD)
        plan = self.plan("tag")
        self.assertEqual(plan["notes"], "### Added\n\n- Third.")
        self.assertEqual((plan["commit"], plan["should_tag"]), (self.first, False))

    def test_a_release_that_contradicts_itself_is_not_tagged(self):
        self.advance()
        stale = f"### Changed\n\n- The default release is t3os `v{OLD}`."
        for text, version, message, fixed_text in (
            (
                dated(stale),
                "0.4.0",
                f"installs t3os v{OLD}, but releases.json has v{NEW}",
                dated(f"### Changed\n\n{ENTRY}"),
            ),
            (
                dated("- Fix."),
                "0.3.0",
                "set __version__ to 0.4.0",
                dated("- Fix."),
            ),
        ):
            with self.subTest(message):
                self.commit(text, version, NEW)
                self.assert_refused(message, "tag")
                fixed = self.commit(fixed_text, "0.4.0", NEW)
                plan = self.plan("tag")
                self.assertEqual((plan["commit"], plan["should_tag"]), (fixed, True))
                self.git("reset", "--quiet", "--hard", "HEAD~2")

    def test_an_older_release_is_never_tagged(self):
        self.advance()
        self.git("tag", "v0.10.0")
        self.commit(dated("- Fix."), "0.4.0", NEW)
        self.assert_refused("starts at 0.4.0, but v0.10.0 is already tagged", "tag")

    def test_only_verified_pins_are_released(self):
        verified = self.advance()
        self.commit(changelog("- Another."), "0.3.0", NEW)
        self.assertEqual(self.prepare("--verified", verified)["action"], "update")
        self.git("restore", ".")
        self.upstream.publish("1.2.11")
        self.commit(changelog(), "0.3.0", "1.2.11")
        self.assertEqual(self.prepare("--verified", verified)["action"], "none")
        self.assert_refused(
            "rev-parse", "prepare", "--committer-email", BOT, "--verified", "f" * 40
        )

    def test_an_open_pull_request_is_kept_until_main_outgrows_it(self):
        self.advance()
        self.open_pull_request(date(2020, 1, 1))
        branch = ("--branch", "release/prepare")
        self.assertEqual(self.prepare(*branch)["action"], "keep")
        self.commit(changelog(f"{FIXED}\n- Another."), "0.3.0", NEW)
        self.assertEqual(self.prepare(*branch)["action"], "update")

    def test_manual_edits_are_left_alone(self):
        self.advance()
        self.open_pull_request()
        generated = self.git("rev-parse", "release/prepare")
        for case, file, email in (
            ("another committer", str(release.CHANGELOG), "a@example.com"),
            ("another file", "README.md", BOT),
        ):
            with self.subTest(case):
                self.git("switch", "--quiet", "--force-create", "edited", generated)
                with (self.root / file).open("a") as stream:
                    stream.write("Edited.\n")
                self.git("add", "--all")
                with patch.dict(os.environ, {"GIT_COMMITTER_EMAIL": email}):
                    self.git("commit", "--quiet", "--amend", "--no-edit")
                self.git("switch", "--quiet", "main")
                self.assertEqual(self.prepare("--branch", "edited")["action"], "leave")

    def test_the_pins_file_is_where_the_bump_writes_it(self):
        self.assertEqual(release.PINS_PATH, bump_upstream.PINS_PATH)


if __name__ == "__main__":
    unittest.main()
