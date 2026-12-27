from __future__ import annotations

import importlib.util
import json
import pathlib
import re
import shutil
import tempfile
import unittest

import bump_upstream
import release

from t3os_anywhere.upstream import PINS

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


check_comments = load_module("check_comments", "scripts/check-comments.py")
check_docs = load_module("check_docs", "scripts/check-docs.py")


class CheckCommentsTests(unittest.TestCase):
    def test_repo_is_clean(self) -> None:
        self.assertEqual(check_comments.check_root(REPO_ROOT), [])

    def test_allows_shebang_and_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "ok.py").write_text(
                '#!/usr/bin/env python3\nx = "# not a comment"\n', encoding="utf-8"
            )
            (root / "ok.sh").write_text(
                '#!/usr/bin/env bash\necho "# not a comment"\n', encoding="utf-8"
            )
            (root / "ok.nix").write_text(
                '{ a = "# not a comment"; }\n', encoding="utf-8"
            )
            self.assertEqual(check_comments.check_root(root), [])

    def test_rejects_comments_in_code_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "bad.py").write_text("x = 1  # bad\n", encoding="utf-8")
            (root / "bad.sh").write_text(
                "#!/usr/bin/env bash\n# bad\n", encoding="utf-8"
            )
            (root / "bad.nix").write_text("{ # bad\n}\n", encoding="utf-8")
            (root / "bad.yml").write_text("a: 1 # bad\n", encoding="utf-8")
            (root / "Justfile").write_text("# bad\ncheck:\n  true\n", encoding="utf-8")
            errors = check_comments.check_root(root)
            flagged = {e.split(":", 1)[0] for e in errors}
            self.assertEqual(
                flagged, {"bad.py", "bad.sh", "bad.nix", "bad.yml", "Justfile"}
            )


class CheckDocsTests(unittest.TestCase):
    def test_repo_docs_are_valid(self) -> None:
        self.assertEqual(check_docs.check_root(REPO_ROOT), [])

    def test_rejects_disallowed_markdown_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "README.md").write_text("# ok\n", encoding="utf-8")
            (root / "NOTES.md").write_text("# stray\n", encoding="utf-8")
            errors = check_docs.check_root(root)
            self.assertTrue(any("NOTES.md" in e for e in errors))

    def test_rejects_broken_link_and_missing_recipe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "Justfile").write_text("check:\n  true\n", encoding="utf-8")
            (root / "README.md").write_text(
                "See [missing](NOPE.md) and run `just ghost`.\n", encoding="utf-8"
            )
            errors = check_docs.check_root(root)
            self.assertTrue(any("NOPE.md" in e for e in errors))
            self.assertTrue(any("just ghost" in e for e in errors))

    def test_cli_docs_validation(self) -> None:
        spec = check_docs.load_cli_spec(REPO_ROOT)
        self.assertIsNotNone(spec)
        assert spec is not None
        bad_text = (
            "Run `t3os-anywhere nope` and `t3os-anywhere plan --ghost-flag`.\n"
            "- `--network-profile` (default: `invalid`)\n"
        )
        errors = check_docs.check_cli_docs(bad_text, spec)
        self.assertTrue(any("unknown subcommand" in e for e in errors))
        self.assertTrue(any("unknown flag '--ghost-flag'" in e for e in errors))
        self.assertTrue(any("does not match live CLI default" in e for e in errors))
        self.assertTrue(any("does not document CLI subcommand" in e for e in errors))


class RepositoryDocs(unittest.TestCase):
    def setUp(self) -> None:
        self.root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        for path in REPO_ROOT.iterdir():
            if path.is_file():
                shutil.copy(path, self.root)
        ignored = shutil.ignore_patterns("__pycache__")
        for name in ("src", "scripts", "tests"):
            shutil.copytree(REPO_ROOT / name, self.root / name, ignore=ignored)

    def append(self, name: str, text: str) -> None:
        with (self.root / name).open("a", encoding="utf-8") as stream:
            stream.write(f"\n{text}\n")

    def assert_only_error(self, message: str) -> None:
        errors = check_docs.check_root(self.root)
        self.assertEqual(len(errors), 1, errors)
        self.assertRegex(errors[0], message)

    def test_current_commands_pass_in_every_form(self) -> None:
        self.append(
            "CONTRIBUTING.md",
            "```sh\ncd t3os-anywhere && nix develop --command just check --verbose\n"
            "nix run github:grisetio/t3os-anywhere -- plan root@host \\\n"
            "  --json\nnix run . -- --help\n./result/bin/t3os-anywhere --version\n```\n"
            "Run `just bump 0.0.6 --no-default` or `just verify-upstream --all`.",
        )
        self.assertEqual(check_docs.check_root(self.root), [])

    def test_each_wrong_citation_is_reported(self) -> None:
        for name, text, message in (
            ("CONTRIBUTING.md", "`just ghost`", "CONTRIBUTING.md: cites 'just ghost'"),
            ("README.md", "```sh\njust ghost\n```", "README.md: cites 'just ghost'"),
            ("CONTRIBUTING.md", "`just bump --ghost`", "'--ghost' for 'just bump'"),
            ("CONTRIBUTING.md", "`just lint --fix`", "'--fix' for 'just lint'"),
            ("CONTRIBUTING.md", "`t3os-anywhere ghost`", "'t3os-anywhere ghost'"),
            (
                "README.md",
                "```sh\nnix run github:grisetio/t3os-anywhere -- plan h \\\n  --ghost\n```",
                "'--ghost' for 't3os-anywhere plan'",
            ),
            ("CHANGELOG.md", "[gone](docs/GONE.md)", "CHANGELOG.md: broken relative"),
            ("README.md", '<a href="GONE">x</a>', "README.md: broken relative"),
            (
                "README.md",
                "Installs t3os `v0.0.1`.",
                r"README.md:\d+: cites .* 0\.0\.1",
            ),
            (
                "README.md",
                "Uses pingdotgg/t3os at commit `0000000`.",
                f"commit 0000000, but releases.json has {PINS.current.commit[:7]}",
            ),
            (
                "README.md",
                '<img src="https://img.shields.io/badge/t3os-v0.0.1-c829a8?style=flat">',
                rf"README.md:\d+: cites the t3os badge v0\.0\.1, but releases\.json has v{re.escape(PINS.default)}",
            ),
            (
                "README.md",
                '<img src="https://img.shields.io/github/actions/workflow/status/grisetio/t3os-anywhere/ci.yml?branch=main">',
                r"README.md:\d+: uses dynamic shields\.io badge",
            ),
            (
                "README.md",
                '<img src="https://img.shields.io/github/workflow/status/grisetio/t3os-anywhere/ci.yml">',
                r"README.md:\d+: uses dynamic shields\.io badge",
            ),
            (
                "README.md",
                '<img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fexample.com&query=%24.default">',
                r"README.md:\d+: uses dynamic shields\.io badge",
            ),
        ):
            with self.subTest(text):
                before = (self.root / name).read_text(encoding="utf-8")
                self.append(name, text)
                self.assert_only_error(message)
                (self.root / name).write_text(before, encoding="utf-8")

    def test_a_new_default_needs_a_new_readme(self) -> None:
        path = self.root / bump_upstream.PINS_PATH
        older = next(version for version in PINS.releases if version != PINS.default)
        value = json.loads(path.read_text(encoding="utf-8")) | {"default": older}
        path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
        errors = check_docs.check_root(self.root)
        self.assertTrue(errors)
        self.assertTrue(any("t3os badge" in error for error in errors), errors)
        for error in errors:
            self.assertRegex(error, f"run 'just bump {older}'")

    def test_a_missing_release_badge_is_reported(self) -> None:
        readme_path = self.root / "README.md"
        text = readme_path.read_text(encoding="utf-8")
        updated = bump_upstream.RELEASE_BADGE.sub("https://example.com/badge.svg", text)
        self.assertNotEqual(updated, text)
        readme_path.write_text(updated, encoding="utf-8")
        self.assert_only_error(
            rf"README\.md: missing static t3os release badge for v{re.escape(PINS.default)}"
        )

    def test_unusable_pins_are_reported(self) -> None:
        path = self.root / bump_upstream.PINS_PATH
        text = path.read_text(encoding="utf-8")
        for changed, message in (
            (json.dumps(json.loads(text)), "is not formatted the way"),
            (text.replace('"stage"', '"phase"', 1), "needs exactly"),
        ):
            with self.subTest(message):
                path.write_text(changed, encoding="utf-8")
                self.assert_only_error(message)

    def test_the_changelog_and_the_package_must_agree(self) -> None:
        path = self.root / release.VERSION_FILE
        path.write_text('__version__ = "9.9.9"\n', encoding="utf-8")
        self.assert_only_error("but src/t3os_anywhere/__init__.py has 9.9.9")
        path.unlink()
        self.append("CHANGELOG.md", "## Soon")
        self.assert_only_error("has the heading '## Soon'")


class WorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflows = {
            path.name: path.read_text(encoding="utf-8")
            for path in (REPO_ROOT / ".github/workflows").glob("*.yml")
        }

    def test_actions_are_pinned_and_permissions_start_read_only(self) -> None:
        self.assertIn("ci.yml", self.workflows)
        for name, text in self.workflows.items():
            with self.subTest(name):
                for action in re.findall(r"uses: (.*)", text):
                    self.assertRegex(action, r"^[\w./-]+@[0-9a-f]{40}$")
                self.assertIn("\npermissions:\n  contents: read\n\n", text)
                self.assertIn("concurrency:\n", text)

    def test_pull_requests_hold_exactly_the_files_that_the_scripts_write(self) -> None:
        for name, files in (
            ("update.yml", (bump_upstream.PINS_PATH, bump_upstream.README_PATH)),
            ("release.yml", release.RELEASE_FILES),
        ):
            with self.subTest(name):
                block = re.search(
                    r"add-paths: \|\n((?: {12}\S+\n)+)", self.workflows[name]
                )
                assert block is not None
                self.assertEqual(block[1].split(), [str(path) for path in files])


if __name__ == "__main__":
    unittest.main()
