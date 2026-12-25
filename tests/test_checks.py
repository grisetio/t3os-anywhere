from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
