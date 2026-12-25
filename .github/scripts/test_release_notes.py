"""Tests for release_notes.py: python3 -I -m unittest discover -s .github/scripts -p 'test_*.py'"""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import release_notes as rn

HEAD = "# Release notes\n\nHow to write them.\n\n## Not a version\n\nkept apart\n\n"


class NotesFor(unittest.TestCase):
    def test_the_version_section_is_returned_without_its_heading(self):
        text = HEAD + "## Unreleased\n\n## 1.16\n\n- Default changed.\n\n## 1.15\n\n- Older.\n"
        self.assertEqual(rn.notes_for(text, "1.16"), "- Default changed.")

    def test_a_v_prefixed_heading_is_found(self):
        self.assertEqual(rn.notes_for(HEAD + "## v1.16\nnote\n", "1.16"), "note")

    def test_no_section_is_no_notes(self):
        self.assertEqual(rn.notes_for(HEAD + "## Unreleased\n\n\n## 1.15\nold\n", "1.16"), "")

    def test_a_top_level_heading_ends_a_section(self):
        self.assertEqual(rn.notes_for("## 1.16\nnote\n# Archive\ntext\n", "1.16"), "note")

    def test_unreleased_notes_stop_the_release(self):
        with self.assertRaisesRegex(rn.NotesError, r"Rename that heading to '## 1\.16'"):
            rn.notes_for(HEAD + "## Unreleased\n\n- Not renamed.\n\n## 1.15\nold\n", "1.16")

    def test_a_repeated_heading_is_refused(self):
        with self.assertRaisesRegex(rn.NotesError, "appears twice"):
            rn.notes_for("## 1.16\na\n## 1.16\nb\n", "1.16")

    def test_both_spellings_of_the_version_are_refused(self):
        with self.assertRaisesRegex(rn.NotesError, "both"):
            rn.notes_for("## 1.16\na\n## v1.16\nb\n", "1.16")

    def test_a_version_that_is_not_dotted_numbers_is_refused(self):
        for version in ("", "1", "v1.16", "1.16-rc1", "1.16\n## Unreleased"):
            with self.subTest(version=version), self.assertRaises(rn.NotesError):
                rn.notes_for("## 1.16\na\n", version)


class Main(unittest.TestCase):
    def run_main(self, text, version):
        with tempfile.TemporaryDirectory() as tmp:
            root, out = Path(tmp), Path(tmp) / "out.md"
            (root / rn.NOTES).write_text(text, encoding="utf-8")
            with mock.patch.object(rn, "ROOT", root), contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                code = rn.main(["release_notes.py", version, str(out)])
            return code, out.read_text(encoding="utf-8") if out.exists() else None, err.getvalue()

    def test_writes_the_section(self):
        self.assertEqual(self.run_main("## 1.16\n- a\n", "1.16")[:2], (0, "- a\n"))

    def test_writes_an_empty_file_when_there_is_no_section(self):
        self.assertEqual(self.run_main("## Unreleased\n", "1.16")[:2], (0, ""))

    def test_fails_with_an_annotation_and_writes_nothing(self):
        code, written, err = self.run_main("## Unreleased\n- a\n", "1.16")
        self.assertEqual((code, written), (1, None))
        self.assertIn("::error::", err)


class RepositoryFile(unittest.TestCase):
    def test_the_file_parses(self):
        rn.sections((rn.ROOT / rn.NOTES).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
