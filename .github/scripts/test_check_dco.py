"""Tests for check_dco.py: python3 -I -m unittest discover -s .github/scripts -p 'test_*.py'"""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import check_dco as d

ADA = ("Ada Lovelace", "ada@example.org")


class DcoRepo(unittest.TestCase):
    """A real repository, with git isolated from the user's and system's config (signing, hooks)."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        env = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_COMMITTER_NAME": "C", "GIT_COMMITTER_EMAIL": "c@example.invalid"}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        cwd = Path.cwd()
        os.chdir(self.dir.name)
        self.addCleanup(os.chdir, cwd)
        subprocess.run([d.program("git"), "init", "-q", "-b", "main"], check=True)
        self.base = self.commit("base")
        self.log = []

    def commit(self, message, author=ADA):
        env = {**os.environ, "GIT_AUTHOR_NAME": author[0], "GIT_AUTHOR_EMAIL": author[1]}
        subprocess.run([d.program("git"), "commit", "-q", "--allow-empty", "-m", message], check=True, env=env)
        return d.git("rev-parse", "HEAD").strip()

    def check(self, pr_author="ada"):
        return d.check(pr_author, "HEAD", [self.base], self.log.append)


class Program(unittest.TestCase):
    def test_a_missing_program_is_named(self):
        with mock.patch.object(d.shutil, "which", return_value=None), self.assertRaisesRegex(d.DcoError, "git is not"):
            d.git("status")


class Check(DcoRepo):
    def test_signed_off_commit_passes(self):
        self.commit("feat: x\n\nSigned-off-by: Ada Lovelace <ada@example.org>")
        self.assertEqual(self.check(), [])

    def test_missing_sign_off_fails(self):
        self.commit("feat: x")
        self.assertEqual(len(self.check()), 1)

    def test_sign_off_by_someone_else_fails(self):
        self.commit("feat: x\n\nSigned-off-by: Bob <bob@example.org>")
        self.assertEqual(len(self.check()), 1)

    def test_case_and_spaces_are_ignored(self):
        self.commit("feat: x\n\nSigned-off-by:  ada   LOVELACE<ADA@example.org >")
        self.assertEqual(self.check(), [])

    def test_sign_off_outside_the_trailer_block_fails(self):
        self.commit("feat: x\n\nSigned-off-by: Ada Lovelace <ada@example.org>\n\nmore text")
        self.assertEqual(len(self.check()), 1)

    def test_one_of_several_trailers_is_enough(self):
        self.commit("feat: x\n\nSigned-off-by: Bob <bob@example.org>\nSigned-off-by: Ada Lovelace <ada@example.org>")
        self.assertEqual(self.check(), [])

    def test_commits_already_on_the_base_are_not_checked(self):
        self.commit("old, unsigned")
        self.base = d.git("rev-parse", "HEAD").strip()
        self.commit("feat: x\n\nSigned-off-by: Ada Lovelace <ada@example.org>")
        self.assertEqual(self.check(), [])

    def test_merge_commits_are_not_checked(self):
        subprocess.run([d.program("git"), "checkout", "-q", "-b", "side"], check=True)
        self.commit("side\n\nSigned-off-by: Ada Lovelace <ada@example.org>")
        subprocess.run([d.program("git"), "checkout", "-q", "main"], check=True)
        self.commit("main\n\nSigned-off-by: Ada Lovelace <ada@example.org>")
        env = {**os.environ, "GIT_AUTHOR_NAME": ADA[0], "GIT_AUTHOR_EMAIL": ADA[1]}
        subprocess.run([d.program("git"), "merge", "-q", "--no-ff", "-m", "merge, unsigned", "side"], check=True, env=env)
        self.assertEqual(self.check(), [])

    def test_dependabot_is_exempt_only_in_its_own_pull_request(self):
        bot = ("dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com")
        self.commit("build(deps): bump x\n\nSigned-off-by: dependabot[bot] <support@github.com>", bot)
        self.assertEqual(self.check(d.DEPENDABOT_LOGIN), [])
        self.assertEqual(len(self.check("mallory")), 1)

    def test_a_missing_revision_stops_the_check(self):
        with self.assertRaises(d.DcoError):
            d.check("ada", "f" * 40, [self.base], self.log.append)


class Main(DcoRepo):
    def test_exit_codes(self):
        self.assertEqual(d.main(["x", "ada", "HEAD", self.base], self.log.append), 0)
        self.commit("feat: x")
        self.assertEqual(d.main(["x", "ada", "HEAD", self.base], self.log.append), 1)
        self.assertIn("git rebase --signoff", "\n".join(self.log))
        self.assertEqual(d.main(["x", "ada", "nope", self.base], self.log.append), 2)
        self.assertEqual(d.main(["x", "ada"], self.log.append), 2)


class Normalize(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(d.normalize("  Ada   Lovelace  < Ada@Example.org >\n"), "ada lovelace <ada@example.org>")


if __name__ == "__main__":
    unittest.main()
