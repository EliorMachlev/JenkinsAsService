"""Tests for pinned_tools.py, offline: python3 -I -m unittest discover -s .github/scripts -p 'test_*.py'"""

import contextlib
import datetime
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

import pinned_tools as pt

NOW = datetime.datetime(2026, 12, 22, 12, 0, tzinfo=datetime.UTC)
OLD = "2026-11-01T00:00:00Z"  # past the cooldown
NEW = "2026-12-20T00:00:00Z"  # inside it
A = "a" * 64
B = "b" * 64

TOOL = pt.Tool(
    "tool",
    "wf.yml",
    "TOOL_VERSION",
    "o/r",
    sha_key="TOOL_SHA256",
    asset="tool_{v}_linux_amd64.tar.gz",
    checksums="tool_{v}_checksums.txt",
)
PLAIN = pt.Tool("plain", "wf.yml", "version", "o/p", value_prefix="v")


def release(version, published=OLD, prerelease=False, draft=False, digest=A, checksums=True, tag_prefix="v"):
    asset = f"tool_{version}_linux_amd64.tar.gz"
    assets = [{"name": asset, "browser_download_url": f"https://dl/{asset}"}]
    if digest is not None:
        assets[0]["digest"] = f"sha256:{digest}"
    if checksums:
        name = f"tool_{version}_checksums.txt"
        assets.append({"name": name, "browser_download_url": f"https://dl/{name}"})
    return {
        "tag_name": f"{tag_prefix}{version}",
        "draft": draft,
        "prerelease": prerelease,
        "published_at": published,
        "assets": assets,
    }


class FakeGet:
    """Serves release pages per repository and checksums files by URL; records every URL."""

    def __init__(self, pages=None, files=None):
        self.pages = pages or {}
        self.files = files or {}
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        if url.startswith("https://api.github.com/repos/"):
            repo = url.removeprefix("https://api.github.com/repos/").split("/releases")[0]
            page = int(url.rsplit("page=", 1)[1])
            pages = self.pages.get(repo, [])
            return json.dumps(pages[page - 1] if page <= len(pages) else []).encode()
        if url in self.files:
            return self.files[url]
        raise OSError(f"unexpected URL {url}")


def checksums_file(version, digest=A):
    return f"{'c' * 64}  other.tar.gz\n{digest}  tool_{version}_linux_amd64.tar.gz\n".encode()


class HttpsOnly(unittest.TestCase):
    def test_get_refuses_other_schemes(self):
        for url in ("file:///etc/passwd", "http://example.com/", "ftp://example.com/x", "data:,x", ""):
            with self.subTest(url=url), self.assertRaises(pt.PinError):
                pt.get(url)

    def test_opener_has_no_handler_but_https(self):
        # A redirect target goes through OPENER.open, so it is refused the same way, without network.
        for url in ("file:///etc/passwd", "http://example.com/", "ftp://example.com/x", "data:,x"):
            with self.subTest(url=url), self.assertRaisesRegex(urllib.error.URLError, "unknown url type"):
                pt.OPENER.open(url, timeout=1)


class LatestRelease(unittest.TestCase):
    def latest(self, pages, tool=TOOL):
        with mock.patch.object(pt, "get", FakeGet({tool.repo: pages})):
            return pt.latest_release(tool, NOW)

    def test_skips_drafts_prereleases_cooldown_and_odd_tags(self):
        found = self.latest(
            [
                [
                    release("2.0.0", published=NEW),
                    release("1.9.0", prerelease=True),
                    release("1.8.0", draft=True),
                    release("1.7.0-rc1"),
                    release("1.6.0", tag_prefix="x"),
                    release("1.2.0"),
                    release("1.10.0"),
                ]
            ]
        )
        self.assertEqual(found[0], "1.10.0")

    def test_skips_versions_int_or_ascii_cannot_hold(self):
        # \\d would take other scripts' digits, and int() refuses over 4300 digits.
        found = self.latest([[release("\u0663.0"), release("1" * 5000), release("1.2.3")]])
        self.assertEqual(found[0], "1.2.3")

    def test_follows_pages_until_a_short_one(self):
        full = [release(f"9.{i}", published=NEW) for i in range(pt.PAGE_SIZE)]
        fake = FakeGet({"o/r": [full, full, [release("1.2.3")]]})
        with mock.patch.object(pt, "get", fake):
            self.assertEqual(pt.latest_release(TOOL, NOW)[0], "1.2.3")
        self.assertEqual(len(fake.calls), 3)

    def test_nothing_eligible(self):
        self.assertIsNone(self.latest([[release("2.0.0", published=NEW)]]))

    def test_cooldown_boundary_is_inclusive(self):
        exactly = (NOW - datetime.timedelta(days=pt.COOLDOWN_DAYS)).isoformat()
        self.assertEqual(self.latest([[release("1.0.0", published=exactly)]])[0], "1.0.0")

    def test_page_limit(self):
        full = [release(f"9.{i}", published=NEW) for i in range(pt.PAGE_SIZE)]
        with self.assertRaises(pt.PinError):
            self.latest([full] * (pt.MAX_PAGES + 1))


class Pins(unittest.TestCase):
    def test_reads_plain_and_quoted_values(self):
        text = 'env:\n  TOOL_VERSION: 1.2.3\n  TOOL_SHA256: "' + A + '"\n'
        self.assertEqual(pt.pinned(text, "TOOL_VERSION"), "1.2.3")
        self.assertEqual(pt.pinned(text, "TOOL_SHA256"), A)

    def test_replace_keeps_quotes_indent_and_comment(self):
        text = "  x:\n    TOOL_VERSION: '1.2.3' # keep\n"
        self.assertEqual(pt.replace(text, "TOOL_VERSION", "1.3.0"), "  x:\n    TOOL_VERSION: '1.3.0' # keep\n")

    def test_missing_or_repeated_pin_fails(self):
        with self.assertRaises(pt.PinError):
            pt.pinned("OTHER: 1\n", "TOOL_VERSION")
        with self.assertRaises(pt.PinError):
            pt.pinned("TOOL_VERSION: 1\nTOOL_VERSION: 2\n", "TOOL_VERSION")

    def test_key_must_match_whole(self):
        self.assertEqual(pt.pinned("MY_TOOL_VERSION: 9\nTOOL_VERSION: 1\n", "TOOL_VERSION"), "1")

    def test_skip_marker_hides_a_line(self):
        text = "version: v1.0.0\n  version: 0.0.0 # pinned-tools: skip\n"
        self.assertEqual(pt.pinned(text, "version"), "v1.0.0")


class Digest(unittest.TestCase):
    def digest(self, rel, files=None):
        with mock.patch.object(pt, "get", FakeGet(files=files or {})):
            return pt.asset_digest(TOOL, "1.1.0", rel)

    def test_recorded_digest_matching_checksums(self):
        files = {"https://dl/tool_1.1.0_checksums.txt": checksums_file("1.1.0")}
        self.assertEqual(self.digest(release("1.1.0"), files), A)

    def test_recorded_and_published_disagree(self):
        files = {"https://dl/tool_1.1.0_checksums.txt": checksums_file("1.1.0", B)}
        with self.assertRaisesRegex(pt.PinError, "checksums file says"):
            self.digest(release("1.1.0"), files)

    def test_checksums_file_alone(self):
        files = {"https://dl/tool_1.1.0_checksums.txt": checksums_file("1.1.0", B)}
        self.assertEqual(self.digest(release("1.1.0", digest=None), files), B)

    def test_recorded_digest_alone(self):
        self.assertEqual(self.digest(release("1.1.0", checksums=False)), A)

    def test_neither_fails(self):
        with self.assertRaisesRegex(pt.PinError, "no SHA-256"):
            self.digest(release("1.1.0", digest=None, checksums=False))

    def test_missing_asset_fails(self):
        rel = release("1.1.0")
        rel["assets"] = []
        with self.assertRaisesRegex(pt.PinError, "no asset"):
            self.digest(rel)

    def test_asset_absent_from_checksums_file(self):
        files = {"https://dl/tool_1.1.0_checksums.txt": b"x  other\n"}
        with self.assertRaisesRegex(pt.PinError, "not in the checksums file"):
            self.digest(release("1.1.0"), files)


class Run(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        patcher = mock.patch.object(pt, "ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_tools(self, tools, fake, apply):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(pt, "get", fake), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = pt.run(apply, tools, NOW)
        return status, out.getvalue(), err.getvalue()

    def test_lists_without_writing(self):
        (self.root / "wf.yml").write_text(f"TOOL_VERSION: 1.0.0\nTOOL_SHA256: {B}\n")
        fake = FakeGet({"o/r": [[release("1.1.0")]]}, {"https://dl/tool_1.1.0_checksums.txt": checksums_file("1.1.0")})
        status, out, _ = self.run_tools([TOOL], fake, apply=False)
        self.assertEqual(status, 0)
        self.assertIn(f"tool: 1.0.0 -> 1.1.0  sha256 {A}", out)
        self.assertIn("1 tool(s) could be updated", out)
        self.assertIn(B, (self.root / "wf.yml").read_text())

    def test_apply_rewrites_version_and_digest_and_keeps_prefix(self):
        (self.root / "wf.yml").write_text(f"TOOL_VERSION: 1.0.0\nTOOL_SHA256: {B}\nwith:\n  version: v0.5.0\n")
        fake = FakeGet(
            {"o/r": [[release("1.1.0")]], "o/p": [[release("0.6.0")]]},
            {"https://dl/tool_1.1.0_checksums.txt": checksums_file("1.1.0")},
        )
        status, out, _ = self.run_tools([TOOL, PLAIN], fake, apply=True)
        self.assertEqual(status, 0)
        self.assertEqual(
            (self.root / "wf.yml").read_text(), f"TOOL_VERSION: 1.1.0\nTOOL_SHA256: {A}\nwith:\n  version: v0.6.0\n"
        )
        self.assertIn("2 tool(s) updated", out)

    def test_never_downgrades(self):
        (self.root / "wf.yml").write_text("version: v0.9.0\n")
        status, out, _ = self.run_tools([PLAIN], FakeGet({"o/p": [[release("0.8.0")]]}), apply=True)
        self.assertEqual(status, 0)
        self.assertIn("plain: 0.9.0 is current", out)
        self.assertEqual((self.root / "wf.yml").read_text(), "version: v0.9.0\n")

    def test_a_failing_tool_is_skipped_and_the_rest_still_written(self):
        (self.root / "wf.yml").write_text("TOOL_VERSION: 1.0.0\nversion: v0.5.0\n")  # no TOOL_SHA256
        fake = FakeGet({"o/r": [[release("1.1.0")]], "o/p": [[release("0.6.0")]]})
        status, out, err = self.run_tools([TOOL, PLAIN], fake, apply=True)
        self.assertEqual(status, 1)
        self.assertIn("tool: FAILED, skipped: TOOL_SHA256", err)
        self.assertIn("1 tool(s) updated, 1 failed", out)
        self.assertEqual((self.root / "wf.yml").read_text(), "TOOL_VERSION: 1.0.0\nversion: v0.6.0\n")
        self.assertFalse(
            any("api.github.com/repos/o/r/" in url for url in fake.calls), "pins are checked before any fetch"
        )

    def test_missing_file_and_network_error_fail(self):
        status, _, err = self.run_tools([PLAIN], FakeGet(), apply=False)
        self.assertEqual(status, 1)
        self.assertIn("plain: FAILED", err)

        (self.root / "wf.yml").write_text("version: v0.5.0\n")

        def broken(url):
            raise pt.urllib.error.URLError("offline")

        status, _, err = self.run_tools([PLAIN], broken, apply=False)
        self.assertEqual(status, 1)
        self.assertIn("offline", err)

    def test_value_without_its_prefix_fails(self):
        (self.root / "wf.yml").write_text("version: 0.5.0\n")
        status, _, err = self.run_tools([PLAIN], FakeGet(), apply=False)
        self.assertEqual(status, 1)
        self.assertIn("does not start with 'v'", err)


class PythonVersion(unittest.TestCase):
    TOOL = next(tool for tool in pt.TOOLS if tool.name == "python")

    def update(self, text, *tags):
        releases = [release(tag, tag_prefix="", published=when) for tag, when in tags]
        with mock.patch.object(pt, "get", FakeGet({self.TOOL.repo: [releases]})):
            return pt.update(text, self.TOOL, NOW)

    def test_a_new_minor_version_is_offered(self):
        new, line = self.update("3.15\n", ("3.16.0-222", OLD), ("3.15.3-111", OLD))
        self.assertEqual(new, "3.16\n")
        self.assertEqual(line, "python: 3.15 -> 3.16")

    def test_patches_prereleases_cooldown_and_other_tags_change_nothing(self):
        new, line = self.update(
            "3.15\n",
            ("3.15.9-333", OLD),
            ("3.16.0-alpha.3-444", OLD),
            ("3.16.0-rc.1-555", OLD),
            ("3.16.0-666", NEW),
            ("3.16-777", OLD),
        )
        self.assertIsNone(new)
        self.assertEqual(line, "python: 3.15 is current")

    def test_a_second_line_in_the_file_fails(self):
        with self.assertRaises(pt.PinError):
            pt.pinned("3.15\n3.14\n", pt.WHOLE_FILE)


class RepositoryPins(unittest.TestCase):
    """The real workflows still carry every pin TOOLS names, exactly once."""

    def test_every_pin_is_found(self):
        for tool in pt.TOOLS:
            text = (pt.ROOT / tool.path).read_text(encoding="utf-8")
            version = pt.pinned(text, tool.version_key)
            self.assertTrue(version.startswith(tool.value_prefix), tool.name)
            self.assertRegex(version[len(tool.value_prefix) :], pt.STABLE.pattern, tool.name)
            if tool.sha_key:
                self.assertRegex(pt.pinned(text, tool.sha_key), pt.SHA256.pattern, tool.name)

    def test_lock_files_are_compiled_with_the_python_that_installs_them(self):
        """Dependabot recompiles a lock file with the Python its header names."""
        python = (pt.ROOT / ".github/python-version").read_text(encoding="utf-8").strip()
        locks = sorted(pt.ROOT.glob(".github/*/requirements.txt"))
        self.assertEqual(
            [lock.parent for lock in locks],
            [source.parent for source in sorted(pt.ROOT.glob(".github/*/requirements.in"))],
        )
        self.assertTrue(locks)
        for lock in locks:
            with self.subTest(lock=lock.parent.name):
                self.assertIn(
                    f"# This file is autogenerated by pip-compile with Python {python}",
                    lock.read_text(encoding="utf-8").splitlines(),
                    "recompile it with the Python in .github/python-version",
                )


class Cli(unittest.TestCase):
    def test_unknown_argument(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(pt.main(["--dry-run"]), 2)
        self.assertIn("unknown: --dry-run", err.getvalue())


if __name__ == "__main__":
    unittest.main()
