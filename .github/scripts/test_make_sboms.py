"""Tests for make_sboms.py: python3 -I -m unittest discover -s .github/scripts -p 'test_make_sboms.py'

Offline: downloads go through a fake opener and the tools through a fake run().
"""

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
import urllib.error
import zipfile
from pathlib import Path
from unittest import mock

import make_sboms as ms

ROOT = Path(__file__).resolve().parents[2]
GOOD = {
    "SYFT_VERSION": "1.58.0", "SYFT_SHA256": "a" * 64,
    "SBOM_TOOL_VERSION": "4.1.5", "SBOM_TOOL_SHA256": "b" * 64,
    "SPDX_TOOLS_VERSION": "2.0.7", "SPDX_TOOLS_SHA256": "c" * 64,
    "CYCLONEDX_CLI_VERSION": "0.33.1", "CYCLONEDX_CLI_SHA256": "d" * 64,
}


class FakeOpener:
    def __init__(self, body=b"tool", fail=0):
        self.body, self.fail, self.calls = body, fail, 0

    def open(self, url, timeout):
        self.calls += 1
        if self.calls <= self.fail:
            raise urllib.error.URLError("down")
        return io.BytesIO(self.body)


class Temp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)


class PinTests(unittest.TestCase):
    def test_the_url_carries_the_version(self):
        self.assertEqual(ms.SYFT.resolve(GOOD)[2],
                         "https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_windows_amd64.zip")
        self.assertTrue(ms.SPDX_TOOLS.resolve(GOOD)[2].endswith("/v2.0.7/tools-java-2.0.7.zip"))

    def test_a_missing_or_malformed_pin_is_refused(self):
        for key, value in (("SYFT_VERSION", ""), ("SYFT_VERSION", "latest"), ("SYFT_SHA256", "A" * 64),
                           ("SYFT_SHA256", "a" * 63)):
            with self.subTest(key=key, value=value), self.assertRaises(ms.SbomError):
                ms.SYFT.resolve({**GOOD, key: value})

    def test_the_action_pins_every_tool_the_script_reads(self):
        text = (ROOT / ".github/actions/sboms/action.yml").read_text(encoding="utf-8")
        for pin in (ms.SYFT, ms.SBOM_TOOL, ms.SPDX_TOOLS, ms.CYCLONEDX_CLI):
            for suffix in ("_VERSION", "_SHA256"):
                self.assertEqual(text.count(f"{pin.env}{suffix}:"), 1, pin.env + suffix)


class FetchTests(Temp):
    def test_a_matching_download_is_kept(self):
        dest = self.dir / "tool"
        ms.fetch_verified("https://x/t", hashlib.sha256(b"tool").hexdigest(), dest, FakeOpener())
        self.assertEqual(dest.read_bytes(), b"tool")

    def test_a_download_with_another_digest_is_removed(self):
        dest = self.dir / "tool"
        with self.assertRaisesRegex(ms.SbomError, "pinned"):
            ms.fetch_verified("https://x/t", "0" * 64, dest, FakeOpener())
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_a_failed_download_is_retried(self):
        dest = self.dir / "tool"
        opener = FakeOpener(fail=1)
        with mock.patch.object(ms.time, "sleep"):
            ms.fetch_verified("https://x/t", hashlib.sha256(b"tool").hexdigest(), dest, opener)
        self.assertEqual(opener.calls, 2)

    def test_a_download_that_keeps_failing_is_an_error(self):
        with mock.patch.object(ms.time, "sleep"), self.assertRaisesRegex(ms.SbomError, "down"):
            ms.fetch_verified("https://x/t", "0" * 64, self.dir / "tool", FakeOpener(fail=ms.ATTEMPTS))

    def test_the_opener_has_no_plain_http_or_file_handler(self):
        for url in ("http://example.invalid/x", "file:///etc/passwd"):
            with self.subTest(url=url), self.assertRaises(urllib.error.URLError):
                ms.OPENER.open(url, timeout=1)


class ExtractTests(Temp):
    def test_only_the_named_member_is_written_where_asked(self):
        z = self.dir / "t.zip"
        with zipfile.ZipFile(z, "w") as f:
            f.writestr("syft.exe", b"exe")
            f.writestr("../evil", b"no")
        out = ms.extract_member(z, "syft.exe", self.dir / "s.exe")
        self.assertEqual(out.read_bytes(), b"exe")
        self.assertFalse((self.dir.parent / "evil").exists())

    def test_a_missing_member_is_an_error(self):
        z = self.dir / "t.zip"
        with zipfile.ZipFile(z, "w") as f:
            f.writestr("other", b"")
        with self.assertRaisesRegex(ms.SbomError, "has no syft.exe"):
            ms.extract_member(z, "syft.exe", self.dir / "s.exe")


class ValidationTests(Temp):
    def test_success_passes_and_anything_else_fails(self):
        report = self.dir / "r.json"
        report.write_text(json.dumps({"Result": "Success"}), encoding="utf-8")
        ms.check_msft_validation(report)
        for body in ('{"Result": "Failure", "ValidationErrors": ["x"]}', "[]", "{"):
            report.write_text(body, encoding="utf-8")
            with self.subTest(body=body), self.assertRaises(ms.SbomError):
                ms.check_msft_validation(report)

    def test_arguments(self):
        ms.check_arguments("1.16", "v1.16", ["x64", "x86", "arm64"])
        for version, tag, archs in (("1.16-rc", "1.16", ["x64"]), ("1.16", "a/b", ["x64"]), ("1.16", "1.16", []),
                                    ("1.16", "1.16", ["x64", "x64"]), ("1.16", "1.16", ["amd64"])):
            with self.subTest(version=version, tag=tag, archs=archs), self.assertRaises(ms.SbomError):
                ms.check_arguments(version, tag, archs)


class CycloneDxTests(Temp):
    def test_a_file_without_a_spec_version_is_refused_before_the_cli(self):
        tools = ms.Tools(Path("s"), Path("m"), Path("j"), Path("cyclonedx.exe"))
        for body in ("{", "[]", "{}", '{"specVersion": "2"}', '{"specVersion": 1.6}'):
            path = self.dir / "b.json"
            path.write_text(body, encoding="utf-8")
            with self.subTest(body=body), mock.patch.object(ms, "run") as run, self.assertRaises(ms.SbomError):
                ms.validate_cyclonedx(tools, path)
            run.assert_not_called()

    def test_the_declared_version_is_the_one_checked(self):
        tools = ms.Tools(Path("s"), Path("m"), Path("j"), Path("cyclonedx.exe"))
        path = self.dir / "b.json"
        path.write_text('{"specVersion": "1.5"}', encoding="utf-8")
        with mock.patch.object(ms, "run") as run:
            ms.validate_cyclonedx(tools, path)
        args = [str(a) for a in run.call_args.args[0]]
        self.assertEqual(args[args.index("--input-version") + 1], "v1_5")


class SbomsForTests(Temp):
    """The tool calls and the files they leave, with run() faked."""

    def setUp(self):
        super().setUp()
        self.cwd = os.getcwd()
        os.chdir(self.dir)
        self.addCleanup(os.chdir, self.cwd)
        (self.dir / "build-records").mkdir()
        (self.dir / "build-records/win-x64.json").write_text("{}", encoding="utf-8")
        (self.dir / "JenkinsAsService_1.16_x64.msi").write_bytes(b"m")
        (self.dir / "JenkinsAsService_1.16_x64.7z").write_bytes(b"a")
        self.tools = ms.Tools(Path("syft.exe"), Path("sbom-tool.exe"), Path("tools-java.jar"), Path("cyclonedx.exe"))
        self.calls = []

    def fake_run(self, args, **kwargs):
        args = [str(a) for a in args]
        self.calls.append(args)
        out = ""
        if "-o" in args and args[0] == "syft.exe":
            Path(args[args.index("-o") + 1].split("=", 1)[1]).write_text('{"specVersion": "1.6"}', encoding="utf-8")
        elif args[0] == ms.sys.executable:
            Path(args[-1]).write_text("{}", encoding="utf-8")
        elif args[:2] == ["sbom-tool.exe", "generate"]:
            manifest = Path(args[args.index("-m") + 1]) / "_manifest/spdx_3.0"
            manifest.mkdir(parents=True)
            (manifest / "manifest.spdx.json").write_text("{}", encoding="utf-8")
        elif args[:2] == ["sbom-tool.exe", "validate"]:
            Path(args[args.index("-o") + 1]).write_text('{"Result": "Success"}', encoding="utf-8")
        elif args[0] == "java":
            out = ms.SPDX_VALID_MESSAGE
        return ms.subprocess.CompletedProcess(args, 0, out, "")

    def test_four_files_from_the_extracted_archive(self):
        with mock.patch.object(ms, "run", self.fake_run):
            written = ms.sboms_for(self.tools, "1.16", "1.16", "x64", self.dir / "work", Path("."))
        self.assertEqual([p.name for p in written], [f"JenkinsAsService_1.16_x64{s}" for s in ms.SUFFIXES])
        root = str(self.dir / "work/sbom-root-x64")
        self.assertEqual(self.calls[0][:3], ["7z", "x", "-y"])
        self.assertEqual(self.calls[0][3], f"-o{root}")
        syft = [c for c in self.calls if c[0] == "syft.exe"]
        self.assertEqual([c[1] for c in syft], [f"dir:{root}"] * 2)
        self.assertTrue(syft[0][3].startswith("cyclonedx-json@1.6="))
        self.assertTrue(syft[1][3].startswith("spdx-json@3.0="))
        self.assertEqual(sum(c[0] == "java" for c in self.calls), 2)
        cdx = [c for c in self.calls if c[0] == "cyclonedx.exe"]
        self.assertEqual(len(cdx), 1)
        self.assertEqual(cdx[0][cdx[0].index("--input-version") + 1], "v1_6")
        self.assertTrue(cdx[0][cdx[0].index("--input-file") + 1].endswith("_x64.cdx.json"))
        self.assertIn("--fail-on-errors", cdx[0])

    def test_a_missing_input_is_an_error_before_any_tool_runs(self):
        (self.dir / "build-records/win-x64.json").unlink()
        with mock.patch.object(ms, "run", self.fake_run), self.assertRaisesRegex(ms.SbomError, "win-x64.json"):
            ms.sboms_for(self.tools, "1.16", "1.16", "x64", self.dir / "work", Path("."))
        self.assertEqual(self.calls, [])

    def test_a_file_that_does_not_validate_is_an_error(self):
        def invalid(args, **kwargs):
            result = self.fake_run(args, **kwargs)
            return result._replace(stdout="invalid") if hasattr(result, "_replace") else \
                ms.subprocess.CompletedProcess(result.args, 0, "" if str(args[0]) == "java" else result.stdout, "")
        with mock.patch.object(ms, "run", invalid), self.assertRaisesRegex(ms.SbomError, "did not validate"):
            ms.sboms_for(self.tools, "1.16", "1.16", "x64", self.dir / "work", Path("."))


class RunTests(unittest.TestCase):
    def test_a_failing_tool_is_an_error_naming_it(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaisesRegex(ms.SbomError, "exited with 3"):
            ms.run([ms.sys.executable, "-c", "import sys; sys.exit(3)"])


class MainTests(unittest.TestCase):
    def test_bad_arguments_are_one_error_line(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status = ms.main(["x", "1.16", "1.16", "sparc"], GOOD)
        self.assertEqual(status, 1)
        self.assertTrue(err.getvalue().startswith("::error::") and err.getvalue().count("\n") == 1)

    def test_too_few_arguments_print_the_usage(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(ms.main(["x", "1.16"], GOOD), 2)
        self.assertIn("Usage", err.getvalue())


if __name__ == "__main__":
    unittest.main()
