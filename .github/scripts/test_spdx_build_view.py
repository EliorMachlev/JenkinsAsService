"""Tests for spdx_build_view.py: python3 -I -m unittest discover -s .github/scripts -p 'test_spdx_build_view.py'

Run from the repository root: the document tests read the real lock files and installer project.
"""

import base64
import contextlib
import copy
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

import spdx_build_view as bv

ROOT = Path(__file__).resolve().parents[2]
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def assets(rid="win-x64", crossgen="Microsoft.NETCore.App.Crossgen2.win-x64"):
    """A project.assets.json as a publish -r <rid> leaves it (the parts the record reads)."""
    pinned = "[10.0.16, 10.0.16]"
    return {
        "project": {
            "frameworks": {
                "net10.0-windows7.0": {
                    "frameworkReferences": {"Microsoft.NETCore.App": {"privateAssets": "all"}},
                    "downloadDependencies": [
                        {"name": f"Microsoft.AspNetCore.App.Runtime.{rid}", "version": pinned},
                        {"name": crossgen, "version": pinned},
                        {"name": f"Microsoft.NETCore.App.Host.{rid}", "version": pinned},
                        {"name": f"Microsoft.NETCore.App.Runtime.{rid}", "version": pinned},
                        {"name": "Microsoft.WindowsDesktop.App.Ref", "version": pinned},
                    ],
                }
            }
        }
    }


def record(rid="win-x64"):
    return bv.make_record(rid, "10.0.405", COMMIT, assets(rid))


def lock():
    return json.loads((ROOT / bv.APP_LOCK).read_text(encoding="utf-8-sig"))


def installer_lock():
    return json.loads((ROOT / bv.INSTALLER_LOCK).read_text(encoding="utf-8-sig"))


class RecordTests(unittest.TestCase):
    def test_the_record_takes_the_references_and_downloads(self):
        r = record()
        self.assertEqual(r["frameworkReferences"], ["Microsoft.NETCore.App"])
        self.assertEqual(r["runtime"], "win-x64")
        self.assertIn({"name": "Microsoft.NETCore.App.Host.win-x64", "version": "[10.0.16, 10.0.16]"},
                      r["downloadDependencies"])

    def test_a_record_without_the_runtime_s_packs_is_refused(self):
        with self.assertRaisesRegex(bv.BuildRecordError, "Runtime.win-x86"):
            bv.make_record("win-x86", "10.0.405", COMMIT, assets("win-x64"))

    def test_two_target_frameworks_are_refused(self):
        a = assets()
        a["project"]["frameworks"]["net9.0"] = {}
        with self.assertRaisesRegex(bv.BuildRecordError, "one target framework"):
            bv.make_record("win-x64", "10.0.405", COMMIT, a)

    def test_bad_fields_are_refused(self):
        for runtime, sdk, commit in (("linux-x64", "10.0.405", COMMIT), ("win-x64", "ten", COMMIT),
                                     ("win-x64", "10.0.405", "HEAD")):
            with self.subTest(runtime=runtime, sdk=sdk, commit=commit), self.assertRaises(bv.BuildRecordError):
                bv.make_record(runtime, sdk, commit, assets())

    def test_a_range_that_is_not_one_version_is_refused(self):
        a = assets()
        a["project"]["frameworks"]["net10.0-windows7.0"]["downloadDependencies"][0]["version"] = "[10.0.1, 10.0.16]"
        with self.assertRaisesRegex(bv.BuildRecordError, "range"):
            bv.make_record("win-x64", "10.0.405", COMMIT, a)

    def test_not_an_object_is_refused(self):
        for value in ([], None, "x", {"project": []}):
            with self.subTest(value=value), self.assertRaises(bv.BuildRecordError):
                bv.make_record("win-x64", "10.0.405", COMMIT, value)

    def test_two_crossgen_packs_are_refused(self):
        a = assets()
        a["project"]["frameworks"]["net10.0-windows7.0"]["downloadDependencies"].append(
            {"name": "Microsoft.NETCore.App.Crossgen2.linux-x64", "version": "10.0.16"})
        with self.assertRaisesRegex(bv.BuildRecordError, "2 Crossgen2"):
            bv.make_record("win-x64", "10.0.405", COMMIT, a)


class DocumentTests(unittest.TestCase):
    def setUp(self):
        self.cwd = os.getcwd()
        os.chdir(ROOT)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        self.msi = d / "JenkinsAsService_1.16_x64.msi"
        self.archive = d / "JenkinsAsService_1.16_x64.7z"
        self.msi.write_bytes(b"msi")
        self.archive.write_bytes(b"7z")

    def tearDown(self):
        os.chdir(self.cwd)

    def document(self, rec=None, msi=None, archive=None, version="1.16", tag="1.16", app_lock=None):
        return bv.build_document(
            record() if rec is None else rec, msi or self.msi, archive or self.archive, version, tag,
            lock() if app_lock is None else app_lock, installer_lock(), bv.INSTALLER_PROJECT)

    def test_the_document_describes_the_msi_and_the_archive(self):
        doc = self.document()
        self.assertEqual(doc["spdxVersion"], "SPDX-2.3")
        self.assertEqual(doc["documentDescribes"], [bv.MSI_ID, bv.ARCHIVE_ID])
        packages = {p["SPDXID"]: p for p in doc["packages"]}
        self.assertEqual(packages[bv.MSI_ID]["checksums"][0]["checksumValue"], hashlib.sha256(b"msi").hexdigest())
        self.assertEqual(packages[bv.ARCHIVE_ID]["downloadLocation"],
                         f"{bv.PROJECT_URL}/releases/download/1.16/JenkinsAsService_1.16_x64.7z")
        self.assertIn(COMMIT, packages[bv.APP_ID]["downloadLocation"])

    def test_every_relationship_names_a_package_in_the_document(self):
        doc = self.document()
        ids = {p["SPDXID"] for p in doc["packages"]} | {bv.DOCUMENT_ID}
        for rel in doc["relationships"]:
            self.assertIn(rel["spdxElementId"], ids)
            self.assertIn(rel["relatedSpdxElement"], ids)

    def test_the_lock_file_s_packages_carry_its_sha512(self):
        doc = self.document()
        entries = bv.lock_packages(lock(), "win-x64")
        by_name = {p["name"]: p for p in doc["packages"]}
        for name, entry in entries.items():
            with self.subTest(name=name):
                want = base64.b64decode(entry["contentHash"]).hex()
                self.assertEqual(by_name[name]["checksums"], [{"algorithm": "SHA512", "checksumValue": want}])

    def test_the_runtime_s_packs_and_wix_are_listed(self):
        names = {p["name"] for p in self.document()["packages"]}
        for name in ("Microsoft.NETCore.App.Runtime.win-x64", "Microsoft.NETCore.App.Host.win-x64",
                     "Microsoft.NETCore.App.Crossgen2.win-x64", "WixToolset.Sdk", ".NET SDK"):
            self.assertIn(name, names)
        # Downloaded by restore, referenced by nothing: left out.
        self.assertNotIn("Microsoft.AspNetCore.App.Runtime.win-x64", names)

    def test_the_host_pack_the_sdk_carries_is_not_required(self):
        # On the x64 runner restore downloads no apphost for win-x64: the SDK has it.
        a = assets()
        deps = a["project"]["frameworks"]["net10.0-windows7.0"]["downloadDependencies"]
        deps[:] = [d for d in deps if not d["name"].startswith("Microsoft.NETCore.App.Host.")]
        rec = bv.make_record("win-x64", "10.0.405", COMMIT, a)
        names = {p["name"] for p in self.document(rec=rec)["packages"]}
        self.assertNotIn("Microsoft.NETCore.App.Host.win-x64", names)
        self.assertIn("Microsoft.NETCore.App.Runtime.win-x64", names)

    def test_the_build_only_package_is_a_build_tool(self):
        doc = self.document()
        ilink = next(p for p in doc["packages"] if p["name"] == "Microsoft.NET.ILLink.Tasks")
        self.assertIn(bv.relationship(ilink["SPDXID"], "BUILD_TOOL_OF", bv.APP_ID), doc["relationships"])

    def test_each_architecture_reads_its_own_lock_section(self):
        for arch in ("x86", "arm64"):
            with self.subTest(arch=arch):
                msi = self.msi.with_name(f"JenkinsAsService_1.16_{arch}.msi")
                archive = self.archive.with_name(f"JenkinsAsService_1.16_{arch}.7z")
                msi.write_bytes(b"m")
                archive.write_bytes(b"a")
                doc = self.document(record(f"win-{arch}"), msi, archive)
                self.assertEqual(doc["name"], f"JenkinsAsService_1.16_{arch}")

    def test_files_of_another_architecture_are_refused(self):
        with self.assertRaisesRegex(bv.BuildRecordError, "the record is for win-x86"):
            self.document(record("win-x86"))

    def test_a_bad_version_or_tag_is_refused(self):
        for version, tag in (("1.16-rc", "1.16"), ("1.16", ""), ("1.16", "a/b"), ("1.16", " 1.16")):
            with self.subTest(version=version, tag=tag), self.assertRaises(bv.BuildRecordError):
                self.document(version=version, tag=tag)

    def test_a_lock_file_dependency_it_does_not_list_is_refused(self):
        bad = copy.deepcopy(lock())
        section = next(k for k in bad["dependencies"] if "/" not in k)
        name = next(iter(bad["dependencies"][section]))
        bad["dependencies"][section][name]["dependencies"] = {"Not.Listed": "1.0.0"}
        with self.assertRaisesRegex(bv.BuildRecordError, "Not.Listed"):
            self.document(app_lock=bad)

    def test_a_content_hash_that_is_not_sha512_is_refused(self):
        bad = copy.deepcopy(lock())
        section = next(k for k in bad["dependencies"] if "/" not in k)
        name = next(n for n, e in bad["dependencies"][section].items() if e.get("contentHash"))
        bad["dependencies"][section][name]["contentHash"] = base64.b64encode(b"short").decode()
        with self.assertRaisesRegex(bv.BuildRecordError, "SHA-512"):
            self.document(app_lock=bad)


class MainTests(unittest.TestCase):
    def setUp(self):
        self.cwd = os.getcwd()
        os.chdir(ROOT)
        self.addCleanup(os.chdir, self.cwd)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def run_main(self, argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status = bv.main(argv)
        return status, err.getvalue()

    def test_writes_the_document(self):
        rec = self.dir / "r.json"
        rec.write_text(json.dumps(record()), encoding="utf-8")
        msi, archive = self.dir / "JenkinsAsService_1.16_x64.msi", self.dir / "JenkinsAsService_1.16_x64.7z"
        msi.write_bytes(b"m")
        archive.write_bytes(b"a")
        out = self.dir / "out.json"
        status, err = self.run_main(["x", str(rec), str(msi), str(archive), "1.16", "1.16", str(out)])
        self.assertEqual((status, err), (0, ""))
        self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["name"], "JenkinsAsService_1.16_x64")

    def test_a_bad_record_is_one_error_line_and_no_file(self):
        rec = self.dir / "r.json"
        rec.write_text("[]", encoding="utf-8")
        out = self.dir / "out.json"
        status, err = self.run_main(["x", str(rec), "a.msi", "a.7z", "1.16", "1.16", str(out)])
        self.assertEqual(status, 1)
        self.assertTrue(err.startswith("::error::") and err.count("\n") == 1, err)
        self.assertFalse(out.exists())

    def test_unreadable_json_is_an_error_not_a_traceback(self):
        rec = self.dir / "r.json"
        rec.write_text("{", encoding="utf-8")
        status, err = self.run_main(["x", str(rec), "a.msi", "a.7z", "1.16", "1.16", str(self.dir / "o")])
        self.assertEqual(status, 1)
        self.assertIn("::error::", err)

    def test_wrong_arguments_print_the_usage(self):
        status, err = self.run_main(["x", "only-one"])
        self.assertEqual(status, 2)
        self.assertIn("Usage", err)


if __name__ == "__main__":
    unittest.main()
