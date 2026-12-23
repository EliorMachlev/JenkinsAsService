"""Tests for trufflehog_gate.py: python3 -I -m unittest discover -s .github/scripts -p 'test_*.py'"""

import hashlib
import io
import json
import unittest

import trufflehog_gate as g


def finding(raw, path="a.cs", line=3, raw_v2=None):
    item = {
        "DetectorName": "URI",
        "Raw": raw,
        "SourceMetadata": {"Data": {"Git": {"file": path, "line": line, "commit": "0123456789abcdef"}}},
    }
    if raw_v2 is not None:
        item["RawV2"] = raw_v2
    return json.dumps(item) + "\n"


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


class LoadIgnored(unittest.TestCase):
    def test_reads_hashes_and_skips_comments(self):
        lines = ["# header\n", "\n", f"{sha('x')}  # x - a.cs\n"]
        self.assertEqual(g.load_ignored(lines), {sha("x")})

    def test_rejects_anything_but_a_lowercase_sha256(self):
        for bad in ["abc\n", sha("x").upper() + "\n", "user:pass@host\n"]:
            with self.assertRaises(ValueError):
                g.load_ignored([bad])


class Gate(unittest.TestCase):
    def run_gate(self, text, ignored):
        out = io.StringIO()
        result = g.gate(io.StringIO(text), ignored, out)
        return result, out.getvalue()

    def test_reviewed_value_is_skipped(self):
        (bad, skipped, used), out = self.run_gate(finding("v"), {sha("v")})
        self.assertEqual((bad, skipped, used), (0, 1, {sha("v")}))
        self.assertEqual(out, "")

    def test_other_value_fails_without_printing_it(self):
        (bad, skipped, _), out = self.run_gate(finding("s3cret-value"), {sha("v")})
        self.assertEqual((bad, skipped), (1, 0))
        self.assertNotIn("s3cret-value", out)
        self.assertIn(sha("s3cret-value"), out)

    def test_rawv2_wins_over_raw(self):
        (bad, _, _), _ = self.run_gate(finding("short", raw_v2="long"), {sha("long")})
        self.assertEqual(bad, 0)

    def test_path_cannot_inject_a_workflow_command(self):
        _, out = self.run_gate(finding("s", path="x\n::warning::y,z:w"), set())
        self.assertEqual(out.count("\n"), 1)
        self.assertIn("x%0A%3A%3Awarning%3A%3Ay%2Cz%3Aw", out)

    def test_non_json_input_is_an_error_and_not_echoed(self):
        with self.assertRaises(ValueError) as caught:
            self.run_gate("plain text sentinel-77\n", set())
        self.assertNotIn("sentinel-77", str(caught.exception))

    def test_json_that_is_not_a_finding_is_an_error(self):
        with self.assertRaises(ValueError):
            self.run_gate('{"level":"info"}\n', set())


if __name__ == "__main__":
    unittest.main()
