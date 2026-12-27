"""Tests for security_txt.py and check_signing_key.py: python3 -I -m unittest discover -s .github/scripts -p 'test_*.py'"""

import base64
import contextlib
import datetime
import hashlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import check_signing_key as key
import security_txt as st

NOW = datetime.datetime(2026, 12, 22, 12, 0, tzinfo=datetime.UTC)
SITE = "jas.example.org"
GOOD = (
    "# comment\n"
    "Contact: https://github.com/o/r/security/advisories/new\n"
    "Expires: 2027-11-22T00:00:00.000Z\n"
    "Preferred-Languages: en, he\n"
    f"Canonical: https://{SITE}/.well-known/security.txt\n"
    "Policy: https://github.com/o/r/blob/main/Security.md\n"
)


def with_expires(value):
    return GOOD.replace("2027-11-22T00:00:00.000Z", value)


class Problems(unittest.TestCase):
    def check(self, text):
        return st.problems(text, SITE, NOW)

    def test_good_file(self):
        self.assertEqual(self.check(GOOD), [])

    def test_lowercase_t_and_z_are_rfc_3339(self):
        self.assertEqual(self.check(with_expires("2027-11-22t00:00:00.000z")), [])

    def test_crlf_and_blank_lines(self):
        self.assertEqual(self.check(GOOD.replace("\n", "\r\n") + "\r\n"), [])

    def test_missing_contact(self):
        text = "".join(line for line in GOOD.splitlines(True) if not line.startswith("Contact"))
        self.assertIn("no Contact", self.check(text))

    def test_contact_schemes(self):
        self.assertEqual(self.check(GOOD + "Contact: mailto:a@example.org\nContact: tel:+1-201-555-0123\n"), [])
        self.assertTrue(any("not https:" in p for p in self.check(GOOD + "Contact: http://x\n")))

    def test_http_policy_and_canonical(self):
        found = self.check(GOOD.replace("Policy: https://", "Policy: http://"))
        self.assertTrue(any(p.startswith("Policy") for p in found))
        found = self.check(GOOD.replace(f"Canonical: https://{SITE}", f"Canonical: http://{SITE}"))
        self.assertIn(f"no Canonical https://{SITE}/.well-known/security.txt", found)

    def test_canonical_must_name_the_site(self):
        self.assertIn(
            "no Canonical https://other.example/.well-known/security.txt", st.problems(GOOD, "other.example", NOW)
        )

    def test_malformed_line(self):
        self.assertIn("line 2 is not a comment or a 'Field: value' line", self.check("# x\nnot a field\n" + GOOD))

    def test_expires_rules(self):
        cases = {
            "missing": (
                "".join(line for line in GOOD.splitlines(True) if not line.startswith("Expires")),
                "expected one Expires",
            ),
            "repeated": (GOOD + "Expires: 2027-10-01T00:00:00Z\n", "expected one Expires"),
            "not RFC 3339": (with_expires("2027-11-22"), "not an RFC 3339 time"),
            "hour 24": (with_expires("2027-06-01T24:00:00Z"), "not an RFC 3339 time"),
            "offset of a day": (with_expires("2027-06-01T00:00:00+24:00"), "not an RFC 3339 time"),
            "February 30": (with_expires("2027-02-30T00:00:00Z"), "not an RFC 3339 time"),
            "other digits": (with_expires("\u0662\u0660\u0662\u0667-06-01T00:00:00Z"), "not an RFC 3339 time"),
            "past": (with_expires("2026-12-01T00:00:00Z"), "renew it"),
            "under 30 days": (with_expires("2027-01-10T00:00:00Z"), "under 30"),
            "over a year": (with_expires("2028-01-01T00:00:00Z"), "more than a year away"),
        }
        for what, (text, needle) in cases.items():
            with self.subTest(what):
                self.assertTrue(any(needle in p for p in self.check(text)), self.check(text))

    def test_offset_time_is_accepted(self):
        self.assertEqual(self.check(with_expires("2027-06-01T09:00:00+03:00")), [])

    def test_repeated_preferred_languages(self):
        self.assertIn("Preferred-Languages is repeated", self.check(GOOD + "Preferred-Languages: fr\n"))


class Renew(unittest.TestCase):
    def test_renew_moves_only_expires(self):
        new = st.renew(GOOD, NOW)
        self.assertIn("Expires: 2027-11-22T00:00:00.000Z", new)
        self.assertEqual(new.replace("2027-11-22", "X"), GOOD.replace("2027-11-22", "X"))
        self.assertEqual(st.problems(new, SITE, NOW), [])

    def test_renewed_file_passes_until_the_due_window(self):
        later = NOW + datetime.timedelta(days=st.RENEW_DAYS - st.MIN_DAYS - 1)
        self.assertEqual(st.problems(st.renew(GOOD, NOW), SITE, later), [])

    def test_renew_needs_one_expires(self):
        with self.assertRaises(ValueError):
            st.renew(GOOD + "Expires: 2027-01-01T00:00:00Z\n", NOW)

    def test_renew_counts_expires_as_check_does(self):
        # Field names are case-insensitive: a second Expires in lower case is still a second Expires.
        with self.assertRaises(ValueError):
            st.renew(GOOD + "expires: 2027-01-01T00:00:00Z\n", NOW)
        lower = GOOD.replace("Expires:", "expires:")
        self.assertIn("Expires: 2027-11-22T00:00:00.000Z", st.renew(lower, NOW))

    def test_control_character_in_expires_hides_it_from_both(self):
        text = GOOD.replace("Expires: 2027-11-22T00:00:00.000Z", "Expires: 2027-11-22T00:00:00.000Z\x0b")
        self.assertIn("expected one Expires, found 0", st.problems(text, SITE, NOW))
        with self.assertRaisesRegex(ValueError, "found 0"):
            st.renew(text, NOW)

    def test_only_lf_ends_a_line(self):
        # A form feed is not a line end for either side: renew sees one Expires, as check does, and check
        # refuses the control character rather than let a viewer that breaks on it show a second Expires.
        hidden = GOOD + "X: y\x0cExpires: 2027-01-01T00:00:00Z\n"
        self.assertEqual(st.expires(hidden), st.expires(GOOD))
        self.assertTrue(st.renew(hidden, NOW).endswith("X: y\x0cExpires: 2027-01-01T00:00:00Z\n"))
        self.assertIn(f"line {GOOD.count(chr(10)) + 1} has a control character", st.problems(hidden, SITE, NOW))

    def test_control_characters_are_c0_c1_del_and_the_separators_but_tab(self):
        refused = {*range(0x20), *range(0x7F, 0xA0), 0x2028, 0x2029} - {0x09}
        self.assertEqual({code for code in range(0x110000) if st.has_control(chr(code))}, refused)

    def test_renew_keeps_crlf(self):
        crlf = GOOD.replace("\n", "\r\n")
        new = st.renew(crlf, NOW)
        self.assertEqual(new.replace("2027-11-22", "X"), crlf.replace("2027-11-22", "X"))
        self.assertEqual(st.problems(new, SITE, NOW), [])


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "docs/.well-known").mkdir(parents=True)
        (self.root / "docs/CNAME").write_text(SITE.upper() + "\n")
        (self.root / st.SECURITY_TXT).write_text(GOOD)
        patcher = mock.patch.object(st, "ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_cli(self, *argv, now=NOW, env=None):
        out = io.StringIO()
        with (
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(io.StringIO()),
            mock.patch.dict(os.environ, env or {}, clear=False),
        ):
            status = st.main(list(argv), now)
        return status, out.getvalue()

    def test_check_ok_with_upper_case_cname(self):
        status, out = self.run_cli("check")
        self.assertEqual(status, 0)
        self.assertIn("OK, expires 2027-11-22", out)

    def test_check_fails_with_annotation(self):
        status, out = self.run_cli("check", now=NOW + datetime.timedelta(days=330))
        self.assertEqual(status, 1)
        self.assertIn("::error file=docs/.well-known/security.txt::", out)

    def test_status_not_due_then_due(self):
        output = self.root / "out.txt"
        status, out = self.run_cli("status", env={"GITHUB_OUTPUT": str(output)})
        self.assertEqual(status, 0)
        self.assertIn("nothing to do", out)
        self.assertIn("due=false", output.read_text())
        output.unlink()
        status, out = self.run_cli("status", now=NOW + datetime.timedelta(days=250), env={"GITHUB_OUTPUT": str(output)})
        self.assertIn("renew to", out)
        lines = output.read_text().splitlines()
        self.assertIn("due=true", lines)
        self.assertIn("current=2027-11-22T00:00:00.000Z", lines)

    def test_status_reports_an_offset_time_in_utc(self):
        (self.root / st.SECURITY_TXT).write_text(with_expires("2027-06-01T02:00:00+03:00"))
        output = self.root / "out.txt"
        self.run_cli("status", env={"GITHUB_OUTPUT": str(output)})
        self.assertIn("current=2027-05-31T23:00:00.000Z", output.read_text().splitlines())

    def test_renew_rewrites_the_file(self):
        status, out = self.run_cli("renew", now=NOW + datetime.timedelta(days=250))
        self.assertEqual(status, 0)
        # 2027-08-29 + RENEW_DAYS (335) = 2028-07-29, at midnight UTC
        self.assertEqual(out, "Expires: 2028-07-29T00:00:00.000Z\n")
        self.assertIn("Expires: 2028-07-29T00:00:00.000Z\n", (self.root / st.SECURITY_TXT).read_text())

    def test_renew_keeps_the_files_crlf(self):
        path = self.root / st.SECURITY_TXT
        path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        before = path.read_bytes()
        self.assertEqual(self.run_cli("check")[0], 0)
        self.assertEqual(self.run_cli("renew", now=NOW + datetime.timedelta(days=250))[0], 0)
        after = path.read_bytes()
        self.assertIn(b"Expires: 2028-07-29T00:00:00.000Z\r\n", after)
        self.assertEqual(after.count(b"\r\n"), before.count(b"\r\n"))
        self.assertNotIn(b"\n", after.replace(b"\r\n", b""))

    def test_usage(self):
        self.assertEqual(self.run_cli("bogus")[0], 2)
        self.assertEqual(self.run_cli()[0], 2)


class SigningKey(unittest.TestCase):
    DER = bytes(range(91))
    FP = hashlib.sha256(bytes(range(91))).hexdigest()

    def tree(self, release=None, security=None, install=None, pem=None, signers=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / ".github/workflows").mkdir(parents=True)
        (root / "docs").mkdir()
        body = base64.b64encode(self.DER).decode()
        pem_text = (
            pem
            if pem is not None
            else f"-----BEGIN PUBLIC KEY-----\n{body[:64]}\n{body[64:]}\n-----END PUBLIC KEY-----\n"
        )
        (root / key.PEM).write_text(pem_text)
        (root / key.RELEASE).write_text(release if release is not None else f"env:\n  SIGNER_FINGERPRINT: {self.FP}\n")
        (root / "Security.md").write_text(security if security is not None else f"fingerprint `{self.FP}`\n")
        (root / "docs/installation.html").write_text(
            install if install is not None else f"<pre>{self.FP}</pre>'{self.FP}'"
        )
        (root / key.ALLOWED_SIGNERS).write_text(
            signers if signers is not None else f'release namespaces="git" {key.openssh(self.DER)}\n'
        )
        return root

    def test_all_agree(self):
        self.assertEqual(key.problems(self.tree()), (self.FP, []))

    def test_real_repository_agrees(self):
        self.assertEqual(key.problems(key.ROOT)[1], [])

    def test_stale_release_pin(self):
        _, found = key.problems(self.tree(release="SIGNER_FINGERPRINT: " + "0" * 64 + "\n"))
        self.assertEqual(len(found), 1)
        self.assertIn("SIGNER_FINGERPRINT", found[0])

    def test_missing_release_pin(self):
        self.assertIn("missing", key.problems(self.tree(release="env: {}\n"))[1][0])

    def test_stale_allowed_signers(self):
        other = key.openssh(bytes(91))
        _, found = key.problems(self.tree(signers=f'release namespaces="git" {other}\n'))
        self.assertEqual(len(found), 1)
        self.assertIn(str(key.ALLOWED_SIGNERS), found[0])

    def test_allowed_signers_needs_exactly_one_key(self):
        line = f'release namespaces="git" {key.openssh(self.DER)}\n'
        self.assertEqual(len(key.problems(self.tree(signers="# none\n"))[1]), 1)
        self.assertEqual(len(key.problems(self.tree(signers=line * 2))[1]), 1)

    def test_allowed_signers_may_keep_an_old_key(self):
        old = f'old namespaces="git",valid-before="20260101" {key.openssh(bytes(91))}\n'
        line = f'release namespaces="git" {key.openssh(self.DER)}\n'
        self.assertEqual(key.problems(self.tree(signers=old + line))[1], [])

    def test_openssh_form_matches_ssh_keygen(self):
        der = key.public_der((key.ROOT / key.PEM).read_text(encoding="ascii"))
        self.assertTrue(key.openssh(der).startswith("ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAI"))

    def test_stale_docs(self):
        _, found = key.problems(self.tree(security="old\n", install=f"<pre>{self.FP}</pre>"))
        self.assertEqual(len(found), 2)
        self.assertTrue(found[0].startswith("Security.md"))
        self.assertIn("1 time(s), expected 2", found[1])

    def test_bad_pem(self):
        for pem in ["", "-----BEGIN PUBLIC KEY-----\n!!!\n-----END PUBLIC KEY-----\n"]:
            with self.subTest(pem=pem):
                expected, found = key.problems(self.tree(pem=pem))
                self.assertIsNone(expected)
                self.assertTrue(found[0].startswith("docs/release-signing-key.pem"))


if __name__ == "__main__":
    unittest.main()
