"""Tests for audit_main_commits.py: python3 -I -m unittest discover -s .github/scripts -p 'test_*.py'"""

import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import audit_main_commits as a

REPO = "owner/repo"
ENV = {"GH_REPO": REPO, "AUDITED_BRANCH": "main", "RUN_URL": "https://run"}
TITLE, FAILED_TITLE = a.issue_title("main"), a.failed_issue_title("main")
SHA1 = "1" * 40
SHA2 = "2" * 40


def commit(verified=True, login="owner", reason="valid"):
    return {"commit": {"verification": {"verified": verified, "reason": reason}}, "committer": {"login": login}}


def pull(merged=True, base="main", head="Preview", source=REPO, merge=SHA1):
    return {"merged_at": "2026-12-01T00:00:00Z" if merged else None, "base": {"ref": base}, "merge_commit_sha": merge,
            "head": {"ref": head, "repo": {"full_name": source} if source else None}}


class FakeApi:
    def __init__(self, commits, pulls=None):
        self.commits, self.pulls, self.paths = commits, pulls or {}, []

    def __call__(self, path):
        self.paths.append(path)
        sha = path.split("/")[4].split("?")[0]
        return self.pulls.get(sha, []) if "/pulls" in path else self.commits[sha]


class AuditCommit(unittest.TestCase):
    def check(self, data, pulls=None):
        return a.audit_commit(REPO, "owner", SHA1, FakeApi({SHA1: data}, {SHA1: pulls} if pulls is not None else {}))

    def test_owner_signed_is_allowed(self):
        self.assertIsNone(self.check(commit()))

    def test_unsigned_is_a_finding_with_githubs_reason(self):
        self.assertIn("GitHub: unsigned", self.check(commit(False, reason="unsigned")))

    def test_unsigned_owner_commit_is_still_a_finding(self):
        self.assertIsNotNone(self.check(commit(False, login="owner")))

    def test_web_flow_in_a_merged_pull_request_into_main_is_allowed(self):
        self.assertIsNone(self.check(commit(login="web-flow"), [pull(merged=False), pull()]))

    def test_web_flow_without_a_pull_request_is_a_finding(self):
        self.assertIn("not part of a merged pull request", self.check(commit(login="web-flow"), []))

    def test_web_flow_in_an_unmerged_pull_request_is_a_finding(self):
        self.assertIsNotNone(self.check(commit(login="web-flow"), [pull(merged=False)]))

    def test_web_flow_in_a_merged_pull_request_into_preview_is_allowed(self):
        self.assertIsNone(self.check(commit(login="web-flow"), [pull(base="Preview")]))

    def test_web_flow_merged_into_another_branch_is_a_finding(self):
        self.assertIsNotNone(self.check(commit(login="web-flow"), [pull(base="release")]))

    def test_other_verified_committer_without_a_pull_request_is_a_finding(self):
        self.assertIn("committed by mallory", self.check(commit(login="mallory")))

    def test_contributor_commit_brought_in_by_a_merge_is_allowed(self):
        self.assertIsNone(self.check(commit(login="ada"), [pull()]))

    def test_unsigned_commit_in_a_merged_pull_request_is_a_finding(self):
        self.assertIn("GitHub: unsigned", self.check(commit(False, login="ada", reason="unsigned"), [pull()]))

    def test_verified_commit_with_no_account_is_a_finding(self):
        self.assertIn("no GitHub account", self.check({"commit": {"verification": {"verified": True}}, "committer": None}))

    def test_a_full_page_of_pull_requests_stops_the_audit(self):
        with self.assertRaises(a.AuditError):
            self.check(commit(login="web-flow"), [pull(merged=False)] * a.PAGE_SIZE)


class AuditSource(unittest.TestCase):
    def check(self, *pulls):
        return a.audit_source(REPO, SHA1, FakeApi({}, {SHA1: list(pulls)}))

    def test_the_merge_of_preview_is_allowed(self):
        self.assertIsNone(self.check(pull(merged=False), pull()))

    def test_anything_else_is_a_finding(self):
        cases = {"no pull request": [], "unmerged": [pull(merged=False)], "another branch": [pull(head="fix")],
                 "another case": [pull(head="preview")], "a fork": [pull(source="fork/repo")],
                 "a deleted fork": [pull(source=None)], "into Preview only": [pull(base="Preview")],
                 "a commit inside the pull request": [pull(merge=SHA2)],
                 "another branch, also in Preview": [pull(head="fix"), pull(base="Preview", head="fix")]}
        for name, pulls in cases.items():
            with self.subTest(name):
                self.assertIn("other than by merging", self.check(*pulls))


class Clean(unittest.TestCase):
    def test_strips_markdown_and_mentions(self):
        self.assertEqual(a.clean("a|b`c<d>@e\tf\u00e9"), "a/b'c(d) at e f ")

    def test_caps_the_length(self):
        self.assertEqual(len(a.clean("x" * 500)), 200)


class Program(unittest.TestCase):
    def test_a_missing_program_stops_the_audit(self):
        with mock.patch.object(a.shutil, "which", return_value=None):
            for call in (a.run, a.succeeds):
                with self.assertRaisesRegex(a.AuditError, "gh is not"):
                    call(["gh", "api"])


class GitRepo(unittest.TestCase):
    """A real repository, with git isolated from the user's and system's config (signing, hooks)."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        env = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "A",
               "GIT_AUTHOR_EMAIL": "a@example.invalid", "GIT_COMMITTER_NAME": "A",
               "GIT_COMMITTER_EMAIL": "a@example.invalid"}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.cwd = Path.cwd()
        os.chdir(self.dir.name)
        self.addCleanup(os.chdir, self.cwd)
        subprocess.run([a.program("git"), "init", "-q", "-b", "main"], check=True)

    def commit(self, when):
        env = {**os.environ, "GIT_COMMITTER_DATE": f"@{when} +0000", "GIT_AUTHOR_DATE": f"@{when} +0000"}
        subprocess.run([a.program("git"), "commit", "-q", "--allow-empty", "-m", str(when)], check=True, env=env)
        return subprocess.run([a.program("git"), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()


class CommitsToAudit(GitRepo):
    def test_window_and_newest_commits_after_the_baseline(self):
        day = 86400
        now = 1000 * day
        base = self.commit(now - 400 * day)
        shas = [self.commit(now - (300 - i) * day) for i in range(a.MIN_COMMITS + 5)]
        recent = self.commit(now - day)
        got, rewritten = a.commits_to_audit(base, now)
        self.assertIsNone(rewritten)
        self.assertNotIn(base, got)
        self.assertEqual(got, [recent, *shas[::-1][: a.MIN_COMMITS - 1]])

    def test_back_dated_commit_is_still_checked(self):
        base = self.commit(1)
        old = self.commit(2)
        got, _ = a.commits_to_audit(base, 10**10)
        self.assertEqual(got, [old])

    def test_pushed_range_is_added(self):
        base = self.commit(1)
        shas = [self.commit(2 + i) for i in range(a.MIN_COMMITS + 3)]
        got, rewritten = a.commits_to_audit(base, 10**10, (shas[0], shas[-1]))
        self.assertIsNone(rewritten)
        self.assertEqual(set(got), set(shas[1:]))

    def test_a_rewritten_main_is_reported(self):
        base = self.commit(1)
        tip = self.commit(2)
        _, rewritten = a.commits_to_audit(base, 10**10, ("f" * 40, tip))
        self.assertEqual(rewritten, tip)

    def test_a_new_branch_push_has_no_range(self):
        base = self.commit(1)
        tip = self.commit(2)
        got, rewritten = a.commits_to_audit(base, 10**10, (a.ZERO_SHA, tip))
        self.assertEqual((got, rewritten), ([tip], None))


class Audit(GitRepo):
    def run_audit(self, api, args=(), env=None):
        with redirect_stderr(io.StringIO()):
            return a.audit(list(args), {**ENV, "AUDIT_BASELINE": self.base, "AUDIT_SOURCE_BASELINE": self.base,
                                        **(env or {})}, get=api)

    def setUp(self):
        super().setUp()
        self.base = self.commit(1)

    def test_clean_history_has_no_finding(self):
        tip = self.commit(2)
        self.assertEqual(self.run_audit(FakeApi({tip: commit()}, {tip: [pull(merge=tip)]})), [])

    def test_an_owner_commit_not_merged_from_preview_is_a_finding_on_main_only(self):
        tip = self.commit(2)
        api = FakeApi({tip: commit()}, {tip: [pull(head="fix", merge=tip), pull(base="Preview", head="fix")]})
        [line] = self.run_audit(api)
        self.assertIn("other than by merging", line)
        self.assertEqual(self.run_audit(api, env={"AUDITED_BRANCH": "Preview"}), [])

    def test_commits_a_merge_brought_in_are_not_steps_of_main(self):
        def git(*args):
            subprocess.run([a.program("git"), *args], check=True, capture_output=True)

        git("checkout", "-q", "-b", "Preview")
        inner = self.commit(2)
        git("checkout", "-q", "main")
        git("merge", "-q", "--no-ff", "-m", "merge", "Preview")
        tip = a.run(["git", "rev-parse", "HEAD"]).strip()
        api = FakeApi({inner: commit(), tip: commit(login="web-flow")}, {tip: [pull(merge=tip)]})
        self.assertEqual(self.run_audit(api), [])

    def test_a_source_finding_stays_until_the_baseline_moves(self):
        old = self.commit(2)
        shas = [self.commit(3 + i) for i in range(a.MIN_COMMITS + 1)]
        api = FakeApi({sha: commit() for sha in shas}, {sha: [pull(merge=sha)] for sha in shas})
        [line] = self.run_audit(api)
        self.assertTrue(line.startswith(old))
        self.assertEqual(self.run_audit(api, env={"AUDIT_SOURCE_BASELINE": old}), [])

    def test_no_branch_stops_the_audit(self):
        with self.assertRaisesRegex(a.AuditError, "AUDITED_BRANCH"):
            self.run_audit(FakeApi({}), env={"AUDITED_BRANCH": ""})

    def test_missing_source_baseline_stops_the_audit_of_main(self):
        with self.assertRaisesRegex(a.AuditError, "not in this clone"):
            self.run_audit(FakeApi({}), env={"AUDIT_SOURCE_BASELINE": "e" * 40})

    def test_finding_line_has_sha_author_and_reason(self):
        tip = self.commit(2)
        [line] = self.run_audit(FakeApi({tip: commit(False, reason="unsigned")}, {tip: [pull(merge=tip)]}))
        self.assertEqual(line.split("\t")[:2], [tip, "A"])

    def test_missing_baseline_stops_the_audit(self):
        with self.assertRaisesRegex(a.AuditError, "not in this clone"):
            self.run_audit(FakeApi({}), env={"AUDIT_BASELINE": "e" * 40})

    def test_baseline_not_an_ancestor_stops_the_audit(self):
        subprocess.run([a.program("git"), "checkout", "-q", "--orphan", "other"], check=True)
        self.commit(3)
        with self.assertRaisesRegex(a.AuditError, "not an ancestor"):
            self.run_audit(FakeApi({}))

    def test_a_bad_range_stops_the_audit(self):
        with self.assertRaises(a.AuditError):
            self.run_audit(FakeApi({}), args=["HEAD", "HEAD~1"])

    def test_bad_repo_stops_the_audit(self):
        with self.assertRaises(a.AuditError):
            self.run_audit(FakeApi({}), env={"GH_REPO": "no slash"})

    def test_the_shipped_baselines_are_full_shas(self):
        for sha in (a.BASELINE_COMMIT, a.MAIN_SOURCE_BASELINE):
            self.assertRegex(sha, r"^[0-9a-f]{40}$")


class FakeGh:
    """Records gh issue commands; answers list and view from the given state."""

    def __init__(self, issues=(), body="", tip=SHA1, state="OPEN", comments=()):
        self.issues, self.body, self.state, self.calls = list(issues), body, state, []
        self.closed = []
        self.comments = [{"author": {"login": who}, "body": text} for who, text in comments]
        self.tips = list(tip) if isinstance(tip, list) else [tip]  # one answer per check; the last repeats

    def __call__(self, args, stdin=None):
        if args[1] == "api":
            return (self.tips.pop(0) if len(self.tips) > 1 else self.tips[0]) + "\n"
        self.calls.append((args[1:3], stdin))
        if args[2] == "close":
            self.closed.append(args[3])
        if args[2] == "list":
            return json.dumps(self.issues)
        if args[2] == "view":
            if ".state" in args:
                return self.state + "\n"
            return json.dumps({"body": self.body, "comments": self.comments})
        if args[2] == "comment" and stdin is not None:
            self.comments.append({"author": {"login": "github-actions"}, "body": stdin})
        return ""

    def verbs(self):
        return [verb[1] for verb, _ in self.calls if verb[1] not in ("list", "view")]


FINDING = f"{SHA1}\tA\tno verified signature"


class Report(unittest.TestCase):
    def report(self, gh, text):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return a.report(text, ENV, gh)

    def test_findings_open_an_issue_and_fail(self):
        gh = FakeGh()
        self.assertEqual(self.report(gh, FINDING + "\n"), 1)
        self.assertEqual(gh.verbs(), ["create"])
        self.assertIn(f"`{SHA1}`", gh.calls[-1][1])

    def test_same_findings_leave_the_issue_alone(self):
        gh = FakeGh([{"number": 7, "title": TITLE}], a.issue_body([FINDING], "main"))
        self.assertEqual(self.report(gh, FINDING), 1)
        self.assertEqual(gh.verbs(), [])

    def test_changed_findings_are_added_as_a_comment_once(self):
        gh = FakeGh([{"number": 7, "title": TITLE}], "old")
        self.assertEqual(self.report(gh, FINDING), 1)
        self.assertEqual(self.report(gh, FINDING), 1)
        self.assertEqual(gh.verbs(), ["comment"])
        self.assertEqual(gh.body, "old")

    def test_a_list_that_comes_back_is_added_again(self):
        other = a.issue_body([f"{'c' * 40}\tB\twhy"], "main")
        gh = FakeGh([{"number": 7, "title": TITLE}], a.issue_body([FINDING], "main"),
                    comments=[("github-actions", other), ("github-actions", "Reopened: no list here")])
        self.assertEqual(self.report(gh, FINDING), 1)
        self.assertEqual(gh.verbs(), ["comment"])

    def test_someone_elses_comment_does_not_count_as_the_list(self):
        gh = FakeGh([{"number": 7, "title": TITLE}], "old", comments=[("x", a.issue_body([FINDING], "main"))])
        self.assertEqual(self.report(gh, FINDING), 1)
        self.assertEqual(gh.verbs(), ["comment"])

    def test_a_run_overtaken_after_its_tip_check_hides_nothing(self):
        newer = f"{'c' * 40}\tB\tno verified signature"
        gh = FakeGh([{"number": 7, "title": TITLE}], "old")

        def overtaken(args, stdin=None):
            # The branch moves and the newer run reports between this run's tip check and its write.
            if args[2] == "comment" and not gh.comments:
                gh(["gh", "issue", "comment", "7", "--body-file", "-"], a.issue_body([newer], "main"))
            return gh(args, stdin)

        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(a.report(FINDING, {**ENV, "AUDITED_SHA": SHA1}, overtaken), 1)
        self.assertEqual(gh.verbs(), ["comment", "comment"])
        self.assertIn("c" * 40, gh.comments[0]["body"])
        self.assertIn(f"audit of commit `{SHA1}`", gh.comments[1]["body"])

    def test_no_findings_close_both_issues(self):
        gh = FakeGh([{"number": 7, "title": TITLE}, {"number": 8, "title": FAILED_TITLE}])
        self.assertEqual(self.report(gh, ""), 0)
        self.assertEqual(gh.verbs(), ["close", "close"])

    def test_no_findings_and_no_issue_do_nothing(self):
        gh = FakeGh([{"number": 9, "title": TITLE + " (old)"}])
        self.assertEqual(self.report(gh, "\n"), 0)
        self.assertEqual(gh.verbs(), [])

    def stale(self, gh, text):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return a.report(text, {**ENV, "AUDITED_SHA": "b" * 40}, gh)

    def test_the_run_of_mains_tip_closes_issues(self):
        gh = FakeGh([{"number": 7, "title": TITLE}], tip="b" * 40)
        self.assertEqual(self.stale(gh, ""), 0)
        self.assertEqual(gh.verbs(), ["close"])

    def test_an_older_clean_run_closes_nothing(self):
        gh = FakeGh([{"number": 7, "title": TITLE}, {"number": 8, "title": FAILED_TITLE}])
        self.assertEqual(self.stale(gh, ""), 0)
        self.assertEqual(gh.verbs(), [])

    def test_an_older_run_with_findings_comments(self):
        gh = FakeGh([{"number": 7, "title": TITLE}], "old")
        self.assertEqual(self.stale(gh, FINDING), 1)
        self.assertEqual(gh.verbs(), ["comment"])
        self.assertIn(f"`{SHA1}`", next(stdin for verb, stdin in gh.calls if verb[1] == "comment"))

    def test_an_older_run_with_findings_still_opens_the_issue(self):
        gh = FakeGh()
        self.assertEqual(self.stale(gh, FINDING), 1)
        self.assertEqual(gh.verbs(), ["create"])

    def test_a_close_while_main_moves_on_is_undone(self):
        gh = FakeGh([{"number": 7, "title": TITLE}], tip=["b" * 40, SHA1])
        self.assertEqual(self.stale(gh, ""), 0)
        self.assertEqual(gh.verbs(), ["close", "reopen"])

    def test_closing_the_failed_issue_while_main_moves_on_is_undone(self):
        gh = FakeGh([{"number": 8, "title": FAILED_TITLE}], tip=["b" * 40, SHA1])
        self.assertEqual(self.stale(gh, ""), 0)
        self.assertEqual(gh.verbs(), ["close", "reopen"])

    def test_findings_reopen_an_issue_closed_meanwhile(self):
        gh = FakeGh([{"number": 7, "title": TITLE}], "old", state="CLOSED")
        self.assertEqual(self.report(gh, FINDING), 1)
        self.assertEqual(gh.verbs(), ["comment", "reopen"])

    def test_an_older_run_reopens_an_issue_closed_meanwhile(self):
        gh = FakeGh([{"number": 7, "title": TITLE}], "old", state="CLOSED")
        self.assertEqual(self.stale(gh, FINDING), 1)
        self.assertEqual(gh.verbs(), ["comment", "reopen"])

    def test_preview_has_its_own_issue_and_leaves_mains_alone(self):
        gh = FakeGh([{"number": 7, "title": TITLE}, {"number": 8, "title": a.issue_title("Preview")}])
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(a.report("", {**ENV, "AUDITED_BRANCH": "Preview"}, gh), 0)
        self.assertEqual(gh.verbs(), ["close"])
        self.assertEqual(gh.closed, ["8"])

    def test_the_tip_checked_is_the_audited_branchs(self):
        paths = []
        a.audited_tip_is_current({**ENV, "AUDITED_BRANCH": "Preview", "AUDITED_SHA": SHA1},
                                 lambda args, stdin=None: paths.append(args[2]) or SHA1)
        self.assertEqual(paths, [f"repos/{REPO}/commits/Preview"])

    def test_the_issue_names_the_branch_and_its_ruleset(self):
        body = a.issue_body([FINDING], "Preview")
        self.assertIn("pushed to `Preview` past the \"Preview Branch\" ruleset", body)

    def test_an_unknown_or_missing_branch_stops_the_report(self):
        for branch in ("", "feature"):
            with self.assertRaisesRegex(a.AuditError, "AUDITED_BRANCH"):
                a.report("", {**ENV, "AUDITED_BRANCH": branch}, FakeGh())

    def test_a_bad_audited_sha_stops_the_report(self):
        with self.assertRaises(a.AuditError):
            a.report("", {**ENV, "AUDITED_SHA": "main"}, FakeGh())

    def test_malformed_input_stops_the_report(self):
        with self.assertRaises(a.AuditError):
            self.report(FakeGh(), "not a finding")

    def test_the_issue_body_is_cleaned(self):
        body = a.issue_body([f"{SHA1}\t@someone|x\twhy`"], "main")
        self.assertNotIn("@someone", body)
        self.assertNotIn("why`", body)


class Failed(unittest.TestCase):
    def test_opens_the_issue(self):
        gh = FakeGh()
        a.failed(ENV, gh)
        self.assertEqual(gh.verbs(), ["create"])
        self.assertIn("https://run", gh.calls[-1][1])

    def test_comments_on_an_open_issue(self):
        gh = FakeGh([{"number": 8, "title": FAILED_TITLE}])
        a.failed(ENV, gh)
        self.assertEqual(gh.verbs(), ["comment"])


class Main(unittest.TestCase):
    def test_unknown_command_exits_2(self):
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(a.main(["x", "nope"], ENV), 2)
        # stderr, not stdout: the workflow captures stdout as the findings.
        self.assertIn("::error::usage", err.getvalue())
        self.assertEqual(out.getvalue(), "")

    def test_report_needs_a_repo(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(a.main(["x", "report"], {}, io.StringIO("")), 2)


if __name__ == "__main__":
    unittest.main()
