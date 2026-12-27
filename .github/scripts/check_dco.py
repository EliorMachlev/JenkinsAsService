"""The Developer Certificate of Origin (https://developercertificate.org/) on a pull request (dco.yml).

Every commit the pull request adds must carry a Signed-off-by trailer naming the commit's author, as
`git commit -s` writes it:

    Signed-off-by: Ada Lovelace <ada@example.org>

Checked: each commit in HEAD that no BASE has (`git rev-list HEAD --not BASE...`), in the current git
repository. The workflow passes the pull request's base commit and the base branch as fetched, so commits
that reach the branch by merging main in (already on main) are not the pull request's. The trailer must
be in the message's trailer block (its last paragraph), as git parses it; name and e-mail address must
equal the author's, ignoring case and spaces around them. Not checked, and why:

  merge commits  they join work the other commits bring; GitHub's "Update branch" makes them
  Dependabot's   author dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>, and only in a
                 pull request Dependabot opened (PR_AUTHOR is dependabot[bot]): its own sign-off names
                 support@github.com, not the author

Usage: check_dco.py PR_AUTHOR HEAD BASE...
Exit:  0 = every commit signed off, 1 = some are not, 2 = bad input (a revision not in the clone).
"""

import re
import shutil
import subprocess
import sys

TRAILER = "Signed-off-by"
DEPENDABOT_LOGIN = "dependabot[bot]"
DEPENDABOT_IDENTITY = "dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>"


class DcoError(Exception):
    """The check could not run."""


def program(name):
    """The full path of a program on PATH, so what starts is never left to the system's own lookup."""
    path = shutil.which(name)
    if path is None:
        raise DcoError(f"{name} is not installed or not on PATH")
    return path


def run_git(*args):
    return subprocess.run([program("git"), *args], capture_output=True, text=True, check=False)


def git(*args):
    result = run_git(*args)
    if result.returncode != 0:
        raise DcoError(f"git {args[0]} failed: {result.stderr.strip()[:300]}")
    return result.stdout


def normalize(identity):
    """'Name <email>' in lower case, runs of spaces as one, no spaces at the ends or inside <...>."""
    text = re.sub(r"\s+", " ", identity.lower()).strip()
    text = re.sub(r" *< *", " <", text)
    return re.sub(r" *> *", ">", text)


def signed_off_by_author(commit):
    author = normalize(git("show", "-s", "--format=%an <%ae>", commit))
    trailers = git("show", "-s", f"--format=%(trailers:key={TRAILER},valueonly,unfold)", commit)
    return author in {normalize(line) for line in trailers.splitlines() if line.strip()}


def check(pr_author, head, bases, log=print):
    """Return the subjects of the commits without a matching sign-off."""
    for rev in (head, *bases):
        if run_git("rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}").returncode != 0:
            raise DcoError(f"not a commit in this repository: {rev!r} (is the history fetched? fetch-depth: 0)")
    missing, signed, exempt = [], 0, 0
    for commit in git("rev-list", "--no-merges", "--reverse", head, "--not", *bases).split():
        subject = git("show", "-s", "--format=%h %s", commit).strip()
        author = git("show", "-s", "--format=%an <%ae>", commit).strip()
        if author == DEPENDABOT_IDENTITY and pr_author == DEPENDABOT_LOGIN:
            log(f"exempt (Dependabot): {subject}")
            exempt += 1
        elif signed_off_by_author(commit):
            log(f"signed off: {subject}")
            signed += 1
        else:
            log(f"NO SIGN-OFF by {author}: {subject}")
            missing.append(subject)
    log(f"{signed} signed off, {exempt} exempt, {len(missing)} missing")
    return missing


def main(argv, log=print):
    if len(argv) < 4:
        log("::error::usage: check_dco.py PR_AUTHOR HEAD BASE...")
        return 2
    try:
        missing = check(argv[1], argv[2], argv[3:], log)
    except DcoError as error:
        log(f"::error::{error}")
        return 2
    if not missing:
        return 0
    log(f"::error::{len(missing)} commit(s) without a '{TRAILER}:' trailer naming their author")
    log("Sign off each commit (CONTRIBUTING.md, \"Developer Certificate of Origin\"):")
    log(f"  git rebase --signoff {argv[3]} && git push --force-with-lease")
    log("That signs as you. A commit another person wrote needs that person's own sign-off (they amend it")
    log("with -s), or must be re-authored by you with 'git commit --amend --reset-author -s' once you have")
    log("the right to submit it.")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
