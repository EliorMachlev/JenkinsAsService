# Exceptions to "No Suppressions"

A finding from a scanner, linter or update bot is fixed at its cause, not hidden. This file is the **complete list** of places where the project hides one anyway, and why. If a suppression, ignore entry, allow-list entry or dismissal is not listed here, it is not allowed: add it here in the same change, or remove it.

## What qualifies

An exception is for a finding that is wrong about code (or a dependency) that is right **as it is used here**:

- the code or dependency is correct as used, and
- no change would satisfy the tool short of removing something that works, and
- the maintainer has decided to exclude it rather than leave it visible.

A finding that is merely hard, slow or unpleasant to fix does **not** qualify. Fix it, or leave the warning visible and say so in the PR.

Every exclusion is the narrowest one available: one rule or advisory id, where it occurs. Never a whole tool, rule or directory switched off when a per-id, per-file entry is possible. Each exception keeps its number for good; a removed one's number is retired, not reused.

## Current exceptions

| # | Tool and rule / advisory | Excluded for | Marked in | Review by | Tracking |
|---|---|---|---|---|---|
| [1](#1-semgreps-pinned-mcp-and-wcmatch-advisories) | dependency-review: GHSA-84m7-p3x7-pcfv, GHSA-w4fh-qvv9-3v23, GHSA-5h93-6whr-6q8j, GHSA-rwrf-2pqf-9j8j, GHSA-qx49-fqc8-xw99, GHSA-53pm-wgxf-c6qf, GHSA-5fhc-4v76-7q52. Trivy: CVE-2026-59951, CVE-2026-116684, CVE-2026-116685, CVE-2026-116686, CVE-2026-115563, CVE-2026-132276, CVE-2026-141598 | `mcp` 1.29.0 and `wcmatch` 8.5.2, pinned by Semgrep 1.188.0 (still in 1.190.0), in `.github/semgrep/requirements.txt` only. Scope: the Trivy exclusions are limited to that file; `allow-ghsas` in Dependency Review is repository-wide, so these GHSAs would also pass in any other manifest | [`.github/workflows/dependency-review.yml`](.github/workflows/dependency-review.yml) (`allow-ghsas`), [`.trivyignore.yaml`](.trivyignore.yaml) (passed in by [`trivy-reusable.yml`](.github/workflows/trivy-reusable.yml)) | 2027-02-09 | [#111](https://github.com/EliorMachlev/JenkinsAsService/issues/111) |
| [2](#2-semgrep-weak-hash-on-the-service-sid-derivation) | Semgrep `csharp.lang.security.weak-hash.weak-hash` | `SHA1.HashData` in `AccountSid.ComputeServiceSid` | `nosemgrep` comment, [`src/JenkinsAsService/AccountSid.cs`](src/JenkinsAsService/AccountSid.cs) | permanent (OS-defined algorithm) | none |
| [3](#3-semgrep-unsafe-path-combine-on-secretwriterwriteroot) | Semgrep `csharp.lang.security.filesystem.unsafe-path-combine.unsafe-path-combine` | the `ConfigFileWriter.Write` call in `SecretWriter.WriteRoot` (formerly `File.WriteAllText`) | `nosemgrep` comment, [`src/JenkinsAsService/SecretWriter.cs`](src/JenkinsAsService/SecretWriter.cs) | next change to `SecretWriter` | none |
| [4](#4-wix-ice80-on-the-x86-package) | WiX / Windows Installer validation `ICE80` | the x86 MSI build only | `<SuppressIces>` in [`src/JenkinsAsService.Installer/JenkinsAsService.Installer.wixproj`](src/JenkinsAsService.Installer/JenkinsAsService.Installer.wixproj) | permanent (by design) | none |
| [5](#5-psscriptanalyzer-psavoidusingwritehost-in-the-ci-scripts) | PSScriptAnalyzer `PSAvoidUsingWriteHost` | 7 CI scripts under `.github/scripts` | `[Diagnostics.CodeAnalysis.SuppressMessageAttribute(...)]` at the top of each | permanent (CI transcript) | none |
| [6](#6-sonar-nosonar-markers) | Sonar (Codacy's SonarSharp) via `// NOSONAR` | 3 `using System.Security.Cryptography` lines, 1 test URL constant | `SecretWriter.cs`, `SecretResolverTests.cs`, `SecretWriterTests.cs`, `HttpJarDownloaderTests.cs` | when Codacy is removed | none |
| [7](#7-dependabot-wix-major-versions) | Dependabot `ignore` | `WixToolset.*` major versions | [`.github/dependabot.yml`](.github/dependabot.yml) (nuget) | owner's licensing decision | none |
| [8](#8-dependabot-net-sdk-major-versions) | Dependabot `ignore` | .NET SDK major versions in `global.json` | `.github/dependabot.yml` (dotnet-sdk) | next target-framework change | none |
| [9](#9-historical-dismissals-on-github) | GitHub code scanning: 118 dismissed alerts (Codacy PSScriptAnalyzer / Remark-lint, DevSkim) | the removed `JenkinsAsService.ps1` script, `README.md`, `.github/ISSUE_TEMPLATE/bug_report.md` | Dismissed on GitHub's Security tab | none (tools no longer run) | none |
| [10](#10-semgrep-mutable-action-tag-on--local-actions) | Semgrep `yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag` | the whole scan (rule switched off) | `--exclude-rule` in [`.github/workflows/semgrep.yml`](.github/workflows/semgrep.yml) | when the rule understands `$/` | [#183](https://github.com/EliorMachlev/JenkinsAsService/issues/183) |
| [11](#11-betterleaks-test-fixtures-and-doc-examples-in-the-history) | Betterleaks `generic-password`, `generic-credential-uri`, `generic-api-key` | 21 exact values (36 findings) in the git history: test fixtures, doc examples, config-key names | SHA-256 fingerprints in [`.github/betterleaks/.betterleaksignore`](.github/betterleaks/.betterleaksignore) | when a value is removed from the history (never: the history is not rewritten) | [#183](https://github.com/EliorMachlev/JenkinsAsService/issues/183) |
| [12](#12-trufflehog-test-fixtures-and-doc-examples-in-the-history) | TruffleHog `URI` detector | 10 exact values (26 findings) in the git history: `user:password@host` URLs in tests and docs | SHA-256 values in [`.github/trufflehog/ignore.txt`](.github/trufflehog/ignore.txt), applied by [`.github/scripts/trufflehog_gate.py`](.github/scripts/trufflehog_gate.py) | when a value is removed from the history (never: the history is not rewritten) | [#183](https://github.com/EliorMachlev/JenkinsAsService/issues/183) |
| [13](#13-zizmor-dangerous-triggers-on-main-sourceyml) | zizmor `dangerous-triggers` | the `pull_request_target` trigger of `main-source.yml` | `zizmor: ignore` comment, [`.github/workflows/main-source.yml`](.github/workflows/main-source.yml) | when a ruleset can restrict the source branch | [#200](https://github.com/EliorMachlev/JenkinsAsService/pull/200) |
| [14](#14-ruff-s603-on-the-ci-scripts) | ruff `S603` | `.github/scripts` and `.clusterfuzzlite` (rule switched off) | `--ignore` in [`.github/workflows/python-checks.yml`](.github/workflows/python-checks.yml) | when ruff can tell a fixed argument list from untrusted input | [#203](https://github.com/EliorMachlev/JenkinsAsService/pull/203) |
| [15](#15-trivy-ds-0002-on-the-clusterfuzzlite-image) | Trivy `DS-0002` (no non-root `USER`) | `.clusterfuzzlite/Dockerfile` | [`.trivyignore.yaml`](.trivyignore.yaml) | 2027-12-28 (expires) | none |
| [16](#16-semgrep-two-rules-without---strict) | Semgrep `--strict` | `yaml.github-actions.security.curl-eval.curl-eval` and `yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell` (both still run, without `--strict`) | two `--exclude-rule` lines and a second scan step in [`.github/workflows/semgrep.yml`](.github/workflows/semgrep.yml) | when the rules skip steps that are not Bash | [#214](https://github.com/EliorMachlev/JenkinsAsService/pull/214) |
| [17](#17-net-analyzers-ca5350-on-the-service-sid-derivation) | .NET analyzers `CA5350` (weak algorithm) | `SHA1.HashData` in `AccountSid.ComputeServiceSid` | `#pragma warning disable`/`restore` around that line, [`src/JenkinsAsService/AccountSid.cs`](src/JenkinsAsService/AccountSid.cs) | permanent (OS-defined algorithm) | [#210](https://github.com/EliorMachlev/JenkinsAsService/issues/210) |
| [18](#18-net-analyzers-ca1707-on-the-test-names) | .NET analyzers `CA1707` (no underscores in names) | `tests/` | `dotnet_diagnostic.CA1707.severity = none` in [`.editorconfig`](.editorconfig) | permanent (naming convention) | [#211](https://github.com/EliorMachlev/JenkinsAsService/issues/211) |

### 1. Semgrep's pinned `mcp` and `wcmatch` advisories

- **What the tools say:** `.github/semgrep/requirements.txt` (Semgrep and its whole tree, hash-pinned for `semgrep.yml`) contains seven advisories: five in `mcp` 1.29.0, the Python MCP SDK (fixed in 1.30.0 / 2.2.0), and two in `wcmatch` 8.5.2 (fixed in 11.2 and 13.0.0). dependency-review fails a PR on all seven; Trivy reports all seven to code scanning.

  | Advisory | CVE | What it is |
  |---|---|---|
  | GHSA-84m7-p3x7-pcfv | CVE-2026-59951 | MCP **server**: unbounded session accumulation in the streamable-HTTP transport |
  | GHSA-w4fh-qvv9-3v23 | CVE-2026-116684 | MCP **server**: bearer-token authentication accepts tokens for another resource server |
  | GHSA-5h93-6whr-6q8j | CVE-2026-116685 | MCP **client**: HTTP transports follow cross-origin redirects carrying custom headers and bodies |
  | GHSA-rwrf-2pqf-9j8j | CVE-2026-116686 | MCP **client**: fetches server-chosen `$ref` URLs while validating tool results |
  | GHSA-qx49-fqc8-xw99 | CVE-2026-115563 | MCP **client**: OAuth flow can send credentials to an authorization server chosen by the MCP server |
  | GHSA-53pm-wgxf-c6qf | CVE-2026-132276 | wcmatch: polynomial-time ReDoS when matching untrusted names against multi-star patterns |
  | GHSA-5fhc-4v76-7q52 | CVE-2026-141598 | wcmatch: polynomial-time ReDoS when matching untrusted paths against patterns with several `**` (`GLOBSTAR`) |

- **Why it can't be fixed:** both packages come in only as requirements of Semgrep, and Semgrep 1.188.0 (and 1.190.0, its newest release on 2026-12-22) declares `mcp==1.29.0` and `wcmatch~=8.3`. `pip-compile` cannot resolve a newer one, Dependabot cannot propose one, and forcing one past the pin would run Semgrep on versions it does not declare support for. The previous `semgrep/semgrep` container shipped the same packages; the hash-pinned install only made them visible.
- **Why it's acceptable here:** Semgrep runs only in the ephemeral `semgrep.yml` CI job, on this repository's code; nothing the project ships contains it. The job runs `semgrep scan` and nothing else: it never starts an MCP server and never opens an MCP client session. The Semgrep vendor's own assessment, given in reply to a report about these pins, agrees for every user: the client advisories do not apply because Semgrep runs only an MCP server, never a client; the two server advisories affect only its optional streamable-HTTP MCP server, which listens on localhost only. The vendor has said it will update `mcp` within 90 days of 2026-11-11. `wcmatch` matches only this repository's own paths against its own ignore patterns; the worst a crafted file name in a pull request could do is slow that pull request's own Semgrep job until its timeout.
- **What exactly is excluded:**
  - dependency-review: `allow-ghsas:` for exactly the seven GHSAs above. Every other advisory, in every manifest, still fails the check.
  - Trivy: seven entries in `.trivyignore.yaml`, one per CVE, each restricted to `paths: [.github/semgrep/requirements.txt]`, each with a `statement` pointing here and at the issue, and each with `expired_at: 2027-02-09`: after that date Trivy stops honouring it and the alert is reported again. The same CVE in any other file, and every other CVE in this one, is still reported.
  - Dependabot's `pip` ecosystem for `/.github/semgrep` stays on, so the Semgrep release that raises the pins is proposed automatically.
- **History:** the OpenTelemetry advisory GHSA-xcq7-p3pf-p88h (CVE-2026-114603), excluded here from 2026-11-11, was cleared on 2026-12-08 by Semgrep 1.188.0, which requires `opentelemetry-api~=1.45.2`; its entries were removed. GHSA-qx49-fqc8-xw99 and GHSA-53pm-wgxf-c6qf were added the same day. GHSA-5fhc-4v76-7q52 (published 2026-12-22, same package, same reasoning) was added on 2026-12-22 (PR #184).
- **When it goes:** when a Semgrep release raises the pins and Dependabot's grouped `semgrep` bump is merged; then remove the `allow-ghsas` entries, the seven `.trivyignore.yaml` entries, and this row and section. Checklist: issue [#111](https://github.com/EliorMachlev/JenkinsAsService/issues/111). Review by 2027-02-09 at the latest, when the Trivy entries expire on their own.

### 2. Semgrep: weak-hash on the service SID derivation

- **What the rule says:** SHA-1 is a weak hash.
- **Why it's acceptable:** `AccountSid.ComputeServiceSid` (shared by the TPM key, config-file and data-folder ACLs) computes a Windows **service SID** (`S-1-5-80-…`), whose definition is five little-endian `uint32`s of SHA-1 over the upper-cased service name in UTF-16LE. The algorithm is fixed by Windows; SHA-1 is not used as a security hash here, and any other hash would produce a SID that does not exist.
- **What exactly is excluded:** that one call, with a `nosemgrep` comment naming the rule. Any other SHA-1 or MD5 use in the code is still reported.
- **When it goes:** never, unless the SID is obtained from the OS instead of computed.

### 3. Semgrep: unsafe-path-combine on `SecretWriter.WriteRoot`

- **What the rule says:** a method parameter reaches `File.Write*` through `Path.Combine` without `Path.GetFileName` sanitization.
- **Why it's acceptable:** the path is `basePath` (always `AppContext.BaseDirectory` in production) joined with the constant `appsettings.json`; no operator or attacker value reaches it.
- **What exactly is excluded:** one `nosemgrep` comment naming the rule, on that one call (`File.WriteAllText` until the config write became atomic through `ConfigFileWriter`, which writes a temp file and replaces or renames it, so no `File.Write*` sink is left on the line at all).
- **Note:** since every `SecretWriter` config path is built by `SecretWriter.ConfigPath` with `Path.Join` (PR #110), the rule (which needs a `Path.Combine` in a public method) no longer matches this line, so the marker is very likely redundant. It is listed rather than removed so the removal is a deliberate change of its own: delete the comment, confirm Semgrep stays at zero findings, then delete this entry.

### 4. WiX: ICE80 on the x86 package

- **What the rule says:** ICE80 fires when a 32-bit package uses a 64-bit registry locator (or installs 64-bit components).
- **Why it's acceptable:** the x86 package reads the 64-bit registry view **on purpose**: `InstallLocation.wxs` reads both views so an x86 install can detect, and be blocked from silently replacing, an existing x64 or arm64 install. Not reading it is exactly the bug the search exists to prevent.
- **What exactly is excluded:** `ICE80` only, and only when `InstallerPlatform` is `x86`. The x64 and arm64 packages keep the full ICE suite, and the genuine failure ICE80 also covers (a 32-bit package installing 64-bit components) still fails those builds.
- **When it goes:** never, while the cross-architecture guard exists.

### 5. PSScriptAnalyzer: PSAvoidUsingWriteHost in the CI scripts

- **What the rule says:** `Write-Host` output cannot be captured or suppressed.
- **Why it's acceptable:** these scripts are CI suites and tools whose output is the job transcript. `Write-Output` would put the messages into the scripts' return values, and `Write-Verbose`/`Write-Information` are hidden by default: the opposite of what a scan or test log needs.
- **What exactly is excluded:** that one rule, script-wide, with the justification "Intentional CI transcript output", in: `Invoke-ScriptAnalyzerScan.ps1`, `MsiTestHelpers.psm1`, `New-WingetManifest.ps1`, `Test-Bundle.ps1`, `Test-MsiArchMigration.ps1`, `Test-MsiLifecycle.ps1`, `Test-MsiPlatform.ps1`. Every other rule still runs on them (`powershell.yml` uses the full rule set).
- **When it goes:** never, while these remain transcript-producing CI scripts.

### 6. Sonar: `NOSONAR` markers

- **What the tool says:** Codacy's SonarSharp analysis, run standalone, cannot resolve `System.Security.Cryptography.ProtectedData` (a NuGet package, not part of the shared framework) and reports the `using System.Security.Cryptography;` line; separately it flagged the test URL constant `https://jenkins:8443` (the marker carries no rule id; a hard-coded-URI rule is the likely one).
- **Why it's acceptable:** the build resolves the namespace (it compiles with 0 warnings); and the URL is a fixed test fixture for `HttpJarDownloaderTests`, never contacted.
- **What exactly is excluded:** `// NOSONAR` on `using System.Security.Cryptography;` in `src/JenkinsAsService/SecretWriter.cs`, `tests/JenkinsAsService.Tests/SecretResolverTests.cs` and `tests/JenkinsAsService.Tests/SecretWriterTests.cs`, and on the `JenkinsUrl` constant in `tests/JenkinsAsService.Tests/HttpJarDownloaderTests.cs`. They affect Sonar only; Semgrep and CodeQL ignore them.
- **When it goes:** when the Codacy GitHub App integration is removed (the in-repo Codacy workflow already is).

### 7. Dependabot: WiX major versions

- **What it would propose:** WiX Toolset v6 / v7 (`WixToolset.*`).
- **Why it's acceptable:** v6 and v7 binaries are distributed under the Open Source Maintenance Fee EULA (v7 also asks for the acceptance at build time). Moving past v5 is the owner's licensing decision, not a bot merge, for the same reason RAR was dropped from releases.
- **What exactly is excluded:** `version-update:semver-major` for `WixToolset.*` only; WiX 5.x patch and minor updates are still proposed (grouped as `wix`), and security updates are not affected.
- **When it goes:** if the owner decides to accept the WiX EULA.

### 8. Dependabot: .NET SDK major versions

- **What it would propose:** a new major .NET SDK in `global.json`.
- **Why it's acceptable:** the SDK major moves with the target framework (`net10.0-windows`, LTS), which is a deliberate change of its own, and every SDK bump needs the lock files regenerated with it.
- **What exactly is excluded:** `version-update:semver-major` for the `dotnet-sdk` ecosystem; patch and feature-band updates are still proposed.
- **When it goes:** never as such; the target-framework change bumps the SDK by hand.

### 9. Historical dismissals on GitHub

- **What they are:** 118 code-scanning alerts dismissed on the Security tab before this file existed: Codacy-reported PSScriptAnalyzer (96, mostly trailing whitespace and global variables) and DevSkim (11) on the old `JenkinsAsService.ps1` script, and Codacy-reported Remark-lint (11) on `README.md` and `.github/ISSUE_TEMPLATE/bug_report.md`.
- **Why they're listed:** for completeness. The script they mostly point at no longer exists (the service is the .NET 10 executable), DevSkim was removed, and the in-repo Codacy workflow was removed; no current scan reports them.
- **What exactly is excluded:** nothing current; a dismissal does not hide a new alert. Check the Security tab against this entry when reviewing.

### 10. Semgrep: mutable-action-tag on `$/` local actions

- **What the rule says:** a `uses:` reference is a mutable tag or branch and should be pinned to a commit SHA.
- **Why it's acceptable:** it fires on every `uses: $/.github/actions/...` and `uses: $/.github/workflows/...` line (25 at the time). `$/` is GitHub's reference to the workflow's own repository at the commit being run, which zizmor's `self-repository` audit asks for because `./` means whatever is checked out in the workspace. There is no tag to pin: the reference is already the running commit. The rule's actual concern, third-party actions not pinned to a SHA, is still enforced by zizmor's `unpinned-uses` (any zizmor finding fails `zizmor.yml`) and by arbitre.
- **What exactly is excluded:** this one rule, for the whole scan, with `--exclude-rule`. This is wider than "the narrowest exclusion" asks for: per-line `nosemgrep` markers on every local-action line were the alternative, and the maintainer chose the rule switch (as CurrenciX does). Every other `p/github-actions` rule still runs.
- **When it goes:** when the rule recognises `$/`; then remove the `--exclude-rule` line and this row and section.

### 11. Betterleaks: test fixtures and doc examples in the history

- **What the rules say:** a string looks like a password, an API key, or a URL with a password in it (`user:pass@host`).
- **Why it's acceptable:** the first full-history scan found 35 matches of 20 distinct values, and one more identifier came later (36 matches of 21 values). Each was recovered from git and checked: test fixtures (`stored-http`, `pa55`, `SENTINEL-pw`, `s3cr3t-jnlp-token`, ...), documentation examples of the URL-credential refusal (`user:pass@host`), and identifiers the generic rules read as values (`HttpPassword`, `JAS_IMPERSONATE_PASSWORD`, `--basic-auth-password-env`; `TRUFFLEHOG_SHA256`, an env key that `pinned_tools.py` updates, added later). None is a credential, and most sit in old commits that cannot be changed without rewriting the history.
- **What exactly is excluded:** only those 21 exact values, by the SHA-256 of their bytes, listed one per entry with the value and file in a comment above it. Every rule still runs over the whole history; any other value, including a real secret in the same files, still fails the job. No path, rule or commit is excluded.
- **When it goes:** an entry can go when its value is no longer anywhere in the history, which in practice is never. Add an entry only after checking the value is not a secret, and copy its `match.fingerprint` from the redacted `betterleaks-report` artifact.

### 12. TruffleHog: test fixtures and doc examples in the history

- **What the detector says:** a URL carries a username and password (`scheme://user:pass@host`), which may be a live credential.
- **Why it's acceptable:** the first full-history scan found 26 matches of 10 distinct values, all URLs that exist to show credentials in `Url` / `Proxy:Url` being **refused**: test inputs (`SENTINEL-u:SENTINEL-p@jenkins:8443`, `user:pa55@jenkins:8443/x`, ...), the rule's own comment in `ControllerUrl.cs`, and the examples in `Security.md` and `configuration.html`. Each was recovered from git and checked; none is a credential, and most sit in old commits that cannot change without rewriting the history. TruffleHog has no per-value ignore of its own (only per-path exclusions and per-line `trufflehog:ignore` comments, which old commits cannot get), hence the gate script.
- **What exactly is excluded:** only those 10 exact values, by the SHA-256 of the value TruffleHog reports (`RawV2`, else `Raw`), one per line with the value (scheme dropped) and file in a comment. Every detector still runs over the whole history; any other value, including a real secret in the same files, fails the job, and an ignore entry that matches nothing is reported as a warning so stale entries surface. No path, detector or commit is excluded.
- **When it goes:** an entry can go when its value is no longer anywhere in the history, which in practice is never. Add an entry only after checking the value is not a secret; the gate's failure annotation prints the value's SHA-256 (never the value).

### 13. zizmor: dangerous-triggers on `main-source.yml`

- **What the rule says:** `pull_request_target` is almost always used insecurely: it can give a job secrets and a write token on a fork's pull request, which is dangerous once the job runs that pull request's code.
- **Why it's acceptable:** `Only Preview into main` decides whether a pull request may enter `main`, so the pull request must not supply the check. `pull_request` runs the pull request's own copy of the workflow, which could be edited to pass; `pull_request_target` runs the default branch's copy. The job has no token permissions (`permissions: {}`), uses no secrets, checks out nothing, and only compares the head repository and branch names, passed as environment variables. zizmor reports the trigger itself, so no change to the job would satisfy it.
- **What GitHub needs:** GitHub blocks `pull_request_target` in public repositories by default. The repository's Actions policy "pull_request_target: main-source.yml only" (Settings > Actions > Policies) allows it for this one file, lets no other event start the file, and lets only repository admins start it. Without the policy the workflow fails to start and nothing can be merged into `main`.
- **What exactly is excluded:** this one rule on the one trigger line. Every other zizmor rule still checks the file, and this rule still checks every other workflow.
- **When it goes:** when a ruleset can restrict the branch a pull request comes from, or the workflow is removed. If the job ever needs a secret, a token permission or a checkout, this exception no longer holds. Delete the Actions policy in the same step.

### 14. ruff: S603 on the CI scripts

- **What the rule says:** `S603` asks for a review of every `subprocess` call whose arguments are not all literals.
- **Why it's acceptable:** the scripts exist to run `git`, `gh` and the SBOM tools on commits, branches and files that vary, and no call with a variable argument satisfies the rule. Every call passes an argument list, never a shell string, so no argument is parsed as a command, and starts the program by the path `shutil.which` found.
- **What exactly is excluded:** this one rule, for the whole lint: it fires in every script that starts a program, and the lint refuses `noqa` comments. ruff's other security rules stay on, `S602` and `S605` (a shell) and `S607` (a program started by bare name) included, and CodeQL checks the same files for command injection.

### 15. Trivy: DS-0002 on the ClusterFuzzLite image

- **What the rule says:** a Dockerfile should switch to a non-root `USER`, because a process that escapes a container running as root is root on the host.
- **Why it's acceptable:** ClusterFuzzLite builds the fuzzers inside this image, as root: its base image sets no other user, and the build writes to directories the action mounts from the runner. The image runs only in the `Fuzz (ClusterFuzzLite)` job, on a GitHub-hosted runner that is thrown away afterwards, with a token that can only read the repository. It is never published and is no part of the product.
- **What exactly is excluded:** this one rule on this one file. Trivy's other Dockerfile checks still apply to it, and this rule still checks any other Dockerfile.
- **When it goes:** when ClusterFuzzLite supports building as another user, or the fuzzing job is removed. The entry expires on 2027-12-28, and Trivy then reports the finding again.

### 16. Semgrep: two rules without `--strict`

- **What the tool says:** with `--strict`, Semgrep fails the scan when it cannot parse a file, or a script inside one. These two rules look for the output of `curl` run through `eval` or piped into a shell. They read every `run:` step as Bash, whatever its `shell:` says, and report a parse error for a PowerShell step.
- **Why it's acceptable:** the steps are valid PowerShell. When this was added, seven workflow and action files had steps that do not parse as Bash, and no change short of rewriting them in Bash would satisfy the rules.
- **What exactly is excluded:** only `--strict`, only for these two rules. The main scan leaves them out and stays strict for every other rule; a second step runs them over the same files with `--error`, so a finding still fails the job. Its findings are printed in the job log, not uploaded to code scanning. What these rules cannot check, a PowerShell step that does not parse as Bash, they could not check before `--strict` either.
- **When it goes:** when the rules skip steps that are not Bash; then remove the two `--exclude-rule` lines, the second step, and this row and section.

### 17. .NET analyzers: CA5350 on the service SID derivation

- **What the rule says:** SHA-1 is a weak cryptographic algorithm.
- **Why it's acceptable:** this is the call that #2 covers for Semgrep, for the same reason: Windows defines a service SID with SHA-1, and any other hash would produce a SID that does not exist.
- **What exactly is excluded:** that one line, with a `#pragma` that is restored right after it. `Directory.Build.props` turns the rule on for every project, so any other SHA-1 use fails the build. A `#pragma` has no expiry.
- **When it goes:** with #2: never, unless the SID is obtained from the OS instead of computed.

### 18. .NET analyzers: CA1707 on the test names

- **What the rule says:** names should not contain underscores.
- **Why it's acceptable:** a test's name is a sentence, such as `A_rejected_value_is_never_echoed`, and the underscores keep it readable in the test report. Nothing calls a test by name. Microsoft's page for the rule says it is safe to suppress for test code.
- **What exactly is excluded:** this one rule, for the C# files under `tests/`. That is wider than one finding: the rule had 1,451 when this was added, and every new test would add another. It stays on for the service. `.editorconfig` has no expiry.
- **When it goes:** if the tests are ever renamed without underscores.

### Decided

1 decided by the maintainer on 2026-11-11 (PR [#110](https://github.com/EliorMachlev/JenkinsAsService/pull/110), issue [#111](https://github.com/EliorMachlev/JenkinsAsService/issues/111)) and extended on 2026-12-08 to GHSA-qx49-fqc8-xw99 and GHSA-53pm-wgxf-c6qf. 2 to 9 predate this file and were recorded here on 2026-11-11 without change. 10, 11 and 12 decided by the maintainer on 2026-12-22 (PR [#184](https://github.com/EliorMachlev/JenkinsAsService/pull/184), issue [#183](https://github.com/EliorMachlev/JenkinsAsService/issues/183)). 13 decided by the maintainer on 2026-12-27 (PR [#200](https://github.com/EliorMachlev/JenkinsAsService/pull/200)). 14 decided by the maintainer on 2026-12-27 (PR [#203](https://github.com/EliorMachlev/JenkinsAsService/pull/203)). 15 and 16 decided by the maintainer on 2026-12-28 (PR [#214](https://github.com/EliorMachlev/JenkinsAsService/pull/214)). 17 decided by the maintainer on 2026-12-28 (issue [#210](https://github.com/EliorMachlev/JenkinsAsService/issues/210)). 18 decided by the maintainer on 2026-12-28 (issue [#211](https://github.com/EliorMachlev/JenkinsAsService/issues/211)).

## Not exceptions

- **xunit v3:** `xunit` stays on 2.9.3, the newest release of the v2 package id. v3 is a different package and a framework migration, deferred by decision (see `CLAUDE.md`); there is no Dependabot ignore entry for it, so nothing is hidden.

## Adding an exception

1. Establish that there is no real fix, and what the next-best outcome would cost.
2. Get the maintainer's decision. An exception is theirs to grant, not the author's.
3. Exclude the narrowest thing possible: the one finding, by rule or advisory id, where it occurs, with an expiry where the tool supports one. Never a rule switched off for the project, a file or directory left out of a scan, or a baseline.
4. Add a row and a section above under the next unused number: what the tool says, why it is acceptable, what exactly is excluded, when it goes. Point the marker itself (comment, `statement`) at the number.

## Removing an exception

When the tool is fixed upstream, or the code changes so the finding no longer applies, delete the marker and this row and section in the same change. The number is retired.
