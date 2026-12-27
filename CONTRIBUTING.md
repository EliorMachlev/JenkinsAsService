# Contributing to JenkinsAsService

Thanks for your interest in contributing! This document explains how to get involved, what to expect, and how to set up your development environment.

## Ways to Contribute

- **Bug reports** — found something broken? [Open an issue](https://github.com/EliorMachlev/JenkinsAsService/issues/new?template=bug_report.md)
- **Feature requests** — have an idea? Open an issue and describe the use case
- **Pull requests** — fixes, improvements, and new features are welcome
- **Documentation** — typos, unclear instructions, missing examples
- **Security vulnerabilities** — see [Security Policy](Security.md) (do not open public issues)

## Before You Start

1. Check the [existing issues](https://github.com/EliorMachlev/JenkinsAsService/issues) to avoid duplicates
2. For non-trivial changes, open an issue first to discuss the approach
3. One PR per concern — don't bundle unrelated changes

## Development Setup

### Prerequisites

- [.NET 10 SDK](https://dotnet.microsoft.com/download), at the exact version in `global.json` (the lock files depend on it; a different patch fails locked restore)
- A [supported JDK or OpenJDK](https://www.jenkins.io/doc/book/platform-information/support-policy-java/#running-jenkins-system)
- Windows 10 / Server 2016 or later
- [WiX v5](https://wixtoolset.org/) (only if modifying the installer — auto-restored via NuGet)

### Build

```powershell
# Restore (locked mode)
dotnet restore -p:RestoreLockedMode=true

# Run tests
dotnet test -c Release

# Publish
dotnet publish src/JenkinsAsService `
    --nologo -c Release `
    -p:RestoreLockedMode=true `
    -r win-x64 --self-contained true `
    -o publish/x64/ `
    -p:PublishSingleFile=true `
    -p:EnableCompressionInSingleFile=true `
    -p:PublishReadyToRun=true

# Optional: build MSI installer (after publishing — it's excluded from the solution build).
# First the wizard's check DLL (C++, needs Visual Studio's MSBuild with the C++ workload; Win32 / x64 / ARM64):
msbuild src/JenkinsAsService.WizardCheck -p:Configuration=Release -p:Platform=x64
dotnet build src/JenkinsAsService.Installer -c Release `
    -p:RestoreLockedMode=true -p:PublishDir=../../publish/x64/ -p:Version=1.0.0
```

### Project Structure

| Path | Description |
|---|---|
| `src/JenkinsAsService/` | The Windows Service (worker, settings, secret protection, HTTP client) |
| `src/JenkinsAsService.Installer/` | WiX v5 MSI installer (dialogs, service registration, custom actions) |
| `src/JenkinsAsService.WizardCheck/` | Native DLL behind the wizard's config-page Next: URL reachability and `java.exe` check |
| `tests/JenkinsAsService.Tests/` | xUnit tests with NSubstitute and FluentAssertions |
| `.github/workflows/` | CI/CD pipelines (build, release, security scans) |
| `misc/badges/` | Self-hosted SVG badges for the README |

## Pull Request Guidelines

### Branch Naming

Use a descriptive prefix:

- `feat/` — new functionality
- `fix/` — bug fixes
- `chore/` — maintenance, dependency updates, CI changes
- `docs/` — documentation only

### Code Standards

- Target framework is `net10.0-windows` — do not add cross-platform targets
- Follow the existing code style (no `.editorconfig` overrides)
- **Central Package Management**: every NuGet version lives in `Directory.Packages.props`. `PackageReference` entries in `.csproj` files must **not** carry a `Version` attribute
- No floating version ranges — pin all dependencies to exact versions
- Update the `packages.lock.json` files when adding or changing dependencies (`dotnet restore --force-evaluate`); the app, tests and installer each have one, and CI restores with `RestoreLockedMode=true`
- Prefer `internal static` testable units (validators, parsers, pure predicates) over widening a type to public; tests reach internals via `InternalsVisibleTo`
- Use the `ConfigKeys` constants for configuration paths — binding is by name, so a typo is silent
- Keep the single-file self-contained deployment model — avoid dependencies that break it
- Don't regress the security posture: secrets stay off the process table and out of logs, the agent child keeps its deny-by-default environment, and the install folder stays non-writable by the agent identity. If a change touches any of these, call it out in the PR

### Tests

- All PRs must pass the existing test suite
- New features should include tests
- Tests use **xUnit v3** (Microsoft.Testing.Platform runner, set in `global.json`), **NSubstitute** (mocking), and **FluentAssertions**
- Run `dotnet test -c Release` before submitting

### Commits

- Use [Conventional Commits](https://www.conventionalcommits.org/) format: `feat:`, `fix:`, `chore:`, `docs:`, `ci:`, `test:`
- Keep commits focused — one logical change per commit
- Write clear commit messages that explain *what* and *why*
- Sign off every commit (`git commit -s`): see below

### Developer Certificate of Origin

By signing off a commit you certify the [Developer Certificate of Origin](https://developercertificate.org/): you wrote the change, or have the right to submit it under the project's license. `git commit -s` adds the trailer, with the name and e-mail address of your git identity:

```
Signed-off-by: Ada Lovelace <ada@example.org>
```

The **DCO** check fails a pull request if any commit it adds has no `Signed-off-by:` trailer naming that commit's author (case and spaces ignored). Merge commits and Dependabot's own pull requests are exempt. To sign off commits you already made: `git rebase --signoff origin/Preview`, then `git push --force-with-lease`. A commit someone else wrote needs their own sign-off. Commits made on github.com get it automatically (the repository requires it).

### What Happens After You Submit

1. CI runs automatically — the build, tests, MSI install tests and security scans listed below must pass (the exact list: [Repository Rulesets](https://jenkinsasservice.machlev.org/ci-cd.html#repository-rulesets))
2. The maintainer reviews the PR (usually within a few days)
3. You may be asked for changes — this is normal, not a rejection
4. Once approved, the PR is merged into `Preview` with a merge commit or **Rebase and merge** (squash merging is off for the repository). `main` takes pull requests from `Preview` only (the **Only Preview into main** check), so open yours against `Preview`. Every commit must carry a signature GitHub verifies (both branches require it); the daily audit of `main` and `Preview` accepts a signed commit that is part of a merged pull request, whoever committed it

## CI Pipeline

Every push and PR triggers:

| Check | What it does |
|---|---|
| **Build** | Restore, build, and test on .NET 10 |
| **DCO** | Every commit is signed off by its author (pull requests only) |
| **CodeQL** | Static analysis for C# vulnerabilities |
| **Semgrep** | Pattern-based SAST, secret detection and GitHub Actions checks; any finding fails the check |
| **Gitleaks**, **Betterleaks**, **TruffleHog** | Three engines scan the whole git history for leaked secrets |
| **PSScriptAnalyzer** | PowerShell script linting |
| **Dependency Review** | Blocks PRs that introduce known CVEs |
| **Trivy** | Software composition analysis (NVD, GHSA, OSV) |
| **HTML & CSS lint** | Runs when `docs/` changes: W3C Nu HTML validation + Stylelint |

All checks must pass before merge.

Changing a workflow or a composite action under `.github/actions`: never write a `${{ }}` expression inside a `run:` script. Pass the value through `env:` and read the variable instead (`$env:NAME` in pwsh) — an expression is pasted into the script before the shell parses it, so a crafted input or tag would run as code, and Semgrep fails the build on it. Scanner pins: Semgrep is hash-pinned in `.github/semgrep/requirements.txt` and updated by Dependabot; the trivy, gitleaks and TruffleHog binaries are bumped by hand (see `docs/ci-cd.html`).

No suppressions without an entry in [EXCEPTIONS.md](EXCEPTIONS.md): a `nosemgrep`, `SuppressMessage`, `NOSONAR`, ignore-file or allow-list entry, Dependabot `ignore` or alert dismissal that is not listed there is not allowed. Fix the finding, or leave it visible and say so in the PR.

## Documentation Changes

The published site lives in `docs/*.html` (plain HTML, no build step). `docs/configuration.html` is the authoritative settings reference — when code and docs disagree, the code wins and the doc gets fixed. If you add a page or a major section, add it to `docs/search-index.json` too, or it won't be findable from the in-page search. Docs edits must pass the HTML/CSS lint workflow.

## Installer Changes

The MSI installer uses **WiX v5** with a custom dialog sequence. If you modify the installer:

- Test the full install/uninstall cycle on a clean VM or sandbox
- Verify the service starts, connects to Jenkins, and survives a reboot
- Test silent install with `msiexec /qn` and all public properties
- Verify in-place upgrades from the previous version work correctly
- A fresh install **verifies** `JENKINS_URL` (and `JENKINS_JAVA_PATH` when set) and fails if the controller is unreachable from the box. A throwaway VM with no controller needs `JENKINS_SKIP_VERIFICATION=true`, exactly as CI's own install suites pass it (`Test-MsiLifecycle.ps1` deliberately does not, to prove the failure)
- Keep every custom-action command line under 255 characters with every `[PROPERTY]` quoted; `Test-MsiPlatform.ps1` and `InstallerVerificationAuthoringTests` check both

## Questions?

Open an issue with the `question` label or start a [discussion](https://github.com/EliorMachlev/JenkinsAsService/discussions) if available.

## License

By contributing, you agree that your contributions will be licensed under the [BSD 3-Clause License](LICENSE).
