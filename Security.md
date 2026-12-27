# Security Policy

## Scope

This policy covers security issues in:

- **JenkinsAsService** Windows Service (the .NET executable)
- **JenkinsAsService.Installer** MSI package (WiX v5)
- **CI/CD workflows** in this repository (GitHub Actions)
- **Documentation** that could mislead users into insecure configurations

Out of scope:

- Jenkins itself (report to [Jenkins Security](https://www.jenkins.io/security/))
- The Java runtime or JDK (report to your JDK vendor)
- Third-party NuGet packages (report to the package maintainer; see [Dependencies](#dependencies) below)
- Windows OS or DPAPI/Credential Manager subsystems (report to Microsoft)

## Supported Versions

Only the **latest release** receives security fixes. Older versions are not patched — upgrade to the latest release to stay protected.

| Version | Supported |
|---|---|
| Latest release | Yes |
| Older releases | No |

## Reporting a Vulnerability

**Do not open a public issue.** Security vulnerabilities must be reported privately.

### Preferred: GitHub Private Vulnerability Reporting

1. Go to the [Security Advisories](https://github.com/EliorMachlev/JenkinsAsService/security/advisories) tab
2. Click **"Report a vulnerability"**
3. Fill in the details and submit

GitHub will create a private advisory visible only to you and the maintainers.

The same contact is published for automated tools at [`/.well-known/security.txt`](https://jenkinsasservice.machlev.org/.well-known/security.txt) (RFC 9116).

### Alternative: Email

If you prefer email, contact the maintainer directly. You can find contact information on the [GitHub profile](https://github.com/EliorMachlev).

### What to Include

A good report helps us fix the issue faster. Please include:

- **Description** of the vulnerability and its potential impact
- **Affected component** (service, installer, workflow, configuration)
- **Steps to reproduce** or a proof-of-concept (if possible)
- **Environment** — OS version, .NET version, JDK version, JenkinsAsService version
- **Suggested fix** (optional, but welcome)

## Response Timeline

| Stage | Target |
|---|---|
| Acknowledge receipt | 3 business days |
| Initial assessment and severity | 7 business days |
| Patch development | 30 days for critical/high, 90 days for medium/low |
| Public disclosure | Coordinated with reporter, after patch is released |

Timelines are best-effort targets. This is a personal open-source project maintained by a single developer — not a commercial product with a dedicated security team.

## Coordinated Disclosure

We follow responsible disclosure practices:

- We will work with you to understand and reproduce the issue
- We will keep you informed of progress toward a fix
- We ask that you **do not share details publicly** until a patch is released
- We aim to publish a fix and advisory simultaneously
- You are welcome to self-disclose after 90 days if no fix has been released
- We will never publish your identity or communications without your permission

If you would like to be credited in the advisory, let us know — we are happy to acknowledge reporters.

## Security Architecture

JenkinsAsService handles sensitive data (Jenkins agent secrets) and runs as a privileged Windows Service. The following measures are in place:

### Secret Protection

Secrets are never stored in plaintext by default (the MSI installer defaults to `Dpapi`). Five protection modes are available, strongest first:

| Mode | Mechanism | Risk if host is compromised |
|---|---|---|
| `Tpm` | TPM-bound, non-exportable RSA key (Platform Crypto Provider) | Usable only on this machine's TPM, by a process that can access the key |
| `Dpapi` | Machine-scoped DPAPI encryption | Decryptable by any process on the same machine |
| `CredentialManager` | Windows Credential Manager vault | Accessible to processes running as the same user |
| `EnvironmentVariable` | Machine-level environment variable | Readable by any process on the machine |
| `Unprotected` | Plaintext in `appsettings.json` | Readable by anyone with file access |

`Dpapi` additionally supports a `User` scope, which binds the ciphertext to the single identity that encrypted it — stronger than `Machine`, but it requires the secret to be written *by the service account*, so it is unavailable to virtual accounts and gMSA. `appsettings.json` itself is ACL-restricted to SYSTEM, Administrators and the service account.

At runtime the resolved secret is written to a separate ACL-restricted file and passed to the Java agent as `-secret @<file>`, so it never appears in the process table (where any local administrator could read it for the agent's whole lifetime). The file is rewritten on each restart and deleted on service stop.

### Process and Filesystem Hardening

- The Java agent child is launched with a **deny-by-default environment** — only a curated allow-list plus explicitly configured additions — so the service's own environment block cannot leak into untrusted pipeline scripts
- Win32 **process-mitigation policies** are applied to the service process: no remote or low-integrity DLL loads, System32 preferred when resolving system DLLs (a preference, not a block), and legacy extension-point injection disabled. Windows **inherits these into child processes**, so they cover `java.exe` and the build tree beneath it too, and that cannot be split — a child cannot hold fewer mitigations than its parent. `ExternalDllExeProtection` therefore tunes what the *service* takes: `All` (default), `Off`, or a comma-separated list of `BlockRemoteDlls`, `BlockLowLabelDlls`, `PreferSystem32Dlls`; `BlockLowLabelDlls, PreferSystem32Dlls` drops only the UNC/network DLL block, the one builds most often hit. Values written by an earlier version (digits such as `111`/`011`, the level names `Full` / `AllowNetworkImages`, and the old key name `ProcessMitigations`) are read with a warning and rewritten on upgrade; anything else fails the start. See [Process mitigations](https://jenkinsasservice.machlev.org/configuration.html#process-mitigations) for the measurement behind that constraint
- **Binaries and runtime data are separated**: the install folder stays read-only to the agent identity, while logs, the secret file, the jar cache and the build work directory live under `%ProgramData%`. A malicious pipeline therefore cannot overwrite the service binary and wait for a restart
- The cached `agent.jar` lives in its own subfolder, isolated from the build workspace, and its **SHA-256 is re-verified** before reuse — trust-on-first-use local integrity, complementing controller certificate pinning for upstream authenticity
- The service runs under a least-privilege **virtual service account** (`NT SERVICE\Jenkins`) by default, and the runtime data folder is granted to that account explicitly (inheritable `Modify`, with inheritance left on so SYSTEM and Administrators keep full control)
  - **Fixed in this release:** installs performed by the `.exe` bundle registered the service as **LocalSystem** instead. The bundle forwarded an empty `SERVICE_ACCOUNT`, and an empty public property on the msiexec command line *overrides* the package default rather than deferring to it, so the service was registered with no account name at all. Upgrading with a current `.exe` corrects the identity in place, keeping the configuration, secret and data folder. To check an existing install: `(Get-CimInstance Win32_Service -Filter "Name='Jenkins'").StartName`
- **Uninstall leaves no secret behind, in any store**: `appsettings.json` and the whole data folder are deleted, *and* the secret is removed from wherever the configured mode put it — the machine-scoped **TPM key**, the **Credential Manager** entry, or the **machine environment variable**. Only `Unprotected` and `Dpapi` keep the material in the config itself; the other modes store a *pointer* there, so deleting the file alone would leave a working agent credential on a host the product had supposedly been removed from. None of it is a tracked MSI file, so Windows Installer removes none of it on its own
  - Credential Manager entries are per-user. The uninstall runs as SYSTEM, so a credential written under another account (`update-secret --impersonate`) cannot be removed for you; the purge says so explicitly and prints the `cmdkey /delete:` command to run while logged on as that account

### Secret Redaction

Agent secrets are scrubbed from all log output (file and Event Log) before being written. Every occurrence is replaced with `*****` — and not only the literal value: the secret travels through a URL, a JVM argument and the controller's own error bodies before returning on the agent's stderr, so the **URL-encoded, XML/HTML-escaped and Base64** forms are scrubbed too. A percent-encoded secret in a log file is just as disclosed as a plain one. Patterns are applied longest-first, so a shorter form cannot carve up a longer one and leave a recognisable fragment behind.

### Network Security

- TLS 1.2+ is enforced by default (.NET 10)
- Jenkins controller URL requires an explicit port (a URL with no port is rejected); a non-HTTPS URL is allowed but warned at startup because the agent secret would be sent unencrypted
- TCP connectivity is verified before each agent launch
- `update-secret` (and so the installer) verifies the URL and Java path *before* writing them and fails on a bad one. Its messages, and the Application event log entry a silent install leaves, print the URL or path checked — neither is a secret — but never the agent secret, a secret-file or secret-variable name, or a URL's userinfo (`https://user:pass@host:8443` is shown as `https://host:8443`)

### Build Integrity

- Reproducible builds with locked NuGet restore (`packages.lock.json`): a release's commit and SDK rebuild the same `JenkinsAsService.exe` byte for byte; to check one, see [Reproducing a release](https://jenkinsasservice.machlev.org/installation.html#reproduce)
- Embedded PDB symbols (no separate symbol files to tamper with)
- SHA256 checksums published for all release artifacts (`SHA256SUMS` and the signed checksums file)
- SBOMs: a CycloneDX SBOM of the service project, and per architecture CycloneDX 1.6 and SPDX 3.0.1 (Syft), SPDX 3.0 (Microsoft SBOM tool) and an SPDX 2.3 build view (locked NuGet packages, .NET packs and SDK, WiX, commit), each validated in CI
- Build provenance for every release artifact: a Sigstore-signed [GitHub artifact attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations) that ties the file to the commit and the `release.yml` run that built it. Check a download with `gh attestation verify <file> --repo EliorMachlev/JenkinsAsService --signer-workflow EliorMachlev/JenkinsAsService/.github/workflows/release.yml`; the attestation also ships as `JenkinsAsService_<version>.intoto.jsonl` for an offline check: the bundle holds the attestation but not the Sigstore trusted roots, so first run `gh attestation trusted-root > trusted_root.jsonl` on a connected machine, copy that file over, and add `--bundle JenkinsAsService_<version>.intoto.jsonl --custom-trusted-root trusted_root.jsonl`
- Immutable releases: a published release's assets cannot be changed, its tag cannot be moved, and the tag name is never reused, even if the release is deleted. GitHub signs a release attestation tying the tag to its commit and every asset's SHA-256. Check one with `gh release verify <tag> --repo EliorMachlev/JenkinsAsService`, and a downloaded file with `gh release verify-asset <tag> <file> --repo EliorMachlev/JenkinsAsService`. Release tags made by the workflow are annotated and signed with the release key below (check with `git -c gpg.ssh.allowedSignersFile=docs/release-allowed-signers.txt verify-tag <tag>`), and only the workflow can create a tag: a ruleset without admin bypass allows it to one deploy key, held by the `release` environment
- Hardened CI: every job starts with `step-security/harden-runner` (outbound traffic audited on every job, and blocked outside a per-job allow-list on every Ubuntu job, Scorecard and the release's publish job included), checkouts keep no token, workflows are read-only by default, and the release is built by a job with no write token; only the separate publish job, gated by the `release` environment, can create the release
- The checksums file is signed (ECDSA P-256 / SHA-256, `JenkinsAsService_<version>_checksums.json.sig`) by the release workflow with a key held only in the `release` environment; public key [`docs/release-signing-key.pem`](docs/release-signing-key.pem), fingerprint (SHA-256 of the DER public key) `d43cf7b509316402ffb237ae755781af8af29c6dd9588196662728f28c61bbe1`. How to verify: [Verifying a Download](https://jenkinsasservice.machlev.org/installation.html#verify-signature)
- Authenticode: every program a release ships (the three exes, the MSIs with their custom action DLL, the bundle and its Burn engine) is signed with a Certum Open Source Developer certificate (`CN=Open Source Developer Elior Machlev`, thumbprint `B9B889AFCF7E73115B6E29C0117A4AB731B48628`) and timestamped by Certum. The key lives in Certum's SimplySign cloud HSM; the release build signs in to it with credentials held only in the `code-signing` environment, and checks every signature before publishing. Check a download with `Get-AuthenticodeSignature <file>` (Status `Valid`, that subject). Releases built before signing was added are unsigned
- Single-file self-contained deployment (no external DLLs to substitute)

### Automated Security Scanning

Eight security scans run on every push and pull request (Dependency Review is a pull-request gate only), each also on a schedule, weekly on `Preview` and daily on `main` (`scan-main.yml`):

| Scanner | What it checks |
|---|---|
| **CodeQL** | Static application security testing (SAST) for C# and GitHub Actions workflow YAML |
| **Semgrep** | Pattern-based SAST and secret detection |
| **Gitleaks** | Git history scanning for leaked secrets |
| **Betterleaks** | A second git history secret scan (another engine and rule set) |
| **TruffleHog** | A third git history secret scan (provider-specific detectors; no live verification) |
| **PSScriptAnalyzer** | PowerShell script security rules |
| **Dependency Review** | CVE gate on pull requests (blocks known-vulnerable dependencies) |
| **Trivy** | Software composition analysis (NVD, GHSA, OSV databases) |

The workflows themselves are checked by **zizmor** (template injection, excessive permissions, persisted credentials, impostor or vulnerable actions; any finding fails, auditor persona) and **arbitre** (workflow lint, ShellCheck), on every change to them. **OpenSSF Scorecard** scores the repository weekly and on every push to `Preview`, the default branch. An **audit of `main` and `Preview`** runs on every push to them and daily over recent commits (the last 90 days and the newest 50 after a baseline, plus the pushed range; [scope](https://jenkinsasservice.machlev.org/ci-cd.html#audit-main)): each must be signed by the maintainer, or signed and part of a merged pull request into either branch; anything else opens an issue.

## Dependencies

JenkinsAsService depends on third-party NuGet packages. We monitor these via:

- **Dependabot** — automated pull requests for version updates
- **Dependency Review** — blocks PRs that introduce known CVEs
- **Trivy SCA** — scans resolved dependencies against multiple vulnerability databases

If you discover a vulnerability in a dependency, please report it to the package maintainer. If the vulnerability is exploitable through JenkinsAsService specifically, report it to us as well.

## Bounties

This is a personal open-source project. All work is done on a volunteer basis. We are unable to offer monetary bounties for security reports. We do offer public credit in the advisory if desired.
