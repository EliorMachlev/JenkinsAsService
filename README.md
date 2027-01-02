# JenkinsAsService

Run a Jenkins inbound (JNLP) agent as a native Windows Service — no login session, no scheduled tasks, no manual restarts.

[![Build](https://github.com/EliorMachlev/JenkinsAsService/actions/workflows/build.yml/badge.svg)](https://github.com/EliorMachlev/JenkinsAsService/actions/workflows/build.yml)
[![CodeQL](https://github.com/EliorMachlev/JenkinsAsService/actions/workflows/codeql.yml/badge.svg)](https://github.com/EliorMachlev/JenkinsAsService/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/EliorMachlev/JenkinsAsService/badge)](https://scorecard.dev/viewer/?uri=github.com/EliorMachlev/JenkinsAsService)
[![License](misc/badges/license.svg)](LICENSE)
[![.NET](misc/badges/dotnet.svg)](https://dotnet.microsoft.com/)
![Platform](misc/badges/platform.svg)
[![Latest Release](https://img.shields.io/github/v/tag/EliorMachlev/JenkinsAsService?style=flat-square&label=Latest%20Release&color=%23008000)](https://github.com/EliorMachlev/JenkinsAsService/releases/latest)
[![Docs](misc/badges/docs.svg)](https://jenkinsasservice.machlev.org/index.html)

## Why This Exists

Jenkins inbound agents on Windows are painful: someone has to be logged in, `java -jar agent.jar` has to be running in a terminal, and when it crashes, nobody restarts it until builds start failing. Scheduled tasks are fragile. NSSM wrappers lack proper lifecycle management.

JenkinsAsService replaces all of that with a proper Windows Service built on .NET 10.

## Features

- **Auto-start on boot** — runs under a least-privilege virtual service account (`NT SERVICE\Jenkins`), no interactive login required
- **Event-driven watchdog** — detects agent death instantly (not polling), auto-recovers with exponential backoff (10s to 5min); a persistent crash-loop stops the service so Windows Service Recovery can act, while a merely-unreachable controller is retried indefinitely
- **Secret protection** — TPM 2.0 hardware-backed key, DPAPI machine/user-scope encryption, Windows Credential Manager, environment variables, or plaintext
- **Smart jar caching + integrity** — a conditional GET skips the download when `agent.jar` is unchanged, using the controller's `ETag` where offered and its `Last-Modified` otherwise; its SHA-256 is recorded on download and re-checked before reuse, so a tampered or corrupt cached jar is re-downloaded instead of launched
- **HTTP resilience** — Polly-based retry, circuit breaker, and timeout on all HTTP calls
- **Structured logging** — Serilog rolling file + Windows Event Log, with `ProcessId`/`MachineName` enrichment
- **CLEF JSON mode** — machine-parseable compact log format for Seq, Datadog, or any log aggregator
- **OpenTelemetry metrics** — opt-in OTLP export: restart counter, SEVERE event counter, .NET runtime metrics
- **Secret redaction** — agent secrets are scrubbed from all log output, including URL-encoded, XML-escaped and Base64 forms the controller may echo back
- **Live debug toggle** — flip `Logging:Level` and the level changes within seconds, so diagnosing a crash-loop no longer means restarting the service and destroying the evidence
- **Proxy aware** — explicit proxy and bypass list for the jar download, or inherit the system proxy
- **Binary/data separation** — read-only binaries in `Program Files`, writable runtime data in `ProgramData`; the cached `agent.jar` is isolated from the build workspace so a build step can't swap the binary the watchdog launches
- **Non-destructive upgrades** — an in-place MSI upgrade reconciles `appsettings.json` to the new schema, preserving your values and secret (detected without decrypting it)
- **Unit-tested** — xUnit + NSubstitute + FluentAssertions (incl. an end-to-end watchdog harness driven by a fake process), CI on every push
- **8 security scans** — CodeQL (C# + Actions YAML), Semgrep, Gitleaks, Betterleaks, TruffleHog, PSScriptAnalyzer, Dependency Review, Trivy; all actions SHA-pinned
- **Single-file deploy** — self-contained `.exe` with R2R, compression, and embedded PDB symbols
- **Tri-arch releases** — x64, x86 and native ARM64 MSI installers behind one self-selecting `.exe`, plus 7z archives and SHA256 checksums

## How It Works

```mermaid
flowchart TD
    A[Windows Service Manager] -->|ExecuteAsync| B[Validate settings + resolve Java]
    B -->|Invalid config| D[Log error and StopApplication]
    B -->|OK| E[Supervision loop]
    E --> F{Agent running?}
    F -->|No — bring-up| G["Backoff, then connect → refresh agent.jar (conditional GET) → start"]
    G -->|Unreachable or start fails| H[Retry forever — does not count toward MaxRetries]
    H --> E
    G -->|Started| E
    F -->|Yes| I[Await exit signal or 60s stability]
    I -->|Stable 60s| J[Reset crash counter]
    J --> E
    I -->|Crash| K[Log SEVERE count, kill, auto-transport fallback]
    K --> L{Crashes exceed MaxRetries?}
    L -->|Yes| M[StopApplication so SCM can recover]
    L -->|No| E
```

## Quick Start

### Prerequisites

- **Windows 10** / Server 2016 or later
- A [supported JDK or OpenJDK](https://www.jenkins.io/doc/book/platform-information/support-policy-java/#running-jenkins-system) — set `JAVA_HOME` or configure the path in the installer
- A Jenkins controller with an inbound (JNLP) agent node configured

### Install

1. Download `JenkinsAsService_<version>.exe` from [Releases](https://github.com/EliorMachlev/JenkinsAsService/releases) — it installs the architecture matching your machine. (The individual `.msi` packages are published too, if you need to hand one to a deployment tool that only speaks MSI.)
2. Run the installer — it walks you through install path, Jenkins URL, agent secret, and secret protection mode
3. Done — the service registers and starts automatically

The default install path is `C:\Program Files\Jenkins` (customizable in the UI). No .NET runtime needed — the binary is fully self-contained.

### Silent Install

For automated deployments, use `msiexec` with public properties:

```powershell
msiexec /i JenkinsAsService_x64.msi /qn `
    INSTALLFOLDER="D:\Jenkins" `
    JENKINS_URL="https://jenkins.example.com:8443" `
    JENKINS_SECRET="your-secret" `
    JENKINS_SECRET_MODE="Dpapi" `
    JENKINS_AGENT_NAME="" `
    JENKINS_JAVA_PATH=""
```

| Property | Required | Default | Description |
|---|:---:|---|---|
| `INSTALLFOLDER` | No | `C:\Program Files\Jenkins` | Installation directory (read-only binaries) |
| `DATAFOLDER` | No | `C:\ProgramData\JenkinsAsService` | Writable runtime data root; the service account is granted write here |
| `JENKINS_URL` | Yes | — | Jenkins controller URL with explicit port |
| `JENKINS_SECRET` | Yes | — | JNLP agent secret |
| `JENKINS_SECRET_MODE` | No | `Dpapi` | `Dpapi`, `Tpm`, `CredentialManager`, `EnvironmentVariable`, or `Unprotected` |
| `JENKINS_AGENT_NAME` | No | Hostname | Agent node name in Jenkins |
| `JENKINS_JAVA_PATH` | No | `JAVA_HOME` | Path to JDK `bin` folder |
| `JENKINS_SKIP_VERIFICATION` | No | — (verify) | `true` skips the reachability and `java.exe` checks (the URL's format is still enforced) |
| `JENKINS_PROXY` / `JENKINS_PROXY_BYPASS` | No | — (system proxy) | `Proxy:Url` / `Proxy:Bypass` |
| `JENKINS_PROXY_USERNAME` / `JENKINS_PROXY_PASSWORD` | No | — | Proxy credentials (need an explicit proxy); the password is Hidden and stored protected like the secret |
| `JENKINS_TRUST_STORE` | No | `Windows-ROOT-Auto` | `TrustStore:Type`, the agent's KeyStore type; `Off` uses the JDK's own cacerts |
| `JENKINS_USE_CONNECTION_PROXY` | No | — (on) | `0` turns off the agent's proxy flags |
| `JENKINS_PASS_PROXY_CREDENTIALS` | No | — (off) | `1` also hands the proxy credentials to the agent JVM ([what that exposes](https://jenkinsasservice.machlev.org/configuration.html#proxy-credentials)) |

> **Breaking:** the install verifies what it writes — `JENKINS_URL` must be absolute with an explicit port **and answer a TCP connect within 5 s**, and a non-empty `JENKINS_JAVA_PATH` must contain `java.exe` — and any failure **fails the install** (silent installs included), with the reason in the Application event log (source `JenkinsAsService`). The check runs as SYSTEM (through `Proxy:Url` when one applies, so it is the proxy that must answer; on a fresh install with `JENKINS_PROXY` the TCP check runs once that proxy is written, through it), and the controller may be down for maintenance: add `JENKINS_SKIP_VERIFICATION=true` (wizard: *Skip verifying the URL and Java path* on Advanced Options) to install as before. The wizard runs the same checks on the config page's **Next** and offers **Back** or **Skip** on a failure. `update-secret` behaves the same way and takes `--skip-verification-steps` / `--svs`. See [Input verification](https://jenkinsasservice.machlev.org/configuration.html#input-verification).

### Portable (Archive)

For environments where MSI installation isn't possible, download the `.7z` archive from [Releases](https://github.com/EliorMachlev/JenkinsAsService/releases):

1. Extract to a folder of your choice (e.g. `D:\Jenkins`)
2. Edit `appsettings.json` — fill in `Url`, `Secret`, and any other settings
3. Register and start the service:

```powershell
# Least-privilege virtual service account (matches the MSI default). Use obj= LocalSystem only if required.
sc.exe create Jenkins binPath= "D:\Jenkins\JenkinsAsService.exe" start= auto obj= "NT SERVICE\Jenkins"

# The two steps the MSI does for you. Both are idempotent; configure-recovery needs the service to exist.
.\JenkinsAsService.exe configure-recovery                                  # restart on the first 3 failures
.\JenkinsAsService.exe grant-data-access --account "NT SERVICE\Jenkins"    # give the data folder its own DACL

sc.exe start Jenkins
```

> A low-privilege account cannot create the Event Log source. Run `update-secret --silent` once from an elevated prompt — it pre-creates the source and writes `appsettings.json`. Do **not** grant the service account write access to the install folder: runtime data (logs, `agent.jar`, work dir) goes to `%ProgramData%\JenkinsAsService`, which the service creates itself, and keeping `Program Files` read-only is what stops a pipeline from overwriting the service binary. The service falls back to file-only logging if the Event Log source is unavailable.

To configure secret protection, run the CLI before starting:

```powershell
.\JenkinsAsService.exe update-secret --secret "your-secret" --url "https://jenkins:8443" --mode Dpapi --silent
```

Re-run either command at any time — after changing the service identity, or to restore recovery actions that have been cleared. `grant-data-access` takes `--path` if `Folders:Data` is not where it defaults to; without it, the configured directory is used.

To uninstall:

```powershell
sc.exe stop Jenkins
sc.exe delete Jenkins
.\JenkinsAsService.exe purge   # removes %ProgramData%\JenkinsAsService and appsettings.json
```

> [!WARNING]
### Install

```powershell
winget install EliorMachlev.JenkinsAsService
```

Or download `JenkinsAsService_<version>.exe` from [Releases](https://github.com/EliorMachlev/JenkinsAsService/releases) — one file, all three architectures. It installs the one **natively** matching your machine (x64, x86, or ARM64), and migrates an existing install of a different architecture in place, keeping your install folder, data folder, configuration and secret. Silent installs take the same properties as the MSI:

```powershell
JenkinsAsService_1.16.0.exe -quiet JENKINS_URL=https://ci.example.com:8443 JENKINS_SECRET=...
```

**Windows on ARM:** the bundle installs the **native ARM64** build. If you installed before ARM64 support existed, you have the x64 build running under emulation — the next run of the `.exe` migrates it to native in place, keeping everything. The choice is made from the machine's real architecture rather than from `VersionNT64`, which Windows on ARM also sets.

The per-architecture `.msi` packages are still published for deployment tools that only speak MSI; they install exactly one architecture. Moving an install *to* a 64-bit package (x64 or ARM64) from another architecture needs `FORCE_UPGRADE=true`. Moving *to* the x86 package from either 64-bit one is refused outright, because a 32-bit package cannot recover a 64-bit install folder and would strand your config and secret.

> **Uninstalling is destructive.** The MSI removes the install folder *and* `%ProgramData%\JenkinsAsService` — logs, the cached `agent.jar`, and the `work\` directory (build workspaces, `remoting/` state) all go with it, without prompting. Copy anything you need out first. An **upgrade** preserves the data folder in full; only a genuine uninstall clears it.
>
> It also removes the **secret from its store** — the TPM key, Credential Manager entry, or machine environment variable, per the scheme of `Secret` — so nothing usable is left behind. A Credential Manager entry written with `--impersonate` belongs to that user's vault and must be removed while logged on as them (`cmdkey /delete:JenkinsAsService/AgentSecret`); the purge tells you if it hit this.
>
> For a manual install there is no MSI to run the cleanup, hence the `purge` call above. It honours a relocated `Folders:Data`, refuses to delete a drive root, a system folder or a data directory that is a link, and never follows a link inside the tree.

## Configuration

All settings live in the `Jenkins` section of `appsettings.json`, grouped into topic sub-sections (`Connection`, `Secret`, `Agent`, `Hardening`, `Logging`, `Recovery`). Keys below are written as `Section:Key`.

| Setting | Required | Default | Description |
|---|:---:|---|---|
| `Url` | Yes | — | Full URL with an explicit port. A URL with no port is rejected; an explicit standard `:443` (e.g. a reverse-proxied controller) is accepted. Non-HTTPS URLs are allowed but warned (secret sent unencrypted) |
| `Inbound:Method` | No | `Auto` | Agent transport: `Auto` (WebSocket first, fall back to direct TCP inbound), `WebSocket`, or `Https` (direct TCP inbound) |
| `AgentName` | No | Hostname | Node name in Jenkins (case-sensitive) |
| `ControllerCertThumbprint` | No | *(empty)* | SHA-256 thumbprint to pin the controller TLS cert (empty = chain validation) |
| `Proxy:Url` | No | *(empty)* | Proxy for the `agent.jar` download and, with `Proxy:ForAgent`, the Java agent's own connection: empty = system proxy, `direct` = bypass, or `host:port` (no credentials in it) |
| `Proxy:Bypass` | No | *(empty)* | Hosts skipping an explicit proxy (`;`/`,`-separated, `*` wildcards) |
| `Proxy:Username` | No | *(empty)* | User name for an authenticating explicit proxy (with `Proxy:Password`) |
| `Proxy:Password` | No | *(empty)* | Proxy password, protected like the agent secret (its own `scheme:value`); never logged |
| `Secret` | Yes | — | JNLP secret as `scheme:value`: `dpapi:` / `dpapi-user:` (ciphertext), `tpm:` (ciphertext), `env:` (variable name), `credman:` (credential target), or plaintext (`plain:` or no scheme) |
| `Inbound:DirectProbe` | No | `NativeThenJvm` | How `Inbound:Direct` is checked before the agent starts: `NativeThenJvm` (the service checks; if that fails, `Jvm` decides), `NativeThenAgent` (a failure is a warning), `Native` (a failure holds the agent back) or `Jvm` (a short `agent.jar` run; a failure holds the agent back) |
| `Inbound:SecretViaFile` | No | `true` | Pass the secret as `-secret @<file>` (ACL-restricted) instead of inline, keeping it out of the process table |
| `Jvm:Path` | No | `JAVA_HOME` | Path to JDK `bin` folder |
| `Remoting:Arguments` | No | *(empty)* | Extra `java.exe` args (supports quoted values and escaped quotes) |
| `Folders:Data` | No | `%ProgramData%\JenkinsAsService` | Writable root for runtime data, separate from the read-only install folder: logs + secret at the root, cached `agent.jar` under `agent\`, Jenkins `-workDir` under `work\`. Must be a full path (env vars expanded); a relative one is refused |
| `TrustStore:Type` | No | `Windows-ROOT-Auto` | The agent JVM's trust store: a KeyStore type (`Windows-ROOT-Auto` = the computer store `Windows-ROOT-LOCALMACHINE` on Java 17.0.17, 21.0.9, 24 or later, falling back to the service identity's `Windows-ROOT` on a trust failure, else `Windows-ROOT`; `Windows-MY`, `PKCS12`, ...) or `Off` for the JVM's own `cacerts`; `Off` when unset and `CaCertificate` is set. A version 1 `true` becomes `Windows-ROOT` |
| `TrustStore:Path` | No | *(empty)* | The KeyStore file of a file type (`PKCS12`, `JKS`, ...); the service does not start when it is missing or unreadable |
| `TrustStore:Password` | No | *(empty)* | Its password (or a `PKCS11` PIN), protected like the agent secret; a protected `PKCS12` file reads as empty without it |
| `Proxy:ForAgent` | No | `false` (fresh install `true`) | Agent JVM gets proxy flags derived from `Proxy:Url` / `Proxy:Bypass` |
| `Proxy:PassCredentials` | No | `false` | Opt-in: also hand the proxy credentials to the agent JVM (off the process table, but a JVM system property) |
| `Environment:Sanitize` | No | `true` | Launch the agent with a deny-by-default environment (curated allow-list only) |
| `Environment:Allowed` | No | *(empty)* | Extra env var names (`;`/`,`-separated) to pass through when sanitizing |
| `Logging:Level` | No | `Information` | `Debug` for verbose Java agent output in logs, `Verbose` to also write the JVM's flags and settings to `jvm.startup.report` at start. **Applied live** — no service restart needed |
| `Logging:Compact` | No | `false` | CLEF JSON output (`agent.clef`) instead of human-readable (`agent.log`) |
| `Logging:Retained` | No | `3` | Number of rolled log files to keep. Oldest are permanently deleted. |
| `Recovery:MaxRetries` | No | `0` | Max consecutive agent *crashes* before the service stops itself for SCM recovery. Unreachable-controller retries don't count. `0` = infinite |
| `OrphanCleanup:Enabled` | No | `true` | End the processes a crashed agent left running, once Jenkins can no longer reattach to them. `false` = let them all run on |
| `OrphanCleanup:After` | No | `6m` | Time the agent has to come back before everything still running is ended (at most `7d`). `0` = end everything at once, Pipeline steps included |

> **Upgrades:** An upgrade prompts for nothing — the wizard skips the configuration pages and **never asks for the agent secret**, and `msiexec /i JenkinsAsService.msi /quiet` needs no properties. It also keeps a non-default install or data folder, recovered from `HKLM\SOFTWARE\JenkinsAsService\<arch>`. Switching architecture is asymmetric, on a 64-bit/32-bit line rather than a per-pair one: moving **to** x64 or ARM64 from any other architecture needs `FORCE_UPGRADE=true` (all three packages share an `UpgradeCode`, so any would otherwise silently replace another), while moving **to** x86 from either 64-bit architecture is refused outright and the flag does not override it — a 32-bit package cannot read back a 64-bit install folder, so it would install beside the existing one and strand `appsettings.json` with the only copy of the secret. An in-place MSI upgrade reconciles `appsettings.json` to the new version's schema — settings introduced in the release appear at their defaults, settings the schema no longer defines are pruned, and your existing values and secret are preserved. The secret is detected without decryption, so User-scope DPAPI / TPM / Credential Manager secrets (bound to the service account) survive untouched. Because unknown keys are removed, configure only documented settings.

### Secret Protection

Avoid storing plaintext secrets in config. Use `update-secret` to write the secret in your preferred mode:

```powershell
JenkinsAsService.exe update-secret --secret "your-secret" --url "https://jenkins:8443" --mode Dpapi --silent
```

| Mode | What `Secret` contains | Resolution |
|---|---|---|
| `Unprotected` | Plaintext | Returned as-is |
| `Dpapi` | Base64 DPAPI ciphertext | `ProtectedData.Unprotect` (machine-scoped, non-portable) |
| `Tpm` | Base64 RSA ciphertext | `RSACng` decrypt via the TPM Platform Crypto Provider (non-exportable, machine-bound key) |
| `EnvironmentVariable` | Env var name | Reads machine-level environment variable (default: `JENKINS_SECRET`). Every local user can read it; the service warns at startup |
| `CredentialManager` | Target name | Reads from Windows Credential Manager |

### OpenTelemetry

The `Telemetry` section is included in `appsettings.json` with `Enabled` set to `false`. To opt in, set `Enabled` to `true` and configure the OTLP endpoint:

```json
{
  "Telemetry": {
    "Enabled": true,
    "OtlpEndpoint": "http://localhost:4317",
    "ServiceName": "JenkinsAsService"
  }
}
```

Exports: `jenkins_agent_restarts_total`, `jenkins_agent_severe_events_total`, and .NET runtime metrics (GC, threads, memory).

## Logging

**File:** `agent.log` (human-readable) or `agent.clef` (CLEF JSON when `CompactLog: true`). Rolls at 10MB, keeps `RetainedLogs` backups (default: 3). Oldest files are permanently deleted.

**Windows Event Log:** Warnings and errors under source `JenkinsAsService` — crash evidence even when the file log is unavailable.

```powershell
# Tail the log (in the data folder, not the install folder)
Get-Content 'C:\ProgramData\JenkinsAsService\agent.log' -Tail 50 -Wait

# Check Event Log
Get-EventLog -LogName Application -Source JenkinsAsService -Newest 20
```

## Auto-Recovery

The watchdog is event-driven — it awaits the process exit signal, not a polling timer. The supervision loop has two states:

**Bring-up (no live agent)** — used for both first launch and recovery, so a transient outage at boot doesn't fault the service:

If the service itself dies (a crash, a kill from Task Manager), Windows ends the agent and its builds with it, through the job object they run in, and the next start logs a warning that the previous run may have ended without a normal stop. If only `java.exe` dies, Pipeline steps that outlive it run on, so Jenkins can reattach to them; other processes it started are ended, and so is everything left when no agent connects within `OrphanCleanup:After` or the service stops.

Where Windows refused the job object the agent can outlive the service. So before the first bring-up, an agent a previous run left behind is stopped (the counterpart of WinSW's Runaway Process Killer, JENKINS-39231): every started `java.exe` is recorded in `service\agent.pid` in the data folder (PID, image name, start time; the `service` folder grants only SYSTEM and the service account, and one that is a link or owned by anyone else is ignored), the record is dropped when the agent is killed, and a record whose process still matches all three at start-up means the service died without stopping it, so its tree is killed before a second agent connects under the same name. If it cannot be stopped, the service stops with a message naming the PID rather than start a second agent beside it.

1. Wait with exponential backoff (10s, 20s, 40s, ... capped at 300s)
2. Test TCP connectivity — an **unreachable** controller is retried indefinitely and never counts toward `MaxRetries`
3. Refresh `agent.jar` via conditional GET — `If-None-Match` from the ETag-sidecar, or, when the controller offers no ETag, a plain GET whose `Last-Modified` and length are compared for equality with the Modified-sidecar and the cached jar (never `If-Modified-Since`: Jenkins answers 304 to any jar not newer than the date, so a controller upgrade with an older-dated jar was never picked up); when unchanged the cached jar is SHA-256-verified (re-downloaded if it fails), then start a new agent process

**Live agent** — awaits the exit signal or a 60s stability timer:

1. On 60s of stability, reset the crash counter
   - With `JarUpdate:Enabled` (default on): every `JarUpdate:CheckEvery` (15) ask the controller whether it now serves a different `agent.jar` (headers only). Once it does and no build process has run under the agent for `JarUpdate:IdleFor` (30), stop the agent gracefully and go to bring-up, which downloads the new jar. Not a crash; nothing is counted. Builds that run only inside the agent's JVM (e.g. a JGit checkout) start no process and are not seen, which the idle window makes unlikely to matter. HTTPS controllers only (as Jenkins' own services, JENKINS-39237): over `http` a jar can be swapped in transit, so the setting is ignored with a warning and the jar is refreshed at the next start
2. On a **crash** (real exit before stability): log the exit code + SEVERE count, kill, and in `Auto` transport mode toggle WebSocket ↔ direct-TCP for the next attempt
3. Count the crash; if consecutive crashes exceed `Recovery:MaxRetries`, call `StopApplication()` so the service stops (rather than leaving a dead agent behind a `RUNNING` service), reporting exit code 1 so SCM treats the stop as a failure
4. Otherwise go back to bring-up, after the same backoff by consecutive crashes (`Watchdog: waiting Ns before restarting the agent...`), so an agent that dies on start is not relaunched in a tight loop; an agent that had been stable is restarted at once

The MSI installer configures Windows-level service recovery automatically: first, second, and third failures all restart the service after 10 seconds, with the failure counter resetting daily — so a crash-loop give-up is itself recovered by SCM. Every stop the service makes on its own because it failed (a give-up, an invalid config, a missing work folder) exits with code 1, and the recovery actions are enabled for such non-crash failures too (`sc.exe qfailureflag Jenkins` reads `TRUE`); a stop you request exits 0 and is left alone.

## Troubleshooting

Logs are in the **data** folder (`%ProgramData%\JenkinsAsService\agent.log`), not next to the executable — the install folder is deliberately read-only to the service account.

Log messages the service emits, by severity. **Errors** stop the service (or the current startup); **Warnings** are non-fatal — the watchdog keeps going. Fuller guidance is in the [troubleshooting docs](https://jenkinsasservice.machlev.org/troubleshooting.html).

| Log message / symptom | Type | Meaning & fix |
|---|:---:|---|
| `'Url' is a mandatory field` / `'Secret' is a mandatory field` | Error | A required field in `appsettings.json` is empty — fill it in. |
| `Url must include an explicit port` | Error | Write the port explicitly: `https://jenkins:8443`. A URL with no port is rejected; an explicit standard `:443` is accepted. |
| `Url is not a valid absolute URL` | Error | Malformed URL — fix the value. |
| `Cannot find java.exe` | Error | Set `Jvm:Path` to the JDK `bin` folder, or set `JAVA_HOME`. |
| `DPAPI decryption failed` / `TPM decryption failed` / env var / credential not found | Error | The secret can't be decrypted or read on this machine — re-run `update-secret` (DPAPI/TPM keys are machine-bound and don't move between hosts). |
| `Service failed — shutting down` | Error | A non-transient failure (bad config, unresolvable secret, missing Java) — check the logged exception; the service stops so SCM recovery can restart it. |
| `Watchdog: Failed to download or start the agent — will retry` | Error | Jar download or process launch failed — check the jar URL, disk permissions, and Java. Retried automatically with backoff. |
| `Watchdog: Max retries (N) exceeded — the agent keeps crashing. Stopping the service.` | Error | A persistent crash-loop hit `Recovery:MaxRetries`; the service stops itself so Windows Service Recovery restarts it. Set `Logging:Level` to `Debug` and inspect the exit codes. |
| `Url uses http — agent secret will be sent unencrypted. Consider HTTPS.` | Warning | Plain HTTP sends the secret in cleartext. Use HTTPS. (Not blocked.) |
| `'Inbound:JnlpUrl' uses http: the JNLP file ... travels unencrypted and can be read or altered.` | Warning | The JNLP file names the endpoint and can carry the secret. Use an `https` JNLP URL. (Not blocked.) |
| `A secret is stored as an environment variable (env:): ... every local user and every process can read.` | Warning | Switch to `dpapi:`, `tpm:` or `credman:` with `update-secret --mode`. (Not blocked.) |
| `Connectivity test to <host>:<port> timed out` / `failed` | Warning | Controller unreachable — check firewall, DNS, the port, and that Jenkins is running. |
| `Watchdog: Jenkins unreachable — will keep retrying.` | Warning | Controller down during (re)connect. Retried indefinitely with backoff; does **not** count toward `MaxRetries`. |
| `Watchdog: Agent emitted N SEVERE event(s) before exiting.` | Warning | The agent logged SEVERE lines before dying — check the controller logs and that `AgentName`/`Secret` match the node exactly. |
| `Watchdog: <transport> transport failed to stabilise — falling back to <other>.` | Warning | `Inbound:Method = Auto` toggled WebSocket ↔ direct-TCP inbound. If it flip-flops, make sure the intended transport is enabled on the controller. |
| `Could not restrict ACL on agent secret file` | Warning | The defense-in-depth ACL couldn't be applied; the secret file is still usable and already lives in a restricted folder — check the data-folder permissions. |
| Agent connects then disconnects randomly | Warning | `AgentName` and `Secret` must match the Jenkins node config exactly; check network stability. |

## Building From Source

```powershell
dotnet restore -p:RestoreLockedMode=true
dotnet test -c Release
dotnet publish src/JenkinsAsService `
    --nologo -c Release `
    -p:RestoreLockedMode=true `
    -r win-x64 --self-contained true `
    -o publish/x64/ `
    -p:PublishSingleFile=true `
    -p:EnableCompressionInSingleFile=true `
    -p:PublishReadyToRun=true

# Optional: build WiX v5 MSI
dotnet build src/JenkinsAsService.Installer -c Release `
    -p:RestoreLockedMode=true -p:PublishDir=../../publish/x64/ -p:Version=1.0.0
```

## Security

- TLS 1.2+ enforced by default (.NET 10), with optional controller certificate pinning (`ControllerCertThumbprint`)
- Secrets encrypted at rest (TPM 2.0 hardware-backed key, DPAPI machine/user scope, or CredMgr), redacted from all logs, and passed to the agent off the command line via `-secret @<file>` so they never appear in the process table
- Least-privilege virtual service account, deny-by-default environment block for the agent child, and Win32 process-mitigation policies (no remote/low-IL DLL loads, System32-first DLL resolution, extension-point injection disabled). Mitigation policies are **inherited by the build tree**; `ExternalDllExeProtection` (EDEP) selects how much is applied
- Binary/data separation: read-only binaries in `Program Files`, writable runtime data in `ProgramData` — a malicious pipeline can't overwrite the service `.exe`. The cached `agent.jar` (+ SHA-256) lives in an `agent\` subfolder isolated from the build `work\` dir and is integrity-checked before each launch, so a build step can't swap the binary the watchdog runs
- Reproducible builds: deterministic compile, locked NuGet restore and embedded PDB symbols, so a release's commit and SDK rebuild the same `JenkinsAsService.exe` byte for byte ([how to check](https://jenkinsasservice.machlev.org/installation.html#reproduce))
- **SBOMs** attached to every release: CycloneDX of the service project, and per architecture CycloneDX 1.6, SPDX 3.0.1, SPDX 3.0 (Microsoft SBOM tool) and an SPDX 2.3 build view, each validated
- Unit tests run on every push and PR
- 8 security scans: **CodeQL** (C# SAST + Actions YAML), **Semgrep** (pattern SAST + secrets), **Gitleaks**, **Betterleaks** and **TruffleHog** (git history), **PSScriptAnalyzer** (PowerShell, via direct `pwsh` step), **Dependency Review** (CVE gate), **Trivy** (SCA, NVD + GHSA + OSV); all actions SHA-pinned against tag mutation
- Automated tri-arch release pipeline with signed SHA256 checksums (ECDSA, pinned key), signed release tags (same key), immutable releases and signed build provenance (`gh attestation verify`)
- Hardened workflows: egress blocked to an allow-list on every Ubuntu job, Scorecard and the release's publish job included (harden-runner; the Windows jobs only audit it), read-only tokens by default, no persisted checkout credentials, checked by **zizmor**, **arbitre** and **OpenSSF Scorecard**; a daily audit flags recent commits on `main` and `Preview` (the last 90 days and the newest 50, after a baseline; [scope](https://jenkinsasservice.machlev.org/ci-cd.html#audit-main)) that are not signed by the maintainer or a merged pull request

See [Security Policy](Security.md) for vulnerability reporting.

## Privacy

JenkinsAsService is local-first and collects nothing about you: the service runs entirely on your machine, telemetry is opt-in and off by default, and there is no update check or "phone home." See the [Privacy Policy](PRIVACY.md) for what the service and the docs site do and don't collect.

## License

[BSD 3-Clause](LICENSE)
