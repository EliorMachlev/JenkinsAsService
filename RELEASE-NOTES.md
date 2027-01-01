# Release notes

What a pull request title does not tell: a changed default, a setting that now behaves differently,
anything an upgrade must know. The release workflow puts the section headed with the release's version
above GitHub's generated list of pull requests.

Write entries under **Unreleased**. Before a release, rename that heading to the version (`## 1.16`) and
add an empty `## Unreleased` above it: a release fails while `## Unreleased` still holds notes, so none is
left out.

## Unreleased

- **The log lists the settings that were set at each service start (#190)**, one line per setting under
  its group. With `Logging:Level` at `Debug` it lists the defaults too. Secret settings show only how they
  are protected. `Jvm:Arguments` and `Remoting:Arguments` are only counted, and shown as set at `Debug`,
  a password in them included.
- **New `Logging:Level` value `Verbose` (#190)**: `Debug`, plus what the agent's JVM runs with, written once
  per service start to `jvm.startup.report` in the data folder: every JVM flag (`-XX:+PrintFlagsFinal`) and the JVM's settings (`-XshowSettings:all`).
  Only the service's own secrets are hidden in it, so keep that file out of log monitoring.
  It is deleted when the level is no longer `Verbose`.
- **A debugger on the agent's JVM is refused**: with `-agentlib:jdwp`, `-Xrunjdwp` or `-agentpath:` naming its
  file in `Jvm:Arguments`, or in a Java option variable passed to the agent (`JAVA_TOOL_OPTIONS`,
  `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`), the service no longer starts. Remove the option before upgrading.
  Do not count on this check: it knows only today's options, and a later Java may change them or add others,
  which the service will not catch until it is updated. We advise against debugging a production agent this way.
- **New `Inbound:DirectProbe` (#191)**: how `Inbound:Direct` is checked before the agent starts. The check now
  follows the agent's own route, through its HTTP proxy too, so a proxy that blocks the agent port is seen.
  With the default, `NativeThenJvm`, a failed check is repeated by a short run of `agent.jar` with the agent's
  own Java, and the agent is held back only when that cannot connect either. `Native` holds it back on the
  service's check alone, as before; `NativeThenAgent` only warns and starts the agent; `Jvm` always uses the
  `agent.jar` run. The controller may log a dropped connection, or a refused login from
  `JenkinsAsService-DirectProbe`, for each such run.
- **Default proxy ports for the agent**: an `http_proxy` variable without a port, or with one that is not from 1 to
  65535, is now given to the agent with port 80 for http and 443 for https. Before, the agent could not use such a
  proxy. An `http.proxyPort` or `https.proxyPort` in `Jvm:Arguments` that is negative or above 65535 becomes 80 or
  443 too. The log has a warning for each port that is replaced. One in an `@file` or a Java option variable is not
  changed, and still fails.
- **New `TrustStore:Password` (#231)**: the password of a `PKCS12`, `JKS` or other trust-store file (or a `PKCS11`
  PIN), protected like the agent secret and given to Java in an access-restricted file, never on the command line.
  Set it with `update-secret --merge --trust-store-password-env VAR`. It needs Java 9 or later. Java reads a
  protected `PKCS12` file without its password as empty, with no error, so the log now warns when a `PKCS12` store has no password.
- **A `TrustStore:Path` file that is missing or cannot be read now stops the service from starting.** Before, Java
  silently trusted its own `cacerts` instead. Check the path before upgrading.
- **A crash of the service now ends the agent and its builds at once (#227).** Before, the agent stayed connected
  with nothing supervising it until the service started again. If the record of that agent is still there, the next start
  logs a warning that the previous run may have ended without a normal stop.
- **After a crash of the agent alone, what it left running is cleaned up (#227).** Pipeline steps run on so Jenkins
  can reattach to them. Other processes the agent started, such as a freestyle build, are ended at once; everything
  left is ended when no agent connects within the new `OrphanCleanup:After` (default `6m`), or when the service
  stops. If a job leaves a process running on purpose, set `OrphanCleanup:Enabled` to `false`. With
  `OrphanCleanup:After` = `0` everything is ended at once, Pipeline steps included. If the controller waits longer
  than 5 minutes for a lost agent, raise `OrphanCleanup:After` to match.

## 1.16.1

1.16 was tagged but never published; this is the first release with these changes.

- **Configuration format version 2 (#190).** `appsettings.json` is now sparse root-level keys
  (`Url`, `Secret`, `Proxy:Url`, ...): a missing or `null` key takes the release default. A version 1
  file is upgraded in place on install. A file declaring a version this release does not read (a newer
  one) is refused, at service start and by `update-secret`, never rewritten.
- **Release defaults apply to settings a configuration does not set.** On an upgrade, a setting the
  existing file does not name takes this release's default, as on a fresh install; set it to keep the
  previous behaviour. Settings that were absent before this release and are now on by default:
  - `TrustStore:Type` = `Windows-ROOT-Auto`: the agent JVM trusts the Windows root certificates (the
    machine store on Java 17.0.17, 21.0.9, 24 or later, falling back to the service account's store for
    the rest of the service run if the machine store does not trust the controller's certificate; the
    service account's store on older Java), in place of the JDK's `cacerts`. `"Off"` keeps `cacerts`. Unset with `CaCertificate` set is `Off`, and the service logs a warning at each agent launch (set `"Off"` to silence it). The installer refuses a CA certificate with a Windows type or `PKCS11`, and so does the wizard's Next.
  - `Proxy:ForAgent` = `true`: the agent JVM is given proxy flags from `Proxy:Url` (none set =
    `-Djava.net.useSystemProxies=true`). `false` leaves the JVM's own default.
  - `Jvm:Encoding` = `UTF-8` (`-Dfile.encoding` and the related flags the JDK honours). `"Off"` leaves
    the JVM default (the Windows ANSI code page before JDK 18).
- **A key that names no setting fails the service start**, in the file or a `Jenkins__` environment
  variable (a misspelt `Proxy:Ur1` used to be ignored, leaving the setting at its default). The upgrade
  removes such keys from the file first. The upgrade does not touch environment variables: a version 1
  key set that way (`Jenkins__Connection__Proxy`, `Jenkins__Agent__JavaPath`, ...) no longer applies. The
  service still starts but logs a warning naming the new key (`Jenkins__Proxy__Url`); rename the variable.
- **`update-secret` refuses a trust store the service would refuse** (a file type without
  `--trust-store-path`, a path with a Windows type) and writes nothing.
- **On/off settings take `default`.** Every on/off option of `update-secret` (`--via-file`,
  `--sanitize-env`, `--debug`, `--use-connection-proxy`, ...) and the matching MSI property accepts
  `default`, which removes the key so the release default applies. The setup wizard's checkboxes for
  these settings are now Default / On / Off lists; Default (the start, unless the command line set the
  property) leaves the key out, so a later release's default applies to it. Install-time actions (the SSH
  firewall rule, skipping verification, uninstall choices) stay checkboxes.
  Every on/off MSI property now starts as `default`, and an empty value (as the bundle forwards an
  unset one) is read as `default`: a silent install that sets none writes none of their keys. Before, an
  unset `JENKINS_DEBUG`, `JENKINS_COMPACT_LOG`, `JENKINS_EXIT_ON_OOM` and the like wrote `false`.
- **Breaking: on/off values are `true` / `false` only.** `update-secret`, `setup-ssh`, `remove-ssh` and
  every on/off MSI property (including `JENKINS_SKIP_VERIFICATION`, `JENKINS_SSH_FIREWALL`, the
  `JENKINS_SSH_*` uninstall choices) take `true` or
  `false` (any case; the config switches also `default`). Any other value, `1` / `0`, `yes` / `no`
  and `on` / `off` included, is refused: by a launch condition before an MSI install, uninstall or
  wizard starts, and by `update-secret` from the command line (`setup-ssh` / `remove-ssh` treat it
  as not on). Replace `=1` with `=true`. `APPROVE_ACCOUNT_CHANGE` and `FORCE_UPGRADE` are still
  on for any non-empty value; the docs now spell them `=true`.
- **The wizard's trust store is a list of every choice**: Default, each KeyStore type
  (`Windows-ROOT-Auto`, ..., `PKCS12`, `JKS`, ..., `PKCS11`) and Off. A file type takes its file in the
  field below the list, and Next refuses a file type without one. New MSI property
  `JENKINS_TRUST_STORE_PATH` (`TrustStore:Path`), forwarded by the bundle.
- **The MSI accepts `JENKINS_CA_CERTIFICATE` with `JENKINS_TRUST_STORE` unset**: with a CA certificate
  an unset trust store is `Off`. Only an explicit Windows type or `PKCS11` is refused before the install starts.
- **A preview channel.** `JenkinsAsService_<version>_preview.exe` installs as "Jenkins Agent Service Preview",
  winget package `EliorMachlev.JenkinsAsService.Preview`. It gets pre-releases and stable releases; the stable
  package gets stable releases only. It is the same service: the preview and the stable version replace each
  other and keep the configuration and secret. A pre-release has only the `_preview.exe`.
- **winget manifests carry the installer's bundle id**, which winget matches an installed `.exe` by.
- **`setup-ssh` run by hand checks `sshd`'s effective configuration (#212).** It used to skip that check with a
  warning outside SYSTEM. It now runs it as SYSTEM through a one-time scheduled task, deleted afterwards, and
  exits 1 when the check fails or cannot run: Task Scheduler is unavailable, or someone other than SYSTEM and
  Administrators can change `JenkinsAsService.exe` or a folder above it, or the path holds a `%` or `$(`. A failed
  run puts the previous keys, `sshd_config` and firewall rules back.
