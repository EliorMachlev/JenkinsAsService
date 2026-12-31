// Copyright (c) 2024 All rights reserved

using static JenkinsAsService.UpdateSecretOptions;
using static JenkinsAsService.UpdateSecretPreflight;

namespace JenkinsAsService;

public static class UpdateSecretCommand
{
    internal const string Name = "update-secret";

    // Env var used to pass impersonation password in silent mode (avoids command-line exposure)
    private const string ImpersonatePasswordEnv = "JAS_IMPERSONATE_PASSWORD";

    private const string ConfigFileName = ConfigKeys.FileName;
    private const string ConfigSectionName = ConfigKeys.Section;
    private const string EventLogSource = EventLogSourceInstaller.DefaultSource;
    private const string EventLogName = EventLogSourceInstaller.DefaultLogName;

    public static int Run(string[] args)
    {
        return Run(args, null);
    }

    public static int Run(string[] args, string? basePath)
    {
        return Run(args, basePath, UpdateSecretVerifier.CreateDefault());
    }

    /// <param name="args">The command line, verb included.</param>
    /// <param name="basePath">The folder holding appsettings.json; the exe's own folder when null.</param>
    /// <param name="verifier">The checks run before a URL or Java path is written. Tests inject a loopback one.</param>
    /// <param name="input">
    /// Where the interactive Retry / Skip / Cancel answer is read from after a failed check; the console when
    /// null. The other interactive prompts still read the console directly.
    /// </param>
    internal static int Run(string[] args, string? basePath, UpdateSecretVerifier verifier, TextReader? input = null)
    {
        basePath ??= AppContext.BaseDirectory;

        if (CliCommands.WantsHelp(args, arg => FreeFormValueOptions.Contains(Aliases.Resolve(arg))))
        {
            Console.WriteLine(UsageText);
            if (args.Any(a => Aliases.Resolve(a) == "--silent") && HelpTokenIsAValue(args))
            {
                Console.Error.WriteLine("Error: a help token was given as an option's value. Nothing was written.");
                return 1;
            }

            return 0;
        }

        var parsed = ParseArgs(args);
        if (parsed is null || !TryCheckSecretSources(parsed) || !TryResolveProxyPassword(parsed) || !TryResolveConnectionSecrets(parsed)
            || !TryResolveTrustStorePassword(parsed))
        {
            return 1;
        }

        // Each of the two writes only its own fields: together, one of them would be dropped without a word.
        if (parsed.SetDataDir is not null && parsed.Merge)
        {
            Console.Error.WriteLine("Error: --set-data-dir cannot be combined with --merge; run them as two commands. "
                + "Nothing was written.");
            return 1;
        }

        // Installer-only path: a repair that changes the service account re-grants the kept config to it.
        if (parsed.GrantConfig)
        {
            return RunGrantConfig(basePath, parsed, verifier);
        }

        // Focused operation: just persist the data directory and exit. Used by the installer's second
        // custom action — the value can't be appended to the main write command (MSI 255-char CA limit).
        // With --upgrade it is the folder a rebuilt config gets instead (RunUpgrade).
        if (parsed.SetDataDir is not null && !parsed.Upgrade)
        {
            return RunSetDataDir(basePath, parsed.SetDataDir, verifier);
        }

        // Installer-only path: surgically merge optional fields into an already-written config, then exit.
        // A --url or --java-path given here is written too, so it is verified first, as on a full write.
        if (parsed.Merge)
        {
            // A merge that verifies may fail, and a failure is recorded in the event log - so make sure the
            // source exists first, as RunSilent does (best effort: only possible when elevated). A merge with
            // nothing to verify, i.e. every one the installer runs, skips it.
            if (VerifiedOptionNames(parsed.Url, parsed.JavaPath).Length > 0 || ChangesRoute(parsed))
            {
                EventLogSourceInstaller.Ensure(EventLogSource, EventLogName);
            }

            if (!VerifyBeforeWrite(basePath, parsed, verifier, parsed.Url, parsed.JavaPath)
                || !VerifyRouteBeforeWrite(basePath, parsed, verifier)
                || !CheckTypesBeforeWrite(basePath, parsed, verifier, fullWrite: false)
                || !CheckCombinationsBeforeWrite(basePath, parsed, verifier, fullWrite: false))
            {
                return 1;
            }

            // --impersonate: a password protected with Credential Manager or User-scope DPAPI is stored as the
            // service account, as a full write stores it; without it MergeConfig refuses those modes.
            (string Username, string Password)? identity = null;
            if (parsed.Impersonate)
            {
                identity = MergeImpersonationCredentials(parsed);
                if (identity is null)
                {
                    return 1;
                }
            }

            var mergeFields = parsed.Fields with
            {
                Url = NullIfBlank(parsed.Url),
                AgentName = NullIfBlank(parsed.AgentName),
                JavaPath = parsed.JavaPath
            };
            try
            {
                if (identity is { } account)
                {
                    ImpersonationRunner.Run(account.Username, account.Password, asIdentity =>
                        SecretWriter.MergeConfig(basePath, mergeFields, asIdentity));
                }
                else
                {
                    SecretWriter.MergeConfig(basePath, mergeFields);
                }
            }
            catch (Exception ex) when (IsRefusedWrite(ex))
            {
                // Protecting a merged proxy password can fail (no secret mode in the file, a TPM or vault error).
                // The message names the setting and the reason, never the value.
                Console.Error.WriteLine($"Error: {ex.Message}");
                verifier.Record(ex.Message);
                return 1;
            }

            Console.WriteLine("Optional configuration merged into appsettings.json.");
            return 0;
        }

        // Installer-only path: reconcile the config to the current schema on MSI upgrade, then decide
        // whether the secret must be (re)written. Runs as SYSTEM; never resolves/decrypts the secret. Nothing
        // is verified while the existing config is kept: no new value is written then.
        if (parsed.Upgrade)
        {
            return RunUpgrade(basePath, parsed, verifier);
        }

        return parsed.Silent
            ? RunSilent(basePath, parsed, verifier)
            : RunInteractive(basePath, parsed, verifier, input ?? Console.In);
    }

    private static string? DataDirArgumentProblem(string dataDirectory, string basePath) =>
        DataPaths.DataDirectoryProblem(dataDirectory)
        ?? (string.IsNullOrWhiteSpace(dataDirectory) ? null : DataPaths.InstallFolderOverlap(dataDirectory, basePath));

    private static int RunSetDataDir(string basePath, string dataDirectory, UpdateSecretVerifier verifier)
    {
        if (DataDirArgumentProblem(dataDirectory, basePath) is { } dataDirectoryProblem)
        {
            // Recorded too: a custom action's console output never reaches the MSI log.
            Console.Error.WriteLine($"Error: --set-data-dir: {dataDirectoryProblem} Nothing was written.");
            verifier.Record($"--set-data-dir: {dataDirectoryProblem} Nothing was written.");
            return 1;
        }

        try
        {
            SecretWriter.SetDataDirectory(basePath, dataDirectory);
        }
        catch (Exception ex) when (IsRefusedWrite(ex))
        {
            // A config file that cannot be read is refused, never replaced (it may hold the secret). The
            // message names the file, never its content.
            Console.Error.WriteLine($"Error: {ex.Message} Nothing was written.");
            verifier.Record(ex.Message);
            return 1;
        }

        // An empty value resets to the default folder, which must be recorded too.
        InstallRegistry.UpdateDataPath(DataPaths.ComputeDataDirectory(dataDirectory), Console.Error.WriteLine);

        Console.WriteLine($"Data directory set to {dataDirectory}");
        return 0;
    }

    // ─── Silent mode ─────────────────────────────────────────────────────────

    private static int RunSilent(string basePath, ParseState args, UpdateSecretVerifier verifier, bool alreadyVerified = false)
    {
        // Installer-only path: runs elevated (SYSTEM) during install, so pre-create the event source
        // here while we have the privilege. The low-privilege service account cannot do this later. It is
        // also where a verification failure below is recorded, so it has to exist first.
        EventLogSourceInstaller.Ensure(EventLogSource, EventLogName);

        // Before the secret is resolved: --secret-file deletes its file once read, and a run that is about to
        // fail on a mistyped URL must not consume it. A blank URL is not checked here; it is reported as
        // missing below, after the secret, exactly as before.
        if ((!alreadyVerified && !VerifyBeforeWrite(basePath, args, verifier, args.Url, args.JavaPath))
            || !CheckTypesBeforeWrite(basePath, args, verifier, fullWrite: true)
            || !CheckCombinationsBeforeWrite(basePath, args, verifier, fullWrite: true))
        {
            return 1;
        }

        // An Ssh agent (#113) needs neither: the controller starts it over OpenSSH, so the installer writes an Ssh
        // config with a blank URL and secret.
        var ssh = args.Fields.ConnectionMode == ConnectionMode.Ssh;

        // Also before it: a run missing its URL or mode fails without consuming a --secret-file.
        if (!ssh && string.IsNullOrWhiteSpace(args.Url))
        {
            Console.Error.WriteLine("Error: --url is required in --silent mode.");
            return 1;
        }

        if (!ssh && args.Mode is null)
        {
            Console.Error.WriteLine("Error: --mode is required in --silent mode.");
            return 1;
        }

        // And the impersonation inputs, for the same reason; the secretless Ssh write below honours them too.
        string? impersonatePassword = null;
        if (args.Impersonate)
        {
            if (string.IsNullOrWhiteSpace(args.Username))
            {
                Console.Error.WriteLine("Error: --username is required with --impersonate in --silent mode.");
                return 1;
            }

            impersonatePassword = Environment.GetEnvironmentVariable(ImpersonatePasswordEnv);
            if (string.IsNullOrWhiteSpace(impersonatePassword))
            {
                Console.Error.WriteLine($"Error: env var {ImpersonatePasswordEnv} must be set with --impersonate in --silent mode.");
                return 1;
            }
        }

        if (ssh && (args.SecretArg is null || CliCommands.TrimQuoted(args.SecretArg).Length == 0) && args.SecretFile is null && args.SecretEnv is null)
        {
            return WriteSshConfig(basePath, args, verifier, impersonatePassword);
        }

        if (args.Mode is null)
        {
            Console.Error.WriteLine("Error: --mode is required with a secret in --silent mode.");
            return 1;
        }

        var secret = ResolveSecretInput(args.SecretArg, args.SecretFile, args.SecretEnv);

        if (string.IsNullOrWhiteSpace(secret))
        {
            Console.Error.WriteLine("Error: --secret, --secret-file, or --secret-env is required in --silent mode.");
            return 1;
        }

        if (impersonatePassword is not null)
        {
            return RunSilentImpersonated(basePath, secret, args, impersonatePassword, verifier);
        }

        try
        {
            // Only an Ssh write gets here without a URL: it is written blank, as WriteSshConfig writes it.
            SecretWriter.WriteConfig(basePath, secret, args.Mode.Value, args.Url ?? string.Empty,
                args.AgentName, args.JavaPath, args.Fields.DpapiScope ?? DpapiScope.Machine,
                args.Thumbprint, args.ServiceAccount, args.Fields);
        }
        catch (Exception ex) when (IsRefusedWrite(ex))
        {
            // A refused write (the config DACL for --service-account, a TPM or vault error, a config file that
            // cannot be replaced): stderr is lost by an EXE custom action, so the reason also goes to the event log.
            // Names options, never values.
            Console.Error.WriteLine($"Error: {ex.Message}");
            verifier.Record(ex.Message);
            return 1;
        }

        return ReportConfigWritten(basePath, args.Mode.Value);
    }

    // A silent Ssh write with no secret. The stored secret's scheme stays what it was (--mode when given), so a secret and a proxy
    // password already stored keep their protection and a later switch back to Inbound still finds the secret; a new
    // config gets DPAPI (machine scope), which needs no store, so the values the installer merges next (the proxy
    // password) are never written in plain text. An empty secret is never put in a store. --url is kept when given.
    // With --impersonate, the protected values (proxy and HTTP passwords, WebSocket headers) are protected as that
    // identity, exactly as a full write does: an identity-bound store must hold them under the account that reads them.
    private static int WriteSshConfig(string basePath, ParseState args, UpdateSecretVerifier verifier,
        string? impersonatePassword)
    {
        var (storedMode, storedScope) = SecretWriter.StoredProtection(basePath);
        var mode = args.Mode ?? storedMode ?? SecretMode.Dpapi;
        var scope = args.Fields.DpapiScope ?? storedScope ?? DpapiScope.Machine;
        try
        {
            if (impersonatePassword is null)
            {
                SecretWriter.WriteConfig(basePath, secret: null, mode, args.Url ?? string.Empty,
                    args.AgentName, args.JavaPath, scope, args.Thumbprint, args.ServiceAccount, args.Fields);
            }
            else
            {
                ImpersonationRunner.Run(args.Username!, impersonatePassword, asIdentity =>
                    SecretWriter.WriteConfig(basePath, secret: null, mode, args.Url ?? string.Empty,
                        args.AgentName, args.JavaPath, scope, args.Thumbprint, args.ServiceAccount, args.Fields,
                        asIdentity));
            }
        }
        catch (Exception ex) when (IsRefusedWrite(ex))
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            verifier.Record(ex.Message);
            return 1;
        }

        Console.WriteLine($"Configuration written to {Path.Combine(basePath, ConfigFileName)} (connection mode: Ssh, "
            + $"secret mode: {mode})");
        return 0;
    }

    // The username and password were checked by RunSilent, before the secret was resolved.
    private static int RunSilentImpersonated(string basePath, string secret, ParseState args, string password,
        UpdateSecretVerifier verifier)
    {
        try
        {
            ImpersonationRunner.Run(args.Username!, password, asIdentity =>
                SecretWriter.WriteConfig(basePath, secret, args.Mode!.Value, args.Url ?? string.Empty,
                    args.AgentName, args.JavaPath, args.Fields.DpapiScope ?? DpapiScope.Machine,
                    args.Thumbprint, args.ServiceAccount, args.Fields,
                    asIdentity));
        }
        catch (Exception ex) when (IsRefusedWrite(ex))
        {
            // A failed logon or a refused write: recorded as RunSilent records its own, since stderr is lost by an
            // EXE custom action. Names options, never values.
            Console.Error.WriteLine($"Error: {ex.Message}");
            verifier.Record(ex.Message);
            return 1;
        }

        return ReportConfigWritten(basePath, args.Mode!.Value);
    }

    // The account a --merge --impersonate runs as: silent takes the password from JAS_IMPERSONATE_PASSWORD, as a
    // silent full write does; otherwise it is prompted for. Null, with the reason written, when there is none.
    private static (string Username, string Password)? MergeImpersonationCredentials(ParseState args)
    {
        if (!args.Silent)
        {
            return InteractiveConfigPrompts.PromptImpersonationCredentials(args.Username);
        }

        if (string.IsNullOrWhiteSpace(args.Username))
        {
            Console.Error.WriteLine("Error: --username is required with --impersonate in --silent mode.");
            return null;
        }

        var password = Environment.GetEnvironmentVariable(ImpersonatePasswordEnv);
        if (string.IsNullOrWhiteSpace(password))
        {
            Console.Error.WriteLine($"Error: env var {ImpersonatePasswordEnv} must be set with --impersonate in --silent mode.");
            return null;
        }

        return (args.Username, password);
    }

    // A write the system refused rather than a bug: reported by message, not left to crash the command.
    private static bool IsRefusedWrite(Exception ex) =>
        ex is InvalidOperationException or IOException or UnauthorizedAccessException;

    // Shared success tail for the two non-interactive write paths.
    private static int ReportConfigWritten(string basePath, SecretMode mode)
    {
        var configPath = Path.Combine(basePath, ConfigFileName);
        Console.WriteLine($"Configuration written to {configPath} (mode: {mode})");
        WarnAboutMode(mode);
        return 0;
    }

    // Written, not refused: the mode is the operator's choice, but one that exposes the secret says so where they
    // chose it. The service repeats it at every start.
    private static void WarnAboutMode(SecretMode mode)
    {
        if (ServiceSettingsValidator.SecretModeWarning(mode) is { } warning)
        {
            Console.Error.WriteLine($"Warning: {warning}");
        }
    }

    // ─── Upgrade mode ────────────────────────────────────────────────────────

    // Distinguishes the three states RunUpgrade must react to: a present secret is preserved, no secret is
    // a safe repair-write, and an unreadable file is left alone (it may hold a secret we simply can't parse).
    private enum ConfigState { HasSecret, NoSecret, Unreadable }

    private static ConfigState InspectConfig(string basePath)
    {
        var configPath = Path.Combine(basePath, ConfigFileName);
        if (!File.Exists(configPath))
        {
            return ConfigState.NoSecret; // nothing to lose -> repair is safe
        }

        // Also a file the service reads but the writer refuses (a repeated key): the repair-write would fail, and
        // with it the upgrade, which must never fail over the existing config.
        if (InstalledConfig.TryReadJenkinsSection(basePath) is not { } section
            || SecretWriter.ConfigReadProblem(basePath) is not null)
        {
            return ConfigState.Unreadable;
        }

        // An Ssh-mode config (#113) has no secret by design: it is configured, and kept like one that has a secret.
        if (EnumNames.TryParse<ConnectionMode>(section[ConfigKeys.Mode], out var mode)
            && mode == ConnectionMode.Ssh)
        {
            return ConfigState.HasSecret;
        }

        return string.IsNullOrWhiteSpace(section[ConfigKeys.Secret]) ? ConfigState.NoSecret : ConfigState.HasSecret;
    }

    // ─── Grant-config mode ───────────────────────────────────────────────────
    // A repair that changes SERVICE_ACCOUNT reinstalls the service as the new account and re-grants the data
    // folder (grant-data-access), but writes no config: the kept file's DACL, and a Tpm secret's key, still name
    // the previous account, so the service could not read its own config. This gives both to the new account and
    // changes nothing else. The installer runs it only after the operator approved the change, and runs it again
    // with the previous account if the repair rolls back. The TPM key is given to the new account alone, not added
    // to as on an upgrade: the old account loses it like the file, and the rollback run gives it back. A failure
    // is an error here, unlike an upgrade: the account is known to change, so the service would start without
    // access to its secret.
    private static int RunGrantConfig(string basePath, ParseState args, UpdateSecretVerifier verifier)
    {
        if (args.Merge || args.Upgrade || args.SetDataDir is not null)
        {
            Console.Error.WriteLine($"Error: {UpdateSecretOptions.GrantConfigOption} cannot be combined with --merge, --upgrade or --set-data-dir. Nothing was written.");
            return 1;
        }

        if (string.IsNullOrWhiteSpace(args.ServiceAccount))
        {
            Console.Error.WriteLine($"Error: {UpdateSecretOptions.GrantConfigOption} needs --service-account. Nothing was written.");
            return 1;
        }

        var configPath = SecretWriter.ConfigPath(basePath);
        if (!File.Exists(configPath))
        {
            Console.WriteLine("No appsettings.json - nothing to grant.");
            return 0;
        }

        EventLogSourceInstaller.Ensure(EventLogSource, EventLogName);
        try
        {
            ConfigAclHardener.Harden(configPath, args.ServiceAccount);
            if (InstalledConfig.StoredSecretMode(InstalledConfig.TryReadJenkinsSection(basePath)) == SecretMode.Tpm)
            {
                TpmSecretProtector.ReplaceExistingKeyAccess(args.ServiceAccount);
            }
        }
        catch (InvalidOperationException ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            verifier.Record(ex.Message);
            return 1;
        }

        Console.WriteLine($"appsettings.json granted to {args.ServiceAccount}.");
        return 0;
    }

    private static int RunUpgrade(string basePath, ParseState args, UpdateSecretVerifier verifier)
    {
        // 0. Inspect first, and when the repair-write is coming, verify before anything touches the file:
        //    a failed verification promises "nothing was written", which normalizing first would break.
        //    Normalization preserves the secret and never changes this state, so inspecting early is equivalent.
        var state = InspectConfig(basePath);
        // A missing config is rebuilt below with the default data folder, while the installer's record and
        // grant-data-access keep the recorded one: the installer passes that folder (--set-data-dir) for this case.
        var rebuildsMissingConfig = state == ConfigState.NoSecret && !File.Exists(SecretWriter.ConfigPath(basePath));
        if (state == ConfigState.NoSecret)
        {
            // Pre-create the event source (SYSTEM, elevated): a verification failure is recorded there.
            EventLogSourceInstaller.Ensure(EventLogSource, EventLogName);
            if (rebuildsMissingConfig && args.SetDataDir is not null
                && DataDirArgumentProblem(args.SetDataDir, basePath) is { } dataDirectoryProblem)
            {
                Console.Error.WriteLine($"Error: --set-data-dir: {dataDirectoryProblem} Nothing was written.");
                verifier.Record($"--set-data-dir: {dataDirectoryProblem} Nothing was written.");
                return 1;
            }

            // The repair-write's type and combination checks too, for the same reason: a refused mistyped value
            // must leave the file as it was, not reconciled. RunSilent repeats them on the reconciled file.
            if (!VerifyBeforeWrite(basePath, args, verifier, args.Url, args.JavaPath)
                || !CheckTypesBeforeWrite(basePath, args, verifier, fullWrite: true)
                || !CheckCombinationsBeforeWrite(basePath, args, verifier, fullWrite: true))
            {
                return 1;
            }
        }

        // 1. Bring appsettings.json to the current format (a version 1 file becomes version 2, unknown keys are
        //    pruned). Missing keys are not added: a missing key is the release default (#190). Secret-agnostic —
        //    the stored secret is carried as it is. Best-effort: a normalize failure must not roll back the
        //    upgrade (the service still runs on whatever config is already on disk / its own defaults).
        try
        {
            var (upgraded, removed) = SecretWriter.NormalizeConfig(basePath);
            if (upgraded)
            {
                Console.WriteLine("Upgraded appsettings.json to format version " + ServiceSettings.CurrentVersion + ".");
            }
            foreach (var path in removed)
            {
                Console.WriteLine($"Removed obsolete setting: {path}");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                       or System.Text.Json.JsonException or InvalidOperationException)
        {
            Console.Error.WriteLine($"Warning: could not reconcile appsettings.json ({ex.Message}); continuing without changes.");
        }

        // 1b. The config kept below is re-granted to the account the upgrade installs the service as: the reconcile
        //     keeps the file's DACL, which names the previous account, so an upgrade that changes SERVICE_ACCOUNT
        //     left a service that cannot read its own config. A failure is an error, as on every config write.
        if (state != ConfigState.NoSecret && !string.IsNullOrWhiteSpace(args.ServiceAccount)
            && File.Exists(SecretWriter.ConfigPath(basePath)))
        {
            try
            {
                ConfigAclHardener.Harden(SecretWriter.ConfigPath(basePath), args.ServiceAccount);
                // The kept secret's TPM key, likewise: granted only to the account given when it was protected.
                if (InstalledConfig.StoredSecretMode(InstalledConfig.TryReadJenkinsSection(basePath)) == SecretMode.Tpm)
                {
                    try
                    {
                        TpmSecretProtector.GrantExistingKeyAccess(args.ServiceAccount);
                    }
                    catch (InvalidOperationException ex)
                    {
                        // Not fatal: with the account unchanged it already has the grant, and failing here would
                        // roll back an upgrade that worked before. A changed account is told at start what to do.
                        Console.Error.WriteLine($"Warning: {ex.Message}");
                        // Console output never reaches the MSI log: leave it where the operator will look.
                        EventLogSourceInstaller.Ensure(EventLogSource, EventLogName);
                        EventLogSourceInstaller.TryWriteError(
                            $"Upgrade: {ex.Message} If the service account changed, re-run update-secret --mode Tpm --service-account.");
                    }
                }
            }
            catch (InvalidOperationException ex)
            {
                // An EXE CA's console output never reaches the MSI log: record the reason where the installer reads it.
                Console.Error.WriteLine($"Error: {ex.Message}");
                EventLogSourceInstaller.Ensure(EventLogSource, EventLogName);
                verifier.Record(ex.Message);
                return 1;
            }
        }

        // 2. Decryption-free, identity-independent secret-presence check: only inspect the raw string.
        //    A present-but-undecryptable secret (User-DPAPI / TPM / Credential Manager under any identity)
        //    counts as present and is left alone. A broken/incorrect secret likewise keeps failing, as
        //    it did before the upgrade.
        switch (state)
        {
            case ConfigState.HasSecret:
                Console.WriteLine("Existing secret present — configuration preserved.");
                return 0;
            case ConfigState.Unreadable:
                // Do NOT repair-write over an unparseable file — it may hold a secret we cannot read.
                Console.Error.WriteLine("Warning: existing appsettings.json is unreadable — leaving it untouched. Fix or delete it, then re-run update-secret to repair.");
                return 0;
            default: // NoSecret (missing or parseable-empty): repair by writing from the supplied args.
                     // Fails when none were supplied, exactly as a fresh silent install with no secret fails.
                Console.WriteLine("No existing secret found — writing configuration from supplied arguments.");
                var written = RunSilent(basePath, args, verifier, alreadyVerified: true);
                return written == 0 && rebuildsMissingConfig && args.SetDataDir is not null
                    ? RunSetDataDir(basePath, args.SetDataDir, verifier)
                    : written;
        }
    }

    // ─── Interactive mode ─────────────────────────────────────────────────────

    // Stands in, in the checks before the prompts, for a value a prompt will supply: any string is well typed, and
    // this one is a valid agent name, so a stored invalid one does not refuse the run that prompts for its replacement.
    private const string PromptedValue = "(prompted)";

    private static int RunInteractive(string basePath, ParseState args, UpdateSecretVerifier verifier, TextReader input)
    {
        // Before any prompt: a proxy-credential combination the service would refuse is not worth typing a secret for.
        // The agent name and Java path are prompted for, so a stored mistyped or invalid one is judged after the
        // prompts, once it is known whether the operator replaced it.
        if (!CheckTypesBeforeWrite(basePath, args, verifier, fullWrite: true,
                agentName: args.AgentName ?? PromptedValue, javaPath: args.JavaPath ?? PromptedValue)
            || !CheckCombinationsBeforeWrite(basePath, args, verifier, fullWrite: true,
                agentName: args.AgentName ?? PromptedValue))
        {
            return 1;
        }

        TryReadExistingConfig(basePath,
            out var existingServer, out var existingAgentName, out var existingJavaPath, out var existingMode);

        var server = InteractiveConfigPrompts.PromptServer(args.Url, existingServer);
        if (server is null)
        {
            return 1;
        }

        var selectedMode = InteractiveConfigPrompts.PromptMode(args.Mode, existingMode);
        var agentName = InteractiveConfigPrompts.PromptText("Agent name", args.AgentName, existingAgentName, "hostname");
        var javaPath = InteractiveConfigPrompts.PromptText("Java path", args.JavaPath, existingJavaPath, "JAVA_HOME");

        // After the prompts and before anything is written - and before the secret, which is therefore the last
        // prompt: a run cancelled here must not have consumed a --secret-file (deleted once read), nor have had
        // the operator type a secret for a write that is not going to happen.
        if (args.SkipVerification)
        {
            var skipped = VerifiedOptionNames(server, javaPath);
            if (skipped.Length > 0)
            {
                Console.WriteLine(SkippedMessage(skipped));
            }
        }

        var verified = InteractiveConfigPrompts.VerifyWithRetry(
            verifier, server, javaPath, input, Console.Out, Console.Error, args.SkipVerification,
            args.SkipVerification ? null : ReachabilityRoute(basePath, args));
        if (!verified.Proceed)
        {
            return 1;
        }

        (server, javaPath) = (verified.Url, verified.JavaPath);

        // The prompted agent name and Java path, as the write will store them (a blank answer keeps the stored one).
        // A switch to Inbound is judged as the service will start it, which needs the URL and agent name just entered
        // (#113): a prompted replacement for an agent name Ssh never judged must stand in for the stored one.
        // Still before the secret prompt.
        if (!CheckTypesBeforeWrite(basePath, args, verifier, fullWrite: true, agentName, javaPath)
            || (args.Fields.ConnectionMode == ConnectionMode.Inbound
                && !CheckCombinationsBeforeWrite(basePath, args, verifier, fullWrite: true, url: server, agentName: agentName)))
        {
            return 1;
        }

        var secret = InteractiveConfigPrompts.PromptSecret(
            ResolveSecretInput(args.SecretArg, args.SecretFile, args.SecretEnv));
        if (secret is null)
        {
            return 1;
        }

        return WriteInteractiveConfig(basePath, secret, selectedMode, server, agentName, javaPath, args);
    }

    private static int WriteInteractiveConfig(string basePath,
        string secret, SecretMode selectedMode, string server,
        string? agentName, string? javaPath, ParseState args)
    {
        var configPath = Path.Combine(basePath, ConfigFileName);
        try
        {
            if (args.Impersonate)
            {
                var credentials = InteractiveConfigPrompts.PromptImpersonationCredentials(args.Username);
                if (credentials is null)
                {
                    return 1;
                }

                ImpersonationRunner.Run(credentials.Value.Username, credentials.Value.Password, asIdentity =>
                    SecretWriter.WriteConfig(basePath, secret, selectedMode, server, agentName, javaPath,
                        args.Fields.DpapiScope ?? DpapiScope.Machine, args.Thumbprint, args.ServiceAccount, args.Fields,
                        asIdentity));
            }
            else
            {
                SecretWriter.WriteConfig(basePath, secret, selectedMode, server, agentName, javaPath,
                    args.Fields.DpapiScope ?? DpapiScope.Machine, args.Thumbprint, args.ServiceAccount, args.Fields);
            }
        }
        catch (Exception ex) when (IsRefusedWrite(ex))
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return 1;
        }

        Console.WriteLine();
        Console.WriteLine($"Configuration saved to {configPath}");
        Console.WriteLine($"  Mode: {selectedMode}");
        Console.WriteLine($"  URL:  {ControllerUrl.WithoutUserInfo(server)}");
        WarnAboutMode(selectedMode);
        return 0;
    }

    // ─── Shared helpers ───────────────────────────────────────────────────────

    // Reads the existing appsettings.json so the interactive prompts can offer its values as defaults. A missing,
    // malformed (InvalidDataException) or unreadable file falls back to empty strings, and a config with no secret to
    // Dpapi; the mode is the scheme of the stored secret (dpapi:, tpm:, ...).
    internal static void TryReadExistingConfig(string basePath,
        out string existingServer, out string existingAgentName, out string existingJavaPath,
        out SecretMode existingMode)
    {
        var section = InstalledConfig.TryReadJenkinsSection(basePath);
        existingServer = section?[ConfigKeys.Url] ?? "";
        existingAgentName = section?[ConfigKeys.AgentName] ?? "";
        existingJavaPath = section?[ConfigKeys.Jvm.PathPath] ?? "";
        existingMode = InstalledConfig.StoredSecretMode(section) ?? SecretMode.Dpapi;
    }

    private static string? ResolveSecretInput(string? secretArg, string? secretFile, string? secretEnv)
    {
        if (secretArg is not null)
        {
            return secretArg;
        }

        // None of the messages below names the file or the variable (SecretInput): what was given is a pointer
        // to the secret.
        if (secretFile is not null)
        {
            if (!File.Exists(secretFile))
            {
                Console.Error.WriteLine("Error: --secret-file: the file does not exist.");
                return null;
            }

            if (!SecretInput.TryReadFile("--secret-file", secretFile, out var fromFile))
            {
                return null;
            }

            var secret = fromFile.Trim();
            try
            {
                File.Delete(secretFile);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Best-effort delete — the operation continues, but a plaintext secret is now left on disk,
                // so surface it: the caller should remove the file manually.
                Console.Error.WriteLine(
                    $"Warning: --secret-file: the file was read but could not be deleted ({ex.GetType().Name}). "
                    + "Delete it manually.");
            }

            return secret;
        }

        if (secretEnv is not null)
        {
            return SecretInput.TryReadVariable("--secret-env", secretEnv, refuseWhitespace: true, out var fromEnv)
                ? fromEnv
                : null;
        }

        return null;
    }

}
