// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The <c>purge</c> CLI command: removes the runtime data directory and the generated
/// <c>appsettings.json</c>.
/// <para>
/// A top-level verb rather than a flag on <c>update-secret</c>. It updates no secret — it deletes the config
/// and the data folder — and a destructive command must not be spelled as a modifier of an unrelated,
/// non-destructive one. The MSI's uninstall custom action invokes it; a manual (non-MSI) install has no
/// custom action to run the cleanup, so operators call it directly.
/// </para>
/// </summary>
internal static class PurgeCommand
{
    internal const string Name = "purge";

    /// <summary>
    /// Removes the secret from its stores and appsettings.json, and keeps the data directory. Run by the installer's
    /// rollback of a failed fresh install: what WriteConfig wrote must not outlive it (the next attempt would keep its
    /// values, and nothing is registered to uninstall), while the data folder may hold what was there before.
    /// </summary>
    internal const string ConfigOnlyOption = "--config-only";

    private const string UsageText = """
        Usage: JenkinsAsService purge

        Removes this installation's runtime data directory and appsettings.json.

        Windows Installer removes only files it installed. appsettings.json is written by a custom action
        and the data directory is created at runtime, so neither is a tracked MSI file and an uninstall
        cannot remove them on its own. The MSI runs this command for you; run it by hand after a manual
        (non-MSI) removal.

        DESTRUCTIVE and unprompted. Deletes, from the data directory:
          * the logs (agent.log / agent.clef)
          * the cached agent.jar and its integrity sidecars
          * the work\ tree - build workspaces and remoting state
        and appsettings.json, which may hold the (protected) agent secret. Copy out anything you need first.

        The data directory is read from appsettings.json, so a relocated Folders:Data is honoured.
        Paths that are not fully qualified, drive roots, and well-known system directories are refused.

        Options:
          --config-only           Remove the secret and appsettings.json only; keep the data directory
                                  (the installer's rollback of a failed fresh install)
          --help                  Show this help
        """;

    /// <summary>Runs the command. Returns a process exit code.</summary>
    internal static int Run(string[] args, string? basePath = null)
    {
        if (CliCommands.WantsHelp(args))
        {
            Console.WriteLine(UsageText);
            return 0;
        }

        // Only --config-only: a mistyped option must not fall through to the full purge, which deletes the data folder.
        // Named by position, never echoed (CliOptionParser): a misplaced secret must not reach the log.
        var options = args.Skip(args.Length > 0 && args[0] == Name ? 1 : 0).Select(CliCommands.TrimQuoted).ToArray();
        for (var i = 0; i < options.Length; i++)
        {
            if (options[i] != ConfigOnlyOption)
            {
                Console.Error.WriteLine(CliOptionParser.Unrecognised(i + 1));
                return 1;
            }
        }

        basePath ??= AppContext.BaseDirectory;

        // StopServices returns at SERVICE_STOPPED, while the service process can still be shutting down and
        // holding its log and this executable. Deleting under it fails, and the installer then reports a
        // reboot (3010) to remove JenkinsAsService.exe; seen on the ARM64 CI runner.
        WaitForOtherInstancesToExit(SiblingExitTimeout, Console.WriteLine);

        var configOnly = options.Length > 0;

        // Read everything needed BEFORE anything is deleted. The config is both the map (where the data
        // directory is, which store holds the secret) and one of the things being removed.
        var settings = ReadSettings(basePath);

        var outcome = SecretPurger.Purge(settings.Secret.Mode, settings.Secret.Payload, Console.WriteLine);
        var failedStore = settings.Secret.Mode;

        // The protected settings (proxy password, WebSocket headers, HTTP Basic password) each carry their own scheme
        // (#190); only the pointer schemes keep a value outside the config.
        foreach (var setting in ProtectedSetting.All)
        {
            var stored = SecretReference.Parse(settings.Protected?.GetValueOrDefault(setting.Path));
            if (stored is { IsEmpty: false, Mode: SecretMode.EnvironmentVariable or SecretMode.CredentialManager }
                && SecretPurger.PurgeProtected(setting, stored.Mode, stored.Payload, Console.WriteLine)
                == SecretStoreOutcome.Failed)
            {
                outcome = SecretStoreOutcome.Failed;
                failedStore = stored.Mode;
            }
        }

        UninstallCleanup.Purge(basePath, DataPaths.ComputeDataDirectory(settings.DataDirectory), Console.WriteLine,
            keepDataDirectory: configOnly);

        if (outcome == SecretStoreOutcome.Failed)
        {
            // Said once more at the end, because by now it has scrolled past several lines of file deletions
            // and it is the only part of the uninstall that leaves something behind for a human to do.
            Console.WriteLine(
                $"WARNING: the secret could not be removed from its {failedStore} store and is still on this machine.");
        }

        // Still 0: the custom action runs with Return="ignore" and a failed secret removal must not fail the
        // uninstall. The exit code is for humans and scripts invoking this directly after a manual removal.
        return outcome == SecretStoreOutcome.Failed ? SecretPurgeIncompleteExitCode : 0;
    }

    /// <summary>
    /// Non-zero, but distinct from a general error: everything else was removed and only the external secret
    /// store survived. A script can treat it as "needs attention" without treating it as "purge did nothing".
    /// </summary>
    internal const int SecretPurgeIncompleteExitCode = 2;

    internal static readonly TimeSpan SiblingExitTimeout = TimeSpan.FromSeconds(15);

    /// <summary>
    /// Waits, up to <paramref name="timeout"/> in total, for other processes started from this executable (the
    /// stopped service on its way out) to exit. Returns how many were still running at the end.
    /// </summary>
    internal static int WaitForOtherInstancesToExit(TimeSpan timeout, Action<string> log)
    {
        var self = Environment.ProcessPath;
        if (string.IsNullOrEmpty(self))
        {
            return 0;
        }

        var deadline = DateTime.UtcNow + timeout;
        var stillRunning = 0;
        using var current = System.Diagnostics.Process.GetCurrentProcess();
        foreach (var process in System.Diagnostics.Process.GetProcessesByName(Path.GetFileNameWithoutExtension(self)))
        {
            using (process)
            {
                try
                {
                    if (process.Id == current.Id || !IsSameImage(process, self))
                    {
                        continue;
                    }

                    var left = deadline - DateTime.UtcNow;
                    if (left <= TimeSpan.Zero || !process.WaitForExit(left))
                    {
                        stillRunning++;
                    }
                }
                catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception
                                              or NotSupportedException)
                {
                    // Exited meanwhile, or not ours to inspect: nothing to wait for.
                }
            }
        }

        if (stillRunning > 0)
        {
            log($"{stillRunning} other {Path.GetFileName(self)} process(es) still running; files they hold may stay behind.");
        }

        return stillRunning;
    }

    // A process on its way out can refuse to list its modules (ERROR_PARTIAL_COPY); one of the same name is then
    // waited for rather than skipped, since an exiting service is exactly what is being waited for.
    private static bool IsSameImage(System.Diagnostics.Process process, string self)
    {
        try
        {
            return string.Equals(process.MainModule?.FileName, self, StringComparison.OrdinalIgnoreCase);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return true;
        }
    }

    /// <summary>What the purge needs out of the config before it deletes it.</summary>
    // Protected: each ProtectedSetting's stored value (the pointer, under the pointer modes), by key.
    private readonly record struct PurgeSettings(SecretReference Secret, string? DataDirectory,
        IReadOnlyDictionary<string, string?>? Protected);

    /// <summary>
    /// Reads the data directory and the secret's storage details. An operator who moved
    /// <c>Folders:Data</c> must have <em>their</em> directory removed, not the default, and for the
    /// pointer-style secret modes <c>Secret</c> names the environment variable or credential target.
    /// A missing or unreadable config falls back to defaults, which is where those artifacts would be anyway.
    /// </summary>
    private static PurgeSettings ReadSettings(string basePath)
    {
        var jenkins = InstalledConfig.TryReadJenkinsSection(
            basePath,
            error => Console.WriteLine(
                $"{error} Using defaults. A secret held outside the config may need removing by hand."));

        if (jenkins is null)
        {
            return default;
        }

        return new PurgeSettings(
            SecretReference.Parse(jenkins[ConfigKeys.Secret]),
            jenkins[ConfigKeys.Folders.DataPath],
            ProtectedSetting.All.ToDictionary(setting => setting.Path, setting => jenkins[setting.Path]));
    }
}
