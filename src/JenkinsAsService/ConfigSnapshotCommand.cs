// Copyright (c) 2024 All rights reserved

using System.Security.AccessControl;

namespace JenkinsAsService;

/// <summary>
/// The <c>config-snapshot</c> CLI command: the installer's undo for <c>appsettings.json</c>.
/// <para>
/// The config is written by custom actions, not installed as a tracked file, so a failed install or upgrade would
/// otherwise leave whatever the write chain got to: a fresh install's half-written config, or an upgrade's config
/// already reconciled to the new schema while rollback puts the old binaries back. Before the first write the
/// installer runs <c>--save</c>, which copies the config (byte for byte, under its own DACL, since it may hold the
/// secret) or, when there is none, leaves a marker saying so. The rollback runs <c>--restore</c>: the copy goes back,
/// or, when there was no config, what the install wrote is purged as <c>purge --config-only</c> does (secret store
/// included). With neither, nothing was saved and nothing is touched. A successful install runs <c>--discard</c>.
/// </para>
/// <para>
/// A restore puts back the file only. Under the pointer modes the store the old config names may hold what the
/// failed install wrote; the next install or <c>update-secret</c> writes it again.
/// </para>
/// </summary>
internal static class ConfigSnapshotCommand
{
    internal const string Name = "config-snapshot";

    internal const string SaveOption = "--save";
    internal const string RestoreOption = "--restore";
    internal const string DiscardOption = "--discard";

    /// <summary>The copy of the config taken before the install wrote it.</summary>
    internal static readonly string SnapshotFileName = ConfigKeys.FileName + ".install-snapshot";

    /// <summary>Says that there was no config before the install, so a rollback removes the one it wrote.</summary>
    internal static readonly string NoConfigMarkerFileName = ConfigKeys.FileName + ".install-none";

    private const string UsageText = """
        Usage: JenkinsAsService config-snapshot --save | --restore | --discard

        The installer's undo for appsettings.json; not needed by hand.

          --save       Copy appsettings.json aside (or record that there is none) before an install writes it
          --restore    Put the copy back; with none recorded, remove what the install wrote (purge --config-only)
          --discard    Delete the copy and the record (the install succeeded)
          --help       Show this help
        """;

    /// <summary>Runs the command. Returns a process exit code.</summary>
    internal static int Run(string[] args, string? basePath = null)
    {
        if (CliCommands.WantsHelp(args))
        {
            Console.WriteLine(UsageText);
            return 0;
        }

        basePath ??= AppContext.BaseDirectory;
        var options = args.Skip(1).Select(CliCommands.TrimQuoted).ToArray();
        if (options.Length != 1)
        {
            Console.Error.WriteLine($"{Name}: exactly one of {SaveOption}, {RestoreOption} or {DiscardOption} is required.");
            return 1;
        }

        try
        {
            switch (options[0].ToLowerInvariant())
            {
                case SaveOption:
                    Save(basePath);
                    return 0;
                case RestoreOption:
                    return Restore(basePath);
                case DiscardOption:
                    Discard(basePath);
                    return 0;
                default:
                    Console.Error.WriteLine($"{Name}: unknown option '{options[0]}'.");
                    return 1;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"{Name}: {ex.Message}");
            return 1;
        }
    }

    internal static void Save(string basePath)
    {
        // A copy a crashed earlier attempt left behind is not this install's starting point.
        Discard(basePath);

        var configPath = Path.Join(basePath, ConfigKeys.FileName);
        if (!File.Exists(configPath))
        {
            File.WriteAllBytes(Path.Join(basePath, NoConfigMarkerFileName), []);
            Console.WriteLine("No config to save; a rollback removes the one this install writes.");
            return;
        }

        // Under the config's own DACL, never the folder's inherited one: the copy holds everything the config does.
        FileSecurity? security = OperatingSystem.IsWindows()
            ? new FileInfo(configPath).GetAccessControl(AccessControlSections.Access)
            : null;
        ConfigFileWriter.WriteBytes(Path.Join(basePath, SnapshotFileName), File.ReadAllBytes(configPath), security);
        Console.WriteLine($"Saved {configPath}.");
    }

    internal static int Restore(string basePath)
    {
        var configPath = Path.Join(basePath, ConfigKeys.FileName);
        var snapshotPath = Path.Join(basePath, SnapshotFileName);
        var markerPath = Path.Join(basePath, NoConfigMarkerFileName);

        if (File.Exists(snapshotPath))
        {
            FileSecurity? security = OperatingSystem.IsWindows()
                ? new FileInfo(snapshotPath).GetAccessControl(AccessControlSections.Access)
                : null;
            ConfigFileWriter.WriteBytes(configPath, File.ReadAllBytes(snapshotPath), security);
            Console.WriteLine($"Restored {configPath} as it was before the install.");
            Discard(basePath);
            return 0;
        }

        if (File.Exists(markerPath))
        {
            var exitCode = PurgeCommand.Run([PurgeCommand.Name, PurgeCommand.ConfigOnlyOption], basePath);
            File.Delete(markerPath);
            return exitCode;
        }

        Console.WriteLine("No snapshot was taken; the config is left as it is.");
        return 0;
    }

    internal static void Discard(string basePath)
    {
        File.Delete(Path.Join(basePath, SnapshotFileName));
        File.Delete(Path.Join(basePath, NoConfigMarkerFileName));
    }
}
