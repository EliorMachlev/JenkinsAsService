// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The <c>service-snapshot</c> CLI command: the installer's undo for <c>register-service</c>, as
/// <see cref="ConfigSnapshotCommand"/> is for the config. <c>--save</c> records the registration before the install
/// changes it (or that there was none), the rollback's <c>--restore</c> puts it back (or deletes the service the
/// install created), and a successful install's <c>--discard</c> removes the record.
/// </summary>
internal static class ServiceSnapshotCommand
{
    internal const string Name = "service-snapshot";

    /// <summary>The registration before the install, beside the exe; holds no secret (an account name and a path).</summary>
    internal const string SnapshotFileName = "service.install-snapshot";

    /// <summary>The file's content when there was no service: a restore deletes the one the install created.</summary>
    internal const string NoServiceContent = "none";

    private const string UsageText = """
        Usage: JenkinsAsService service-snapshot --save | --restore | --discard

        The installer's undo for register-service; not needed by hand.

          --save       Record the service registration (or that there is none) before an install changes it
          --restore    Put the recorded registration back; with none recorded, delete the service
          --discard    Delete the record (the install succeeded)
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
        if (options.Length != 1 || options[0].ToLowerInvariant() is not ("--save" or "--restore" or "--discard"))
        {
            Console.Error.WriteLine($"{Name}: exactly one of --save, --restore or --discard is required.");
            return 1;
        }

        var path = Path.Join(basePath, SnapshotFileName);
        try
        {
            switch (options[0].ToLowerInvariant())
            {
                case "--discard":
                    File.Delete(path);
                    return 0;
                case "--save" when OperatingSystem.IsWindows():
                    var state = ServiceRegistration.Query(ServiceLifecycle.ServiceName);
                    File.WriteAllText(path, state?.ToJson() ?? NoServiceContent);
                    Console.WriteLine(state is null
                        ? "No service registered; a rollback deletes the one this install creates."
                        : "Saved the service registration.");
                    return 0;
                case "--restore" when OperatingSystem.IsWindows():
                    return Restore(path);
                default:
                    Console.Error.WriteLine($"{Name} needs Windows.");
                    return 1;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            Console.Error.WriteLine($"{Name}: {ex.Message}");
            return 1;
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static int Restore(string path)
    {
        if (!File.Exists(path))
        {
            Console.WriteLine("No snapshot was taken; the service is left as it is.");
            return 0;
        }

        var content = File.ReadAllText(path).Trim();
        ServiceRegistration.State? previous = null;
        if (content != NoServiceContent && (previous = ServiceRegistration.State.FromJson(content)) is null)
        {
            Console.Error.WriteLine($"{Name}: the snapshot is damaged; the service is left as it is.");
            return 1;
        }

        var ok = ServiceRegistration.Restore(ServiceLifecycle.ServiceName, previous, ServiceCommandLog.For(_ => { }));
        File.Delete(path);
        return ok ? 0 : 1;
    }
}
