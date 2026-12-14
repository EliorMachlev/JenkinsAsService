// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The <c>unregister-service</c> CLI command: deletes the service. The MSI runs it on a real uninstall only, never
/// when an upgrade removes the old product, so the registration (and a password Windows stored) survives upgrades.
/// </summary>
internal static class UnregisterServiceCommand
{
    internal const string Name = "unregister-service";

    private const string UsageText = """
        Usage: JenkinsAsService unregister-service

        Deletes the Jenkins service. A service that is still running is deleted once it stops. A service that
        does not exist is not an error.

        The MSI runs it on uninstall (not on upgrade); there is no reason to run it by hand.

        Options:
          --help                  Show this help
        """;

    /// <summary>Runs the command. Returns a process exit code.</summary>
    internal static int Run(string[] args) =>
        CliOptionParser.RunParsed(args, UsageText, ParseArguments, error => error, _ =>
        {
            if (!OperatingSystem.IsWindows())
            {
                Console.Error.WriteLine($"{Name} needs Windows.");
                return 1;
            }

            return ServiceRegistration.Delete(ServiceLifecycle.ServiceName, ServiceCommandLog.For(WriteToEventLog)) ? 0 : 1;
        });

    /// <summary>The error for an unexpected argument, or null: the command takes none.</summary>
    internal static string? ParseArguments(string[] args) =>
        args.Skip(args.Length > 0 && args[0] == Name ? 1 : 0).Any()
            ? CliOptionParser.Unrecognised(1)
            : null;

    private static void WriteToEventLog(string message) =>
        EventLogSourceInstaller.TryWriteError($"{Name} failed. {message}");
}
