// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The <c>wait-for-exit</c> CLI command: waits for other processes started from this executable (the stopped
/// service on its way out) to exit. The MSI runs it on every removal of the product, upgrades included, between
/// StopServices and RemoveFiles: StopServices returns at SERVICE_STOPPED while the process can still be shutting
/// down and holding this executable, and RemoveFiles then schedules the delete for a reboot (exit 3010).
/// <see cref="PurgeCommand"/> waits the same way, but it does not run when an upgrade removes the old product.
/// A verb of its own rather than a purge option, so it can never delete anything.
/// </summary>
internal static class WaitForExitCommand
{
    internal const string Name = "wait-for-exit";

    private const string UsageText = """
        Usage: JenkinsAsService wait-for-exit

        Waits up to 15 seconds for other running copies of this executable (the service, after it reported
        stopped) to exit, so the installer can remove the files they hold. Changes nothing. Always exits 0.

        The MSI runs it on uninstall and upgrade; there is no reason to run it by hand.

        Options:
          --help                  Show this help
        """;

    /// <summary>Runs the command. Returns a process exit code.</summary>
    /// <param name="args">The command line, verb included.</param>
    internal static int Run(string[] args) =>
        CliOptionParser.RunParsed(args, UsageText, ParseArguments, error => error, _ =>
        {
            PurgeCommand.WaitForOtherInstancesToExit(PurgeCommand.SiblingExitTimeout, Console.WriteLine);
            return 0;
        });

    /// <summary>The error for an unexpected argument, or null: the command takes none.</summary>
    internal static string? ParseArguments(string[] args) =>
        args.Skip(args.Length > 0 && args[0] == Name ? 1 : 0).FirstOrDefault() is { } extra
            ? $"Unknown argument '{extra}'. Run '{Name} --help' for usage."
            : null;
}
