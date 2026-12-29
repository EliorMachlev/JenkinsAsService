// Copyright (c) 2024 All rights reserved

using System.ComponentModel;

namespace JenkinsAsService;

/// <summary>
/// The <c>sshd-config-report</c> CLI command: the SYSTEM side of <see cref="SshdSystemCheck"/>. Reads sshd's effective
/// config for one account and sends it to the <c>setup-ssh</c> run that is waiting on the named pipe. It takes no
/// path: it runs System32's sshd on %ProgramData%\ssh\sshd_config, and connects to a pipe of that check only.
/// </summary>
internal static class SshdConfigReportCommand
{
    internal const string Name = "sshd-config-report";
    internal const string PipeOption = "--pipe";
    internal const string UserOption = "--user";

    private const string UsageText = """
        Usage: JenkinsAsService sshd-config-report --pipe <name> --user <hex>

        Sends sshd's effective configuration for an account to the setup-ssh run that is waiting for it. Changes
        nothing. setup-ssh starts it as SYSTEM; there is no reason to run it by hand.

        Options:
          --pipe <name>           The waiting run's pipe
          --user <hex>            The account, as in sshd_config's Match User, in hexadecimal UTF-8
          --help                  Show this help
        """;

    private static readonly CliAliases Aliases = new([], [PipeOption, UserOption]);

    /// <summary>Runs the command. Returns a process exit code.</summary>
    /// <param name="args">The command line, verb included.</param>
    internal static int Run(string[] args) =>
        CliOptionParser.RunParsed(args, UsageText, ParseArguments, parsed => parsed.Error, parsed =>
        {
            var host = new WindowsSshHost();
            var configPath = Path.Join(host.ConfigDirectory, SshSetup.SshdConfigFileName);
            try
            {
                SshdSystemCheck.Reply(parsed.Pipe, () => Read(host, configPath, parsed.User));
                return 0;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.TimeoutException)
            {
                Console.Error.WriteLine($"Error: no setup-ssh run is waiting for the answer: {ex.Message}");
                return 1;
            }
        });

    private static (string? Effective, string? Error) Read(WindowsSshHost host, string configPath, string user)
    {
        try
        {
            SecurityPrivileges.KeepOnly(SshdSystemCheck.Privileges);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
        {
            return (null, $"the privileges sshd does not need could not be given up: {ex.Message}");
        }

        return (host.EffectiveConfig(configPath, user, out var error), error);
    }

    internal static (string Pipe, string User, string? Error) ParseArguments(string[] args)
    {
        var (values, error) = CliOptionParser.ParseValues(args, Name, Aliases, PipeOption, UserOption);
        if (values is null)
        {
            return (string.Empty, string.Empty, error);
        }

        var pipe = values.GetValueOrDefault(PipeOption, string.Empty);
        var user = SshdSystemCheck.DecodeUser(values.GetValueOrDefault(UserOption, string.Empty));
        return (pipe, user ?? string.Empty, !SshdSystemCheck.IsPipeName(pipe) ? $"Error: {PipeOption} is not the name of a setup-ssh check."
            : user is null ? $"Error: {UserOption} is not a usable account name."
            : null);
    }
}
