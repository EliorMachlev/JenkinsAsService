// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The <c>register-service</c> CLI command: creates the service, or updates the existing registration in place
/// (see <see cref="ServiceRegistration"/>). The MSI runs it on install, upgrade and repair in place of
/// ServiceInstall, so an upgrade no longer deletes the service and a password-based account keeps its stored
/// password.
/// </summary>
internal static class RegisterServiceCommand
{
    internal const string Name = "register-service";

    internal const string AccountOption = "--account";
    internal const string PasswordOption = "--password";
    internal const string RollbackOption = "--rollback";

    private const string UsageText = """
        Usage: JenkinsAsService register-service [--account <account>] [--password <password>] [--rollback]

        Registers this executable as the Jenkins service: creates it when it does not exist, otherwise updates
        its path, start type (automatic) and display name in place.

        The account is changed only when it differs from the one the service logs on as. An unchanged account
        keeps the password Windows stored for it; a password given replaces it. A new account that needs a
        password (not NT SERVICE\..., NT AUTHORITY\..., LocalSystem or a gMSA ending in $) must be given one,
        or nothing is changed and the command exits 1.

        The MSI runs it on install, upgrade and repair; the account is changed there only by an approved repair.

        Options:
          --account <account>     Account to log on as (default: NT SERVICE\Jenkins)
          --password <password>   Its password; empty or omitted keeps the stored one
          --rollback              Installer use: register a password-based account even without its password
          --help                  Show this help
        """;

    internal sealed record Options(string Account, string? Password, bool Rollback, string? Error);

    /// <summary>Runs the command. Returns a process exit code.</summary>
    /// <param name="args">The command line, verb included.</param>
    /// <param name="recordFailure">Where a failure is recorded besides stderr; the Application event log when null.</param>
    internal static int Run(string[] args, Action<string>? recordFailure = null) =>
        CliOptionParser.RunParsed(args, UsageText, ParseArguments, parsed => parsed.Error,
            parsed => Execute(parsed, recordFailure ?? WriteToEventLog), TakesValue);

    private static bool TakesValue(string arg) => arg is AccountOption or PasswordOption;

    /// <summary>Parses the options. Each value option takes the next argument, whatever it is.</summary>
    internal static Options ParseArguments(string[] args)
    {
        string? account = null;
        string? password = null;
        var rollback = false;
        for (var i = args.Length > 0 && args[0] == Name ? 1 : 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case RollbackOption:
                    rollback = true;
                    break;
                case AccountOption or PasswordOption when i + 1 >= args.Length:
                    return new Options(string.Empty, null, false, CliOptionParser.MissingValue(args[i]));
                case AccountOption:
                    account = CliCommands.TrimQuoted(args[++i]);
                    break;
                case PasswordOption:
                    // Not trimmed beyond the quoting: spaces may be part of a password.
                    password = args[++i] is var value && value.Length >= 2 && value[0] == '"' && value[^1] == '"'
                        ? value[1..^1]
                        : value;
                    break;
                default:
                    return new Options(string.Empty, null, false, CliOptionParser.Unrecognised(i));
            }
        }

        return new Options(
            string.IsNullOrWhiteSpace(account) ? DefaultAccount : account,
            string.IsNullOrEmpty(password) ? null : password,
            rollback,
            null);
    }

    /// <summary>The account when none is given: the virtual account of the installer's service name.</summary>
    internal const string DefaultAccount = AccountSid.VirtualServicePrefix + ServiceLifecycle.ServiceName;

    private static int Execute(Options options, Action<string> recordFailure)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine($"{Name} needs Windows.");
            return 1;
        }

        var exePath = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exePath))
        {
            Console.Error.WriteLine("Error: the path of this executable is unknown.");
            return 1;
        }

        return ServiceRegistration.Register(
            ServiceLifecycle.ServiceName, exePath, options.Account, options.Password, options.Rollback,
            ServiceCommandLog.For(recordFailure))
            ? 0
            : 1;
    }

    private static void WriteToEventLog(string message) =>
        EventLogSourceInstaller.TryWriteError($"{Name} failed. {message}");
}
