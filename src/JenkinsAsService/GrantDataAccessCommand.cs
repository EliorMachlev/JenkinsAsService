// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The <c>grant-data-access</c> CLI command: gives the runtime data directory its own DACL (SYSTEM and
/// Administrators full control, the service account Modify, nothing inherited; see <see cref="DataDirectoryAcl"/>). A verb because the MSI invokes it as an EXE custom action (see the installer .wixproj), and
/// because an operator needs it after a manual install or after changing the service identity by hand.
/// </summary>
internal static class GrantDataAccessCommand
{
    internal const string Name = "grant-data-access";

    private const string UsageText = """
        Usage: JenkinsAsService grant-data-access --path <directory> --account <account>

        Gives <directory> a DACL of its own - SYSTEM and Administrators full control, <account>
        Modify, inherited by its files and subfolders - and creates the agent's work\ folder in it, with remoting's internal folder (Agent:InternalDir,
        default remoting) inside, which Agent:FailIfWorkDirIsMissing expects to exist.

        The runtime data directory is the writable half of the install: agent.jar and its integrity
        sidecars, the logs, the secret file and the agent -workDir all live there, while the install
        folder stays read-only so a pipeline running as the agent cannot overwrite the service binary.

        Nothing is inherited from the parent folder: %ProgramData% lets every local user create files
        there, which in the data folder would let them plant content the agent loads. Existing files and
        folders that inherit lose those entries too. A link at <directory>, a drive root or a system
        folder is refused. Re-running is safe: the DACL is replaced, not added to.

        Options:
          --path <directory>      Directory to grant access to (default: the configured data directory)
          --account <account>     Account to grant, e.g. "NT SERVICE\\Jenkins"
          --help                  Show this help
        """;

    /// <summary>Runs the command. Returns a process exit code.</summary>
    internal static int Run(string[] args, string? basePath = null) =>
        CliOptionParser.RunParsed(args, UsageText, ParseArguments, parsed => parsed.Error,
            parsed => Grant(parsed.Path, parsed.Account!, basePath ?? AppContext.BaseDirectory));

    private static int Grant(string? path, string account, string basePath)
    {
        var config = InstalledConfig.TryReadJenkinsSection(
            basePath,
            error => Console.WriteLine($"{error} Using the default data directory and internal folder."));

        // Honours a relocated Agent:DataDirectory the same way purge does.
        path ??= DataPaths.ComputeDataDirectory(config?[ConfigKeys.Agent.DataDirectoryPath]);

        if (!DataDirectoryAcl.Grant(path, account, Console.WriteLine))
        {
            return 1;
        }

        return CreateWorkDirectory(path, config?[ConfigKeys.Agent.InternalDirPath]) ? 0 : 1;
    }

    /// <summary>
    /// Creates the agent work folder, and remoting's internal folder in it (<c>Agent:InternalDir</c>, default
    /// <c>remoting</c>), under the granted directory, so both exist (with the inherited grant) before the first
    /// start: with <c>Agent:FailIfWorkDirIsMissing</c> on, the service will not create the work folder and
    /// remoting refuses to start when either is missing. An invalid configured name is left to the service's
    /// own validation, which reports it; the work folder is still created.
    /// </summary>
    internal static bool CreateWorkDirectory(string dataDirectory, string? internalDir)
    {
        try
        {
            var workDirectory = Directory.CreateDirectory(DataPaths.ComputeWorkDirectory(dataDirectory)).FullName;
            if (AgentRemotingOptions.IsValidInternalDir(internalDir))
            {
                Directory.CreateDirectory(Path.Join(workDirectory, AgentRemotingOptions.EffectiveInternalDir(internalDir)));
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            Console.WriteLine($"Error: could not create the work folder under the --path directory: {ex.Message}");
            return false;
        }
    }

    /// <summary>Short aliases for this command's options (<c>--p</c>, <c>--a</c>).</summary>
    internal static readonly CliAliases Aliases = new(["--path", "--account"]);

    /// <summary>
    /// Parses <c>--path</c> and <c>--account</c>. The account has no default: falling back to a built-in
    /// name would grant the wrong identity on any install that overrode SERVICE_ACCOUNT.
    /// </summary>
    internal static (string? Path, string? Account, string? Error) ParseArguments(string[] args)
    {
        var (values, error) = CliOptionParser.ParseValues(args, Name, Aliases, "--path", "--account");
        if (values is null)
        {
            return (null, null, error);
        }

        var path = UpdateSecretCommand.SanitizePathArgument(values.GetValueOrDefault("--path"));
        var account = values.TryGetValue("--account", out var given) ? CliCommands.TrimQuoted(given) : null;

        return string.IsNullOrWhiteSpace(account)
            ? (null, null, "Error: --account is required.")
            : (path, account, null);
    }
}
