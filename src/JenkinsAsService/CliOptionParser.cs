// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The argument handling the CLI verbs share: the help / parse / report-or-run prologue, the walk for a verb whose
/// options each take one value (<c>grant-data-access</c>, <c>configure-recovery</c>), and the wording of the two
/// errors every parser reports.
/// <para>
/// Errors name the option or the argument's position, never the argument itself: an unrecognised token is as likely
/// to be a misplaced value (a secret given without its option) as a misspelled option.
/// </para>
/// </summary>
internal static class CliOptionParser
{
    /// <summary>The error for an option given as the last argument, with no value after it.</summary>
    internal static string MissingValue(string option) => $"Error: {option} requires a value.";

    /// <summary>The error for an argument that is not an option this verb knows, by position.</summary>
    internal static string Unrecognised(int position) => $"Error: argument {position} is not a recognised option.";

    /// <summary>
    /// Prints <paramref name="usage"/> and returns 0 when help was asked for; otherwise parses the arguments, and
    /// either prints the parse error to stderr and returns 1 or hands the result to <paramref name="run"/>.
    /// </summary>
    /// <param name="args">The command line, verb included.</param>
    /// <param name="usage">The verb's help text.</param>
    /// <param name="parse">The verb's parser.</param>
    /// <param name="errorOf">The parse error in a parser's result, or null when it parsed.</param>
    /// <param name="run">The verb itself, given a result that parsed.</param>
    /// <param name="takesValue">Passed to <see cref="CliCommands.WantsHelp"/>.</param>
    internal static int RunParsed<T>(string[] args, string usage, Func<string[], T> parse, Func<T, string?> errorOf,
        Func<T, int> run, Func<string, bool>? takesValue = null)
    {
        if (CliCommands.WantsHelp(args, takesValue))
        {
            Console.WriteLine(usage);
            return 0;
        }

        var parsed = parse(args);
        if (errorOf(parsed) is { } error)
        {
            Console.Error.WriteLine(error);
            return 1;
        }

        return run(parsed);
    }

    /// <summary>
    /// Reads the value of each of <paramref name="options"/> (long names or their <paramref name="aliases"/>; the
    /// last occurrence wins) from a command line in which every option takes exactly one value. The verb is skipped
    /// wherever it appears. An option with no value after it, or any other argument, is an error.
    /// </summary>
    internal static (IReadOnlyDictionary<string, string>? Values, string? Error) ParseValues(
        string[] args, string verb, CliAliases aliases, params string[] options)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i < args.Length; i++)
        {
            var option = aliases.Resolve(args[i]);
            if (option == verb)
            {
                continue;
            }

            if (!options.Contains(option, StringComparer.Ordinal))
            {
                return (null, Unrecognised(i));
            }

            if (i + 1 >= args.Length)
            {
                return (null, MissingValue(option));
            }

            values[option] = args[++i];
        }

        return (values, null);
    }
}
