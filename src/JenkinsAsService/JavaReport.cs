// Copyright (c) 2024 All rights reserved

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.RegularExpressions;

namespace JenkinsAsService;

/// <summary>
/// What the agent's JVM runs with, logged once per service start when <c>Logging:Level</c> is <c>Verbose</c> (#190):
/// every JVM flag (<c>-XX:+PrintFlagsFinal</c>) and the JVM's own settings (<c>-XshowSettings:all</c>). Both print and
/// exit, so they come from a second, short-lived java.exe given the agent's JVM options and environment.
/// <para>
/// The JVM prints the value of every option it was given, credentials included. Only lines of a known form are logged,
/// and a value that came from an option or could hold a credential is hidden.
/// </para>
/// </summary>
internal static partial class JavaReport
{
    internal const string FlagsGroup = "JVM flags";

    /// <summary>How long java.exe may take before it is killed: a <c>-version</c> run takes about a second.</summary>
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    private const string Hidden = SecretRedactor.Replacement;
    private const string PropertyGroup = "Property settings";
    private const string JarOption = "-jar";
    private const string PropertyOption = "-D";

    private static readonly string[] ReportOptions = ["-XX:+PrintFlagsFinal", "-XshowSettings:all", "-version"];

    // Options that would act on something the running agent uses (a port, a log or archive file, the machine's
    // memory), run a command, or read a file: "@" is an argument file, which can hold the proxy credentials.
    private static readonly string[] LeftOutPrefixes =
    [
        "@", "-javaagent:", "-agentlib:", "-agentpath:", "-Xrun", "-Xdebug", "-Xlog", "-Xshare:dump",
        "-Dcom.sun.management.", "-XX:OnError=", "-XX:OnOutOfMemoryError=", "-XX:StartFlightRecording",
        "-XX:FlightRecorderOptions", "-XX:ArchiveClassesAtExit=", "-XX:SharedArchiveFile=", "-XX:+AutoCreateSharedArchive",
        "-XX:LogFile=", "-XX:AOT", "-XX:CRaC", "-XX:+AlwaysPreTouch", "-XX:Flags=", "-XX:VMOptionsFile=",
    ];

    // Variables the JVM takes options from.
    private static readonly string[] OptionVariables = ["JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"];

    // The system properties the JVM sets itself. Any other name is an option's, and its value is hidden.
    private static readonly string[] JvmPropertyPrefixes =
    [
        "java.", "jdk.", "sun.", "os.", "user.", "file.", "native.", "stdin.", "stdout.", "stderr.", "path.", "line.",
    ];

    /// <summary>One line of the report, under its heading.</summary>
    private readonly record struct Entry(string Group, string Text);

    /// <summary>The report's launch, from the <paramref name="agent"/>'s: its java.exe, JVM options and environment.</summary>
    internal static ProcessStartInfo StartInfo(ProcessStartInfo agent, out IReadOnlyList<string> leftOut)
    {
        var report = new ProcessStartInfo(agent.FileName)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = agent.StandardOutputEncoding,
            StandardErrorEncoding = agent.StandardErrorEncoding,
            CreateNoWindow = true,
            WorkingDirectory = agent.WorkingDirectory,
        };

        report.Environment.Clear();
        foreach (var (name, value) in agent.Environment)
        {
            report.Environment[name] = value;
        }

        var omitted = new List<string>();
        foreach (var name in OptionVariables)
        {
            // Whole or not at all: only the JVM knows where one of its options ends.
            var options = OptionsIn(report, name);
            if (LeftOutPrefixes.Any(p => options.Contains(p, StringComparison.Ordinal)))
            {
                report.Environment.Remove(name);
                omitted.Add(name);
            }
        }

        foreach (var option in agent.ArgumentList.TakeWhile(a => a != JarOption))
        {
            if (LeftOutPrefixes.Any(p => option.StartsWith(p, StringComparison.Ordinal)))
            {
                omitted.Add(option.StartsWith('@') ? "@" + Hidden : EffectiveSettingsLog.Argument(option));
            }
            else
            {
                report.ArgumentList.Add(option);
            }
        }

        foreach (var option in ReportOptions)
        {
            report.ArgumentList.Add(option);
        }

        leftOut = omitted;
        return report;
    }

    /// <summary>Runs java.exe and logs its report at Debug. Never throws: a report that fails is a warning.</summary>
    internal static async Task RunAsync(IAgentProcessLauncher launcher, ProcessStartInfo agent,
        IReadOnlyList<string> secretPatterns, ILogger logger, TimeSpan timeout, CancellationToken cancellationToken)
    {
        try
        {
            var startInfo = StartInfo(agent, out var leftOut);

            // Concurrent: the reader threads can still deliver a line after the exit is reported.
            var flags = new ConcurrentQueue<string>();
            var settings = new ConcurrentQueue<string>();
            using var java = launcher.Start(startInfo, flags.Enqueue, onErrorLine: settings.Enqueue);
            try
            {
                await java.Exited.WaitAsync(timeout, cancellationToken);
            }
            catch
            {
                java.Kill();
                throw;
            }

            if (java.ExitCode != 0)
            {
                // What java.exe said may quote an option's value; the agent, given the same options, logs it as well.
                logger.JavaReportFailed($"java.exe exited with code {java.ExitCode}");
                return;
            }

            if (leftOut.Count > 0)
            {
                logger.JavaReportLeftOut(string.Join(", ", leftOut));
            }

            foreach (var group in Parse([.. settings, .. flags], GivenProperties(startInfo)).GroupBy(e => e.Group))
            {
                logger.JavaReportGroup(group.Key);
                foreach (var entry in group)
                {
                    logger.JavaReportEntry(SecretRedactor.Redact(entry.Text, secretPatterns));
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The service is stopping.
        }
        catch (TimeoutException)
        {
            logger.JavaReportFailed($"java.exe did not finish within {timeout.TotalSeconds:0} seconds");
        }
        catch (Exception ex)
        {
            logger.JavaReportFailed(ex.Message);
        }
    }

    /// <summary>
    /// The options in <paramref name="variable"/>, without the quotes the JVM removes: it reads
    /// <c>-D'name'=value</c> as <c>-Dname=value</c>.
    /// </summary>
    private static string OptionsIn(ProcessStartInfo java, string variable) =>
        java.Environment.TryGetValue(variable, out var value) && value is not null
            ? value.Replace("\"", "", StringComparison.Ordinal).Replace("'", "", StringComparison.Ordinal)
            : "";

    /// <summary>The system properties set by an option, on the command line or in a variable the JVM reads.</summary>
    private static HashSet<string> GivenProperties(ProcessStartInfo java)
    {
        var fromArguments = java.ArgumentList
            .Where(a => a.StartsWith(PropertyOption, StringComparison.Ordinal))
            .Select(a => a[PropertyOption.Length..].Split('=', 2)[0]);
        var fromVariables = OptionVariables
            .SelectMany(v => PropertyInVariable().Matches(OptionsIn(java, v)))
            .Select(m => m.Groups[1].Value);
        return new HashSet<string>(fromArguments.Concat(fromVariables), StringComparer.Ordinal);
    }

    /// <summary>The lines of known form, in order. A property in <paramref name="given"/> has its value hidden.</summary>
    private static IEnumerable<Entry> Parse(IEnumerable<string> lines, IReadOnlySet<string> given)
    {
        string? group = null;
        var showContinuation = false;
        foreach (var line in lines)
        {
            if (SectionHeader().Match(line) is { Success: true } header)
            {
                group = header.Groups[1].Value;
                showContinuation = false;
            }
            else if (Flag().Match(line) is { Success: true } flag)
            {
                group = null;
                if (FlagEntry(flag) is { } entry)
                {
                    yield return entry;
                }
            }
            else if (group == PropertyGroup)
            {
                // "    name = value", then one deeper line for each further entry of a path.
                if (Property().Match(line) is { Success: true } property)
                {
                    var name = property.Groups[1].Value;
                    showContinuation = IsShown(name, given);
                    yield return new Entry(group, $"{name}={(showContinuation ? property.Groups[2].Value : Hidden)}");
                }
                else if (showContinuation && line.StartsWith("        ", StringComparison.Ordinal))
                {
                    yield return new Entry(group, "  " + line.Trim());
                }
                else
                {
                    showContinuation = false; // the rest of a value with a line break in it
                }
            }
            else if (group is not null && line.StartsWith("    ", StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(line))
            {
                yield return new Entry(group, line[4..].TrimEnd());
            }
            else if (!string.IsNullOrWhiteSpace(line))
            {
                group = null;
            }
        }
    }

    // Java 9 and later name the origin in the last braces; Java 8 only marks a changed flag with ":=".
    private static Entry? FlagEntry(Match flag)
    {
        var kinds = flag.Groups["kinds"].Value.Split(['{', '}'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var origin = kinds.Length > 1 ? kinds[^1] : flag.Groups["changed"].Success ? "changed" : "default";
        var value = flag.Groups["value"].Value.Trim();
        if (flag.Groups["type"].Value.StartsWith("ccstr", StringComparison.Ordinal))
        {
            // Text: a path, or a command line such as OnOutOfMemoryError's.
            value = value.Length == 0 || origin == "default" ? value : Hidden;
        }
        else if (!NumberOrSwitch().IsMatch(value))
        {
            return null;
        }

        return new Entry(FlagsGroup, $"{flag.Groups["name"].Value}={value} ({origin})");
    }

    private static bool IsShown(string property, IReadOnlySet<string> given) =>
        !given.Contains(property)
        && JvmPropertyPrefixes.Any(p => property.StartsWith(p, StringComparison.Ordinal))
        && !CredentialName().IsMatch(property);

    [GeneratedRegex(@"^([A-Z][A-Za-z ]*(?:settings(?: summary)?|Metrics)):\s*\z", RegexOptions.CultureInvariant)]
    private static partial Regex SectionHeader();

    [GeneratedRegex(@"^ {4}(\S+) = (.*)\z", RegexOptions.CultureInvariant)]
    private static partial Regex Property();

    [GeneratedRegex(@"^\s*(?<type>[a-z_0-9]+)\s+(?<name>[A-Za-z0-9_]+)\s+(?<changed>:)?=(?<value>.*?)(?<kinds>(?:\{[^{}]*\}\s*)+)\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex Flag();

    [GeneratedRegex(@"^(true|false|-?[0-9.]+(e[+-]?[0-9]+)?)\z", RegexOptions.CultureInvariant)]
    private static partial Regex NumberOrSwitch();

    [GeneratedRegex(@"-D([^=\s]+)", RegexOptions.CultureInvariant)]
    private static partial Regex PropertyInVariable();

    [GeneratedRegex("passw|pwd|secret|token|credential|key", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CredentialName();
}
