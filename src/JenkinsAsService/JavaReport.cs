// Copyright (c) 2024 All rights reserved

using System.Collections.Concurrent;
using System.Diagnostics;

namespace JenkinsAsService;

/// <summary>
/// What the agent's JVM runs with, logged once per service start when <c>Logging:Level</c> is <c>Verbose</c> (#190):
/// every JVM flag (<c>-XX:+PrintFlagsFinal</c>) and the JVM's own settings (<c>-XshowSettings:all</c>). Both print and
/// exit, so they come from a second, short-lived java.exe given the agent's JVM options and environment.
/// <para>
/// The lines are logged as the JVM prints them, so nothing a later JDK adds goes missing. Only the service's own secrets
/// are redacted, as in all agent output; what an administrator puts in a JVM option is shown.
/// </para>
/// </summary>
internal static class JavaReport
{
    /// <summary>How long java.exe may take before it is killed: a <c>-version</c> run takes about a second.</summary>
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    private const string JarOption = "-jar";

    private static readonly string[] ReportOptions = ["-XX:+PrintFlagsFinal", "-XshowSettings:all", "-version"];

    // Options that would act on something the running agent uses (a port, a log or archive file, the machine's
    // memory), run a command, or read a file ("@") that can hold any of these.
    private static readonly string[] LeftOutPrefixes =
    [
        "@", "-javaagent:", "-agentlib:", "-agentpath:", "-Xrun", "-Xdebug", "-Xlog", "-Xshare:dump",
        "-Dcom.sun.management.", "-XX:OnError=", "-XX:OnOutOfMemoryError=", "-XX:StartFlightRecording",
        "-XX:FlightRecorderOptions", "-XX:ArchiveClassesAtExit=", "-XX:SharedArchiveFile=", "-XX:+AutoCreateSharedArchive",
        "-XX:LogFile=", "-XX:AOT", "-XX:CRaC", "-XX:+AlwaysPreTouch", "-XX:Flags=", "-XX:VMOptionsFile=",
    ];

    // Variables the JVM takes options from.
    private static readonly string[] OptionVariables = ["JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"];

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
                omitted.Add(option);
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
                // The agent, given the same options, logs what java.exe said.
                logger.JavaReportFailed($"java.exe exited with code {java.ExitCode}");
                return;
            }

            if (leftOut.Count > 0)
            {
                logger.JavaReportLeftOut(SecretRedactor.Redact(string.Join(", ", leftOut), secretPatterns));
            }

            foreach (var line in settings.Concat(flags).Where(l => !string.IsNullOrWhiteSpace(l)))
            {
                logger.JavaReportLine(SecretRedactor.Redact(line.TrimEnd(), secretPatterns));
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
}
