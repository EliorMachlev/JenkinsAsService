// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>The java.util.logging levels the agent's output is routed by.</summary>
internal enum JavaLogSeverity
{
    /// <summary>CONFIG, FINE, FINER, FINEST: below INFO, so logged at Debug.</summary>
    Debug,
    Info,
    Warning,
    Severe,
}

/// <summary>
/// The level prefix of a java.util.logging <c>SimpleFormatter</c> record (<c>LEVEL: message</c>). The JVM writes the
/// level's <em>localized</em> name, so an agent whose JVM runs under a German, Japanese or Simplified Chinese locale
/// prints <c>WARNUNG:</c>, <c>警告:</c> or <c>严重:</c>; matched in English only, those warnings and errors were logged as
/// Information and the SEVERE counter never moved (#166). The names are what OpenJDK 21 prints, measured across 17
/// locales: only de, ja and zh_CN translate them. A JVM that translates for another locale still falls back to
/// Information, as before. The levels below INFO (CONFIG and the FINE family, which the generated remoting debug
/// configuration logs at) are matched in English only, and route to Debug: Logging:DebugMode is live, but the JVM keeps
/// the logging configuration it started with, so turning debug off must not move its FINE trace to Information.
/// </summary>
internal static class JavaLogLevel
{
    private const string Separator = ": ";

    // Ordinal, case-sensitive, at the start of the line: exactly how SimpleFormatter writes it.
    private static readonly (string Name, JavaLogSeverity Severity)[] Names =
    [
        ("INFO", JavaLogSeverity.Info),
        ("WARNING", JavaLogSeverity.Warning),
        ("SEVERE", JavaLogSeverity.Severe),
        ("CONFIG", JavaLogSeverity.Debug),
        ("FINE", JavaLogSeverity.Debug),
        ("FINER", JavaLogSeverity.Debug),
        ("FINEST", JavaLogSeverity.Debug),
        // de
        ("INFORMATION", JavaLogSeverity.Info),
        ("WARNUNG", JavaLogSeverity.Warning),
        ("SCHWERWIEGEND", JavaLogSeverity.Severe),
        // ja (WARNING, 警告, is the same word in zh_CN)
        ("情報", JavaLogSeverity.Info),
        ("警告", JavaLogSeverity.Warning),
        ("重大", JavaLogSeverity.Severe),
        // zh_CN
        ("信息", JavaLogSeverity.Info),
        ("严重", JavaLogSeverity.Severe),
    ];

    /// <summary>
    /// True when <paramref name="line"/> starts with a level prefix; <paramref name="message"/> is the rest of the line.
    /// </summary>
    internal static bool TryParse(string line, out JavaLogSeverity severity, out string message)
    {
        foreach (var (name, level) in Names)
        {
            if (line.Length > name.Length + 1
                && line.StartsWith(name, StringComparison.Ordinal)
                && string.CompareOrdinal(line, name.Length, Separator, 0, Separator.Length) == 0)
            {
                severity = level;
                message = line[(name.Length + Separator.Length)..];
                return true;
            }
        }

        severity = default;
        message = "";
        return false;
    }
}
