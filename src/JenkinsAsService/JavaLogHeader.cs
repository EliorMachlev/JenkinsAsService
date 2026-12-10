// Copyright (c) 2024 All rights reserved

using System.Text.RegularExpressions;

namespace JenkinsAsService;

/// <summary>
/// The first line of a <c>java.util.logging</c> record in the JDK's default <c>SimpleFormatter</c> layout: a date and
/// time, then the source class and method (or the logger name), e.g.
/// <c>Dec 09, 2026 10:00:00 AM hudson.remoting.jnlp.Main createEngine</c>. The second line is the
/// <c>LEVEL: message</c> the service logs; the header repeats nothing worth an Information line of its own.
/// Month and AM/PM markers follow the JVM's locale, so only the shape is matched: a <c>h:mm:ss</c> time, at most
/// three tokens, then a dotted class name and an optional method.
/// </summary>
internal static partial class JavaLogHeader
{
    /// <summary>
    /// Whether <paramref name="line"/> is such a header. A line the pattern cannot settle in time is not: the output
    /// reader must never stall on one, and it is then logged as any other line.
    /// </summary>
    internal static bool Matches(string line)
    {
        try
        {
            return HeaderPattern().IsMatch(line);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    [GeneratedRegex(
        @"^\S.*?\b\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?(?:\s+\S+){0,3}?\s+[\p{L}_$][\w$]*(?:\.[\p{L}_$][\w$]*)+(?:\s+[\w$<>-]+)?$",
        RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex HeaderPattern();
}
