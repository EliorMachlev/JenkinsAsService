// Copyright (c) 2024 All rights reserved

using System.Globalization;

namespace JenkinsAsService;

/// <summary>
/// A Java runtime's feature and update numbers: <c>17.0.12</c> is (17, 12), <c>1.8.0_392</c> (8, 392), <c>21</c>
/// (21, 0). Enough to tell which update brought a fix (<see cref="TrustStoreSettings.OpensMachineStore"/>).
/// </summary>
internal readonly record struct JavaVersion(int Feature, int Update)
{
    /// <summary>Whether this is <paramref name="feature"/> at <paramref name="update"/> or later on that line.</summary>
    internal bool OnLineAtLeast(int feature, int update) => Feature == feature && Update >= update;

    /// <summary>As a log line shows it.</summary>
    public override string ToString() => Update == 0
        ? Feature.ToString(CultureInfo.InvariantCulture)
        : string.Create(CultureInfo.InvariantCulture, $"{Feature} (update {Update})");
}

/// <summary>
/// Detects the feature (major) version of the Java runtime behind a resolved <c>java.exe</c>, so the agent
/// JVM is handed only the options that version honours (see <see cref="AgentJvmOptions"/>).
/// <para>
/// Reads the <c>release</c> file every JDK and JRE image carries at its root (<c>JAVA_VERSION="17.0.2"</c>,
/// <c>JAVA_VERSION="1.8.0_392"</c>) rather than running <c>java -version</c>: no child process at service
/// start, nothing to time out, and a plain text parse that unit tests drive directly. Failure-tolerant by
/// design: a missing, unreadable or unexpected file yields <see langword="null"/> ("unknown"), and the caller
/// falls back to options every JVM accepts. Never throws.
/// </para>
/// </summary>
internal static class JavaRuntimeVersion
{
    internal const string ReleaseFileName = "release";
    private const string VersionKey = "JAVA_VERSION=";

    /// <summary>A <c>release</c> file is a few hundred bytes; anything far larger is not one.</summary>
    private const long MaxReleaseFileBytes = 64 * 1024;

    /// <summary>
    /// The major version of the runtime that owns <paramref name="javaExe"/>, or <see langword="null"/> when
    /// it cannot be determined. Looks for <c>release</c> next to the <c>bin</c> folder (<c>&lt;home&gt;\bin\java.exe</c>)
    /// and one level higher (a JDK 8's <c>&lt;jdk&gt;\jre\bin\java.exe</c>, whose <c>release</c> is at the JDK root).
    /// </summary>
    /// <param name="readFile">Test seam: returns a file's text, or <see langword="null"/> when it cannot be read.</param>
    internal static int? Detect(string? javaExe, Func<string, string?>? readFile = null)
    {
        if (string.IsNullOrWhiteSpace(javaExe))
        {
            return null;
        }

        return ReadReleaseFile(javaExe, readFile) is { } content ? ParseReleaseFile(content) : null;
    }

    /// <summary>
    /// The feature and update version of the runtime that owns <paramref name="javaExe"/>, or <see langword="null"/>
    /// when it cannot be determined. Reads the same file as <see cref="Detect"/>.
    /// </summary>
    internal static JavaVersion? DetectVersion(string? javaExe, Func<string, string?>? readFile = null) =>
        ReadReleaseFile(javaExe, readFile) is { } content ? ParseVersion(VersionText(content)) : null;

    /// <summary>
    /// The text of the <c>release</c> file that describes <paramref name="javaExe"/>'s runtime (the first, of
    /// <c>&lt;home&gt;\release</c> and a JDK 8's <c>&lt;jdk&gt;\release</c>, that names a <c>JAVA_VERSION</c>), or null.
    /// </summary>
    internal static string? ReadReleaseFile(string? javaExe, Func<string, string?>? readFile = null)
    {
        if (string.IsNullOrWhiteSpace(javaExe))
        {
            return null;
        }

        readFile ??= TryReadReleaseFile;

        var home = Path.GetDirectoryName(Path.GetDirectoryName(javaExe));
        // Only a JDK 8's jre\bin\java.exe keeps its release file one level up; any other layout that lacks one
        // must not pick up a neighbouring JDK's file.
        var parent = !string.IsNullOrEmpty(home) && string.Equals(Path.GetFileName(home), "jre", StringComparison.OrdinalIgnoreCase)
            ? Path.GetDirectoryName(home)
            : null;

        foreach (var root in new[] { home, parent })
        {
            if (string.IsNullOrEmpty(root))
            {
                continue;
            }

            var content = readFile(Path.Join(root, ReleaseFileName));
            if (content is not null && ParseReleaseFile(content) is not null)
            {
                return content;
            }
        }

        return null;
    }

    /// <summary>The major version from a <c>release</c> file's <c>JAVA_VERSION</c> line, or null.</summary>
    internal static int? ParseReleaseFile(string content) => ParseMajor(VersionText(content));

    // The JAVA_VERSION value of a release file, or null.
    private static string? VersionText(string content)
    {
        foreach (var rawLine in content.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.StartsWith(VersionKey, StringComparison.Ordinal))
            {
                return line[VersionKey.Length..].Trim().Trim('"');
            }
        }

        return null;
    }

    /// <summary>
    /// The feature and update numbers of a Java version string: <c>17.0.12</c> → (17, 12), <c>21.0.5+11</c> →
    /// (21, 5), <c>22-ea</c> → (22, 0), <c>1.8.0_392</c> → (8, 392). Null when <see cref="ParseMajor"/> is; an
    /// update that does not parse reads as 0, the oldest.
    /// </summary>
    internal static JavaVersion? ParseVersion(string? version)
    {
        if (ParseMajor(version) is not { } feature)
        {
            return null;
        }

        var text = version!.Trim();
        // A build or pre-release suffix is not part of the number: 21.0.5+11-LTS, 22-ea, 1.8.0_392-b08.
        if (text.IndexOfAny(['+', '-']) is var end and >= 0)
        {
            text = text[..end];
        }

        var updateText = text.StartsWith("1.", StringComparison.Ordinal)
            ? text.Split('_') is [_, var legacyUpdate, ..] ? legacyUpdate : ""
            : text.Split('.') is [_, _, var update, ..] ? update : "";
        return new JavaVersion(feature,
            int.TryParse(updateText, NumberStyles.None, CultureInfo.InvariantCulture, out var value) ? value : 0);
    }

    /// <summary>
    /// The feature version of a Java version string: <c>17.0.2</c> → 17, <c>21</c> → 21, <c>22-ea</c> → 22,
    /// and the pre-JDK 9 scheme <c>1.8.0_392</c> → 8. Null when the string does not start with a number.
    /// </summary>
    internal static int? ParseMajor(string? version)
    {
        if (string.IsNullOrWhiteSpace(version))
        {
            return null;
        }

        var first = LeadingNumber(version, 0, out var next);
        if (first is null)
        {
            return null;
        }

        // "1.x" is the legacy scheme (1.8 = Java 8); no feature release is numbered 1 in the current one.
        if (first == 1 && next < version.Length && version[next] == '.')
        {
            return LeadingNumber(version, next + 1, out _);
        }

        return first;
    }

    private static int? LeadingNumber(string text, int start, out int end)
    {
        end = start;
        while (end < text.Length && char.IsAsciiDigit(text[end]))
        {
            end++;
        }

        return end > start && int.TryParse(text.AsSpan(start, end - start), out var value) && value > 0
            ? value
            : null;
    }

    private static string? TryReadReleaseFile(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists && info.Length <= MaxReleaseFileBytes ? File.ReadAllText(path) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException
                                       or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }
}
