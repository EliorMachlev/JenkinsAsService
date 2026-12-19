// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>Which candidate <see cref="JavaPathResolver.Resolve"/> found <c>java.exe</c> in.</summary>
internal enum JavaSource
{
    /// <summary><c>Agent:JavaPath</c> itself.</summary>
    JavaPath,

    /// <summary><c>%JAVA_HOME%</c> itself (a <c>JAVA_HOME</c> pointing at a <c>bin</c> folder).</summary>
    JavaHome,

    /// <summary><c>%JAVA_HOME%\bin</c>, the usual layout.</summary>
    JavaHomeBin,
}

/// <summary>
/// What the service logs about the Java it uses: how it was found, where, which version and which distribution.
/// Read from the runtime's <c>release</c> file like <see cref="JavaRuntimeVersion"/> (no <c>java -version</c> at
/// start); every field the file lacks stays null and is logged as unknown. Never throws.
/// </summary>
internal sealed record JavaRuntimeInfo(
    string ExePath,
    JavaSource Source,
    string? Version,
    int? Major,
    string? Implementor,
    string? ImplementorVersion,
    string Distribution,
    bool IsJdk)
{
    /// <summary>How <see cref="Source"/> reads in a log line.</summary>
    internal string SourceName => Source switch
    {
        JavaSource.JavaPath => ConfigKeys.Agent.JavaPathPath,
        JavaSource.JavaHome => "JAVA_HOME",
        _ => @"JAVA_HOME\bin",
    };

    /// <summary>One line: <c>Amazon Corretto (OpenJDK) 21.0.5+11-LTS JDK at 'C:\...\java.exe', found through JAVA_HOME\bin</c>.</summary>
    internal string Describe() =>
        $"{Distribution} {Version ?? "(version unknown)"} {(IsJdk ? "JDK" : "JRE")} at '{ExePath}', found through {SourceName}";

    /// <param name="readFile">Test seam: returns a file's text, or null when it cannot be read.</param>
    /// <param name="fileExists">Test seam for the <c>javac.exe</c> probe that tells a JDK from a JRE.</param>
    internal static JavaRuntimeInfo Read(string exePath, JavaSource source, Func<string, string?>? readFile = null,
        Func<string, bool>? fileExists = null)
    {
        // Normalised first: a relative Agent:JavaPath ("bin") has no parent folder to find the release file in.
        var fullPath = FullPath(exePath);
        var release = JavaRuntimeVersion.ReadReleaseFile(fullPath, readFile) is { } content
            ? ParseProperties(content)
            : new Dictionary<string, string>(StringComparer.Ordinal);
        release.TryGetValue("JAVA_RUNTIME_VERSION", out var runtimeVersion);
        release.TryGetValue("JAVA_VERSION", out var javaVersion);
        release.TryGetValue("IMPLEMENTOR", out var implementor);
        release.TryGetValue("IMPLEMENTOR_VERSION", out var implementorVersion);

        var bin = Path.GetDirectoryName(fullPath);
        var isJdk = !string.IsNullOrEmpty(bin) && (fileExists ?? File.Exists)(Path.Join(bin, "javac.exe"));
        return new JavaRuntimeInfo(fullPath, source, runtimeVersion ?? javaVersion,
            JavaRuntimeVersion.ParseMajor(javaVersion), implementor, implementorVersion,
            NameDistribution(implementor, implementorVersion, release), isJdk);
    }

    /// <summary>
    /// The distribution, named from <c>IMPLEMENTOR</c> (and <c>IMPLEMENTOR_VERSION</c>, where a vendor puts its
    /// brand). All but Oracle's commercial JDK are OpenJDK builds, and say so. An unknown vendor is shown as written.
    /// </summary>
    internal static string NameDistribution(string? implementor, string? implementorVersion,
        IReadOnlyDictionary<string, string> release)
    {
        if (release.ContainsKey("GRAALVM_VERSION"))
        {
            return "GraalVM";
        }

        var vendor = implementor ?? "";
        // Whole words only, so "ASAP Java" is not SapMachine; a digit or punctuation next to the name still counts
        // ("Corretto-21.0.5", "Amazon.com").
        bool Has(string text)
        {
            var word = new System.Text.RegularExpressions.Regex($@"(?<!\p{{L}}){System.Text.RegularExpressions.Regex.Escape(text)}(?!\p{{L}})",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant,
                TimeSpan.FromSeconds(1));
            return word.IsMatch(vendor) || (implementorVersion is not null && word.IsMatch(implementorVersion));
        }

        return true switch
        {
            _ when Has("Corretto") || Has("Amazon") => "Amazon Corretto (OpenJDK)",
            _ when Has("Adoptium") || Has("Temurin") => "Eclipse Temurin (OpenJDK)",
            _ when Has("AdoptOpenJDK") => "AdoptOpenJDK (OpenJDK)",
            _ when Has("Microsoft") => "Microsoft Build of OpenJDK",
            _ when Has("Azul") || Has("Zulu") => "Azul Zulu (OpenJDK)",
            _ when Has("BellSoft") || Has("Liberica") => "BellSoft Liberica (OpenJDK)",
            _ when Has("Red Hat") => "Red Hat build of OpenJDK",
            _ when Has("SAP") || Has("SapMachine") => "SapMachine (OpenJDK)",
            _ when Has("IBM") || Has("Semeru") => "IBM Semeru (OpenJDK, OpenJ9)",
            _ when Has("JetBrains") => "JetBrains Runtime (OpenJDK)",
            // Oracle ships both: its commercial JDK marks itself BUILD_TYPE="commercial"; the jdk.java.net builds do not.
            _ when Has("Oracle") => release.TryGetValue("BUILD_TYPE", out var build)
                                    && build.Equals("commercial", StringComparison.OrdinalIgnoreCase)
                ? "Oracle JDK"
                : "Oracle OpenJDK",
            _ when vendor.Length > 0 => vendor,
            _ => "Unknown distribution",
        };
    }

    // The log promises the full path; a relative Agent:JavaPath resolves against the working directory, as Process does.
    private static string FullPath(string path)
    {
        try
        {
            return Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException
                                       or System.Security.SecurityException)
        {
            return path;
        }
    }

    /// <summary>A <c>release</c> file's <c>KEY="value"</c> lines; the first of a repeated key wins.</summary>
    internal static Dictionary<string, string> ParseProperties(string content)
    {
        var properties = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var rawLine in content.Split('\n'))
        {
            var line = rawLine.Trim();
            var equals = line.IndexOf('=', StringComparison.Ordinal);
            if (equals <= 0)
            {
                continue;
            }

            var value = line[(equals + 1)..].Trim().Trim('"').Trim();
            // A value is shown in the log: keep it short and printable.
            if (value.Length is > 0 and <= 200 && !value.Any(char.IsControl))
            {
                properties.TryAdd(line[..equals].Trim(), value);
            }
        }

        return properties;
    }
}
