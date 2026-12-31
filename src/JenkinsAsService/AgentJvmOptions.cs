// Copyright (c) 2024 All rights reserved

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace JenkinsAsService;

/// <summary>A JVM option a native setting would have emitted, skipped because <c>Jvm:Arguments</c> already sets it.</summary>
/// <param name="Setting">The setting that was overridden, e.g. <c>Jvm:MaxHeap</c>.</param>
/// <param name="Flag">The option key both name, e.g. <c>-Xmx</c> or <c>-Dfile.encoding</c> (never its value).</param>
internal readonly record struct JvmOptionConflict(string Setting, string Flag);

/// <summary>The JVM options the native <c>Agent</c> settings produce, ahead of the operator's own <c>Jvm:Arguments</c>.</summary>
/// <param name="Arguments">Options to place before <c>Jvm:Arguments</c> and <c>-jar</c>, in order.</param>
/// <param name="Conflicts">Options skipped because <c>Jvm:Arguments</c> sets the same key; the operator's value wins.</param>
/// <param name="OutputEncoding">
/// The charset the agent's stdout/stderr will be written in, when these options fully decide it (an encoding is
/// configured and none of its options was overridden); null otherwise, and the reader keeps its default.
/// </param>
internal sealed record JvmOptions(
    IReadOnlyList<string> Arguments, IReadOnlyList<JvmOptionConflict> Conflicts, string? OutputEncoding);

/// <summary>
/// Builds the JVM options behind the native settings <c>Jvm:MaxHeap</c>, <c>Jvm:OnOutOfMemory</c>, <c>Folders:Temp</c>, <c>Folders:Home</c>,
/// <c>Jvm:Encoding</c> and the <c>Jenkins:Remoting</c> properties, and states their validation rules once (the startup validator and <c>update-secret</c>
/// both use them). Pure: no I/O, no logging.
/// <para>
/// <c>Jvm:Arguments</c> stays the escape hatch. When it already sets an option a native setting would
/// emit (same <c>-X</c>/<c>-XX</c>/<c>-D</c> key), the native one is skipped and reported as a
/// <see cref="JvmOptionConflict"/>: the operator wrote that value explicitly, so it wins.
/// </para>
/// <para>
/// Encoding options per JDK (<see cref="EncodingProperties"/>):
/// <list type="bullet">
/// <item><c>file.encoding</c> — every version. Before JDK 18 it is the default charset (file contents, and
/// the agent's stdout/stderr when redirected, as here); from JDK 18 the default is already UTF-8 (JEP 400).</item>
/// <item><c>sun.jnu.encoding</c> (file names) — up to JDK 10 only. JDK 11+ overwrite it with the platform
/// value whatever the command line says, so it is not emitted there.</item>
/// <item><c>stdout.encoding</c>/<c>stderr.encoding</c> — JDK 19+, where they were introduced and where
/// redirected output no longer follows <c>file.encoding</c>. JDK 18 still follows <c>file.encoding</c>.</item>
/// </list>
/// An undetected version gets all four: an unknown <c>-D</c> property is ignored by every JVM, so the only
/// cost of the extra ones is noise in the launch command.
/// </para>
/// </summary>
internal static partial class AgentJvmOptions
{
    internal const string MaxHeapOption = "-Xmx";
    internal const string ExitOnOutOfMemoryOption = "-XX:+ExitOnOutOfMemoryError";
    internal const string HeapDumpOnOutOfMemoryOption = "-XX:+HeapDumpOnOutOfMemoryError";
    internal const string HeapDumpPathOption = "-XX:HeapDumpPath=";

    internal const string FileEncodingProperty = "file.encoding";
    internal const string JnuEncodingProperty = "sun.jnu.encoding";
    internal const string StdoutEncodingProperty = "stdout.encoding";
    internal const string StderrEncodingProperty = "stderr.encoding";

    internal const string TempDirectoryProperty = "java.io.tmpdir";
    internal const string HomeDirectoryProperty = "user.home";

    /// <summary>First JDK that ignores <c>-Dsun.jnu.encoding</c> (the platform value overwrites it).</summary>
    internal const int FirstJdkIgnoringJnuEncoding = 11;

    /// <summary>First JDK with <c>stdout.encoding</c>/<c>stderr.encoding</c>.</summary>
    internal const int FirstJdkWithStdStreamEncoding = 19;

    /// <summary>The JVM refuses a maximum heap below 2 MB.</summary>
    private const long MinimumHeapBytes = 2L * 1024 * 1024;

    private const string XxPrefix = "-XX:";

    /// <summary>What a system property option starts with: <c>-Dname=value</c>.</summary>
    internal const string SystemPropertyPrefix = "-D";
    private const string MaxHeapSizeXx = "MaxHeapSize";

    /// <summary>The setting value that makes the CLI write an empty (JVM default) value; empty itself means "unset".</summary>
    internal const string DefaultKeyword = "default";

    /// <param name="jvm">The <c>Jvm</c> settings.</param>
    /// <param name="javaMajor">The detected JDK major version, or null when unknown.</param>
    /// <param name="heapDumpDirectory">Where heap dumps go, when <c>Jvm:OnOutOfMemory</c> asks for one. Without one
    /// no dump is enabled: the JVM would write it to its working directory, which builds can read.</param>
    /// <param name="userJvmArguments">The parsed <c>Jvm:Arguments</c>.</param>
    /// <param name="tempDirectory">The resolved <c>Folders:Temp</c>, or null to keep the JVM default.</param>
    /// <param name="homeDirectory">The resolved <c>Folders:Home</c>, or null to keep the JVM default.</param>
    /// <param name="remoting">The <c>Jenkins:Remoting</c> properties, or null for none.</param>
    internal static JvmOptions Build(JvmSettings jvm, int? javaMajor, string? heapDumpDirectory,
        IEnumerable<string> userJvmArguments, string? tempDirectory = null, string? homeDirectory = null,
        RemotingSettings? remoting = null)
    {
        var userKeys = new HashSet<string>(userJvmArguments.Select(OptionKey).OfType<string>(), StringComparer.Ordinal);
        var arguments = new List<string>();
        var conflicts = new List<JvmOptionConflict>();

        void Add(string setting, string option)
        {
            var key = OptionKey(option)!;
            if (userKeys.Contains(key))
            {
                conflicts.Add(new JvmOptionConflict(setting, key));
            }
            else
            {
                arguments.Add(option);
            }
        }

        if (!string.IsNullOrWhiteSpace(jvm.MaxHeap))
        {
            Add(ConfigKeys.Jvm.MaxHeapPath, MaxHeapOption + jvm.MaxHeap.Trim());
        }

        if (jvm.ExitOnOutOfMemory)
        {
            Add(ConfigKeys.Jvm.OnOutOfMemoryPath, ExitOnOutOfMemoryOption);
        }

        if (jvm.HeapDumpOnOutOfMemory && !string.IsNullOrWhiteSpace(heapDumpDirectory))
        {
            Add(ConfigKeys.Jvm.OnOutOfMemoryPath, HeapDumpOnOutOfMemoryOption);
            Add(ConfigKeys.Jvm.OnOutOfMemoryPath, HeapDumpPathOption + heapDumpDirectory);
        }

        if (!string.IsNullOrWhiteSpace(tempDirectory))
        {
            Add(ConfigKeys.Folders.TempPath, $"-D{TempDirectoryProperty}={tempDirectory}");
        }

        if (!string.IsNullOrWhiteSpace(homeDirectory))
        {
            Add(ConfigKeys.Folders.HomePath, $"-D{HomeDirectoryProperty}={homeDirectory}");
        }

        if (remoting is not null)
        {
            foreach (var (setting, option) in AgentRemotingProperties.Options(remoting))
            {
                Add(setting, option);
            }
        }

        string? outputEncoding = null;
        if (!string.IsNullOrWhiteSpace(jvm.EffectiveEncoding))
        {
            var encoding = jvm.EffectiveEncoding.Trim();
            var before = conflicts.Count;
            foreach (var property in EncodingProperties(javaMajor))
            {
                Add(ConfigKeys.Jvm.EncodingPath, $"-D{property}={encoding}");
            }

            // Every option that decides the output charset was ours, so the reader can decode it exactly. If the
            // operator overrode one of them, which charset wins depends on the JDK - leave the reader alone.
            outputEncoding = conflicts.Count == before ? encoding : null;
        }

        return new JvmOptions(arguments, conflicts, outputEncoding);
    }

    /// <summary>The encoding properties to emit for a JDK major version, or all of them when it is unknown.</summary>
    internal static IReadOnlyList<string> EncodingProperties(int? javaMajor)
    {
        var properties = new List<string> { FileEncodingProperty };
        if (javaMajor is null || javaMajor < FirstJdkIgnoringJnuEncoding)
        {
            properties.Add(JnuEncodingProperty);
        }

        if (javaMajor is null || javaMajor >= FirstJdkWithStdStreamEncoding)
        {
            properties.Add(StdoutEncodingProperty);
            properties.Add(StderrEncodingProperty);
        }

        return properties;
    }

    /// <summary>
    /// The key an option sets, for conflict detection: <c>-Xmx512m</c> → <c>-Xmx</c> (and so does
    /// <c>-XX:MaxHeapSize=…</c>, its long form), <c>-XX:+Name</c> / <c>-XX:-Name</c> / <c>-XX:Name=v</c> →
    /// <c>-XX:Name</c>, <c>-Dname=v</c> → <c>-Dname</c>. Null for anything else (it cannot collide).
    /// </summary>
    internal static string? OptionKey(string? option)
    {
        if (string.IsNullOrEmpty(option))
        {
            return null;
        }

        if (option.StartsWith(MaxHeapOption, StringComparison.Ordinal))
        {
            return MaxHeapOption;
        }

        if (option.StartsWith(XxPrefix, StringComparison.Ordinal))
        {
            var name = option[XxPrefix.Length..].TrimStart('+', '-');
            var equals = name.IndexOf('=', StringComparison.Ordinal);
            name = equals >= 0 ? name[..equals] : name;
            if (name.Length == 0)
            {
                return null;
            }

            return string.Equals(name, MaxHeapSizeXx, StringComparison.Ordinal) ? MaxHeapOption : XxPrefix + name;
        }

        if (option.StartsWith(SystemPropertyPrefix, StringComparison.Ordinal) && option.Length > SystemPropertyPrefix.Length)
        {
            var equals = option.IndexOf('=', StringComparison.Ordinal);
            return equals > SystemPropertyPrefix.Length ? option[..equals] : equals < 0 ? option : null;
        }

        return null;
    }

    /// <summary>The environment variables a JVM or the <c>java</c> launcher reads options from.</summary>
    internal static readonly IReadOnlyList<string> OptionVariables = ["JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"];

    private const string DebuggerLibrary = "jdwp";

    /// <summary>
    /// Whether <paramref name="option"/> loads the JVM's debug agent (JDWP): <c>-agentlib:jdwp</c>, <c>-Xrunjdwp</c>, or
    /// <c>-agentpath:</c> with its file. Any case: Windows finds <c>jdwp.dll</c> under any. The options inside an
    /// <c>@file</c> or a <c>-XX:Flags</c>/<c>-XX:VMOptionsFile</c> file are not read.
    /// A guard against today's options, not a guarantee: a JDK that renames them or adds another needs an update here.
    /// </summary>
    internal static bool LoadsDebugger(string option)
    {
        foreach (var prefix in new[] { "-agentlib:", "-Xrun" })
        {
            if (option.StartsWith(prefix, StringComparison.Ordinal))
            {
                return option.AsSpan(prefix.Length).StartsWith(DebuggerLibrary, StringComparison.OrdinalIgnoreCase);
            }
        }

        const string pathPrefix = "-agentpath:";
        if (!option.StartsWith(pathPrefix, StringComparison.Ordinal))
        {
            return false;
        }

        var library = option[pathPrefix.Length..].Split('=', 2)[0];
        return library[(library.LastIndexOfAny(['\\', '/']) + 1)..].Contains(DebuggerLibrary, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The value of the last <c>-D</c><paramref name="property"/> in <paramref name="arguments"/> (the JVM keeps the
    /// last of repeated properties): empty for a bare <c>-Dname</c> or <c>-Dname=</c>, null when there is none.
    /// </summary>
    internal static string? LastPropertyValue(IEnumerable<string> arguments, string property)
    {
        var key = SystemPropertyPrefix + property;
        var last = arguments.LastOrDefault(a => string.Equals(OptionKey(a), key, StringComparison.Ordinal));
        return last is null ? null : last.Length > key.Length ? last[(key.Length + 1)..] : "";
    }

    /// <summary>What <c>Jvm:MaxHeap</c> accepts, in words: the validator's message and <c>update-secret</c>'s share it.</summary>
    internal const string MaxHeapFormat = "a whole number followed by k, m, g or t (e.g. 512m or 1g), at least 2m";

    /// <summary>
    /// Whether <paramref name="value"/> is a usable <c>Jvm:MaxHeap</c>: empty (JVM default), or a whole
    /// number followed by <c>k</c>/<c>m</c>/<c>g</c>/<c>t</c> (any case) of at least 2 MB. A bare number is
    /// refused: the JVM reads it as bytes, so <c>1024</c> would mean one kilobyte, not what was meant.
    /// </summary>
    internal static bool IsValidMaxHeap(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        var match = MaxHeapPattern().Match(value.Trim());
        if (!match.Success || !long.TryParse(match.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var amount))
        {
            return false;
        }

        var shift = char.ToLowerInvariant(match.Groups[2].Value[0]) switch
        {
            'k' => 10,
            'm' => 20,
            'g' => 30,
            _ => 40
        };

        // Above this the shift overflows a long; no machine has that much memory anyway.
        return amount <= long.MaxValue >> shift && amount << shift >= MinimumHeapBytes;
    }

    /// <summary>What <c>Jvm:Encoding</c> accepts, in words: the validator's message and <c>update-secret</c>'s share it.</summary>
    internal const string EncodingFormat =
        "Off (the JVM's default) or a charset name such as UTF-8 (letters, digits and . : _ + -, starting with a letter or digit) that " +
        "writes plain ASCII unchanged (not UTF-16, UTF-32 or EBCDIC)";

    /// <summary>
    /// Whether <paramref name="value"/> is a usable <c>Jvm:Encoding</c>: empty or <c>Off</c> (JVM default), or a Java
    /// charset name - a letter or digit followed by letters, digits and <c>. : _ + -</c>, at most 64
    /// characters. Whether the JVM actually supports that charset is the JVM's call; this keeps quotes,
    /// spaces and option-looking text off the command line.
    /// </summary>
    internal static bool IsValidEncoding(string? value) =>
        string.IsNullOrWhiteSpace(value)
        || (EncodingPattern().IsMatch(value.Trim()) && KeepsAscii(ResolveOutputEncoding(value)));

    // The launch files (-secret @file, -cert @file, credentials) are written in UTF-8 and read by the agent in
    // this charset: one that does not keep ASCII as is (UTF-16, UTF-32, EBCDIC) misreads even a hex secret.
    // A charset .NET does not know is left to the JVM, as before.
    private static bool KeepsAscii(Encoding? encoding)
    {
        if (encoding is null)
        {
            return true;
        }

        const string sample = "Az09 -_./:@\\";
        return encoding.GetBytes(sample).AsSpan().SequenceEqual(System.Text.Encoding.ASCII.GetBytes(sample));
    }

    /// <summary>
    /// The .NET encoding to decode the agent's output with, for a Java charset name, or null when .NET does
    /// not know it (the reader then keeps its default, as before this setting existed). Code pages such as
    /// <c>windows-1252</c> come from the in-box code-pages provider, used directly rather than registered
    /// process-wide.
    /// </summary>
    internal static Encoding? ResolveOutputEncoding(string? javaCharset)
    {
        if (string.IsNullOrWhiteSpace(javaCharset))
        {
            return null;
        }

        var name = javaCharset.Trim();
        if (name.Equals("UTF-8", StringComparison.OrdinalIgnoreCase) || name.Equals("UTF8", StringComparison.OrdinalIgnoreCase))
        {
            return new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        }

        // Java spells some charsets differently from .NET: Cp1252/MS932 (code pages), UTF_8 (underscores).
        foreach (var candidate in new[] { name, JavaAlias(name) })
        {
            try
            {
                return System.Text.Encoding.GetEncoding(candidate);
            }
            catch (ArgumentException)
            {
                if (CodePagesEncodingProvider.Instance.GetEncoding(candidate) is { } found)
                {
                    return found;
                }
            }
        }

        return null;
    }

    /// <summary>The JVM's default charset, given its <c>file.encoding</c> (null or empty when not set). An undetected JDK
    /// counts as an old one. One .NET does not know is taken for UTF-8, as the JVM does with one it does not know.</summary>
    internal static Encoding DefaultCharset(string? fileEncoding, int? javaMajor)
    {
        var utf8ByDefault = javaMajor >= AgentConnectionOptions.FirstJdkDefaultingToUtf8;
        var platform = string.IsNullOrWhiteSpace(fileEncoding) ? !utf8ByDefault : utf8ByDefault && fileEncoding == "COMPAT";
        return (platform
                ? CodePagesEncodingProvider.Instance.GetEncoding(0) // Windows' ANSI code page; null elsewhere, or for UTF-8
                : ResolveOutputEncoding(fileEncoding))
            ?? new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
    }

    // Cp1252 -> windows-1252; underscores -> hyphens (UTF_16 -> UTF-16). Anything else is returned unchanged.
    private static string JavaAlias(string name)
    {
        if (name.Length > 2 && name.StartsWith("Cp", StringComparison.OrdinalIgnoreCase) && name[2..].All(char.IsAsciiDigit))
        {
            return "windows-" + name[2..];
        }

        return name.Replace('_', '-');
    }

    [GeneratedRegex(@"^([0-9]{1,19})([kKmMgGtT])$", RegexOptions.CultureInvariant)]
    private static partial Regex MaxHeapPattern();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9.:_+\-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex EncodingPattern();
}
