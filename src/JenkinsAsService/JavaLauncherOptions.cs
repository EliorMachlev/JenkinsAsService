// Copyright (c) 2024 All rights reserved

using System.Text;

namespace JenkinsAsService;

/// <summary>
/// The options a JVM ends up with (#191): java.exe and the JVM also take them from argument files and from
/// environment variables. Options inside a <c>-XX:Flags</c> or <c>-XX:VMOptionsFile</c> file are not read.
/// </summary>
internal static class JavaLauncherOptions
{
    private const string ToolOptionsVariable = "JAVA_TOOL_OPTIONS";
    private const string LauncherOptionsVariable = "JDK_JAVA_OPTIONS";
    private const string LastOptionsVariable = "_JAVA_OPTIONS";
    private const string DisableArgumentFiles = "--disable-@files";

    /// <summary>
    /// Every option in the order the JVM applies them, so that the last of a repeated one wins:
    /// <c>JAVA_TOOL_OPTIONS</c>, <c>JDK_JAVA_OPTIONS</c>, the command line, <c>_JAVA_OPTIONS</c>. The launcher
    /// expands an <c>@file</c> in the middle two; the JVM reads the other two itself and does not.
    /// </summary>
    /// <param name="commandLine">The options before <c>-jar</c>.</param>
    /// <param name="environment">The environment java.exe is started with.</param>
    /// <param name="workDirectory">Where it is started: an <c>@file</c> may be relative to it.</param>
    internal static List<string> Effective(IEnumerable<string> commandLine, IDictionary<string, string?> environment,
        string workDirectory)
    {
        var options = Words(environment, ToolOptionsVariable);
        var expand = true;
        foreach (var argument in Words(environment, LauncherOptionsVariable).Concat(commandLine))
        {
            if (!expand || argument.Length < 2 || argument[0] != '@')
            {
                expand &= argument != DisableArgumentFiles;
                options.Add(argument);
            }
            else if (argument[1] == '@')
            {
                options.Add(argument[1..]); // @@ stands for a plain @
            }
            else
            {
                var file = ReadFile(Path.Combine(workDirectory, argument[1..]));
                expand &= !file.Contains(DisableArgumentFiles);
                options.AddRange(file);
            }
        }

        options.AddRange(Words(environment, LastOptionsVariable));
        return options;
    }

    /// <summary>The system properties the options of <see cref="Effective"/> set.</summary>
    internal static Dictionary<string, string> Properties(IEnumerable<string> commandLine,
        IDictionary<string, string?> environment, string workDirectory)
    {
        var properties = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var option in Effective(commandLine, environment, workDirectory))
        {
            if (AgentProxyJvmOptions.PropertyName(option) is { } name)
            {
                var equals = option.IndexOf('=', StringComparison.Ordinal);
                properties[name] = equals < 0 ? "" : option[(equals + 1)..];
            }
        }

        return properties;
    }

    // The launcher reads it in the platform's charset, whatever the JDK. One that cannot be read is left out: java.exe
    // refuses to start with it and names it.
    private static List<string> ReadFile(string path)
    {
        try
        {
            return ParseFile(File.ReadAllText(path, AgentJvmOptions.DefaultCharset(null, null)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException
            or NotSupportedException)
        {
            return [];
        }
    }

    /// <summary>A variable's words: split at white space, where either quote keeps it and there are no escapes.</summary>
    private static List<string> Words(IDictionary<string, string?> environment, string variable)
    {
        var words = new List<string>();
        StringBuilder? word = null;
        var quote = '\0';
        foreach (var c in environment.TryGetValue(variable, out var value) ? value ?? "" : "")
        {
            if (quote != '\0' ? c == quote : c is '"' or '\'')
            {
                quote = quote == '\0' ? c : '\0';
                word ??= new StringBuilder();
            }
            else if (quote == '\0' && char.IsWhiteSpace(c))
            {
                Finish(words, ref word);
            }
            else
            {
                (word ??= new StringBuilder()).Append(c);
            }
        }

        Finish(words, ref word);
        return words;
    }

    /// <summary>
    /// The arguments in an <c>@file</c>, read as the launcher does (<c>args.c</c>): split at white space, <c>#</c>
    /// starts a comment, and inside either quote a backslash escapes, or at a line's end continues on the next.
    /// </summary>
    internal static List<string> ParseFile(string text)
    {
        var arguments = new List<string>();
        StringBuilder? argument = null;
        var quote = '\0';
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c is '\n' or '\r' || (quote == '\0' && (c is ' ' or '\t' or '\f')))
            {
                quote = '\0'; // a line's end closes a quote too
                Finish(arguments, ref argument);
            }
            else if (quote == '\0' && c == '#')
            {
                argument = null;
                while (i + 1 < text.Length && text[i + 1] is not ('\n' or '\r'))
                {
                    i++;
                }
            }
            else if (quote != '\0' && c == '\\')
            {
                if (++i < text.Length)
                {
                    if (text[i] is '\n' or '\r')
                    {
                        while (i + 1 < text.Length && (text[i + 1] is ' ' or '\t' or '\n' or '\r' or '\f'))
                        {
                            i++;
                        }
                    }
                    else
                    {
                        argument!.Append(Unescape(text[i]));
                    }
                }
            }
            else if (quote == '\0' ? c is '"' or '\'' : c == quote)
            {
                quote = quote == '\0' ? c : '\0';
                argument ??= new StringBuilder();
            }
            else
            {
                (argument ??= new StringBuilder()).Append(c);
            }
        }

        Finish(arguments, ref argument);
        return arguments;
    }

    private static char Unescape(char c) => c switch
    {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'f' => '\f',
        _ => c,
    };

    private static void Finish(List<string> arguments, ref StringBuilder? argument)
    {
        if (argument is not null)
        {
            arguments.Add(argument.ToString());
            argument = null;
        }
    }
}
