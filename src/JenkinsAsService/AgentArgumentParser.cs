// Copyright (c) 2024 All rights reserved

using System.Text;

namespace JenkinsAsService;

/// <summary>
/// Splits a single command-line string into individual arguments, honouring double-quoted spans (which
/// may contain spaces) and backslash-escaped quotes (<c>\"</c>), with the Windows rules for backslashes before a quote. Used to parse the user-supplied
/// <see cref="RemotingSettings.Arguments"/> and <see cref="JvmSettings.Arguments"/> before they are added to the Java agent command line.
/// A quote may open a span anywhere in a token (<c>-Dx="a b"</c> is one argument, <c>-Dx=a b</c>).
/// </summary>
internal static class AgentArgumentParser
{
    /// <summary>
    /// The value of the last <paramref name="option"/> in <paramref name="args"/> (remoting's parser takes the last
    /// occurrence), trimmed, or null when there is none or it is blank. Both <c>-option value</c> and
    /// <c>-option=value</c> count; the second is taken too, to err on the side of protecting a folder.
    /// </summary>
    internal static string? LastOptionValue(IReadOnlyList<string> args, string option)
    {
        string? value = null;
        for (var i = 0; i < args.Count; i++)
        {
            if (string.Equals(args[i], option, StringComparison.Ordinal) && i + 1 < args.Count)
            {
                value = args[++i];
            }
            else if (args[i].StartsWith(option + "=", StringComparison.Ordinal))
            {
                value = args[i][(option.Length + 1)..];
            }
        }

        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }

    internal static List<string> Parse(string? input) => Split(input, out _);

    /// <summary>A list setting (<c>Jvm:Arguments</c>, <c>Remoting:Arguments</c>): one argument per item, as written,
    /// blank items dropped. No quoting rules apply: an item with a space is one argument.</summary>
    internal static List<string> Parse(IEnumerable<string?>? items) =>
        [.. (items ?? []).Where(i => !string.IsNullOrWhiteSpace(i)).Select(i => i!)];

    /// <summary>
    /// True when <paramref name="input"/> leaves a double quote open: everything after it would be read as one
    /// argument, so the settings validator refuses it by name rather than letting options vanish.
    /// </summary>
    internal static bool HasUnclosedQuote(string? input)
    {
        Split(input, out var unclosed);
        return unclosed;
    }

    // The Windows command-line rules (CommandLineToArgvW): backslashes are literal unless they precede a quote; then
    // 2n of them give n and the quote opens or closes a span, 2n+1 give n and a literal quote. So "D:\dir\\" is
    // D:\dir\, and "D:\dir\" leaves the span open (reported by HasUnclosedQuote).
    private static List<string> Split(string? input, out bool unclosed)
    {
        var result = new List<string>();
        unclosed = false;
        if (string.IsNullOrWhiteSpace(input))
        {
            return result;
        }

        var buf = new StringBuilder();
        var inToken = false; // true once a char or an opening quote was seen (so "" yields an empty arg)
        var inQuotes = false;

        for (var i = 0; i < input.Length; i++)
        {
            var c = input[i];
            if (c == '\\')
            {
                var start = i;
                while (i < input.Length && input[i] == '\\')
                {
                    i++;
                }

                var count = i - start;
                inToken = true;
                if (i < input.Length && input[i] == '"')
                {
                    buf.Append('\\', count / 2);
                    if (count % 2 == 1)
                    {
                        buf.Append('"'); // escaped: a literal quote
                        continue;
                    }

                    i--; // the quote itself is handled on the next pass
                    continue;
                }

                buf.Append('\\', count);
                i--;
            }
            else if (c == '"')
            {
                // A quote opens or closes a span anywhere in a token, not only at its start:
                // -Dx="C:\Program Files\a.jks" is one argument, -Dx=C:\Program Files\a.jks.
                inQuotes = !inQuotes;
                inToken = true;
            }
            else if (!inQuotes && char.IsWhiteSpace(c))
            {
                if (inToken)
                {
                    result.Add(buf.ToString());
                    buf.Clear();
                    inToken = false;
                }
            }
            else
            {
                buf.Append(c);
                inToken = true;
            }
        }

        if (inToken)
        {
            result.Add(buf.ToString());
        }

        unclosed = inQuotes;
        return result;
    }
}
