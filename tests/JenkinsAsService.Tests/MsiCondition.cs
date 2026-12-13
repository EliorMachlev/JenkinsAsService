// Copyright (c) 2024 All rights reserved
using System.Text.RegularExpressions;

namespace JenkinsAsService.Tests;

/// <summary>
/// An evaluator for the subset of Windows Installer condition syntax the wizard's authored rows use, so the
/// installer authoring tests can evaluate the rows as written in the .wxs instead of restating them:
/// <c>NOT</c>/<c>AND</c>/<c>OR</c>, parentheses, <c>=</c>/<c>&lt;&gt;</c>, <c>~=</c> (equal ignoring case) and the substring operators
/// <c>&gt;&lt;</c> (contains), <c>&lt;&lt;</c> (starts with) and <c>&gt;&gt;</c> (ends with) against string
/// literals or properties (an environment variable as <c>%NAME</c>), and bare-property truthiness. The substring
/// operators are case-sensitive, as in
/// Windows Installer without the <c>~</c> prefix. Anything outside the subset throws, so a row rewritten in a
/// richer form fails its test loudly instead of being mis-evaluated.
/// </summary>
internal sealed class MsiCondition
{
    private static readonly Regex Token = new(
        @"\s*(\(|\)|<>|><|~<<|~>>|<<|>>|~=|=|""[^""]*""|[A-Za-z_%][A-Za-z0-9_.]*|\d+)", RegexOptions.Compiled);

    private readonly List<string> _tokens;
    private readonly Func<string, string?> _lookup;
    private int _pos;

    private MsiCondition(string text, Func<string, string?> lookup)
    {
        _lookup = lookup;
        _tokens = [];
        var at = 0;
        while (at < text.Length)
        {
            if (char.IsWhiteSpace(text[at]))
            {
                at++;
                continue;
            }

            var m = Token.Match(text, at);
            if (!m.Success || m.Index != at)
            {
                throw new NotSupportedException($"Unsupported condition syntax at {at}: {text}");
            }

            _tokens.Add(m.Groups[1].Value);
            at += m.Length;
        }
    }

    internal static bool Evaluate(string text, IReadOnlyDictionary<string, string> props) =>
        Evaluate(text, name => props.GetValueOrDefault(name));

    /// <summary><paramref name="text"/> with each property read through <paramref name="lookup"/>; null = unset.</summary>
    internal static bool Evaluate(string text, Func<string, string?> lookup)
    {
        var parser = new MsiCondition(text, lookup);
        var result = parser.Or();
        if (parser._pos != parser._tokens.Count)
        {
            throw new NotSupportedException($"Trailing tokens in condition: {text}");
        }

        return result;
    }

    private string? Peek => _pos < _tokens.Count ? _tokens[_pos] : null;

    private bool Or()
    {
        var value = And();
        while (Peek == "OR")
        {
            _pos++;
            value |= And();
        }

        return value;
    }

    private bool And()
    {
        var value = Not();
        while (Peek == "AND")
        {
            _pos++;
            value &= Not();
        }

        return value;
    }

    private bool Not()
    {
        if (Peek == "NOT")
        {
            _pos++;
            return !Not();
        }

        return Primary();
    }

    private bool Primary()
    {
        var token = Peek ?? throw new NotSupportedException("Unexpected end of condition.");
        _pos++;
        if (token == "(")
        {
            var inner = Or();
            if (Peek != ")")
            {
                throw new NotSupportedException("Unbalanced parenthesis.");
            }

            _pos++;
            return inner;
        }

        var left = Operand(token);
        if (Peek is "=" or "~=" or "<>" or "><" or "<<" or ">>" or "~<<" or "~>>")
        {
            var op = _tokens[_pos++];
            var right = Operand(_tokens[_pos++]);
            return op switch
            {
                "=" => left == right,
                "~=" => left.Equals(right, StringComparison.OrdinalIgnoreCase),
                "<>" => left != right,
                "><" => left.Contains(right, StringComparison.Ordinal),
                "<<" => left.StartsWith(right, StringComparison.Ordinal),
                "~<<" => left.StartsWith(right, StringComparison.OrdinalIgnoreCase),
                "~>>" => left.EndsWith(right, StringComparison.OrdinalIgnoreCase),
                _ => left.EndsWith(right, StringComparison.Ordinal)
            };
        }

        // A bare integer literal is true when non-zero; a bare property is true when it has any value.
        return char.IsDigit(token[0]) ? left != "0" : !string.IsNullOrEmpty(left);
    }

    private string Operand(string token) =>
        token.StartsWith('"') ? token[1..^1]
        : char.IsDigit(token[0]) ? token
        : _lookup(token) ?? "";
}
