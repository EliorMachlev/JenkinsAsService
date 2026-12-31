// Copyright (c) 2024 All rights reserved

using System.Diagnostics.CodeAnalysis;
using System.Text;

namespace JenkinsAsService;

/// <summary>
/// Reads the value of a secret-bearing <c>update-secret</c> option from where the command line points: an
/// environment variable (<c>--secret-env</c>, <c>--proxy-password-env</c>, <c>--websocket-headers-env</c>,
/// <c>--basic-auth-password-env</c>, <c>--trust-store-password-env</c>) or a file (<c>--secret-file</c>, <c>--websocket-headers-file</c>).
/// <para>
/// Every error names the option and why, never what was given: the variable's name or the file's path points at
/// the secret, and IO exceptions embed the path, so only the exception's type is shown.
/// </para>
/// </summary>
internal static class SecretInput
{
    /// <summary>The error for two options that each supply the same value.</summary>
    internal static string MutuallyExclusive(string first, string second) =>
        $"Error: {first} and {second} are mutually exclusive.";

    /// <summary>
    /// The value of the environment variable <paramref name="variable"/>, named by <paramref name="option"/>. False
    /// (reported) when it is unset or empty, or only whitespace when <paramref name="refuseWhitespace"/>; an option
    /// whose own rules refuse a blank value with a better message passes false.
    /// </summary>
    internal static bool TryReadVariable(string option, string variable, bool refuseWhitespace,
        [NotNullWhen(true)] out string? value)
    {
        value = Environment.GetEnvironmentVariable(variable);
        if (refuseWhitespace ? !string.IsNullOrWhiteSpace(value) : !string.IsNullOrEmpty(value))
        {
            return true;
        }

        Console.Error.WriteLine($"Error: {option}: the named environment variable is not set or empty.");
        value = null;
        return false;
    }

    /// <summary>
    /// The text of the file <paramref name="path"/>, named by <paramref name="option"/>, read as UTF-8 (a byte order
    /// mark is honoured). False (reported) when it cannot be read.
    /// </summary>
    internal static bool TryReadFile(string option, string path, [NotNullWhen(true)] out string? value)
    {
        try
        {
            value = File.ReadAllText(path, Encoding.UTF8);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException
                                       or NotSupportedException)
        {
            Console.Error.WriteLine($"Error: {option}: the file could not be read ({ex.GetType().Name}).");
            value = null;
            return false;
        }
    }
}
