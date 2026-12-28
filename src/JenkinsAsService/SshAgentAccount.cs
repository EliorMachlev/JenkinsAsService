// Copyright (c) 2024 All rights reserved

using System.Buffers;

namespace JenkinsAsService;

/// <summary>
/// The account the Jenkins controller logs on as over SSH (#113, Mode = Ssh): a local user the installer
/// creates when it does not exist, or an existing local or domain account. Parsed from <c>user</c>, <c>.\user</c>,
/// <c>MACHINE\user</c> (all local) or <c>DOMAIN\user</c>; a UPN (<c>user@domain</c>) is refused, because sshd's
/// <c>Match User</c> on Windows takes the <c>domain\user</c> form.
/// </summary>
internal sealed record SshAgentAccount(string? Domain, string User)
{
    /// <summary>The installer's default: a dedicated local user.</summary>
    internal const string DefaultName = "jenkins";

    // Local user names: at most 20 characters, none of these (NetUserAdd's own rule), and not only dots or spaces.
    private const int MaxLocalUserLength = 20;
    private const string ForbiddenUserCharacters = "\"/\\[]:;|=,+*?<>@";
    private static readonly SearchValues<char> ForbiddenUserChars = SearchValues.Create(ForbiddenUserCharacters);

    // sshd_config patterns: a wildcard, a negation or a list separator would widen the Match block to other users,
    // and whitespace would end the pattern.
    private const string PatternCharacters = "*?!,";
    private static readonly SearchValues<char> PatternChars = SearchValues.Create(PatternCharacters);

    /// <summary>True for a local account: no domain, <c>.</c>, or this machine's name.</summary>
    internal bool IsLocal { get; init; }

    /// <summary>The name as Windows spells it: <c>user</c> for a local account, <c>DOMAIN\user</c> otherwise.</summary>
    internal string QualifiedName => IsLocal ? User : $"{Domain}\\{User}";

    /// <summary>The name <see cref="AccountSid.Resolve"/> looks up: <c>.\user</c> pins a local account to this machine.</summary>
    internal string LookupName => IsLocal ? $".\\{User}" : $"{Domain}\\{User}";

    /// <summary>
    /// The <c>Match User</c> pattern for this account. Windows OpenSSH compares lowercased names, and a domain
    /// account as <c>domain\user</c>.
    /// </summary>
    internal string MatchPattern => (IsLocal ? User : $"{Domain}\\{User}").ToLowerInvariant();

    /// <summary>
    /// Parses <paramref name="name"/>; an empty one is <see cref="DefaultName"/>. Null, with the reason in
    /// <paramref name="error"/>, when it cannot be used.
    /// </summary>
    /// <summary>
    /// This account under the name Windows gives it (<paramref name="windowsName"/>, <c>DOMAIN\user</c> from a SID
    /// lookup), so a DNS domain (<c>corp.example.com\user</c>) becomes its NetBIOS name (<c>CORP\user</c>): sshd
    /// matches the logon name, which carries the NetBIOS name. Itself for a local account or an unusable name.
    /// </summary>
    internal SshAgentAccount WithWindowsName(string? windowsName)
    {
        var slash = windowsName?.IndexOf('\\', StringComparison.Ordinal) ?? -1;
        if (IsLocal || slash <= 0 || slash == windowsName!.Length - 1)
        {
            return this;
        }

        return this with { Domain = windowsName[..slash], User = windowsName[(slash + 1)..] };
    }

    internal static SshAgentAccount? Parse(string? name, string machineName, out string? error)
    {
        error = null;
        var value = string.IsNullOrWhiteSpace(name) ? DefaultName : name.Trim();

        if (value.Contains('@', StringComparison.Ordinal))
        {
            error = $"--account '{value}': use DOMAIN\\user, not user@domain.";
            return null;
        }

        string? domain = null;
        var user = value;
        var slash = value.IndexOf('\\', StringComparison.Ordinal);
        if (slash >= 0)
        {
            domain = value[..slash].Trim();
            user = value[(slash + 1)..].Trim();
            if (domain.Length == 0 || user.Contains('\\', StringComparison.Ordinal))
            {
                error = $"--account '{value}': expected user, .\\user or DOMAIN\\user.";
                return null;
            }
        }

        if (user.Length == 0 || user.Trim('.', ' ').Length == 0)
        {
            error = $"--account '{value}': the user name is empty.";
            return null;
        }

        if (user.Any(char.IsWhiteSpace) || domain?.Any(char.IsWhiteSpace) == true
            || value.AsSpan().ContainsAny(PatternChars))
        {
            error = $"--account '{value}': spaces and the characters {PatternCharacters} cannot be used, "
                + "because sshd_config's Match User would read them as a pattern.";
            return null;
        }

        var isLocal = domain is null || domain == "." || string.Equals(domain, machineName, StringComparison.OrdinalIgnoreCase);
        if (isLocal && (user.Length > MaxLocalUserLength || user.AsSpan().ContainsAny(ForbiddenUserChars)))
        {
            error = $"--account '{value}': a local user name has at most {MaxLocalUserLength} characters and none of {ForbiddenUserCharacters}";
            return null;
        }

        return new SshAgentAccount(isLocal ? null : domain, user) { IsLocal = isLocal };
    }
}
