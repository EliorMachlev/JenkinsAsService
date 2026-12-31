// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The rules for <c>Proxy:Username</c> / <c>Proxy:Password</c>, stated once and shared by the
/// startup validator, the worker (which checks the <em>resolved</em> password) and <c>update-secret</c> (which
/// checks what it is about to write). Each check returns <c>null</c> when the value is acceptable, else a message
/// that names the setting and the rule - never the value, which is a credential.
/// </summary>
internal static class ProxyCredentialRules
{
    private const string UsernameSetting = ConfigKeys.Proxy.UsernamePath;
    private const string PasswordSetting = ConfigKeys.Proxy.PasswordPath;

    // RFC 7617: the user-id of HTTP Basic cannot contain a colon (the password can; remoting splits on the first).
    private const char UserPasswordSeparator = ':';

    /// <summary>
    /// Cross-field rule: both or neither, and only with an explicit <c>Proxy:Url</c>. Credentials have no
    /// meaning for the system proxy (which authenticates as the machine/account does) or for <c>direct</c>, and
    /// accepting them there would store a password that is never used.
    /// </summary>
    internal static string? CheckSettings(string? proxy, string? username, bool hasPassword)
    {
        var hasUsername = !string.IsNullOrEmpty(username);
        if (!hasUsername && !hasPassword)
        {
            return null;
        }

        if (hasUsername != hasPassword)
        {
            return $"{UsernameSetting} and {PasswordSetting} must be set together.";
        }

        if (ProxyResolver.ClassifyMode(proxy) != ProxyMode.Explicit)
        {
            return $"{UsernameSetting} / {PasswordSetting} need an explicit {ConfigKeys.Proxy.UrlPath} (host:port or a URL); "
                   + "they are not used with the system proxy (empty) or 'direct'.";
        }

        return CheckUsername(username!);
    }

    /// <summary>
    /// True when writing <paramref name="proxy"/> (the system proxy, empty, or <c>direct</c>/<c>none</c>) leaves
    /// no proxy for credentials to belong to, so a stored username/password is cleared with it.
    /// </summary>
    internal static bool ProxyDiscardsCredentials(string proxy) => ClassifyModeOf(proxy) != ProxyMode.Explicit;

    private static ProxyMode ClassifyModeOf(string proxy) => ProxyResolver.ClassifyMode(proxy);

    internal static string? CheckUsername(string username) =>
        IsPrintableAscii(username) && !username.Contains(UserPasswordSeparator, StringComparison.Ordinal)
            ? null
            : $"{UsernameSetting} must be printable ASCII and must not contain ':'.";

    /// <summary>
    /// Printable ASCII only. Control characters would end the java argument file's quoted argument (and are
    /// never part of a real password); non-ASCII would be re-encoded by the java launcher with the platform code
    /// page before remoting Base64-encodes it as UTF-8, so the proxy would see a different password.
    /// Blank or whitespace-only is refused as well: the service's resolver rejects such a value at start, so
    /// storing it would install a configuration that cannot run. Spaces inside a password are fine, and the
    /// value is never trimmed.
    /// </summary>
    internal static string? CheckPassword(string password) => CheckArgumentFilePassword(PasswordSetting, password);

    /// <summary><see cref="CheckPassword"/>'s rule for any password that reaches java.exe in its argument file:
    /// <c>TrustStore:Password</c> travels the same way.</summary>
    internal static string? CheckArgumentFilePassword(string setting, string password) =>
        string.IsNullOrWhiteSpace(password) ? $"{setting} must not be empty or only whitespace."
        : IsPrintableAscii(password) ? null
        : $"{setting} must be printable ASCII.";

    private static bool IsPrintableAscii(string value) => value.All(c => c is >= ' ' and <= '~');
}
