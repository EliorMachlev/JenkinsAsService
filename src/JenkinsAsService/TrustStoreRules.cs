// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>The rules for <c>TrustStore:Password</c> and the file <c>TrustStore:Path</c> names (#231).</summary>
internal static class TrustStoreRules
{
    /// <summary>Why a resolved <c>TrustStore:Password</c> is unusable, or null. Never holds the value.</summary>
    internal static string? CheckPassword(string password) =>
        ProxyCredentialRules.CheckArgumentFilePassword(ConfigKeys.TrustStore.PasswordPath, password);

    /// <summary>
    /// Opens <paramref name="path"/> as the agent's JVM will, under the same account. Without the file Java trusts its
    /// own <c>cacerts</c> and says nothing, so the operator's choice would be silently replaced by the public CAs.
    /// The content is left to the JVM.
    /// </summary>
    /// <exception cref="InvalidOperationException">The file is missing or cannot be read.</exception>
    internal static void CheckFile(string path)
    {
        const string setting = ConfigKeys.TrustStore.PathPath;
        if (Directory.Exists(path))
        {
            throw new InvalidOperationException($"'{setting}': {path} is a folder, not a file.");
        }

        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            _ = file.ReadByte();
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new InvalidOperationException($"'{setting}': the file {path} does not exist.", ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException($"'{setting}': {path} cannot be read ({ex.Message}).", ex);
        }
    }
}
