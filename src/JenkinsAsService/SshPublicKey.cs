// Copyright (c) 2024 All rights reserved

using System.Buffers.Binary;
using System.Text;

namespace JenkinsAsService;

/// <summary>
/// The controller's public key(s) for the agent account's <c>authorized_keys</c> (#113). One key per line in the
/// OpenSSH form <c>type base64 [comment]</c>; blank lines and <c>#</c> comments are dropped. Options before the
/// type (<c>from=</c>, <c>command=</c>, ...) are refused rather than passed through: this file is written by the
/// installer, and an option the operator did not intend would change what the controller may do.
/// </summary>
internal static class SshPublicKey
{
    /// <summary>The key types OpenSSH for Windows accepts for user authentication.</summary>
    internal static readonly string[] KeyTypes =
    [
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    ];

    /// <summary>
    /// The normalized <c>authorized_keys</c> content for <paramref name="text"/> (one <c>type base64 [comment]</c>
    /// per line, LF-separated, a final newline), or null with the reason in <paramref name="error"/>. The reason
    /// names the line, never echoes the key.
    /// </summary>
    internal static string? Normalize(string? text, out string? error)
    {
        error = null;
        var keys = new List<string>();
        var lines = (text ?? string.Empty).Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            if (ParseLine(line) is not { } key)
            {
                error = $"line {i + 1} is not an OpenSSH public key (type base64 [comment]); supported types: "
                    + string.Join(", ", KeyTypes) + ". Paste the .pub file's content, without options.";
                return null;
            }

            keys.Add(key);
        }

        if (keys.Count == 0)
        {
            error = "no public key was given.";
            return null;
        }

        return string.Join('\n', keys) + "\n";
    }

    private static string? ParseLine(string line)
    {
        var parts = line.Split((char[]?)null, 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2 || !KeyTypes.Contains(parts[0], StringComparer.Ordinal))
        {
            return null;
        }

        byte[] blob;
        try
        {
            blob = Convert.FromBase64String(parts[1]);
        }
        catch (FormatException)
        {
            return null;
        }

        // The blob starts with the key type again (uint32 length + name): a truncated paste or a key of one type
        // labelled as another fails here instead of in sshd, where it would be a silent logon failure.
        if (blob.Length < 4)
        {
            return null;
        }

        var length = BinaryPrimitives.ReadUInt32BigEndian(blob);
        // The name must leave room for key material after it: a blob that is only the name is not a key.
        if (length >= (uint)(blob.Length - 4)
            || Encoding.ASCII.GetString(blob, 4, (int)length) != parts[0])
        {
            return null;
        }

        var comment = parts.Length == 3 ? " " + parts[2].Trim() : string.Empty;
        return $"{parts[0]} {parts[1]}{comment}";
    }
}
