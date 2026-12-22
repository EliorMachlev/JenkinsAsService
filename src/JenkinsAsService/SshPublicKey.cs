// Copyright (c) 2024 All rights reserved

using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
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

        // The blob is the key type again, then the type's own length-prefixed fields; each is read here, so a
        // truncated paste, a key of one type labelled as another or a blob missing its key material fails here
        // instead of in sshd, where it would be a silent logon failure.
        if (!IsWellFormed(blob, parts[0]))
        {
            return null;
        }

        var comment = parts.Length == 3 ? " " + parts[2].Trim() : string.Empty;
        return $"{parts[0]} {parts[1]}{comment}";
    }

    /// <summary>
    /// Whether <paramref name="blob"/> is a complete OpenSSH public-key encoding of <paramref name="type"/>
    /// (RFC 4253 6.6, RFC 5656 3.1, RFC 8709 4, OpenSSH PROTOCOL.u2f): the type name, then every field the type
    /// carries, nothing missing and nothing after.
    /// </summary>
    private static bool IsWellFormed(byte[] blob, string type)
    {
        var offset = 0;
        if (!TryField(blob, ref offset, out var name) || Encoding.ASCII.GetString(name) != type)
        {
            return false;
        }

        var ok = type switch
        {
            "ssh-ed25519" => Ed25519(blob, ref offset),
            "sk-ssh-ed25519@openssh.com" => Ed25519(blob, ref offset) && Application(blob, ref offset),
            "ssh-rsa" => NonEmpty(blob, ref offset) && NonEmpty(blob, ref offset),
            "sk-ecdsa-sha2-nistp256@openssh.com" => Ecdsa(blob, ref offset, "nistp256") && Application(blob, ref offset),
            _ => Ecdsa(blob, ref offset, type["ecdsa-sha2-".Length..]),
        };
        return ok && offset == blob.Length;
    }

    /// <summary>An Ed25519 public key is exactly 32 bytes.</summary>
    private static bool Ed25519(byte[] blob, ref int offset) =>
        TryField(blob, ref offset, out var key) && key.Length == 32;

    /// <summary>The curve name, which must match the type's, then the point.</summary>
    private static bool Ecdsa(byte[] blob, ref int offset, string curve) =>
        TryField(blob, ref offset, out var name) && Encoding.ASCII.GetString(name) == curve
        && TryField(blob, ref offset, out var point) && IsCurvePoint(curve, point);

    /// <summary>
    /// An uncompressed point (SEC 1 2.3.3: 0x04, then X and Y of the curve's field size), as ssh-keygen writes it,
    /// that lies on <paramref name="curve"/>: sshd rejects any other, so the key would never log on. Checked with the
    /// curve's equation, y^2 = x^3 + ax + b (mod p), not by importing the key: CNG and OpenSSL fail an off-curve point
    /// with different exceptions.
    /// </summary>
    private static bool IsCurvePoint(string curve, ReadOnlySpan<byte> point)
    {
        if (!Curves.TryGetValue(curve, out var parameters))
        {
            return false;
        }

        var (p, a, b, size) = parameters.Value;
        if (point.Length != 1 + (2 * size) || point[0] != 4)
        {
            return false;
        }

        var x = new BigInteger(point.Slice(1, size), isUnsigned: true, isBigEndian: true);
        var y = new BigInteger(point.Slice(1 + size), isUnsigned: true, isBigEndian: true);
        return x < p && y < p && BigInteger.ModPow(y, 2, p) == (BigInteger.ModPow(x, 3, p) + (a * x) + b) % p;
    }

    /// <summary>Each curve's prime p, coefficients a and b, and field size in bytes, from the platform's own definition.</summary>
    private static readonly Dictionary<string, Lazy<(BigInteger P, BigInteger A, BigInteger B, int Size)>> Curves = new(StringComparer.Ordinal)
    {
        ["nistp256"] = new(() => Explicit(ECCurve.NamedCurves.nistP256)),
        ["nistp384"] = new(() => Explicit(ECCurve.NamedCurves.nistP384)),
        ["nistp521"] = new(() => Explicit(ECCurve.NamedCurves.nistP521)),
    };

    private static (BigInteger P, BigInteger A, BigInteger B, int Size) Explicit(ECCurve named)
    {
        using var key = ECDsa.Create(named);
        var curve = key.ExportExplicitParameters(includePrivateParameters: false).Curve;
        var p = new BigInteger(curve.Prime, isUnsigned: true, isBigEndian: true);
        return (p, new BigInteger(curve.A, isUnsigned: true, isBigEndian: true),
            new BigInteger(curve.B, isUnsigned: true, isBigEndian: true), curve.Prime!.Length);
    }

    /// <summary>A security key's application string (<c>ssh:</c> by default).</summary>
    private static bool Application(byte[] blob, ref int offset) => NonEmpty(blob, ref offset);

    private static bool NonEmpty(byte[] blob, ref int offset) => TryField(blob, ref offset, out var field) && field.Length > 0;

    /// <summary>One uint32-length-prefixed field at <paramref name="offset"/>, which is moved past it.</summary>
    private static bool TryField(byte[] blob, ref int offset, out ReadOnlySpan<byte> field)
    {
        field = default;
        if (blob.Length - offset < 4)
        {
            return false;
        }

        var length = BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(offset));
        if (length > (uint)(blob.Length - offset - 4))
        {
            return false;
        }

        field = blob.AsSpan(offset + 4, (int)length);
        offset += 4 + (int)length;
        return true;
    }
}
