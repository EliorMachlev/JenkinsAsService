// Copyright (c) 2024 All rights reserved
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace JenkinsAsService.Tests;

/// <summary>
/// OpenSSH public-key blobs for the SSH tests (#113), encoded field by field as OpenSSH writes them: the type name,
/// then the type's own length-prefixed fields. The key material is filler, except the ECDSA points, which
/// <see cref="SshPublicKey"/> checks are on their curve: those are of keys made once per test run.
/// </summary>
internal static class TestSshKeys
{
    /// <summary>A well-formed blob of <paramref name="type"/>, base64.</summary>
    internal static string Blob(string type) => Convert.ToBase64String(Fields([Ascii(type), .. Material(type)]));

    /// <summary>A blob of the given fields (each written uint32 length + bytes), base64.</summary>
    internal static string BlobOf(params byte[][] fields) => Convert.ToBase64String(Fields(fields));

    internal static byte[] Ascii(string text) => Encoding.ASCII.GetBytes(text);

    internal static byte[] Filler(int length, byte first = 1)
    {
        var bytes = new byte[length];
        for (var i = 0; i < length; i++)
        {
            bytes[i] = (byte)(first + i);
        }

        return bytes;
    }

    /// <summary>The fields after the type name.</summary>
    internal static byte[][] Material(string type) => type switch
    {
        "ssh-ed25519" => [Filler(32)],
        "sk-ssh-ed25519@openssh.com" => [Filler(32), Ascii("ssh:")],
        "ssh-rsa" => [[1, 0, 1], [0, .. Filler(256, 0x80)]],
        "sk-ecdsa-sha2-nistp256@openssh.com" => [Ascii("nistp256"), Point("nistp256"), Ascii("ssh:")],
        _ when type.StartsWith("ecdsa-sha2-", StringComparison.Ordinal) => [Ascii(type["ecdsa-sha2-".Length..]), Point(type["ecdsa-sha2-".Length..])],
        _ => throw new ArgumentOutOfRangeException(nameof(type), type, "not a key type the tests encode"),
    };

    /// <summary>The uncompressed public point (0x04, X, Y) of a key on <paramref name="curve"/>, the same for the whole run.</summary>
    internal static byte[] Point(string curve) => Points.GetOrAdd(curve, name =>
    {
        using var key = ECDsa.Create(name switch
        {
            "nistp256" => ECCurve.NamedCurves.nistP256,
            "nistp384" => ECCurve.NamedCurves.nistP384,
            "nistp521" => ECCurve.NamedCurves.nistP521,
            _ => throw new ArgumentOutOfRangeException(nameof(curve), name, "not a curve the tests encode"),
        });
        var q = key.ExportParameters(includePrivateParameters: false).Q;
        return [4, .. q.X!, .. q.Y!];
    });

    private static readonly ConcurrentDictionary<string, byte[]> Points = new(StringComparer.Ordinal);

    private static byte[] Fields(byte[][] fields)
    {
        var blob = new byte[fields.Sum(f => 4 + f.Length)];
        var offset = 0;
        foreach (var field in fields)
        {
            BinaryPrimitives.WriteUInt32BigEndian(blob.AsSpan(offset), (uint)field.Length);
            field.CopyTo(blob, offset + 4);
            offset += 4 + field.Length;
        }

        return blob;
    }
}
