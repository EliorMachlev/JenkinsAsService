// Copyright (c) 2024 All rights reserved

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace JenkinsAsService;

/// <summary>
/// Reads <c>Connection:CaCertificate</c> (#121) the way remoting's <c>-cert @file</c> does: one X.509 certificate,
/// PEM or DER, in a file under 64 KB; remoting skips (with only a log line) a file outside that range and parses
/// just the first certificate of a PEM. Checked at service start so a bad file stops the service with a clear
/// message instead of an agent that silently trusts nothing.
/// </summary>
internal static class CaCertificateFile
{
    /// <summary>Remoting's upper bound: it skips a certificate file of 64 KB or more.</summary>
    internal const int MaxBytes = 65536;

    private const string CertificateLabel = "CERTIFICATE";

    /// <summary>
    /// The certificate in <paramref name="path"/>. Throws <see cref="InvalidOperationException"/> naming
    /// <c>Connection:CaCertificate</c> when the file is missing, (on Windows) not owned by SYSTEM, Administrators or
    /// the service identity, out of range or not a certificate.
    /// <paramref name="extraCertificates"/> is true when a PEM holds more than one (remoting uses only the first).
    /// </summary>
    internal static X509Certificate2 Load(string path, out bool extraCertificates)
    {
        extraCertificates = false;
        var setting = ConfigKeys.Connection.CaCertificatePath;
        byte[] bytes;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                throw new InvalidOperationException($"'{setting}': the file {path} does not exist.");
            }

            // The certificate decides what the agent and the jar download trust: whoever owns the file could swap it.
            if (OperatingSystem.IsWindows() && ServiceFolderAcl.UntrustedOwnerProblem(setting, path) is { } owner)
            {
                throw new InvalidOperationException(owner);
            }

            if (info.Length >= MaxBytes)
            {
                throw new InvalidOperationException(
                    $"'{setting}': {path} is {info.Length} bytes; remoting reads a certificate file only under {MaxBytes}.");
            }

            bytes = File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException($"'{setting}': {path} cannot be read ({ex.Message}).", ex);
        }

        try
        {
            return Parse(bytes, out extraCertificates);
        }
        catch (CryptographicException ex)
        {
            throw new InvalidOperationException(
                $"'{setting}': {path} is not an X.509 certificate in PEM or DER form.", ex);
        }
    }

    /// <summary>The first certificate in <paramref name="bytes"/> (PEM or DER). Throws
    /// <see cref="CryptographicException"/> when there is none.</summary>
    internal static X509Certificate2 Parse(byte[] bytes, out bool extraCertificates)
    {
        extraCertificates = false;
        var text = Encoding.ASCII.GetString(bytes);
        if (!PemEncoding.TryFind(text, out var first))
        {
            return X509CertificateLoader.LoadCertificate(bytes);
        }

        if (!text[first.Label].Equals(CertificateLabel, StringComparison.Ordinal))
        {
            throw new CryptographicException("The first PEM block is not a certificate.");
        }

        var der = Convert.FromBase64String(text[first.Base64Data]);
        var rest = text[first.Location.End..];
        extraCertificates = PemEncoding.TryFind(rest, out var next)
                            && rest[next.Label].Equals(CertificateLabel, StringComparison.Ordinal);
        return X509CertificateLoader.LoadCertificate(der);
    }
}
