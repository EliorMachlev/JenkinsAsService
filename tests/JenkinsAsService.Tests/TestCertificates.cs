// Copyright (c) 2024 All rights reserved
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace JenkinsAsService.Tests;

/// <summary>Throwaway certificates for the tests: RSA 2048, SHA-256, valid from yesterday.</summary>
internal static class TestCertificates
{
    /// <summary>A self-signed certificate for <c>CN=<paramref name="name"/></c>, with its private key.</summary>
    internal static X509Certificate2 SelfSigned(string name, int validDays = 1)
    {
        using var key = RSA.Create(2048);
        return Request(name, key).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(validDays));
    }

    /// <summary>A self-signed CA (basic constraints CA, key-cert-sign) that can issue <see cref="CertificateRequest.Create(X509Certificate2, DateTimeOffset, DateTimeOffset, byte[])"/>.</summary>
    internal static X509Certificate2 SelfSignedCa(string name, int validDays = 30)
    {
        using var key = RSA.Create(2048);
        var request = Request(name, key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(validDays));
    }

    /// <summary>Writes a <see cref="SelfSigned"/> certificate to <paramref name="path"/> as PEM.</summary>
    internal static void WritePem(string path, string name = "Test CA")
    {
        using var certificate = SelfSigned(name);
        File.WriteAllText(path, certificate.ExportCertificatePem());
    }

    /// <summary>A certificate request for <c>CN=<paramref name="name"/></c> signed with <paramref name="key"/>.</summary>
    internal static CertificateRequest Request(string name, RSA key) =>
        new($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
}
