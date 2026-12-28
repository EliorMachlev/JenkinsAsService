using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using FluentAssertions;
using Xunit;

namespace JenkinsAsService.Tests;

public class JarDownloadTrustTests
{
    private static X509Certificate2 CreateLeaf(X509Certificate2 issuer)
    {
        using var key = RSA.Create(2048);
        var request = TestCertificates.Request("jenkins.example", key);
        return request.Create(issuer, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(7),
            RandomNumberGenerator.GetBytes(8));
    }

    private static X509Certificate2 CreateIntermediate(X509Certificate2 root, string name)
    {
        using var key = RSA.Create(2048);
        var request = TestCertificates.Request(name, key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using var issued = request.Create(root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(20),
            RandomNumberGenerator.GetBytes(8));
        return issued.CopyWithPrivateKey(key);
    }

    private static X509Chain ServerSent(params X509Certificate2[] certificates)
    {
        // The chain the TLS stack hands the callback: what the server sent, built against the (empty) system trust.
        var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.ExtraStore.AddRange(certificates[1..]);
        chain.Build(certificates[0]);
        return chain;
    }

    [Fact]
    public void ALeafUnderAConfiguredIntermediatePassesAsTheAgentsCertWould()
    {
        // remoting's -cert makes the certificate a trust anchor whatever its position, like any Java trust store.
        using var root = TestCertificates.SelfSignedCa("Unknown Root");
        using var intermediate = CreateIntermediate(root, "Issuing CA");
        using var leaf = CreateLeaf(intermediate);
        using var anchor = X509CertificateLoader.LoadCertificate(intermediate.RawData);

        using var leafOnly = ServerSent(leaf);
        JarDownloadTrust.Validate(leaf, leafOnly, SslPolicyErrors.RemoteCertificateChainErrors, anchor)
            .Should().BeTrue("the server sent only its own certificate");

        using var withRoot = ServerSent(leaf, intermediate, root);
        JarDownloadTrust.Validate(leaf, withRoot, SslPolicyErrors.RemoteCertificateChainErrors, anchor)
            .Should().BeTrue("the server also sent the root above the configured certificate");
    }

    [Fact]
    public void ALeafUnderASiblingOfTheConfiguredIntermediateFails()
    {
        using var root = TestCertificates.SelfSignedCa("Unknown Root");
        using var configured = CreateIntermediate(root, "Issuing CA");
        using var sibling = CreateIntermediate(root, "Other Issuing CA");
        using var leaf = CreateLeaf(sibling);
        using var anchor = X509CertificateLoader.LoadCertificate(configured.RawData);

        using var sent = ServerSent(leaf, sibling, root);
        JarDownloadTrust.Validate(leaf, sent, SslPolicyErrors.RemoteCertificateChainErrors, anchor).Should().BeFalse();
    }

    [Fact]
    public void AClientOnlyLeafUnderAConfiguredIntermediateIsNotAcceptedAsTheController()
    {
        using var root = TestCertificates.SelfSignedCa("Unknown Root");
        using var intermediate = CreateIntermediate(root, "Issuing CA");
        using var key = RSA.Create(2048);
        var request = TestCertificates.Request("jenkins.example", key);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
        using var clientOnly = request.Create(intermediate, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(7),
            RandomNumberGenerator.GetBytes(8));
        using var anchor = X509CertificateLoader.LoadCertificate(intermediate.RawData);

        using var sent = ServerSent(clientOnly, intermediate, root);
        JarDownloadTrust.Validate(clientOnly, sent, SslPolicyErrors.RemoteCertificateChainErrors, anchor).Should().BeFalse();
    }

    [Fact]
    public void AChainTheSystemAcceptsPassesWhateverTheExtraRoot()
    {
        using var ca = TestCertificates.SelfSignedCa("Unrelated");
        JarDownloadTrust.Validate(null, null, SslPolicyErrors.None, ca).Should().BeTrue();
    }

    [Fact]
    public void ALeafIssuedByTheConfiguredCaPassesAChainError()
    {
        using var ca = TestCertificates.SelfSignedCa("Internal CA");
        using var leaf = CreateLeaf(ca);
        JarDownloadTrust.Validate(leaf, null, SslPolicyErrors.RemoteCertificateChainErrors, ca).Should().BeTrue();
    }

    [Fact]
    public void ALeafForClientAuthenticationOnlyIsNotAcceptedAsTheController()
    {
        using var ca = TestCertificates.SelfSignedCa("Internal CA");
        using var key = RSA.Create(2048);
        var request = TestCertificates.Request("jenkins.example", key);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
        using var clientOnly = request.Create(ca, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(7),
            RandomNumberGenerator.GetBytes(8));

        JarDownloadTrust.Validate(clientOnly, null, SslPolicyErrors.RemoteCertificateChainErrors, ca).Should().BeFalse();
    }

    [Fact]
    public void ALeafFromAnotherCaStillFails()
    {
        using var ca = TestCertificates.SelfSignedCa("Internal CA");
        using var other = TestCertificates.SelfSignedCa("Other CA");
        using var leaf = CreateLeaf(other);
        JarDownloadTrust.Validate(leaf, null, SslPolicyErrors.RemoteCertificateChainErrors, ca).Should().BeFalse();
    }

    [Theory]
    [InlineData(SslPolicyErrors.RemoteCertificateNameMismatch)]
    [InlineData(SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateChainErrors)]
    [InlineData(SslPolicyErrors.RemoteCertificateNotAvailable)]
    public void ANameMismatchOrMissingCertificateIsNeverRescued(SslPolicyErrors errors)
    {
        using var ca = TestCertificates.SelfSignedCa("Internal CA");
        using var leaf = CreateLeaf(ca);
        JarDownloadTrust.Validate(leaf, null, errors, ca).Should().BeFalse();
    }

    [Fact]
    public void CredentialsGoOnlyToTheControllersOrigin()
    {
        var credentials = JarDownloadTrust.ControllerCredentials(
            new Uri("https://jenkins.example:8443/jenkins/"), "agent", "s3cret")!;

        credentials.GetCredential(new Uri("https://jenkins.example:8443/jnlpJars/agent.jar"), "Basic")!
            .Password.Should().Be("s3cret");
        credentials.GetCredential(new Uri("https://cdn.example:8443/agent.jar"), "Basic").Should().BeNull();
        credentials.GetCredential(new Uri("http://jenkins.example:8443/agent.jar"), "Basic").Should().BeNull();
        credentials.GetCredential(new Uri("https://jenkins.example:8443/agent.jar"), "NTLM").Should().BeNull();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public void NoUserMeansNoCredentials(string? user) =>
        JarDownloadTrust.ControllerCredentials(new Uri("https://jenkins.example:8443/"), user, "x").Should().BeNull();

    [Fact]
    public void AnOptionalInputThatCannotBeReadIsWarnedAboutAndLeftOut()
    {
        // While the host is built a throw ends the process as "terminated unexpectedly"; the worker refuses it by name.
        var warnings = new List<string>();

        var result = JarDownloadTrust.Optional<X509Certificate2>(
            () => throw new InvalidOperationException("'CaCertificate': D:\\ca.pem cannot be read."), warnings.Add);

        result.Should().BeNull();
        warnings.Should().ContainSingle().Which.Should()
            .StartWith("'CaCertificate'").And.Contain("agent is not started");
    }

    [Fact]
    public void AnOptionalInputThatReadsIsUsedWithoutAWarning()
    {
        var warnings = new List<string>();
        var credentials = new System.Net.NetworkCredential("user", "pw");

        JarDownloadTrust.Optional(() => credentials, warnings.Add).Should().BeSameAs(credentials);
        warnings.Should().BeEmpty();
    }
}
