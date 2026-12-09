using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using FluentAssertions;
using Xunit;

namespace JenkinsAsService.Tests;

public class JarDownloadTrustTests
{
    private static X509Certificate2 CreateCa(string name)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    private static X509Certificate2 CreateLeaf(X509Certificate2 issuer)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=jenkins.example", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.Create(issuer, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(7),
            RandomNumberGenerator.GetBytes(8));
    }

    private static X509Certificate2 CreateIntermediate(X509Certificate2 root, string name)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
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
    public void A_leaf_under_a_configured_intermediate_passes_as_the_agents_cert_would()
    {
        // remoting's -cert makes the certificate a trust anchor whatever its position, like any Java trust store.
        using var root = CreateCa("Unknown Root");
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
    public void A_leaf_under_a_sibling_of_the_configured_intermediate_fails()
    {
        using var root = CreateCa("Unknown Root");
        using var configured = CreateIntermediate(root, "Issuing CA");
        using var sibling = CreateIntermediate(root, "Other Issuing CA");
        using var leaf = CreateLeaf(sibling);
        using var anchor = X509CertificateLoader.LoadCertificate(configured.RawData);

        using var sent = ServerSent(leaf, sibling, root);
        JarDownloadTrust.Validate(leaf, sent, SslPolicyErrors.RemoteCertificateChainErrors, anchor).Should().BeFalse();
    }

    [Fact]
    public void A_client_only_leaf_under_a_configured_intermediate_is_not_accepted_as_the_controller()
    {
        using var root = CreateCa("Unknown Root");
        using var intermediate = CreateIntermediate(root, "Issuing CA");
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=jenkins.example", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
        using var clientOnly = request.Create(intermediate, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(7),
            RandomNumberGenerator.GetBytes(8));
        using var anchor = X509CertificateLoader.LoadCertificate(intermediate.RawData);

        using var sent = ServerSent(clientOnly, intermediate, root);
        JarDownloadTrust.Validate(clientOnly, sent, SslPolicyErrors.RemoteCertificateChainErrors, anchor).Should().BeFalse();
    }

    [Fact]
    public void A_chain_the_system_accepts_passes_whatever_the_extra_root()
    {
        using var ca = CreateCa("Unrelated");
        JarDownloadTrust.Validate(null, null, SslPolicyErrors.None, ca).Should().BeTrue();
    }

    [Fact]
    public void A_leaf_issued_by_the_configured_ca_passes_a_chain_error()
    {
        using var ca = CreateCa("Internal CA");
        using var leaf = CreateLeaf(ca);
        JarDownloadTrust.Validate(leaf, null, SslPolicyErrors.RemoteCertificateChainErrors, ca).Should().BeTrue();
    }

    [Fact]
    public void A_leaf_for_client_authentication_only_is_not_accepted_as_the_controller()
    {
        using var ca = CreateCa("Internal CA");
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=jenkins.example", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
        using var clientOnly = request.Create(ca, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(7),
            RandomNumberGenerator.GetBytes(8));

        JarDownloadTrust.Validate(clientOnly, null, SslPolicyErrors.RemoteCertificateChainErrors, ca).Should().BeFalse();
    }

    [Fact]
    public void A_leaf_from_another_ca_still_fails()
    {
        using var ca = CreateCa("Internal CA");
        using var other = CreateCa("Other CA");
        using var leaf = CreateLeaf(other);
        JarDownloadTrust.Validate(leaf, null, SslPolicyErrors.RemoteCertificateChainErrors, ca).Should().BeFalse();
    }

    [Theory]
    [InlineData(SslPolicyErrors.RemoteCertificateNameMismatch)]
    [InlineData(SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateChainErrors)]
    [InlineData(SslPolicyErrors.RemoteCertificateNotAvailable)]
    public void A_name_mismatch_or_missing_certificate_is_never_rescued(SslPolicyErrors errors)
    {
        using var ca = CreateCa("Internal CA");
        using var leaf = CreateLeaf(ca);
        JarDownloadTrust.Validate(leaf, null, errors, ca).Should().BeFalse();
    }

    [Fact]
    public void Credentials_go_only_to_the_controllers_origin()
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
    public void No_user_means_no_credentials(string? user) =>
        JarDownloadTrust.ControllerCredentials(new Uri("https://jenkins.example:8443/"), user, "x").Should().BeNull();

    [Fact]
    public void An_optional_input_that_cannot_be_read_is_warned_about_and_left_out()
    {
        // While the host is built a throw ends the process as "terminated unexpectedly"; the worker refuses it by name.
        var warnings = new List<string>();

        var result = JarDownloadTrust.Optional<X509Certificate2>(
            () => throw new InvalidOperationException("'Connection:CaCertificate': D:\\ca.pem cannot be read."), warnings.Add);

        result.Should().BeNull();
        warnings.Should().ContainSingle().Which.Should()
            .StartWith("'Connection:CaCertificate'").And.Contain("agent is not started");
    }

    [Fact]
    public void An_optional_input_that_reads_is_used_without_a_warning()
    {
        var warnings = new List<string>();
        var credentials = new System.Net.NetworkCredential("user", "pw");

        JarDownloadTrust.Optional(() => credentials, warnings.Add).Should().BeSameAs(credentials);
        warnings.Should().BeEmpty();
    }
}
