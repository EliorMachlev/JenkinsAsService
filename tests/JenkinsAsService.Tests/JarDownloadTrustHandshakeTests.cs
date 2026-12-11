using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using FluentAssertions;
using Xunit;

namespace JenkinsAsService.Tests;

/// <summary>
/// #166 B10: <see cref="JarDownloadTrust"/> with a real TLS handshake, through the same SocketsHttpHandler shape the
/// jar download uses, so the platform's own stack is in the loop (SChannel on Windows) - the other tests build the
/// chain by hand. An intermediate CA configured as the anchor must be enough, whatever the server sent above it.
/// </summary>
public class JarDownloadTrustHandshakeTests
{
    private sealed record Pki(X509Certificate2 Root, X509Certificate2 Intermediate, X509Certificate2 Leaf) : IDisposable
    {
        public void Dispose()
        {
            Root.Dispose();
            Intermediate.Dispose();
            Leaf.Dispose();
        }
    }

    private static Pki CreatePki()
    {
        using var rootKey = RSA.Create(2048);
        var rootRequest = TestCertificates.Request("Handshake Root", rootKey);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 1, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        var root = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        using var intermediateKey = RSA.Create(2048);
        var intermediateRequest = TestCertificates.Request("Handshake Issuing CA", intermediateKey);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        intermediateRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        intermediateRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intermediateRequest.PublicKey, false));
        using var intermediatePublic = intermediateRequest.Create(root, DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(20), RandomNumberGenerator.GetBytes(8));
        var intermediate = intermediatePublic.CopyWithPrivateKey(intermediateKey);

        using var leafKey = RSA.Create(2048);
        var leafRequest = TestCertificates.Request("localhost", leafKey);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        leafRequest.CertificateExtensions.Add(names.Build());
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(JarDownloadTrust.ServerAuthOid)], false));
        using var leafPublic = leafRequest.Create(intermediate, DateTimeOffset.UtcNow.AddHours(-1),
            DateTimeOffset.UtcNow.AddDays(7), RandomNumberGenerator.GetBytes(8));
        using var leafWithKey = leafPublic.CopyWithPrivateKey(leafKey);

        // SChannel needs a server key it can persist; an ephemeral one is "no credentials available".
        var leaf = X509CertificateLoader.LoadPkcs12(leafWithKey.Export(X509ContentType.Pfx, "x"), "x",
            X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable);
        return new Pki(root, intermediate, leaf);
    }

    /// <summary>A one-shot HTTPS server on loopback; returns its port. Sends <paramref name="sent"/> after the leaf.</summary>
    private static (int Port, Task Served, TcpListener Listener) StartServer(Pki pki, params X509Certificate2[] sent)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var context = SslStreamCertificateContext.Create(pki.Leaf, [.. sent], offline: true);
        var served = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            await using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
            try
            {
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificateContext = context });
                var buffer = new byte[4096];
                _ = await ssl.ReadAsync(buffer);
                await ssl.WriteAsync(Encoding.ASCII.GetBytes(
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"));
                await ssl.FlushAsync();
            }
            catch (Exception ex) when (ex is IOException or System.Security.Authentication.AuthenticationException)
            {
                // The client refused the certificate: the test asserts that from its side.
            }
        });
        return (((IPEndPoint)listener.LocalEndpoint).Port, served, listener);
    }

    private static HttpClient ClientTrusting(X509Certificate2 anchor) =>
        new(new SocketsHttpHandler
        {
            SslOptions = new SslClientAuthenticationOptions
            {
                // The shape of Program.BuildJarHandler's CA-certificate branch.
                RemoteCertificateValidationCallback = (_, cert, chain, errors) =>
                    JarDownloadTrust.Validate(cert, chain, errors, anchor),
            },
        }) { Timeout = TimeSpan.FromSeconds(30) };

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_intermediate_ca_is_enough_of_an_anchor_for_a_real_handshake(bool serverSendsTheIntermediate)
    {
        using var pki = CreatePki();
        using var anchor = X509CertificateLoader.LoadCertificate(pki.Intermediate.RawData);
        var (port, served, listener) = serverSendsTheIntermediate
            ? StartServer(pki, pki.Intermediate)
            : StartServer(pki);
        try
        {
            using var http = ClientTrusting(anchor);

            var body = await http.GetStringAsync($"https://localhost:{port}/", TestContext.Current.CancellationToken);

            body.Should().Be("ok");
        }
        finally
        {
            listener.Stop();
            await served;
        }
    }

    [Fact]
    public async Task The_root_above_the_intermediate_works_as_the_anchor_too()
    {
        using var pki = CreatePki();
        using var anchor = X509CertificateLoader.LoadCertificate(pki.Root.RawData);
        var (port, served, listener) = StartServer(pki, pki.Intermediate);
        try
        {
            using var http = ClientTrusting(anchor);

            (await http.GetStringAsync($"https://localhost:{port}/", TestContext.Current.CancellationToken)).Should().Be("ok");
        }
        finally
        {
            listener.Stop();
            await served;
        }
    }

    [Fact]
    public async Task An_unrelated_ca_as_the_anchor_is_refused_by_the_real_handshake()
    {
        using var pki = CreatePki();
        using var stranger = TestCertificates.SelfSignedCa("Some Other CA");
        var (port, served, listener) = StartServer(pki, pki.Intermediate);
        try
        {
            using var http = ClientTrusting(stranger);

            var act = async () => await http.GetStringAsync($"https://localhost:{port}/", TestContext.Current.CancellationToken);

            await act.Should().ThrowAsync<HttpRequestException>();
        }
        finally
        {
            listener.Stop();
            await served;
        }
    }
}
