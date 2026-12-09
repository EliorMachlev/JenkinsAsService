using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace JenkinsAsService;

/// <summary>
/// What the agent.jar download trusts and presents besides the defaults, so it reaches the controller exactly as
/// the agent does: <c>Connection:CaCertificate</c> (#121) and <c>Connection:HttpUsername</c>/<c>HttpPassword</c> (#127).
/// </summary>
internal static class JarDownloadTrust
{
    /// <summary>The TLS server-authentication extended key usage (id-kp-serverAuth).</summary>
    internal const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    /// <summary>
    /// Server-certificate check with an extra trusted root, mirroring remoting's <c>-cert</c>: the certificate is
    /// <em>added</em> to the system trust, not a replacement for it. A chain the system already accepts passes; a
    /// chain that fails only on trust is rebuilt with <paramref name="extraRoot"/> as a custom root. Name mismatches
    /// and an absent certificate always fail.
    /// </summary>
    internal static bool Validate(X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors, X509Certificate2 extraRoot)
    {
        if (errors == SslPolicyErrors.None)
        {
            return true;
        }

        if (errors != SslPolicyErrors.RemoteCertificateChainErrors || certificate is null)
        {
            return false;
        }

        using var custom = new X509Chain();
        custom.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        custom.ChainPolicy.CustomTrustStore.Add(extraRoot);
        custom.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        // The usage the TLS stack checks by default: a clientAuth-only certificate must not pass as the controller.
        custom.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthOid));
        if (chain is not null)
        {
            // The intermediates the server sent; without them a leaf issued by an intermediate cannot chain.
            foreach (var element in chain.ChainElements)
            {
                custom.ChainPolicy.ExtraStore.Add(element.Certificate);
            }
        }

        using var leaf = new X509Certificate2(certificate);
        return custom.Build(leaf);
    }

    /// <summary>
    /// One optional input of the download client (the CA certificate, the HTTP or proxy credentials), read while the
    /// host is built. A failure there would end the process as "terminated unexpectedly", before the worker that
    /// refuses the same setting by name ever runs; so it is reported through <paramref name="warn"/> and the client
    /// goes without the input. The worker re-reads every one of them before any download and refuses to start the
    /// agent, so nothing is ever downloaded without it.
    /// </summary>
    internal static T? Optional<T>(Func<T?> resolve, Action<string> warn) where T : class
    {
        try
        {
            return resolve();
        }
        catch (InvalidOperationException ex)
        {
            // Every reader here names the setting in its message and never the secret it holds.
            warn($"{ex.Message} The {AgentJar.FileName} download is set up without it; the agent is not started until it is fixed.");
            return null;
        }
    }

    /// <summary>
    /// HTTP Basic credentials scoped to the controller's origin (scheme, host and port), so a redirect to another
    /// host never receives them. <see langword="null"/> when no user is configured.
    /// </summary>
    internal static ICredentials? ControllerCredentials(Uri controller, string? username, string password)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            return null;
        }

        var origin = new Uri(controller.GetLeftPart(UriPartial.Authority));
        return new CredentialCache { { origin, "Basic", new NetworkCredential(username, password) } };
    }
}
