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
    /// chain that fails only on trust is rebuilt with <paramref name="extraRoot"/> as a custom root. Like a Java trust
    /// store, the certificate is an anchor wherever it sits: an intermediate CA works too, and what lies above it is
    /// not consulted (<see cref="EndsAtAnchor"/>). Name mismatches and an absent certificate always fail.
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
        // Only what the server sent and the configured certificate: no AIA fetch to a URL the certificate names.
        custom.ChainPolicy.DisableCertificateDownloads = true;
        // The usage the TLS stack checks by default: a clientAuth-only certificate must not pass as the controller.
        custom.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthOid));
        // So a path through a configured intermediate can be built even when the server did not send it.
        custom.ChainPolicy.ExtraStore.Add(extraRoot);
        if (chain is not null)
        {
            // The intermediates the server sent; without them a leaf issued by an intermediate cannot chain.
            foreach (var element in chain.ChainElements)
            {
                custom.ChainPolicy.ExtraStore.Add(element.Certificate);
            }
        }

        using var leaf = new X509Certificate2(certificate);
        try
        {
            return custom.Build(leaf) || EndsAtAnchor(custom, extraRoot);
        }
        finally
        {
            // The built chain's certificates are new instances it does not dispose; the caller's chain owns its own.
            foreach (var element in custom.ChainElements)
            {
                element.Certificate.Dispose();
            }
        }
    }

    /// <summary>The only statuses a configured anchor that is not a self-signed root can carry in a custom-root build.</summary>
    private const X509ChainStatusFlags AnchorOnlyStatus = X509ChainStatusFlags.UntrustedRoot | X509ChainStatusFlags.PartialChain;

    /// <summary>
    /// Whether a failed custom-root build failed only because <paramref name="anchor"/> is not a self-signed root:
    /// the chain reaches it, every certificate below it is clean, it carries nothing but the untrusted-root or
    /// partial-chain status, and the chain fails on nothing else that is not explained by a certificate above it,
    /// which a Java trust anchor never looks at. A wrong usage always fails.
    /// </summary>
    internal static bool EndsAtAnchor(X509Chain built, X509Certificate2 anchor)
    {
        var elements = built.ChainElements;
        for (var i = 0; i < elements.Count; i++)
        {
            var status = Flags(elements[i].ChainElementStatus);
            if (!elements[i].Certificate.RawDataMemory.Span.SequenceEqual(anchor.RawDataMemory.Span))
            {
                if (status != X509ChainStatusFlags.NoError)
                {
                    return false;
                }

                continue;
            }

            if ((status & ~AnchorOnlyStatus) != X509ChainStatusFlags.NoError)
            {
                return false;
            }

            var above = X509ChainStatusFlags.NoError;
            for (var j = i + 1; j < elements.Count; j++)
            {
                above |= Flags(elements[j].ChainElementStatus);
            }

            var chainStatus = Flags(built.ChainStatus);
            return (chainStatus & X509ChainStatusFlags.NotValidForUsage) == X509ChainStatusFlags.NoError
                && (chainStatus & ~(AnchorOnlyStatus | above)) == X509ChainStatusFlags.NoError;
        }

        return false;
    }

    private static X509ChainStatusFlags Flags(X509ChainStatus[] statuses)
    {
        var flags = X509ChainStatusFlags.NoError;
        foreach (var status in statuses)
        {
            flags |= status.Status;
        }

        return flags;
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
