// Copyright (c) 2024 All rights reserved

using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Text;

namespace JenkinsAsService;

/// <summary>
/// Persists the resolved JNLP secret to an ACL-restricted file so it can be handed to the Java agent
/// via <c>-secret @&lt;file&gt;</c> rather than on the command line. Passing it inline would expose the
/// secret in the process table (<c>Get-Process</c> / WMI <c>Win32_Process.CommandLine</c>) to any local
/// administrator for the lifetime of the agent; the file route keeps it off the command line entirely.
/// </summary>
internal static class AgentSecretFile
{
    internal const string FileName = ".agent-secret";

    /// <summary>
    /// The java argument file (<c>java @file</c>) holding <c>-DproxyCredentials=user:password</c>. Remoting can read
    /// the agent secret from a file (<c>-secret @file</c>) but has no such form for <c>-proxyCredentials</c>; the
    /// JVM launcher's own argument-file expansion is what keeps those credentials off the process table instead.
    /// </summary>
    internal const string ProxyCredentialsFileName = ".agent-proxy.args";

    /// <summary>The java argument file holding <c>-Djavax.net.ssl.trustStorePassword</c> (#231).</summary>
    internal const string TrustStorePasswordFileName = ".agent-truststore.args";

    /// <summary>
    /// The remoting argument file (<c>agent.jar @file</c>, expanded by its args4j parser) holding
    /// <c>-webSocketHeader NAME=VALUE</c> pairs, one token per line: the header values are secrets (#120).
    /// </summary>
    internal const string WebSocketHeadersFileName = ".agent-websocket.args";

    /// <summary>The remoting argument file holding <c>-credentials USER:PASSWORD</c> (#127).</summary>
    internal const string HttpCredentialsFileName = ".agent-credentials.args";

    /// <summary>
    /// The remoting argument file holding <c>@&lt;certificate file&gt;</c> for <c>-cert</c> (#121). Not a secret,
    /// but needed: args4j expands every <c>@</c> argument on the command line (not recursively), so a bare
    /// <c>-cert @path</c> would reach remoting as the certificate's PEM lines, while a file holding that one line
    /// reaches it as <c>@path</c>, which remoting's own <c>-cert</c> handler reads as a file.
    /// </summary>
    internal const string CertificateArgsFileName = ".agent-cert.args";

    /// <summary>The remoting argument file holding the <c>-proxyCredentials</c> of the <c>Inbound:Direct</c> check
    /// (#191), when the agent takes them from an <c>@file</c> of its own. Deleted once the check is over.</summary>
    internal const string ProbeCredentialsFileName = ".agent-probe.args";

    /// <summary>Every file the service writes next to the data folder for one agent launch, for the clean-up at
    /// start and stop (a crash or power loss skips the delete at stop).</summary>
    internal static readonly string[] LaunchFileNames =
        [FileName, ProxyCredentialsFileName, WebSocketHeadersFileName, HttpCredentialsFileName, CertificateArgsFileName,
            ProbeCredentialsFileName, TrustStorePasswordFileName];

    /// <summary>The launch file <paramref name="path"/> names in <paramref name="directory"/>, or null. A configured
    /// input that is one would be deleted (or overwritten) by the clean-up around each launch.</summary>
    internal static string? LaunchFileAt(string directory, string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return null;
        }

        return LaunchFileNames.FirstOrDefault(name => PathRules.SamePath(path, Path.Join(directory, name)));
    }

    /// <summary>
    /// Writes <paramref name="secret"/> (no BOM, no trailing newline) to <see cref="FileName"/> in
    /// <paramref name="directory"/>, replacing any existing file, restricted to SYSTEM / Administrators / the
    /// writing identity. Returns the full path written.
    /// </summary>
    /// <exception cref="InvalidOperationException">The restricted file could not be created; nothing is left behind.</exception>
    internal static string Write(string directory, string secret) => Write(directory, FileName, secret);

    /// <summary>
    /// The same ACL-restricted write under another name - used for the other launch argument files, which carry
    /// credentials and need exactly the secret file's protection, and for the generated remoting logging
    /// configuration (<see cref="RemotingLog.DebugConfigFileName"/>), which nobody else may be able to edit.
    /// <para>
    /// On Windows the file is <em>created</em> with its protected DACL, before a byte is written: a file created
    /// first and restricted afterwards inherits the data folder's ACEs in between (that folder keeps inheritance
    /// on), and a restriction that then failed would leave them in place for the file's whole life. A file that
    /// cannot be created that way is not written at all, so the agent is never launched with an unrestricted one.
    /// </para>
    /// </summary>
    /// <param name="directory">Where to write it.</param>
    /// <param name="fileName">Its name.</param>
    /// <param name="secret">What to write.</param>
    /// <param name="encoding">The charset to write it in, UTF-8 when null.</param>
    /// <exception cref="InvalidOperationException">The restricted file could not be created; nothing is left behind.</exception>
    internal static string Write(string directory, string fileName, string secret, Encoding? encoding = null)
    {
        var path = Path.Join(directory, fileName);
        // Without a BOM (GetBytes never adds one): it would be read by the agent as part of the secret and break the handshake.
        var bytes = (encoding ?? Encoding.UTF8).GetBytes(secret);

        var created = false;
        try
        {
            // A DACL given at creation applies only to a NEW file: truncating an existing one keeps its old DACL.
            // The previous file is ours (we hold Modify on it), so it is removed and the file created afresh. A
            // folder or link left at the name is cleared too, rather than blocking every start or being followed.
            ClearPath(path);
            BeforeCreateForTests.Value?.Invoke(path);
            using var stream = OperatingSystem.IsWindows()
                ? new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None,
                    bufferSize: 4096, FileOptions.None, RestrictedSecurity())
                : new FileStream(path, new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                });
            created = true;
            stream.Write(bytes);
            return path;
        }
        catch (Exception ex) when (ServiceAcl.IsAclException(ex) || ex is InvalidOperationException)
        {
            // Only a file this call created. Whatever made CreateNew fail (an entry that appeared at the name after
            // ClearPath) or stopped ClearPath is not ours to delete, and the message names its path.
            if (created)
            {
                Delete(path);
            }

            // The path is not a secret, and the operator needs it to find what is in the way.
            throw new InvalidOperationException(
                $"Could not create the ACL-restricted launch file '{path}': {ex.Message}", ex);
        }
    }

    // Runs between ClearPath and the create, so a test can put an entry at the name as a racing process would.
    // Flow-local: no other test's write sees it.
    internal static readonly AsyncLocal<Action<string>?> BeforeCreateForTests = new();

    /// <summary>
    /// Removes whatever is at <paramref name="path"/> so a new file can be created there: a file, a link of any
    /// kind (the link itself, never its target) or an empty folder. A folder with something in it is not
    /// emptied - it was not made by the service - and fails with a message that says what is in the way.
    /// </summary>
    /// <exception cref="IOException">A folder that is not empty is at the path, or the entry could not be removed.</exception>
    internal static void ClearPath(string path)
    {
        FileAttributes attributes;
        try
        {
            attributes = File.GetAttributes(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return;
        }

        var isLink = attributes.HasFlag(FileAttributes.ReparsePoint) || new FileInfo(path).LinkTarget is not null;
        if (!attributes.HasFlag(FileAttributes.Directory) || (isLink && !OperatingSystem.IsWindows()))
        {
            // A file, or (outside Windows) a link of either kind: unlinked, never followed.
            File.Delete(path);
            return;
        }

        if (!isLink && Directory.EnumerateFileSystemEntries(path).Any())
        {
            throw new IOException("A folder that is not empty is in the way of the file; remove the folder.");
        }

        // An empty folder, or a junction / directory symbolic link, which RemoveDirectory removes as itself.
        Directory.Delete(path, recursive: false);
    }

    /// <summary>Best-effort deletion of the secret file. Never throws.</summary>
    internal static void Delete(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return;
        }

        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
            // Held open or already gone — nothing actionable at shutdown.
        }
        catch (UnauthorizedAccessException)
        {
            // ACL prevents deletion — leave it; it is already locked down.
        }
    }

    [SupportedOSPlatform("windows")]
    private static FileSecurity RestrictedSecurity()
    {
        // No inheritance: only SYSTEM, Administrators and the writer apply, from the moment the file exists.
        // NB: do NOT reassign the owner here. This file is created at runtime by the low-privilege
        // service account (NT SERVICE\Jenkins), which owns it. Setting the owner to Administrators
        // requires SeRestorePrivilege (or Administrators membership) that the service account lacks.
        // The protected DACL below already isolates the secret; owner staying as the trusted service
        // account is acceptable.
        //
        // The writing identity (the service account) rewrites this file on every agent (re)start and
        // deletes it at shutdown, so it needs Modify - not just Read. A low-privilege virtual account
        // (e.g. NT SERVICE\Jenkins) is not in Administrators, so without an explicit write/delete grant
        // the replace on the first watchdog restart fails with UnauthorizedAccessException.
        return ServiceAcl.ProtectedFile(ServiceAcl.CurrentUserUnlessPrivileged(), FileSystemRights.Modify);
    }
}
