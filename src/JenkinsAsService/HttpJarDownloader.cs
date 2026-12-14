// Copyright (c) 2024 All rights reserved

using System.Net;
using System.Security.Cryptography;

namespace JenkinsAsService;

public sealed class HttpJarDownloader : IJarDownloader
{
    private const string JarFilename = AgentJar.FileName;
    private const string JnlpJarsPath = "jnlpJars";

    /// <summary>Hash prefix used in log lines — enough to correlate, short enough to read.</summary>
    private const int ShortHashLength = 12;

    /// <summary>
    /// Buffer for the jar's streaming read/write. Matches <see cref="Stream.CopyToAsync(Stream)"/>'s own
    /// default, so the copy is not the thing that re-chunks it.
    /// </summary>
    private const int StreamBufferBytes = 81920;

    /// <summary>How long the jar's body may deliver nothing before the download is abandoned and retried.</summary>
    internal static readonly TimeSpan DefaultBodyIdleTimeout = TimeSpan.FromSeconds(60);

    /// <summary>How long the jar's body may take in all (a jar is a few MB, so this allows a very slow link).</summary>
    internal static readonly TimeSpan DefaultBodyTotalTimeout = TimeSpan.FromMinutes(10);

    /// <summary>Named <see cref="System.Net.Http.HttpClient"/> key. Referenced by <c>Program.cs</c> when
    /// registering the client (with resilience + optional cert pinning), so both sides stay in sync.</summary>
    public const string ClientName = "JarDownloader";

    private readonly IHttpClientFactory _httpFactory;
    private readonly ILogger<HttpJarDownloader> _logger;

    public HttpJarDownloader(IHttpClientFactory httpFactory, ILogger<HttpJarDownloader> logger)
    {
        _httpFactory = httpFactory;
        _logger = logger;
    }

    /// <summary>Test seam: <see cref="DefaultBodyIdleTimeout"/>.</summary>
    internal TimeSpan BodyIdleTimeout { get; init; } = DefaultBodyIdleTimeout;

    /// <summary>Test seam: <see cref="DefaultBodyTotalTimeout"/>.</summary>
    internal TimeSpan BodyTotalTimeout { get; init; } = DefaultBodyTotalTimeout;

    /// <summary>Whether the request may be answered from cache, or must return the body.</summary>
    private enum FetchMode
    {
        /// <summary>Checks the stored validator, so an unchanged jar is not downloaded again.</summary>
        Conditional,

        /// <summary>Sends no validator: the server's copy is written unconditionally.</summary>
        Forced,
    }

    private enum FetchOutcome
    {
        Downloaded,
        NotModified,
    }

    public async Task Download(Uri jenkinsUri, string destinationPath, CancellationToken ct)
    {
        var paths = new JarCachePaths(destinationPath);
        var jarUri = BuildJarUri(jenkinsUri);
        RemoveStaleTemps(paths);

        // Deliberately not "Downloading …": this runs before the conditional GET, so at this point no
        // download is known to be needed. The old wording appeared on every start and made a working cache
        // look broken — and, once the cache really did break, hid it in a line that had cried wolf for months.
        _logger.LogInformation("Checking {Jar} against {Uri}", JarFilename, jarUri);

        // Freshness pass: GET checked against the stored validator. A 200 streams the new jar and records
        // its SHA-256, so the hash always matches by construction — no further check needed.
        if (await Fetch(jarUri, paths, FetchMode.Conditional, ct) == FetchOutcome.Downloaded)
        {
            return;
        }

        // Server's jar is unchanged. Confirm the cached jar still matches the hash we recorded when we
        // downloaded it — a mismatch means it was altered or corrupted since, so it must not be launched.
        if (await LocalJarMatchesHash(paths, ct))
        {
            _logger.LogInformation(
                "{Jar} is up to date (unchanged on the server) and SHA-256 verified — skipping download",
                JarFilename);
            return;
        }

        // Local copy failed verification: force an unconditional re-fetch so the server's authoritative jar
        // replaces the bad one and a fresh hash is stored.
        _logger.LogWarning("{Jar} failed SHA-256 verification (tampered or corrupt) — forcing a fresh download",
            JarFilename);
        if (await Fetch(jarUri, paths, FetchMode.Forced, ct) != FetchOutcome.Downloaded)
        {
            // A proxy or controller that answers even an unconditional GET with 304 leaves only the jar that just
            // failed verification: never launch it. The bring-up retries.
            throw new InvalidOperationException(
                $"{JarFilename} failed SHA-256 verification and the server did not send a fresh copy (304 to an "
                + "unconditional request); the cached jar is not used.");
        }
    }

    public async Task<bool> IsUpdateAvailable(Uri jenkinsUri, string destinationPath, CancellationToken ct)
    {
        var paths = new JarCachePaths(destinationPath);
        if (CachedValidator(paths, FetchMode.Conditional) is not { } cached)
        {
            return false;
        }

        using var client = _httpFactory.CreateClient(ClientName);
        using var request = new HttpRequestMessage(HttpMethod.Get, BuildJarUri(jenkinsUri));
        if (cached.Kind == ValidatorKind.ETag)
        {
            request.Headers.TryAddWithoutValidation(cached.ConditionalHeader, cached.Value);
        }

        // Headers only, as in Fetch: disposing the response abandons the body.
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        if (response.StatusCode == HttpStatusCode.NotModified)
        {
            return false;
        }

        response.EnsureSuccessStatusCode();
        var unchanged = cached.Kind == ValidatorKind.ETag
            ? JarCacheValidator.From(response) == cached
            : ServerJarUnchanged(response, cached, paths);
        if (!unchanged)
        {
            _logger.LogInformation("The controller serves a new {Jar} (cached {Header}: {Value})",
                JarFilename, cached.Kind, cached.Value);
        }

        return !unchanged;
    }

    // One GET. Conditional replays a stored ETag (when a jar+sidecar pair exists) so an unchanged server jar returns
    // 304, and compares a stored Last-Modified against the response's own headers; Forced always re-fetches. A new
    // jar streams the body atomically, then persists the new validator and the SHA-256 of what landed on disk.
    private async Task<FetchOutcome> Fetch(Uri jarUri, JarCachePaths paths, FetchMode mode, CancellationToken ct)
    {
        using var client = _httpFactory.CreateClient(ClientName);
        using var request = new HttpRequestMessage(HttpMethod.Get, jarUri);

        var cached = CachedValidator(paths, mode);
        if (cached is { Kind: ValidatorKind.ETag } etag)
        {
            request.Headers.TryAddWithoutValidation(etag.ConditionalHeader, etag.Value);
            _logger.LogDebug("Conditional GET for {Jar} with {Header}: {Value}",
                JarFilename, etag.ConditionalHeader, etag.Value);
        }

        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);

        if (response.StatusCode == HttpStatusCode.NotModified)
        {
            return FetchOutcome.NotModified;
        }

        response.EnsureSuccessStatusCode();

        // Disposing the response without reading the body abandons the transfer: only the headers were needed.
        if (cached is { Kind: ValidatorKind.LastModified } modified && ServerJarUnchanged(response, modified, paths))
        {
            _logger.LogDebug("{Jar} on the server has the cached Last-Modified ({Value}) and size — not downloading",
                JarFilename, modified.Value);
            return FetchOutcome.NotModified;
        }

        var bytesWritten = await StreamToFile(response, paths, BodyIdleTimeout, BodyTotalTimeout, ct);
        SaveValidator(response, paths);
        var hash = await SaveHash(paths, ct);

        _logger.LogInformation("{Jar} downloaded successfully ({Bytes} bytes, sha256 {Hash})",
            JarFilename, bytesWritten, Shorten(hash));
        return FetchOutcome.Downloaded;
    }

    /// <summary>
    /// The stored validator, if there is one to use.
    /// <para>
    /// The jar file must exist as well: an orphaned sidecar would earn a 304 and leave the caller without an
    /// <c>agent.jar</c> at all. Finding nothing usable is not an error — it simply means a full GET.
    /// </para>
    /// </summary>
    private JarCacheValidator? CachedValidator(JarCachePaths paths, FetchMode mode)
    {
        if (mode != FetchMode.Conditional || !File.Exists(paths.Jar))
        {
            return null;
        }

        var validator = JarCacheValidator.Read(paths.Directory);
        if (validator is null)
        {
            _logger.LogDebug("No usable cache validator for {Jar} — requesting the full jar", JarFilename);
        }

        return validator;
    }

    /// <summary>
    /// Whether a 200 describes the jar already cached: the same <c>Last-Modified</c>, exactly, and (when the server
    /// states one) the same length as the file on disk.
    /// <para>
    /// A stored <c>Last-Modified</c> is deliberately <em>not</em> replayed as <c>If-Modified-Since</c>. That asks
    /// "newer than?", and Jenkins (Stapler's <c>serveFile</c>) answers 304 to any jar not newer than the date. A
    /// controller upgrade whose remoting jar carries an equal or older timestamp (a reproducible build, a downgrade,
    /// a re-extracted war) then got 304 on every start, and the agent kept launching the old jar until it was deleted
    /// by hand. Any difference at all — either way — is a new jar.
    /// </para>
    /// </summary>
    private static bool ServerJarUnchanged(HttpResponseMessage response, JarCacheValidator cached, JarCachePaths paths)
    {
        if (JarCacheValidator.From(response) != cached)
        {
            return false;
        }

        if (response.Content.Headers.ContentLength is not { } length)
        {
            return true;
        }

        try
        {
            return new FileInfo(paths.Jar).Length == length;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    // Resolved against the URL as a folder, as AgentCommandLine passes it to the agent: without the trailing slash,
    // a controller under a context path (https://ci:8443/jenkins) would lose its last segment and 404.
    internal static Uri BuildJarUri(Uri jenkinsUri) =>
        new(new Uri(jenkinsUri.GetLeftPart(UriPartial.Path).TrimEnd('/') + "/"), $"{JnlpJarsPath}/{JarFilename}");

    private static string Shorten(string hash) => hash[..Math.Min(ShortHashLength, hash.Length)];

    // Stream to a temp file then atomically move it into place, so a failure mid-download (network drop,
    // cancellation) can never leave a truncated agent.jar behind the still-valid previous validator — which
    // would 304 on the next start and launch a corrupt jar.
    // CreateNew on a name of its own: an existing file is never truncated or written through (a link planted at the
    // name would redirect the write), and the move only ever publishes what this download wrote.
    private static async Task<long> StreamToFile(HttpResponseMessage response, JarCachePaths paths, TimeSpan idle,
        TimeSpan total, CancellationToken ct)
    {
        var temp = paths.NewTemp();
        try
        {
            long length;
            await using (var fs = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                             StreamBufferBytes, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                await using (var body = await response.Content.ReadAsStreamAsync(ct))
                {
                    await CopyBody(body, fs, idle, total, ct);
                }

                length = fs.Length;
            }

            File.Move(temp, paths.Jar, overwrite: true);
            return length;
        }
        catch
        {
            // Best-effort cleanup of the partial download; one left behind is removed by the next download.
            TryDelete(temp);
            throw;
        }
    }

    /// <summary>
    /// Copies the body under timeouts of its own. The request's timeouts (the resilience handler's) end once the
    /// headers are in, because the body is read with <see cref="HttpCompletionOption.ResponseHeadersRead"/>: a
    /// controller or proxy that stalls mid-body would otherwise hold the bring-up, and so the whole watchdog, until
    /// the service stops. A timeout is a <see cref="TimeoutException"/>, which the bring-up retries; only
    /// <paramref name="ct"/> (the stop) ends it as a cancellation.
    /// </summary>
    internal static async Task CopyBody(Stream source, Stream destination, TimeSpan idle, TimeSpan total, CancellationToken ct)
    {
        using var totalCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        totalCts.CancelAfter(total);
        using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(totalCts.Token);
        var buffer = new byte[StreamBufferBytes];
        try
        {
            while (true)
            {
                // Re-armed per chunk: the idle limit is for no progress at all, not for a slow but moving download.
                idleCts.CancelAfter(idle);
                var read = await source.ReadAsync(buffer, idleCts.Token);
                if (read == 0)
                {
                    return;
                }

                await destination.WriteAsync(buffer.AsMemory(0, read), idleCts.Token);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException(totalCts.IsCancellationRequested
                ? $"The {JarFilename} download did not finish within {total.TotalSeconds:0}s."
                : $"The {JarFilename} download stalled: no data for {idle.TotalSeconds:0}s.");
        }
    }

    // Partial downloads a crash or power loss left behind. Files only: a folder at the old fixed name is no longer in
    // the way and is left alone. Best effort - one that cannot be deleted now is tried again next start.
    private static void RemoveStaleTemps(JarCachePaths paths)
    {
        if (!Directory.Exists(paths.Directory))
        {
            return;
        }

        try
        {
            foreach (var stale in Directory.EnumerateFiles(paths.Directory, JarCachePaths.TempPattern))
            {
                TryDelete(stale);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The download that follows reports a real problem with the folder.
        }
    }

    /// <summary>
    /// Records the freshness validator the server just gave us in its own sidecar — the ETag-sidecar if an
    /// <c>ETag</c> was offered, otherwise the Modified-sidecar. The other one is always removed: exactly one
    /// token describes the jar on disk, and a stale second copy is a disagreement waiting to be resolved the
    /// wrong way. A response carrying neither validator leaves nothing cacheable, so both go.
    /// </summary>
    private void SaveValidator(HttpResponseMessage response, JarCachePaths paths)
    {
        var chosen = JarCacheValidator.From(response);

        foreach (var kind in JarCacheValidator.AllKinds)
        {
            if (chosen?.Kind != kind)
            {
                TryDelete(paths.Sidecar(kind));
            }
        }

        if (chosen is not { } validator)
        {
            _logger.LogWarning(
                "Controller sent neither ETag nor Last-Modified for {Jar} — it cannot be cached and will be " +
                "re-downloaded on every start", JarFilename);
            return;
        }

        _logger.LogDebug("Saving {Kind} validator {Value} for {Jar}", validator.Kind, validator.Value, JarFilename);
        File.WriteAllText(paths.Sidecar(validator.Kind), validator.Value);
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
            // Best-effort: a sidecar we failed to remove is re-validated (or overwritten) on the next pass.
        }
        catch (UnauthorizedAccessException)
        {
            // Same.
        }
    }

    // Records the SHA-256 (uppercase hex) of the freshly written jar next to it, so a later run can detect
    // any change to the cached file. Trust-on-first-use: this attests the bytes we downloaded, not upstream
    // authenticity — pair with Connection:ControllerCertThumbprint to also pin who we downloaded from.
    private async Task<string> SaveHash(JarCachePaths paths, CancellationToken ct)
    {
        var hash = await ComputeSha256(paths.Jar, ct);
        await File.WriteAllTextAsync(paths.Hash, hash, ct);
        _logger.LogDebug("Saved SHA-256 {Hash} for {Jar}", hash, JarFilename);
        return hash;
    }

    // True only when both the jar and its stored hash exist and the jar hashes to the stored value.
    private static async Task<bool> LocalJarMatchesHash(JarCachePaths paths, CancellationToken ct)
    {
        if (!File.Exists(paths.Jar) || !File.Exists(paths.Hash))
        {
            return false;
        }

        string stored;
        try
        {
            stored = (await File.ReadAllTextAsync(paths.Hash, ct)).Trim();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // An unreadable hash is a mismatch: the jar is downloaded again, rather than the bring-up failing on
            // every attempt.
            return false;
        }

        if (string.IsNullOrEmpty(stored))
        {
            return false;
        }

        var actual = await ComputeSha256(paths.Jar, ct);

        // Ordinal, case-insensitive: both sides are hex from Convert.ToHexString, and a culture-aware
        // comparison on a security check is a defect waiting for the wrong locale.
        return string.Equals(stored, actual, StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<string> ComputeSha256(string jarPath, CancellationToken ct)
    {
        // Sequential + async: this reads a ~1.5 MB file on every start and on every 304.
        await using var fs = new FileStream(jarPath, FileMode.Open, FileAccess.Read, FileShare.Read,
            StreamBufferBytes, FileOptions.Asynchronous | FileOptions.SequentialScan);
        var hash = await SHA256.HashDataAsync(fs, ct);
        return Convert.ToHexString(hash);
    }
}
