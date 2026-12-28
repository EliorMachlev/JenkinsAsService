// Copyright (c) 2024 All rights reserved

using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using FluentAssertions;
using Microsoft.Extensions.Logging;
using NSubstitute;

namespace JenkinsAsService.Tests;

public sealed class HttpJarDownloaderTests : IDisposable
{
    private const string JenkinsUrl = "https://jenkins:8443"; // NOSONAR
    private const string JarFilename = "agent.jar";
    private const string ETagFilename = "agent.jar.etag";
    private const string ModifiedFilename = "agent.jar.modified";
    private const string HashFilename = "agent.jar.sha256";
    private const string ETagV1 = "\"v1\"";
    private const string LastModified = "Sat, 08 Aug 2026 07:59:27 GMT";

    private readonly TempDirectory _tempDir = new("JASJar_Test_");
    private readonly ILogger<HttpJarDownloader> _logger = Substitute.For<ILogger<HttpJarDownloader>>();

    public void Dispose() => _tempDir.Dispose();

    private string JarPath => Path.Combine(_tempDir, JarFilename);
    private string ETagPath => Path.Combine(_tempDir, ETagFilename);
    private string ModifiedPath => Path.Combine(_tempDir, ModifiedFilename);
    private string HashPath => Path.Combine(_tempDir, HashFilename);

    private static string Sha256Hex(string content) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content)));

    private HttpJarDownloader CreateDownloader(FakeHandler handler) => new(FactoryFor(handler), _logger);

    private static IHttpClientFactory FactoryFor(FakeHandler handler)
    {
        var factory = Substitute.For<IHttpClientFactory>();
        factory.CreateClient(Arg.Any<string>()).Returns(_ => new HttpClient(handler, disposeHandler: false));
        return factory;
    }

    [Fact]
    public async Task DownloadGetsFileOn200AndSavesEtag()
    {
        var handler = new FakeHandler(_ =>
        {
            var resp = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(Encoding.UTF8.GetBytes("JARBYTES"))
            };
            resp.Headers.ETag = new EntityTagHeaderValue(ETagV1);
            return resp;
        });

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        File.Exists(JarPath).Should().BeTrue();
        File.ReadAllText(JarPath).Should().Be("JARBYTES");
        File.Exists(ETagPath).Should().BeTrue();
        File.ReadAllText(ETagPath).Should().Be(ETagV1);
        File.Exists(HashPath).Should().BeTrue("a 200 must record the jar's SHA-256 for later verification");
        File.ReadAllText(HashPath).Should().Be(Sha256Hex("JARBYTES"));
    }

    [Fact]
    public async Task DownloadSkipsWriteOn304WhenHashMatches()
    {
        File.WriteAllText(ETagPath, ETagV1);
        File.WriteAllText(JarPath, "OLDJAR");
        File.WriteAllText(HashPath, Sha256Hex("OLDJAR"));

        var handler = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.NotModified));

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        File.ReadAllText(JarPath).Should().Be("OLDJAR", "304 with a matching hash must not overwrite the existing jar");
        File.ReadAllText(ETagPath).Should().Be(ETagV1, "304 must not change the stored validator");
    }

    [Fact]
    public async Task DownloadRedownloadsOn304WhenLocalHashMismatches()
    {
        // Cached jar was tampered/corrupted after we recorded its hash: on-disk bytes no longer match.
        File.WriteAllText(ETagPath, ETagV1);
        File.WriteAllText(JarPath, "TAMPERED");
        File.WriteAllText(HashPath, Sha256Hex("ORIGINAL"));

        // Server still 304s the conditional request (its jar is unchanged); the forced re-fetch omits
        // If-None-Match, so answer that unconditional GET with the authoritative jar.
        var handler = new FakeHandler(req =>
        {
            if (req.Headers.Contains("If-None-Match"))
            {
                return new HttpResponseMessage(HttpStatusCode.NotModified);
            }

            var resp = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(Encoding.UTF8.GetBytes("ORIGINAL"))
            };
            resp.Headers.ETag = new EntityTagHeaderValue(ETagV1);
            return resp;
        });

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        File.ReadAllText(JarPath).Should().Be("ORIGINAL", "a hash mismatch must force a fresh download over the bad jar");
        File.ReadAllText(HashPath).Should().Be(Sha256Hex("ORIGINAL"), "the re-download must refresh the stored hash");
    }

    [Fact]
    public async Task DownloadRedownloadsOn304WhenHashFileIsMissing()
    {
        // Legacy/first-run state: a cached jar+validator with no recorded hash can't be verified, so re-fetch.
        File.WriteAllText(ETagPath, ETagV1);
        File.WriteAllText(JarPath, "UNVERIFIED");

        var handler = new FakeHandler(req => req.Headers.Contains("If-None-Match")
            ? new HttpResponseMessage(HttpStatusCode.NotModified)
            : new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(Encoding.UTF8.GetBytes("VERIFIED"))
            });

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        File.ReadAllText(JarPath).Should().Be("VERIFIED", "an unverifiable cached jar must be re-downloaded");
        File.Exists(HashPath).Should().BeTrue("the re-download records a hash for next time");
        File.ReadAllText(HashPath).Should().Be(Sha256Hex("VERIFIED"));
    }

    [Fact]
    public async Task DownloadSendsIfNoneMatchWhenEtagExists()
    {
        // Both jar and validator must exist — a validator alone is treated as an orphaned state and ignored.
        File.WriteAllText(JarPath, "EXISTINGJAR");
        File.WriteAllText(ETagPath, "\"abc\"");

        string? sentIfNoneMatch = null;
        var handler = new FakeHandler(req =>
        {
            sentIfNoneMatch = req.Headers.TryGetValues("If-None-Match", out var vals)
                ? string.Join(",", vals)
                : null;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(Encoding.UTF8.GetBytes("X"))
            };
        });

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        sentIfNoneMatch.Should().Be("\"abc\"");
    }

    [Fact]
    public async Task DownloadDoesNotSendIfNoneMatchWhenEtagExistsButJarIsMissing()
    {
        // Orphan state: stale validator left on disk but the jar was deleted.
        // Without this guard, an If-None-Match would be sent → server returns 304 → no jar downloaded → agent can't start.
        File.WriteAllText(ETagPath, "\"orphan\"");

        string? sentIfNoneMatch = null;
        var handler = new FakeHandler(req =>
        {
            sentIfNoneMatch = req.Headers.TryGetValues("If-None-Match", out var vals)
                ? string.Join(",", vals)
                : null;
            var resp = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(Encoding.UTF8.GetBytes("FRESHJAR"))
            };
            resp.Headers.ETag = new EntityTagHeaderValue("\"orphan\"");
            return resp;
        });

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        sentIfNoneMatch.Should().BeNull("orphaned etag without jar must not send If-None-Match");
        File.Exists(JarPath).Should().BeTrue("jar must be downloaded when it was missing");
    }

    [Fact]
    public async Task DownloadDeletesBothSidecarsOn200WithNeitherEtagNorLastModified()
    {
        File.WriteAllText(ETagPath, "\"stale\"");
        File.WriteAllText(ModifiedPath, LastModified);

        var handler = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(Encoding.UTF8.GetBytes("X"))
        });

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        File.Exists(ETagPath).Should().BeFalse(
            "a response offering no validator at all leaves nothing cacheable, so the stale token must go");
        File.Exists(ModifiedPath).Should().BeFalse();
        File.Exists(JarPath).Should().BeTrue();
    }

    // The regression this file exists to prevent. Against a controller that sends Last-Modified and no ETag
    // — observed on a live one — the ETag-only cache never populated: every start re-downloaded the full
    // jar, and the missing-validator branch deleted the sidecar, making the miss permanent.
    [Fact]
    public async Task DownloadStoresLastModifiedWhenTheServerSendsNoEtag()
    {
        var handler = new FakeHandler(_ => JarResponseWithLastModified("JARBYTES"));

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        File.Exists(ModifiedPath).Should().BeTrue("a Last-Modified response is cacheable and must be recorded");
        File.ReadAllText(ModifiedPath).Should().Be(LastModified);
        File.Exists(ETagPath).Should().BeFalse("no ETag was offered, so the ETag-sidecar must not exist");
    }

    [Fact]
    public async Task DownloadReusesTheCachedJarWhenLastModifiedAndSizeAreUnchanged()
    {
        File.WriteAllText(ModifiedPath, LastModified);
        File.WriteAllText(JarPath, "CACHEDJAR");
        File.WriteAllText(HashPath, Sha256Hex("CACHEDJAR"));

        string? sentIfModifiedSince = null;
        var requests = 0;
        var handler = new FakeHandler(req =>
        {
            requests++;
            sentIfModifiedSince = req.Headers.TryGetValues("If-Modified-Since", out var vals)
                ? string.Join(",", vals)
                : null;
            return JarResponseWithLastModified("CACHEDJAR");
        });

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        sentIfModifiedSince.Should().BeNull("Jenkins answers If-Modified-Since with 304 for any jar not newer than the date");
        requests.Should().Be(1, "an unchanged, verified cached jar must not trigger a second, unconditional GET");
        File.ReadAllText(JarPath).Should().Be("CACHEDJAR", "the cached jar must be reused, not re-downloaded");
        File.ReadAllText(ModifiedPath).Should().Be(LastModified);
    }

    // The regression: a controller upgrade whose agent.jar carries an older (or equal) Last-Modified than the cached
    // one. With If-Modified-Since, Jenkins answered 304 and the old jar was launched until deleted by hand.
    [Theory]
    [InlineData("Fri, 01 Aug 2025 00:00:00 GMT", "NEWJAR")]  // older date
    [InlineData("Sun, 09 Aug 2026 00:00:00 GMT", "NEWJAR")]  // newer date
    [InlineData(LastModified, "NEWJAR-BIGGER")]              // same date, different size
    public async Task DownloadReplacesTheCachedJarWhenTheServerJarDiffersInEitherDirection(
        string serverLastModified, string serverJar)
    {
        File.WriteAllText(ModifiedPath, LastModified);
        File.WriteAllText(JarPath, "OLDJAR");
        File.WriteAllText(HashPath, Sha256Hex("OLDJAR"));

        var serverDate = DateTimeOffset.Parse(serverLastModified, CultureInfo.InvariantCulture);

        // Answers as Jenkins (Stapler serveFile) does: 304 whenever the jar is not newer than If-Modified-Since.
        var handler = new FakeHandler(req =>
        {
            if (req.Headers.IfModifiedSince is { } since && serverDate < since.AddSeconds(1))
            {
                return new HttpResponseMessage(HttpStatusCode.NotModified);
            }

            var resp = JarResponseWithLastModified(serverJar);
            resp.Content.Headers.LastModified = serverDate;
            return resp;
        });

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        File.ReadAllText(JarPath).Should().Be(serverJar);
        File.ReadAllText(ModifiedPath).Should().Be(serverLastModified);
        File.ReadAllText(HashPath).Should().Be(Sha256Hex(serverJar));
    }

    // JarUpdate:Enabled's check: the same comparison as a start, and never the body.
    [Theory]
    [InlineData(LastModified, "OLDJAR", false)]
    [InlineData("Fri, 01 Aug 2025 00:00:00 GMT", "OLDJAR", true)]
    [InlineData(LastModified, "NEWJAR-BIGGER", true)]
    public async Task IsUpdateAvailableComparesLastModifiedAndSizeWithoutDownloading(
        string serverLastModified, string serverJar, bool expected)
    {
        File.WriteAllText(ModifiedPath, LastModified);
        File.WriteAllText(JarPath, "OLDJAR");
        File.WriteAllText(HashPath, Sha256Hex("OLDJAR"));

        string? sentIfModifiedSince = null;
        var handler = new FakeHandler(req =>
        {
            sentIfModifiedSince = req.Headers.IfModifiedSince?.ToString("R");
            var resp = JarResponseWithLastModified(serverJar);
            resp.Content.Headers.LastModified = DateTimeOffset.Parse(serverLastModified, CultureInfo.InvariantCulture);
            return resp;
        });

        var available = await CreateDownloader(handler).IsUpdateAvailable(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        available.Should().Be(expected);
        sentIfModifiedSince.Should().BeNull();
        File.ReadAllText(JarPath).Should().Be("OLDJAR", "a check never replaces the jar the running agent uses");
        File.ReadAllText(ModifiedPath).Should().Be(LastModified);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task IsUpdateAvailableReplaysTheEtag(bool serverHasSameJar, bool expected)
    {
        File.WriteAllText(ETagPath, ETagV1);
        File.WriteAllText(JarPath, "OLDJAR");

        string? sentIfNoneMatch = null;
        var handler = new FakeHandler(req =>
        {
            sentIfNoneMatch = req.Headers.IfNoneMatch.ToString();
            if (serverHasSameJar)
            {
                return new HttpResponseMessage(HttpStatusCode.NotModified);
            }

            var resp = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("NEWJAR") };
            resp.Headers.ETag = new EntityTagHeaderValue("\"v2\"");
            return resp;
        });

        var available = await CreateDownloader(handler).IsUpdateAvailable(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        available.Should().Be(expected);
        sentIfNoneMatch.Should().Be(ETagV1);
        File.ReadAllText(JarPath).Should().Be("OLDJAR");
    }

    [Fact]
    public async Task IsUpdateAvailableIsFalseWithoutACachedJarAndSendsNothing()
    {
        File.WriteAllText(ModifiedPath, LastModified);
        var requests = 0;
        var handler = new FakeHandler(_ =>
        {
            requests++;
            return JarResponseWithLastModified("JAR");
        });

        var available = await CreateDownloader(handler).IsUpdateAvailable(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        available.Should().BeFalse();
        requests.Should().Be(0);
    }

    [Fact]
    public async Task DownloadRedownloadsWhenLastModifiedMatchesButTheCachedJarFailsItsHash()
    {
        File.WriteAllText(ModifiedPath, LastModified);
        File.WriteAllText(JarPath, "TAMPERED");
        File.WriteAllText(HashPath, Sha256Hex("ORIGINAL"));

        var requests = 0;
        var handler = new FakeHandler(_ =>
        {
            requests++;
            return JarResponseWithLastModified("ORIGINAL");
        });

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        requests.Should().Be(2, "same length and date, but the hash check forces an unconditional fetch");
        File.ReadAllText(JarPath).Should().Be("ORIGINAL");
    }

    [Fact]
    public async Task DownloadPrefersEtagWhenTheServerSendsBothValidators()
    {
        var handler = new FakeHandler(_ =>
        {
            var resp = JarResponseWithLastModified("JARBYTES");
            resp.Headers.ETag = new EntityTagHeaderValue(ETagV1);
            return resp;
        });

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        File.ReadAllText(ETagPath).Should().Be(ETagV1,
            "an ETag is an exact-identity match; Last-Modified has one-second granularity and trusts the controller's clock");
    }

    [Fact]
    public async Task DownloadReusesAnEtagSidecarWrittenByAnEarlierVersion()
    {
        // The ETag-sidecar predates the Modified-sidecar and its contents are unchanged, so an in-place
        // upgrade must keep using it rather than discarding a still-valid cache and re-downloading.
        File.WriteAllText(ETagPath, ETagV1);
        File.WriteAllText(JarPath, "CACHEDJAR");
        File.WriteAllText(HashPath, Sha256Hex("CACHEDJAR"));

        string? sentIfNoneMatch = null;
        var handler = new FakeHandler(req =>
        {
            sentIfNoneMatch = req.Headers.TryGetValues("If-None-Match", out var vals)
                ? string.Join(",", vals)
                : null;
            return new HttpResponseMessage(HttpStatusCode.NotModified);
        });

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        sentIfNoneMatch.Should().Be(ETagV1, "the existing ETag is still valid and must be replayed");
        File.ReadAllText(JarPath).Should().Be("CACHEDJAR");
    }

    [Fact]
    public async Task DownloadRemovesTheEtagSidecarWhenItSwitchesToLastModified()
    {
        // A controller that stops sending ETags (upgrade, reverse proxy change) must not leave its old ETag
        // on disk: two tokens for one jar is a disagreement waiting to be resolved the wrong way.
        File.WriteAllText(ETagPath, "\"superseded\"");

        var handler = new FakeHandler(_ => JarResponseWithLastModified("JARBYTES"));

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        File.Exists(ETagPath).Should().BeFalse("the superseded validator must not survive the switch");
        File.ReadAllText(ModifiedPath).Should().Be(LastModified);
    }

    [Fact]
    public async Task DownloadRemovesTheModifiedSidecarWhenItSwitchesToAnEtag()
    {
        // The mirror image: a controller that starts offering ETags. Without this the stale Modified-sidecar
        // would still be there, and the ETag-first read order is the only thing keeping it from being used.
        File.WriteAllText(ModifiedPath, "Fri, 01 Aug 2025 00:00:00 GMT");

        var handler = new FakeHandler(_ =>
        {
            var resp = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(Encoding.UTF8.GetBytes("JARBYTES"))
            };
            resp.Headers.ETag = new EntityTagHeaderValue(ETagV1);
            return resp;
        });

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        File.Exists(ModifiedPath).Should().BeFalse("the superseded validator must not survive the switch");
        File.ReadAllText(ETagPath).Should().Be(ETagV1);
    }

    private static HttpResponseMessage JarResponseWithLastModified(string body)
    {
        var resp = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(Encoding.UTF8.GetBytes(body))
        };
        resp.Content.Headers.LastModified = DateTimeOffset.Parse(LastModified, CultureInfo.InvariantCulture);
        return resp;
    }

    [Fact]
    public async Task DownloadThrowsOn500AndLeavesPreviousJarAndEtagIntact()
    {
        File.WriteAllText(JarPath, "GOODJAR");
        File.WriteAllText(ETagPath, ETagV1);

        var handler = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.InternalServerError));

        var act = () => CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        await act.Should().ThrowAsync<HttpRequestException>();
        File.ReadAllText(JarPath).Should().Be("GOODJAR", "a failed download must not overwrite the good jar");
        File.ReadAllText(ETagPath).Should().Be(ETagV1);
        Directory.GetFiles(_tempDir, "*.tmp").Should().BeEmpty("no partial temp file should be left behind");
    }

    [Fact]
    public async Task DownloadMidStreamFailureDoesNotCorruptTheExistingJar()
    {
        // A jar the JVM has been launching happily is already on disk.
        File.WriteAllText(JarPath, "GOODJAR");
        File.WriteAllText(ETagPath, ETagV1);

        // Server responds 200 but the body stream faults partway through the copy.
        var handler = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StreamContent(new ThrowingStream(Encoding.UTF8.GetBytes("PARTIAL"), throwAfter: 3))
        });

        var act = () => CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        // The body is read from the content stream (under the download's own timeouts), so the read's IOException
        // surfaces as is; the bring-up retries it like any other download failure.
        await act.Should().ThrowAsync<IOException>();
        File.ReadAllText(JarPath).Should().Be("GOODJAR",
            "a truncated download must never replace the previous, complete jar");
        Directory.GetFiles(_tempDir, "*.tmp").Should().BeEmpty("the partial temp file must be cleaned up");
    }

    [Fact]
    public async Task DownloadIsNotBlockedByAFolderAtTheOldTempNameAndRemovesStalePartials()
    {
        // Earlier versions streamed into a fixed agent.jar.tmp: a folder planted at that name failed every start.
        Directory.CreateDirectory(JarPath + ".tmp");
        var stale = Path.Combine(_tempDir, "agent.jar.0123456789abcdef0123456789abcdef.tmp");
        File.WriteAllText(stale, "PARTIAL");
        var handler = new FakeHandler(_ =>
        {
            var resp = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(Encoding.UTF8.GetBytes("JARBYTES")) };
            resp.Headers.ETag = new EntityTagHeaderValue(ETagV1);
            return resp;
        });

        await CreateDownloader(handler).Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        File.ReadAllText(JarPath).Should().Be("JARBYTES");
        File.Exists(stale).Should().BeFalse("a partial download a crash left behind is removed by the next one");
        Directory.GetFiles(_tempDir, "*.tmp").Should().BeEmpty();
    }

    [Fact]
    public async Task DownloadThatStallsMidBodyFailsAsATimeoutAndLeavesNoPartialJar()
    {
        var handler = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StreamContent(new StallingStream(Encoding.UTF8.GetBytes("PART"), dripDelay: null)),
        });
        var downloader = new HttpJarDownloader(FactoryFor(handler), _logger) { BodyIdleTimeout = TimeSpan.FromMilliseconds(200) };

        var act = () => downloader.Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        // Not an OperationCanceledException: the bring-up retries a timeout, but lets a cancellation end the service.
        (await act.Should().ThrowAsync<TimeoutException>()).Which.Message.Should().Contain("stalled");
        File.Exists(JarPath).Should().BeFalse();
        Directory.GetFiles(_tempDir, "*.tmp").Should().BeEmpty("the partial temp file must be cleaned up");
    }

    [Fact]
    public async Task DownloadThatTricklesPastTheOverallLimitFailsAsATimeout()
    {
        // Every chunk arrives well inside the idle limit, so only the overall limit can end it.
        var handler = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StreamContent(new StallingStream([], dripDelay: TimeSpan.FromMilliseconds(20))),
        });
        var downloader = new HttpJarDownloader(FactoryFor(handler), _logger)
        {
            BodyIdleTimeout = TimeSpan.FromSeconds(30),
            BodyTotalTimeout = TimeSpan.FromMilliseconds(300),
        };

        var act = () => downloader.Download(new Uri(JenkinsUrl), _tempDir, CancellationToken.None);

        (await act.Should().ThrowAsync<TimeoutException>()).Which.Message.Should().Contain("did not finish");
        File.Exists(JarPath).Should().BeFalse();
    }

    [Fact]
    public async Task DownloadStalledMidBodyStillEndsAsACancellationWhenTheServiceStops()
    {
        var handler = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StreamContent(new StallingStream(Encoding.UTF8.GetBytes("PART"), dripDelay: null)),
        });
        var downloader = new HttpJarDownloader(FactoryFor(handler), _logger) { BodyIdleTimeout = TimeSpan.FromSeconds(30) };
        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

        var act = () => downloader.Download(new Uri(JenkinsUrl), _tempDir, stop.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        File.Exists(JarPath).Should().BeFalse();
    }

    private sealed class FakeHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;

        public FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) => _responder = responder;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(_responder(request));
    }

    // Yields its data, then either never answers again (dripDelay null) or one byte per dripDelay, forever; honours
    // the read's token, as the HTTP response stream does.
    private sealed class StallingStream : Stream
    {
        private readonly byte[] _data;
        private readonly TimeSpan? _dripDelay;
        private int _position;

        public StallingStream(byte[] data, TimeSpan? dripDelay)
        {
            _data = data;
            _dripDelay = dripDelay;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_position < _data.Length)
            {
                var toCopy = Math.Min(buffer.Length, _data.Length - _position);
                _data.AsMemory(_position, toCopy).CopyTo(buffer);
                _position += toCopy;
                return toCopy;
            }

            await Task.Delay(_dripDelay ?? Timeout.InfiniteTimeSpan, cancellationToken);
            buffer.Span[0] = (byte)'x';
            return 1;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    // Yields a few bytes then throws, to simulate a network drop partway through the body.
    private sealed class ThrowingStream : Stream
    {
        private readonly byte[] _data;
        private readonly int _throwAfter;
        private int _position;

        public ThrowingStream(byte[] data, int throwAfter)
        {
            _data = data;
            _throwAfter = throwAfter;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_position >= _throwAfter)
            {
                throw new IOException("simulated connection reset");
            }

            var toCopy = Math.Min(count, _throwAfter - _position);
            Array.Copy(_data, _position, buffer, offset, toCopy);
            _position += toCopy;
            return toCopy;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _data.Length;
        public override long Position { get => _position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Theory]
    [InlineData("https://ci.example.com:8443", "https://ci.example.com:8443/jnlpJars/agent.jar")]
    [InlineData("https://ci.example.com:8443/", "https://ci.example.com:8443/jnlpJars/agent.jar")]
    [InlineData("https://ci.example.com/jenkins", "https://ci.example.com/jenkins/jnlpJars/agent.jar")]
    [InlineData("https://ci.example.com/jenkins/", "https://ci.example.com/jenkins/jnlpJars/agent.jar")]
    [InlineData("https://ci.example.com/a/b", "https://ci.example.com/a/b/jnlpJars/agent.jar")]
    public void TheJarIsDownloadedUnderTheControllerContextPath(string url, string expected)
    {
        HttpJarDownloader.BuildJarUri(new Uri(url)).AbsoluteUri.Should().Be(expected);
    }
}
