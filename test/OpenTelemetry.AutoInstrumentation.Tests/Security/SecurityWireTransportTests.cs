// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#if !NETFRAMEWORK
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Beacon.Security.V1;
using Google.Protobuf;
using Microsoft.AspNetCore.Http;
using OpenTelemetry.AutoInstrumentation.Security;
using OpenTelemetry.Resources;

namespace OpenTelemetry.AutoInstrumentation.Tests.Security;

public class SecurityWireTransportTests
{
    private static readonly string[] SensitiveLinks = ["https://example.invalid/path?token=arbitrary-app-secret"];
    private static readonly string[] Regions = ["east", "west"];
    private static readonly string[] CommandArguments = ["--api-key", "arbitrary-app-secret"];

    [Theory]
    [InlineData(false, false, false)]
    [InlineData(false, true, false)]
    [InlineData(true, false, false)]
    [InlineData(true, true, false)]
    [InlineData(false, false, true)]
    [InlineData(false, true, true)]
    [InlineData(true, false, true)]
    [InlineData(true, true, true)]
    public async Task RealTransportsPreserveBothSignalTypesAndExcludeCommandLineSecrets(bool grpc, bool gzip, bool mtls)
    {
        using var certificates = mtls ? new SecurityWireTestServer.Certificates() : null;
        var server = await SecurityWireTestServer.StartAsync(grpc, certificates, mtls).ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        var config = Settings(server, grpc, gzip, certificates);
        using var exporter = new SecurityExporter(Context(), config.GetValueOrDefault);
        Assert.True(exporter.EmitFinding(Finding("finding")));
        Assert.True(exporter.EmitInventory([new RuntimeInventory.Dependency("assembly", "1.0.0.0")], "instance", DateTime.UtcNow, DateTime.UtcNow.AddMinutes(-1), 60000));
        var received = new[] { await server.NextAsync().ConfigureAwait(true), await server.NextAsync().ConfigureAwait(true) };
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.Contains(received, request => request.Message is ExportFindingsRequest);
        Assert.Contains(received, request => request.Message is PublishSbomRequest);
        foreach (var request in received)
        {
            Assert.Equal(gzip, request.Compressed);
            Assert.DoesNotContain("arbitrary-app-secret", Encoding.UTF8.GetString(request.Body), StringComparison.Ordinal);
            Assert.Equal("Bearer test-key", request.Headers["authorization"]);
            Assert.Contains("beacon-dotnet/", request.Headers["user-agent"], StringComparison.Ordinal);
            var context = request.Message is ExportFindingsRequest findings ? findings.Context : ((PublishSbomRequest)request.Message).Context;
            var attributes = context.Resource.Attributes.ToDictionary(row => row.Key, row => row.Value);
            Assert.DoesNotContain("process.command_args", attributes.Keys);
            Assert.DoesNotContain("process.command_line", attributes.Keys);
            Assert.Equal("orders", attributes["service.name"].StringValue);
            Assert.Equal(AttributeValue.ValueOneofCase.IntValue, attributes["workers"].ValueCase);
            Assert.Equal(4, attributes["workers"].IntValue);
            Assert.Equal(AttributeValue.ValueOneofCase.BoolValue, attributes["canary"].ValueCase);
            Assert.True(attributes["canary"].BoolValue);
            Assert.Equal("east", attributes["regions"].ArrayValue.Values[0].StringValue);
            Assert.Equal("west", attributes["regions"].ArrayValue.Values[1].StringValue);
        }

        Assert.Equal(1, Count(exporter, "security.remote.accepted"));
        Assert.Equal(1, Count(exporter, "sbom.remote.accepted"));
        Assert.Equal(0, Count(exporter, "security.remote.dropped"));
        Assert.Equal(0, Count(exporter, "sbom.remote.dropped"));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task EveryReceivedPostConsumesAnAttempt(int attempts)
    {
        var server = await SecurityWireTestServer.StartAsync().ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        var seen = 0;
        server.Respond = async (_, context) =>
        {
            if (Interlocked.Increment(ref seen) == 1)
            {
                context.Response.StatusCode = 503;
                context.Response.Headers.RetryAfter = "0";
            }
            else
            {
                await SecurityWireTestServer.ReplyAsync(context, false).ConfigureAwait(true);
            }
        };
        var config = Settings(server);
        config["BEACON_SECURITY_EXPORTER_RETRY_MAX_ATTEMPTS"] = attempts.ToString(System.Globalization.CultureInfo.InvariantCulture);
        using var exporter = new SecurityExporter(Context(), config.GetValueOrDefault);
        exporter.EmitFinding(Finding("retry"));
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.Equal(attempts, server.Requests.Count);
        Assert.Equal(attempts, Count(exporter, "security.remote.attempted"));
        Assert.Equal(attempts - 1, Count(exporter, "security.remote.accepted"));
        Assert.Equal(2 - attempts, Count(exporter, "security.remote.dropped"));
        if (attempts == 2)
        {
            Assert.Equal(server.Requests[0].Body, server.Requests[1].Body);
        }
    }

    [Fact]
    public async Task PartialSuccessRetriesOnlyTheExplicitUnchangedOccurrence()
    {
        var server = await SecurityWireTestServer.StartAsync().ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        var seen = 0;
        server.Respond = async (_, context) =>
        {
            var partial = new PartialSuccess();
            if (Interlocked.Increment(ref seen) == 1)
            {
                partial.RejectedEvents = 2;
                partial.Rejected.Add(new RejectedEvent { EventId = "b", Retryable = true, Code = "quota_exceeded" });
                partial.Rejected.Add(new RejectedEvent { EventId = "c", Retryable = false, Code = "invalid_event" });
            }

            await SecurityWireTestServer.ReplyAsync(context, false, partial).ConfigureAwait(true);
        };
        var config = Settings(server);
        config["BEACON_SECURITY_EXPORTER_BATCH_MAX_EVENTS"] = "3";
        using var exporter = new SecurityExporter(Context(), config.GetValueOrDefault);
        foreach (var id in new[] { "a", "b", "c" })
        {
            exporter.EmitFinding(Finding(id));
        }

        var first = (ExportFindingsRequest)(await server.NextAsync().ConfigureAwait(true)).Message;
        var retry = (ExportFindingsRequest)(await server.NextAsync().ConfigureAwait(true)).Message;
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.Equal(3, first.Findings.Count);
        Assert.Single(retry.Findings);
        Assert.Equal(first.Findings.Single(row => row.EventId == "b"), retry.Findings[0]);
        Assert.Equal(2, Count(exporter, "security.remote.accepted"));
        Assert.Equal(1, Count(exporter, "security.remote.rejected"));
        Assert.Equal(1, Count(exporter, "security.remote.dropped"));
    }

    [Fact]
    public async Task StalledInventoryDoesNotBlockFindingsAndShutdownCountsItOnce()
    {
        var server = await SecurityWireTestServer.StartAsync().ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        server.Respond = async (received, context) =>
        {
            if (received.Message is PublishSbomRequest)
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, context.RequestAborted).ConfigureAwait(true);
            }
            else
            {
                await SecurityWireTestServer.ReplyAsync(context, false).ConfigureAwait(true);
            }
        };
        var config = Settings(server);
        config["BEACON_SECURITY_EXPORT_CLOSE_TIMEOUT_MILLIS"] = "100";
        using var exporter = new SecurityExporter(Context(), config.GetValueOrDefault);
        exporter.EmitInventory([], "instance", DateTime.UtcNow, null, null);
        Assert.IsType<PublishSbomRequest>((await server.NextAsync().ConfigureAwait(true)).Message);
        exporter.EmitFinding(Finding("independent"));
        Assert.IsType<ExportFindingsRequest>((await server.NextAsync().ConfigureAwait(true)).Message);
        var clock = Stopwatch.StartNew();
        await exporter.CloseAsync().ConfigureAwait(true);
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(2));
        Assert.Equal(1, Count(exporter, "security.remote.accepted"));
        Assert.Equal(1, Count(exporter, "sbom.remote.shutdown_abandoned"));
        Assert.Equal(1, Count(exporter, "sbom.remote.dropped"));
    }

    [Fact]
    public async Task TricklingResponseCannotExtendTheAbsoluteDeadline()
    {
        var server = await SecurityWireTestServer.StartAsync().ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        server.Respond = async (_, context) =>
        {
            context.Response.ContentType = "application/x-protobuf";
            while (!context.RequestAborted.IsCancellationRequested)
            {
                await context.Response.Body.WriteAsync(new byte[] { 0 }, context.RequestAborted).ConfigureAwait(true);
                await context.Response.Body.FlushAsync(context.RequestAborted).ConfigureAwait(true);
                await Task.Delay(10, context.RequestAborted).ConfigureAwait(true);
            }
        };
        var config = Settings(server);
        config["BEACON_SECURITY_EXPORTER_TIMEOUT_MS"] = "100";
        config["BEACON_SECURITY_EXPORTER_RETRY_MAX_ATTEMPTS"] = "1";
        using var exporter = new SecurityExporter(Context(), config.GetValueOrDefault);
        var clock = Stopwatch.StartNew();
        exporter.EmitFinding(Finding("slow-body"));
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(2));
        Assert.Single(server.Requests);
        Assert.Equal(0, Count(exporter, "security.remote.accepted"));
        Assert.Equal(1, Count(exporter, "security.remote.retry_exhausted"));
    }

    [Fact]
    public void DisabledOrInvalidRemoteDoesNotConsultOtlpLogsSettings()
    {
        var config = new Dictionary<string, string>
        {
            ["OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"] = "http://127.0.0.1:1",
            ["OTEL_LOGS_EXPORTER"] = "otlp",
        };
        using var exporter = new SecurityExporter(Context(), config.GetValueOrDefault);
        Assert.False(exporter.FindingsEnabled);
        Assert.False(exporter.SbomEnabled);
        Assert.True(exporter.EmitFinding(Finding("disabled")));
        Assert.Empty(exporter.Counters);
    }

    [Theory]
    [InlineData("quota_exceeded", false)]
    [InlineData("quota exceeded: received message larger than max (200 vs. 100)", false)]
    [InlineData("gRPC message exceeds maximum size 100: 200", true)]
    [InlineData("grpc: received message larger than max (200 vs. 100)", true)]
    [InlineData("grpc: received message larger than max length allowed on current machine (200 vs. 100)", true)]
    [InlineData("grpc: message after decompression larger than max (200 vs. 100)", true)]
    [InlineData("grpc: received message after decompression larger than max (200 vs. 100)", true)]
    [InlineData("grpc: received message after decompression larger than max 100", true)]
    [InlineData("Received message exceeds the maximum configured message size.", true)]
    public async Task GrpcQuotaBacksOffButExplicitSizeFailureSplits(string detail, bool sizeFailure)
    {
        var server = await SecurityWireTestServer.StartAsync(true).ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        var seen = 0;
        server.Respond = async (received, context) =>
        {
            var reject = sizeFailure
                ? ((ExportFindingsRequest)received.Message).Findings.Count > 1
                : Interlocked.Increment(ref seen) == 1;
            if (reject && sizeFailure)
            {
                // A receiver can reject the request with a trailers-only response.
                context.Response.ContentType = "application/grpc";
                context.Response.Headers["grpc-status"] = "8";
                context.Response.Headers["grpc-message"] = Uri.EscapeDataString(detail);
                return;
            }

            await SecurityWireTestServer.ReplyAsync(
                context,
                true,
                grpcStatus: reject ? 8 : 0,
                grpcMessage: reject ? detail : null).ConfigureAwait(true);
        };
        var config = Settings(server, true);
        config["BEACON_SECURITY_EXPORTER_BATCH_MAX_EVENTS"] = "2";
        config["BEACON_SECURITY_EXPORTER_BATCH_FLUSH_INTERVAL_MS"] = "5000";
        using var exporter = new SecurityExporter(Context(), config.GetValueOrDefault);
        exporter.EmitFinding(Finding("a"));
        exporter.EmitFinding(Finding("b"));
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.Equal(sizeFailure ? 3 : 2, server.Requests.Count);
        Assert.Equal(2, Count(exporter, "security.remote.accepted"));
        var firstRequest = (ExportFindingsRequest)server.Requests[0].Message;
        Assert.Equal(2, firstRequest.Findings.Count);
        if (sizeFailure)
        {
            Assert.Equal(firstRequest.Findings, server.Requests.Skip(1).Select(request => Assert.Single(((ExportFindingsRequest)request.Message).Findings)));
        }
        else
        {
            Assert.Equal(firstRequest, server.Requests[1].Message);
        }
    }

    [Fact]
    public async Task GrpcLocalResponseLimitDoesNotSplitTheRequest()
    {
        var server = await SecurityWireTestServer.StartAsync(grpc: true).ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        server.Respond = async (_, context) =>
        {
            if (server.Requests.Count == 1)
            {
                context.Response.ContentType = "application/grpc";
                var frame = new byte[5];
                System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(1), 1048577);
                await context.Response.Body.WriteAsync(frame, context.RequestAborted).ConfigureAwait(true);
                return;
            }

            await SecurityWireTestServer.ReplyAsync(context, grpc: true).ConfigureAwait(true);
        };
        var config = Settings(server, grpc: true);
        config["BEACON_SECURITY_EXPORTER_BATCH_MAX_EVENTS"] = "2";
        config["BEACON_SECURITY_EXPORTER_BATCH_FLUSH_INTERVAL_MS"] = "5000";
        using var exporter = new SecurityExporter(Context(), config.GetValueOrDefault);
        exporter.EmitFinding(Finding("a"));
        exporter.EmitFinding(Finding("b"));
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.Equal(2, server.Requests.Count);
        Assert.Equal(server.Requests[0].Body, server.Requests[1].Body);
        Assert.Equal(2, Count(exporter, "security.remote.accepted"));
    }

    [Theory]
    [InlineData("media")]
    [InlineData("bytes")]
    [InlineData("partial")]
    [InlineData("oversized")]
    public async Task InvalidReplyIsNeitherAcceptanceNorAnImplicitRetry(string kind)
    {
        var server = await SecurityWireTestServer.StartAsync().ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        server.Respond = async (_, context) =>
        {
            context.Response.ContentType = kind == "media" ? "text/plain" : "application/x-protobuf";
            var body = kind == "bytes" ? new byte[] { 255 } : kind == "oversized" ? new byte[1048577] : new ExportFindingsResponse { PartialSuccess = new PartialSuccess { RejectedEvents = 1 } }.ToByteArray();
            await context.Response.Body.WriteAsync(body, context.RequestAborted).ConfigureAwait(true);
        };
        using var exporter = new SecurityExporter(Context(), Settings(server).GetValueOrDefault);
        exporter.EmitFinding(Finding("invalid-reply"));
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.Single(server.Requests);
        Assert.Equal(1, Count(exporter, "security.remote.invalid_response"));
        Assert.Equal(0, Count(exporter, "security.remote.accepted"));
        Assert.Equal(1, Count(exporter, "security.remote.dropped"));
    }

    [Fact]
    public async Task PendingCapacityIncludesInflightAndKeepsPriorityReserve()
    {
        var server = await SecurityWireTestServer.StartAsync().ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        server.Respond = (_, context) => Task.Delay(Timeout.InfiniteTimeSpan, context.RequestAborted);
        var config = Settings(server);
        config["BEACON_SECURITY_EXPORTER_QUEUE_SIZE"] = "1";
        config["BEACON_SECURITY_EXPORTER_BATCH_MAX_EVENTS"] = "1";
        config["BEACON_SECURITY_EXPORT_CLOSE_TIMEOUT_MILLIS"] = "50";
        using var exporter = new SecurityExporter(Context(), config.GetValueOrDefault);
        Assert.True(exporter.EmitFinding(Finding("inflight")));
        await server.NextAsync().ConfigureAwait(true);
        Assert.False(exporter.EmitFinding(Finding("ordinary")));
        var priority = Finding("priority");
        priority.AttackEvidence.Status = "suspected";
        Assert.True(exporter.EmitFinding(priority));
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.Equal(2, Count(exporter, "security.remote.queued"));
        Assert.Equal(1, Count(exporter, "security.remote.admission_rejected"));
        Assert.Equal(2, Count(exporter, "security.remote.shutdown_abandoned"));
        Assert.Equal(3, Count(exporter, "security.remote.dropped"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CustomRootAuthenticatesTheServerWithoutAClientCertificate(bool grpc)
    {
        using var certificates = new SecurityWireTestServer.Certificates();
        var server = await SecurityWireTestServer.StartAsync(grpc, certificates).ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        var config = Settings(server, grpc);
        config["BEACON_SECURITY_EXPORTER_TLS_CA_FILE"] = Path.Combine(certificates.Directory, "ca.pem");
        using var exporter = new SecurityExporter(Context(), config.GetValueOrDefault);
        Assert.True(exporter.EmitFinding(Finding("server-authentication")));
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.Single(server.Requests);
        Assert.Equal(1, Count(exporter, "security.remote.accepted"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task InvalidPeerOrMissingMtlsCredentialsFailWithoutAcceptance(bool missingClient)
    {
        using var serverCertificates = new SecurityWireTestServer.Certificates();
        using var wrongCertificates = new SecurityWireTestServer.Certificates();
        var server = await SecurityWireTestServer.StartAsync(false, serverCertificates, missingClient).ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        var config = Settings(server, certificates: missingClient ? serverCertificates : wrongCertificates);
        if (missingClient)
        {
            config.Remove("BEACON_SECURITY_EXPORTER_TLS_CERT_FILE");
            config.Remove("BEACON_SECURITY_EXPORTER_TLS_KEY_FILE");
        }

        config["BEACON_SECURITY_EXPORTER_RETRY_MAX_ATTEMPTS"] = "1";
        using var exporter = new SecurityExporter(Context(), config.GetValueOrDefault);
        exporter.EmitFinding(Finding("tls-rejected"));
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.Empty(server.Requests);
        Assert.Equal(0, Count(exporter, "security.remote.accepted"));
        Assert.Equal(1, Count(exporter, "security.remote.dropped"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task StalledHandshakeOrHeadersObeysTheAttemptBudget(bool tls)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var config = new Dictionary<string, string>
        {
            ["BEACON_SECURITY_EXPORTER_MODE"] = "http",
            ["BEACON_SECURITY_EXPORTER_ENDPOINT"] = $"http{(tls ? "s" : string.Empty)}://127.0.0.1:{port}",
            ["BEACON_SECURITY_EXPORTER_TIMEOUT_MS"] = "100",
            ["BEACON_SECURITY_EXPORTER_RETRY_MAX_ATTEMPTS"] = "1",
            ["BEACON_SECURITY_EXPORTER_BATCH_FLUSH_INTERVAL_MS"] = "1",
        };
        using var exporter = new SecurityExporter(Context(), config.GetValueOrDefault);
        var clock = Stopwatch.StartNew();
        exporter.EmitFinding(Finding("stalled-handshake"));
        using var peer = await listener.AcceptTcpClientAsync(CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(true);
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(2));
        Assert.Equal(1, Count(exporter, "security.remote.attempted"));
        Assert.Equal(1, Count(exporter, "security.remote.retry_exhausted"));
        Assert.Equal(0, Count(exporter, "security.remote.accepted"));
    }

    [Theory]
    [InlineData(413, false)]
    [InlineData(429, false)]
    [InlineData(503, false)]
    [InlineData(429, true)]
    [InlineData(503, true)]
    public async Task ReceiverHintCannotExtendTheAbsoluteTotalBudget(int status, bool grpc)
    {
        var server = await SecurityWireTestServer.StartAsync(grpc).ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        server.Respond = (_, context) =>
        {
            context.Response.StatusCode = status;
            context.Response.Headers.RetryAfter = status == 503
                ? DateTimeOffset.UtcNow.AddSeconds(5).ToString("R", System.Globalization.CultureInfo.InvariantCulture)
                : "2";
            return Task.CompletedTask;
        };
        var config = Settings(server, grpc);
        config["BEACON_SECURITY_EXPORTER_RETRY_MAX_ELAPSED_MS"] = "100";
        using var exporter = new SecurityExporter(Context(), config.GetValueOrDefault);
        var clock = Stopwatch.StartNew();
        exporter.EmitFinding(Finding("retry-hint"));
        exporter.EmitFinding(Finding("retry-hint-second"));
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.Single(server.Requests);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(1));
        Assert.Equal(2, Count(exporter, "security.remote.retry_exhausted"));
    }

    [Fact]
    public async Task GrpcGatewayRetryAfterDelaysTheNextInventoryAttempt()
    {
        var server = await SecurityWireTestServer.StartAsync(grpc: true).ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        var clock = new Stopwatch();
        server.Respond = (_, context) =>
        {
            if (!clock.IsRunning)
            {
                context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                context.Response.Headers.RetryAfter = "1";
                clock.Start();
                return Task.CompletedTask;
            }

            clock.Stop();
            return SecurityWireTestServer.ReplyAsync(context, grpc: true);
        };
        using var exporter = new SecurityExporter(Context(), Settings(server, grpc: true).GetValueOrDefault);
        Assert.True(exporter.EmitInventory([], "instance", DateTime.UtcNow, null, null));
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.Equal(2, server.Requests.Count);
        Assert.True(clock.Elapsed >= TimeSpan.FromMilliseconds(950), $"Gateway retry after {clock.Elapsed}");
        Assert.Equal(server.Requests[0].Body, server.Requests[1].Body);
        Assert.Equal(1, Count(exporter, "sbom.remote.accepted"));
    }

    [Fact]
    public async Task BackgroundWorkersDoNotRetainRequestExecutionContext()
    {
        var ambient = new AsyncLocal<string?> { Value = "request-secret" };
        using var activity = new Activity("request");
        activity.Start();
        var seen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var config = new Dictionary<string, string>
        {
            ["BEACON_SECURITY_EXPORTER_MODE"] = "http",
            ["BEACON_SECURITY_EXPORTER_ENDPOINT"] = "http://127.0.0.1:1",
        };
        using var exporter = new SecurityExporter(Context(), config.GetValueOrDefault, _ => new CallbackTransport(() =>
        {
            Assert.Null(ambient.Value);
            Assert.Null(Activity.Current);
            seen.TrySetResult();
        }));
        exporter.EmitFinding(Finding("original-event"));
        await exporter.CloseAsync().ConfigureAwait(true);
        await seen.Task.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(true);
        Assert.Equal("request-secret", ambient.Value);
        Assert.Same(activity, Activity.Current);
    }

    [Fact]
    public async Task ByteCapacityStaysBoundedThroughASustainedRejectedBurst()
    {
        var server = await SecurityWireTestServer.StartAsync().ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        server.Respond = (_, context) => Task.Delay(Timeout.InfiniteTimeSpan, context.RequestAborted);
        var context = Context();
        var finding = Finding("bounded");
        finding.FindingId = new string('x', 600);
        var envelope = new ExportFindingsRequest { Context = context };
        envelope.Findings.Add(finding);
        var config = Settings(server);
        config["BEACON_SECURITY_EXPORTER_QUEUE_MAX_BYTES"] = ((envelope.CalculateSize() * 2) - 1).ToString(System.Globalization.CultureInfo.InvariantCulture);
        config["BEACON_SECURITY_EXPORT_CLOSE_TIMEOUT_MILLIS"] = "50";
        using var exporter = new SecurityExporter(context, config.GetValueOrDefault);
        Assert.True(exporter.EmitFinding(finding));
        await server.NextAsync().ConfigureAwait(true);
        for (var index = 0; index < 2000; index++)
        {
            Assert.False(exporter.EmitFinding(finding));
        }

        finding.AttackEvidence.Status = "suspected";
        Assert.False(exporter.EmitFinding(finding));
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.Equal(1, Count(exporter, "security.remote.queued"));
        Assert.Equal(2001, Count(exporter, "security.remote.admission_rejected"));
        Assert.Equal(1, Count(exporter, "security.remote.shutdown_abandoned"));
        Assert.Equal(2002, Count(exporter, "security.remote.dropped"));
        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task MultipartInventoryAdmissionIsAtomicWhenTheQueueIsTooSmall()
    {
        var server = await SecurityWireTestServer.StartAsync().ConfigureAwait(true);
        await using var serverLifetime = server.ConfigureAwait(true);
        var config = Settings(server);
        config["BEACON_SECURITY_EXPORTER_QUEUE_SIZE"] = "1";
        config["BEACON_SECURITY_EXPORTER_BATCH_MAX_BYTES"] = "600";
        var context = SecurityWireMapper.Context(OpenTelemetry.Resources.Resource.Empty);
        using var exporter = new SecurityExporter(context, config.GetValueOrDefault);
        var dependencies = Enumerable.Range(0, 100).Select(index => new RuntimeInventory.Dependency("assembly-" + index, "1.0")).ToArray();
        Assert.False(exporter.EmitInventory(dependencies, "instance", DateTime.UtcNow, null, null));
        await exporter.CloseAsync().ConfigureAwait(true);
        Assert.Empty(server.Requests);
        Assert.Equal(0, Count(exporter, "sbom.remote.queued"));
        Assert.Equal(1, Count(exporter, "sbom.remote.batching_failed"));
        Assert.Equal(1, Count(exporter, "sbom.remote.collections_dropped"));
        Assert.Equal(0, Count(exporter, "sbom.remote.dropped"));
    }

    internal static ExportContext Context()
    {
        var resource = ResourceBuilder.CreateEmpty().AddAttributes(new Dictionary<string, object>
        {
            ["service.name"] = "orders",
            ["process.command_line"] = "app --password arbitrary-app-secret",
            ["process.command_args"] = CommandArguments,
            ["process.command"] = "arbitrary-app-secret",
            ["process.owner"] = "arbitrary-app-secret",
            ["apiKey"] = "arbitrary-app-secret",
            ["links"] = SensitiveLinks,
            ["workers"] = 4L,
            ["canary"] = true,
            ["regions"] = Regions,
        }).Build();
        var result = SecurityWireMapper.Context(resource);
        Assert.Contains(resource.Attributes, pair => pair.Key == "process.command_line");
        return result;
    }

    internal static Finding Finding(string id) => new()
    {
        EventId = id,
        TimeUnixNano = 1790899200123456789L,
        InstanceId = "instance",
        FindingId = "finding-test",
        FingerprintVersion = 1,
        Rule = "path_traversal",
        AttackEvidence = new AttackEvidence { Status = "unknown", Reason = "analysis_unavailable" },
        Sink = new SinkContext(),
        Coverage = new Coverage(),
    };

    internal static long Count(SecurityExporter exporter, string key) => exporter.Counters.TryGetValue(key, out var count) ? count : 0;

    private static Dictionary<string, string> Settings(SecurityWireTestServer server, bool grpc = false, bool gzip = false, SecurityWireTestServer.Certificates? certificates = null)
    {
        var result = new Dictionary<string, string>
        {
            ["BEACON_SECURITY_EXPORTER_MODE"] = grpc ? "grpc" : "http",
            ["BEACON_SECURITY_EXPORTER_ENDPOINT"] = server.Endpoint.ToString(),
            ["BEACON_SECURITY_EXPORTER_COMPRESSION"] = gzip ? "gzip" : "none",
            ["BEACON_SECURITY_EXPORTER_HEADERS"] = "Authorization=Bearer%20test-key",
            ["BEACON_SECURITY_EXPORTER_BATCH_FLUSH_INTERVAL_MS"] = "10",
            ["BEACON_SECURITY_EXPORTER_RETRY_INITIAL_BACKOFF_MS"] = "10",
            ["BEACON_SECURITY_EXPORTER_RETRY_MAX_BACKOFF_MS"] = "20",
        };
        if (certificates is not null)
        {
            result["BEACON_SECURITY_EXPORTER_TLS_CA_FILE"] = Path.Combine(certificates.Directory, "ca.pem");
            result["BEACON_SECURITY_EXPORTER_TLS_CERT_FILE"] = Path.Combine(certificates.Directory, "client.pem");
            result["BEACON_SECURITY_EXPORTER_TLS_KEY_FILE"] = Path.Combine(certificates.Directory, "client.key");
        }

        return result;
    }

    private sealed class CallbackTransport(Action callback) : ISecurityWireTransport
    {
        public Task<SecurityTransportResult> SendAsync(IMessage request, long deadline, CancellationToken cancellationToken)
        {
            callback();
            return Task.FromResult(new SecurityTransportResult(null, accepted: true));
        }

        public void Dispose()
        {
        }
    }
}
#endif
