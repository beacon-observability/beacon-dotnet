// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#if NET
using System.Collections.Concurrent;
using Beacon.Security.V1;
using Google.Protobuf;
using Microsoft.AspNetCore.Http;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using OpenTelemetry.AutoInstrumentation.Security;
using OpenTelemetry.Proto.Common.V1;
using OpenTelemetry.Proto.Logs.V1;

namespace IntegrationTests.Helpers;

// Receives dedicated protobuf requests. LogRecord is ONLY a test-side compatibility view
// for existing native sink assertions; no OTLP Logs request is accepted by this receiver.
internal sealed class MockSecurityCollector : IDisposable
{
    private static readonly JsonFormatter Formatter = new(new JsonFormatter.Settings(false).WithPreserveProtoFieldNames(true));
    private readonly TestHttpServer _listener;
    private readonly ConcurrentQueue<LogRecord> _observations = new();
    private readonly BlockingCollection<PublishSbomRequest> _inventories = new();
    private Func<ICollection<LogRecord>, bool>? _expectation;

    public MockSecurityCollector(ITestOutputHelper output)
    {
        ProtobufDescriptorWarmup.Ensure();
        _ = ExportFindingsRequest.Descriptor;
        _ = PublishSbomRequest.Descriptor;
        _listener = new TestHttpServer(
            output,
            nameof(MockSecurityCollector),
            new PathHandler(FindingsAsync, "/v1/security/findings"),
            new PathHandler(InventoryAsync, "/v1/security/sbom/snapshots"));
    }

    public int Port => _listener.Port;

    public int InventoryCount => _inventories.Count;

    public void ExpectCollected(Func<ICollection<LogRecord>, bool> expectation, string description)
    {
        _ = description;
        _expectation = expectation;
    }

    public void AssertCollected()
    {
        Assert.NotNull(_expectation);
        Assert.True(_expectation(_observations.ToArray()));
    }

    public PublishSbomRequest[] TakeInventories(int count)
    {
        var result = new PublishSbomRequest[count];
        for (var index = 0; index < count; index++)
        {
            Assert.True(_inventories.TryTake(out var request, TimeSpan.FromSeconds(10)), "A dedicated SBOM request was not received.");
            result[index] = request;
        }

        return result;
    }

    public void Dispose()
    {
        _listener.Dispose();
        _inventories.Dispose();
    }

    private async Task FindingsAsync(HttpContext context)
    {
        Assert.StartsWith("application/x-protobuf", context.Request.ContentType, StringComparison.Ordinal);
        using var stream = await context.ReadBodyToMemoryAsync().ConfigureAwait(false);
        var request = ExportFindingsRequest.Parser.ParseFrom(stream);
        SecurityWireValidation.Validate(request);
        foreach (var finding in request.Findings)
        {
            var body = JObject.Parse(Formatter.Format(finding));
            body.Remove("event_id");
            body.Remove("time_unix_nano");
            body["schema_version"] = 2;
            body["source"] = "beacon_security";
            body["event_name"] = "beacon.security.finding";
            foreach (var field in new[] { "coverage", "evidence", "trace" })
            {
                if (body[field] is JObject nested)
                {
                    foreach (var property in nested.Properties().ToArray())
                    {
                        body[property.Name] = property.Value;
                    }
                }

                body.Remove(field);
            }

            var observation = new LogRecord
            {
                TimeUnixNano = checked((ulong)finding.TimeUnixNano),
                Body = new AnyValue { StringValue = body.ToString(Formatting.None) },
            };
            observation.Attributes.Add(new OpenTelemetry.Proto.Common.V1.KeyValue { Key = "event_id", Value = new AnyValue { StringValue = finding.EventId } });
            observation.Attributes.Add(new OpenTelemetry.Proto.Common.V1.KeyValue { Key = "source", Value = new AnyValue { StringValue = "beacon_security" } });
            if (finding.Trace is { } trace)
            {
                observation.TraceId = ByteString.CopyFrom(Convert.FromHexString(trace.TraceId));
                observation.SpanId = ByteString.CopyFrom(Convert.FromHexString(trace.SpanId));
            }

            _observations.Enqueue(observation);
        }

        await context.GenerateEmptyProtobufResponseAsync<ExportFindingsResponse>().ConfigureAwait(false);
    }

    private async Task InventoryAsync(HttpContext context)
    {
        Assert.StartsWith("application/x-protobuf", context.Request.ContentType, StringComparison.Ordinal);
        using var stream = await context.ReadBodyToMemoryAsync().ConfigureAwait(false);
        var request = PublishSbomRequest.Parser.ParseFrom(stream);
        SecurityWireValidation.Validate(request);
        _inventories.Add(request);
        await context.GenerateEmptyProtobufResponseAsync<PublishSbomResponse>().ConfigureAwait(false);
    }
}
#endif
