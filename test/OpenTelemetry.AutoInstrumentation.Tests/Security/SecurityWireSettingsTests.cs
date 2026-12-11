// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using Beacon.Security.V1;
using OpenTelemetry.AutoInstrumentation.Security;
using OpenTelemetry.Resources;
using Resource = OpenTelemetry.Resources.Resource;

namespace OpenTelemetry.AutoInstrumentation.Tests.Security;

public class SecurityWireSettingsTests
{
    [Theory]
    [InlineData(false, "/v1/security/findings")]
    [InlineData(true, "/v1/security/sbom/snapshots")]
    public void BaseAndSignalEndpointsUseTheirContractMeanings(bool sbom, string path)
    {
        var values = new Dictionary<string, string>
        {
            ["BEACON_SECURITY_EXPORTER_MODE"] = "http",
            ["BEACON_SECURITY_EXPORTER_ENDPOINT"] = "http://localhost:4318/base/",
        };
        Assert.Equal("http://localhost:4318/base" + path, new SecurityExportSettings(sbom, values.GetValueOrDefault).Endpoint!.ToString());
        var prefix = sbom ? "BEACON_SECURITY_SBOM_EXPORTER_" : "BEACON_SECURITY_FINDINGS_EXPORTER_";
        values[prefix + "ENDPOINT"] = "http://localhost:4318/exact";
        Assert.Equal("http://localhost:4318/exact", new SecurityExportSettings(sbom, values.GetValueOrDefault).Endpoint!.ToString());
        values[prefix + "ENABLED"] = "false";
        Assert.Null(new SecurityExportSettings(sbom, values.GetValueOrDefault).Endpoint);
    }

    [Fact]
    public void HeaderDecodingPreservesPlusAndEncodedCommas()
    {
        var headers = SecurityExportSettings.ParseHeaders("Authorization=Bearer%20a+b%2Cc%3Dd,X-Test=one=two");
        Assert.Equal("Bearer a+b,c=d", headers["Authorization"]);
        Assert.Equal("one=two", headers["x-test"]);
        Assert.Equal("%2C", SecurityExportSettings.ParseHeaders("X-Test=%252C")["X-Test"]);
    }

    [Theory]
    [InlineData("Authorization=a%0D%0Ab")]
    [InlineData("Authorization=secret,authorization=other")]
    [InlineData("Host=example.com")]
    [InlineData("Content-Type=text/plain")]
    [InlineData("User-Agent=another")]
    [InlineData("grpc-timeout=1H")]
    [InlineData("Authorization=bad%GG")]
    [InlineData("Authorization=bad%FF")]
    [InlineData("Authorization=bad%C0%AF")]
    [InlineData("broken")]
    public void InvalidHeadersNeverEchoConfiguredSecrets(string value)
    {
        var error = Assert.Throws<InvalidOperationException>(() => SecurityExportSettings.ParseHeaders(value));
        Assert.Equal("invalid_security_export_configuration", error.Message);
    }

    [Theory]
    [InlineData("MODE", "otlp")]
    [InlineData("ENDPOINT", "http://user:password@localhost")]
    [InlineData("ENDPOINT", "http://localhost?token=secret")]
    [InlineData("ENDPOINT", "ftp://localhost")]
    [InlineData("ENDPOINT", "http://")]
    [InlineData("TIMEOUT_MS", "0")]
    [InlineData("RETRY_MAX_ATTEMPTS", "-1")]
    [InlineData("COMPRESSION", "invalid")]
    [InlineData("TLS_CERT_FILE", "client.pem")]
    public void InvalidConfigurationFailsClosedWithLocalDiagnostics(string name, string value)
    {
        var values = new Dictionary<string, string>
        {
            ["BEACON_SECURITY_EXPORTER_MODE"] = "http",
            ["BEACON_SECURITY_EXPORTER_ENDPOINT"] = "http://localhost:4318",
            ["BEACON_SECURITY_EXPORTER_" + name] = value,
        };
        using var exporter = new SecurityExporter(SecurityWireMapper.Context(Resource.Empty), values.GetValueOrDefault);
        Assert.False(exporter.FindingsEnabled);
        Assert.False(exporter.SbomEnabled);
        Assert.Equal(1, exporter.Counters["security.remote.configuration_error"]);
        Assert.Equal(1, exporter.Counters["sbom.remote.configuration_error"]);
    }

    [Theory]
    [InlineData("grpc-internal-encoding-request=gzip")]
    [InlineData("Transfer-Encoding=chunked")]
    [InlineData("Trailer=authorization")]
    public void TransportControlledHeadersAreRejected(string header)
    {
        Assert.Throws<InvalidOperationException>(() => SecurityExportSettings.ParseHeaders(header));
    }

    [Theory]
    [InlineData("auth-bin=not-binary")]
    [InlineData("x!auth=value")]
    public void GrpcMetadataMustBeValidatedBeforeQueueAdmission(string header)
    {
        var values = new Dictionary<string, string>
        {
            ["BEACON_SECURITY_EXPORTER_MODE"] = "grpc",
            ["BEACON_SECURITY_EXPORTER_ENDPOINT"] = "http://localhost:4317",
            ["BEACON_SECURITY_EXPORTER_HEADERS"] = header,
        };
        Assert.Throws<InvalidOperationException>(() => new SecurityExportSettings(false, values.GetValueOrDefault));
    }

    [Fact]
    public void SnapshotPartsRetainCompleteHashAndFitTheActualContextEnvelope()
    {
        var dependencies = Enumerable.Range(0, 100).Select(index => new RuntimeInventory.Dependency("assembly-" + index, "1.0")).ToArray();
        var context = SecurityWireMapper.Context(ResourceBuilder.CreateEmpty().AddService("test").Build());
        var parts = SecurityWireMapper.Snapshots(dependencies, "instance", DateTime.UtcNow, null, null, context, 600, 256, 8 * 1024 * 1024);
        Assert.True(parts.Count > 1);
        var received = new List<Component>();
        for (var index = 0; index < parts.Count; index++)
        {
            var part = parts[index];
            Assert.InRange(part.CalculateSize(), 1, 600);
            Assert.Equal((uint)index, part.Snapshot.PartIndex);
            Assert.Equal((uint)parts.Count, part.Snapshot.PartCount);
            Assert.Equal(parts[0].Snapshot.SnapshotHash, part.Snapshot.SnapshotHash);
            Assert.Equal(parts[0].Snapshot.CollectionId, part.Snapshot.CollectionId);
            Assert.Equal(parts[0].Snapshot.TimeUnixNano, part.Snapshot.TimeUnixNano);
            Assert.False(part.Snapshot.HasStartedAtUnixNano);
            Assert.False(part.Snapshot.HasUptimeMs);
            received.AddRange(part.Snapshot.Dependencies);
        }

        Assert.Equal(dependencies.Select(row => row.Name), received.Select(row => row.Name));
        Assert.Equal(SnapshotHash.Compute(received), parts[0].Snapshot.SnapshotHash);
        Assert.Equal(parts.Count, parts.Select(part => part.Snapshot.EventId).Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void UnavailableAnalysisBecomesExplicitUnknownWithoutAcceptingInvalidStatus()
    {
        var observation = new RequestFindings.Observation(
            "finding",
            "event",
            "rule",
            new RequestFindings.Sink("sink", "role", "location"),
            [],
            null!);
        var finding = SecurityWireMapper.Finding(observation, false, null);
        Assert.Equal("unknown", finding.AttackEvidence.Status);
        Assert.Equal("analysis_unavailable", finding.AttackEvidence.Reason);
        finding.AttackEvidence.Status = "invalid";
        Assert.Throws<InvalidOperationException>(() => SecurityWireValidation.ValidateFinding(finding));
        finding.AttackEvidence.Status = "unknown";
        finding.AttackEvidence.Reason = string.Empty;
        SecurityWireValidation.ValidateFinding(finding);
    }

#if NET
    [Fact]
    public async Task RemoteWireBudgetFailureCannotSuppressFreshLocalInventory()
    {
        var values = new Dictionary<string, string>
        {
            ["BEACON_SECURITY_EXPORTER_MODE"] = "http",
            ["BEACON_SECURITY_EXPORTER_ENDPOINT"] = "http://127.0.0.1:1",
            ["BEACON_SECURITY_EXPORTER_BATCH_MAX_BYTES"] = "1",
        };
        using var exporter = new SecurityExporter(SecurityWireMapper.Context(Resource.Empty), values.GetValueOrDefault);
        var local = new TaskCompletionSource<string[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var runtime = new SecurityRuntime(
            _ => throw new InvalidOperationException("Legacy online path must not be used."),
            300,
            () => [new RuntimeInventory.Dependency("fresh", "1.0")],
            records => local.TrySetResult(records),
            publishWire: (dependencies, observedAt, startedAt, uptime) => exporter.EmitInventory(dependencies, "instance", observedAt, startedAt, uptime));
        var records = await local.Task.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(true);
        runtime.Dispose();
        await runtime.Completion.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(true);
        Assert.Contains("fresh", Assert.Single(records), StringComparison.Ordinal);
        Assert.Equal(1, exporter.Counters["sbom.remote.batching_failed"]);
    }
#endif

#if NET
    [Fact]
    public void LargeResourceCannotCreateAnUnboundedPreAdmissionSnapshot()
    {
        var context = SecurityWireMapper.Context(Resource.Empty);
        for (var index = 0; index < 1000; index++)
        {
            context.Resource.Attributes.Add(new KeyValue { Key = "custom-" + index, Value = new AttributeValue { StringValue = new string('x', 64) } });
        }

        var dependencies = Enumerable.Range(0, 256).Select(index => new RuntimeInventory.Dependency("assembly-" + index + new string('x', 40), "1.0")).ToArray();
        var contextBytes = context.CalculateSize();
        var allocated = GC.GetAllocatedBytesForCurrentThread();
        var error = Assert.Throws<InvalidOperationException>(() => SecurityWireMapper.Snapshots(dependencies, "instance", DateTime.UtcNow, null, null, context, contextBytes + 260, 2, (contextBytes * 2L) + 1000));
        allocated = GC.GetAllocatedBytesForCurrentThread() - allocated;
        Assert.Equal("snapshot_exceeds_admission_budget", error.Message);
        Assert.True(allocated < 8 * 1024 * 1024, "Snapshot preflight must stop before cloning every large Resource envelope.");
    }
#endif

    [Fact]
    public void ACompleteEmptySnapshotIsDifferentFromAnEnvelopeBudgetFailure()
    {
        var context = SecurityWireMapper.Context(Resource.Empty);
        var parts = SecurityWireMapper.Snapshots([], "instance", DateTime.UtcNow, null, 0, context, 1000, 256, 8 * 1024 * 1024);
        Assert.Single(parts);
        var snapshot = parts[0].Snapshot;
        Assert.False(snapshot.HasPartIndex);
        Assert.False(snapshot.HasPartCount);
        Assert.True(snapshot.HasUptimeMs);
        Assert.Equal(0UL, snapshot.UptimeMs);
        Assert.Equal("4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945", snapshot.SnapshotHash);
        Assert.Throws<InvalidOperationException>(() => SecurityWireMapper.Snapshots([], "instance", DateTime.UtcNow, null, null, context, 1, 256, 8 * 1024 * 1024));
    }
}
