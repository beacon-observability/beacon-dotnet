// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Text;
using System.Text.Json;
using Beacon.Security.V1;
using Google.Protobuf;
using OpenTelemetry.AutoInstrumentation.Security;

namespace OpenTelemetry.AutoInstrumentation.Tests.Security;

public class SecurityWireConformanceTests
{
    private static readonly string Root = Path.Combine(AppContext.BaseDirectory, "Security", "wire-spec", "security-wire-v1");
    private static readonly JsonParser Parser = new(JsonParser.Settings.Default.WithIgnoreUnknownFields(true));

    public static IEnumerable<object[]> RequestVectors()
    {
        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(Root, "manifest.json")));
        return document.RootElement.GetProperty("vectors").EnumerateArray()
            .Select(row => new object[] { row.GetProperty("name").GetString()!, row.GetProperty("type").GetString()!, row.GetProperty("valid").GetBoolean() }).ToArray();
    }

    public static IEnumerable<object[]> HashVectors() => VectorRows("snapshot-hash-v1.json", "vectors");

    public static IEnumerable<object[]> InvalidHashVectors() => VectorRows("snapshot-hash-v1.json", "invalid_inputs");

    public static IEnumerable<object[]> PartialVectors() => VectorRows("partial-success-v1.json", "vectors");

    [Theory]
    [MemberData(nameof(RequestVectors))]
    public void SharedRequestsPreserveKnownTypesPresenceAndSemanticValidity(string name, string type, bool valid)
    {
        var bytes = File.ReadAllBytes(Path.Combine(Root, name, "request.bin"));
        var json = File.ReadAllText(Path.Combine(Root, name, "request.json"));
        IMessage decoded;
        IMessage expected;
        if (type?.EndsWith("ExportFindingsRequest", StringComparison.Ordinal) == true)
        {
            decoded = ExportFindingsRequest.Parser.ParseFrom(bytes);
            expected = Parser.Parse<ExportFindingsRequest>(json);
        }
        else
        {
            decoded = PublishSbomRequest.Parser.ParseFrom(bytes);
            expected = Parser.Parse<PublishSbomRequest>(json);
        }

        // Unknown additive binary fields are intentionally ignored by this known-field comparison.
        Assert.Equal(JsonFormatter.Default.Format(expected), JsonFormatter.Default.Format(decoded));
        var roundTrip = decoded.Descriptor.Parser.ParseFrom(decoded.ToByteArray());
        Assert.Equal(decoded, roundTrip);
        SecurityWireReceiverTests.VerifyResponse(name, roundTrip);
        if (valid)
        {
            SecurityWireValidation.Validate(decoded);
        }
        else
        {
            Assert.Throws<InvalidOperationException>(() => SecurityWireValidation.Validate(decoded));
        }
    }

    [Theory]
    [MemberData(nameof(HashVectors))]
    public void CanonicalInventoryUsesTheSharedBytesAndDigest(string name, string json)
    {
        _ = name;
        using var document = JsonDocument.Parse(json);
        var row = document.RootElement;
        var dependencies = Components(row.GetProperty("dependencies"));
        Assert.Equal(row.GetProperty("canonical_json").GetString(), Encoding.UTF8.GetString(SnapshotHash.CanonicalBytes(dependencies)));
        Assert.Equal(row.GetProperty("sha256").GetString(), SnapshotHash.Compute(dependencies));
    }

    [Theory]
    [MemberData(nameof(InvalidHashVectors))]
    public void InvalidInventoryInputCannotBeNormalizedIntoANewHash(string name, string json)
    {
        _ = name;
        using var document = JsonDocument.Parse(json);
        Assert.ThrowsAny<Exception>(() => SnapshotHash.Compute(Components(document.RootElement.GetProperty("dependencies"))));
    }

    [Theory]
    [MemberData(nameof(PartialVectors))]
    public void PartialSuccessOnlyRetriesExplicitOriginalIds(string name, string json)
    {
        _ = name;
        using var document = JsonDocument.Parse(json);
        var row = document.RootElement;
        var ids = row.GetProperty("request_event_ids").EnumerateArray().Select(value => value.GetString()!).ToArray();
        var response = Parser.Parse<ExportFindingsResponse>(row.GetProperty("response").GetRawText());
        if (!row.GetProperty("valid").GetBoolean())
        {
            Assert.Throws<InvalidOperationException>(() => SecurityWireValidation.Rejections(ids, response.PartialSuccess));
            return;
        }

        var rejected = SecurityWireValidation.Rejections(ids, response.PartialSuccess);
        Assert.Equal(row.GetProperty("retry_event_ids").EnumerateArray().Select(value => value.GetString()), rejected.Values.Where(value => value.Retryable).Select(value => value.EventId));
        Assert.Equal(row.GetProperty("failed_event_ids").EnumerateArray().Select(value => value.GetString()), rejected.Values.Where(value => !value.Retryable).Select(value => value.EventId));
    }

    [Fact]
    public void EmptyRequiredMessagesAndZeroOptionalValuesAreNotAbsence()
    {
        var request = ExportFindingsRequest.Parser.ParseFrom(File.ReadAllBytes(Path.Combine(Root, "finding-optional-zero", "request.bin")));
        var finding = request.Findings[0];
        Assert.NotNull(finding.Sink);
        Assert.NotNull(finding.Coverage);
        Assert.True(finding.Request.HasStatusCode);
        Assert.Equal(0, finding.Request.StatusCode);
        Assert.True(finding.Evidence.Sources[0].HasValueLength);
        Assert.True(finding.Evidence.Propagation[0].HasParentId);
        Assert.True(finding.Evidence.Ranges[0].HasEnd);
        Assert.Equal(0UL, finding.Evidence.Ranges[0].End);
        var copy = ExportFindingsRequest.Parser.ParseFrom(request.ToByteArray());
        Assert.Equal(request, copy);
    }

    [Fact]
    public void WireTimeRetainsNanosecondsThatDateTimeCannotRepresent()
    {
        var request = ExportFindingsRequest.Parser.ParseFrom(File.ReadAllBytes(Path.Combine(Root, "finding-optional-zero", "request.bin")));
        const long nanos = 1790899200123456789L;
        Assert.Equal(nanos, request.Findings[0].TimeUnixNano);
        Assert.Equal(nanos, ExportFindingsRequest.Parser.ParseFrom(request.ToByteArray()).Findings[0].TimeUnixNano);
    }

    [Fact]
    public void UnpairedSurrogatesCannotBeHashedThroughReplacementFallback()
    {
        Assert.Throws<EncoderFallbackException>(() => SnapshotHash.Compute([new Component { Name = "\ud800", Version = string.Empty }]));
    }

    [Fact]
    public void EmptyAttributeArraySlotsDoNotShiftLaterValues()
    {
        var value = SecurityWireMapper.Attribute(new object?[] { null, "tail" });
        Assert.Equal(2, value.ArrayValue.Values.Count);
        Assert.Equal(AttributeValue.ValueOneofCase.None, value.ArrayValue.Values[0].ValueCase);
        Assert.Equal("tail", value.ArrayValue.Values[1].StringValue);
    }

    private static object[][] VectorRows(string file, string key)
    {
        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(Root, file)));
        return document.RootElement.GetProperty(key).EnumerateArray()
            .Select(row => new object[] { row.GetProperty("name").GetString()!, row.GetRawText() }).ToArray();
    }

    private static Component[] Components(JsonElement rows)
    {
        return rows.EnumerateArray().Select(row =>
        {
            var result = new Component
            {
                Name = row.TryGetProperty("name", out var name) ? name.GetString()! : string.Empty,
                Version = row.TryGetProperty("version", out var version) ? version.GetString()! : string.Empty,
            };
            if (row.TryGetProperty("identity_hash", out var identity))
            {
                result.IdentityHash = identity.GetString()!;
            }

            if (row.TryGetProperty("artifact_sha256", out var artifact))
            {
                result.ArtifactSha256 = artifact.GetString()!;
            }

            return result;
        }).ToArray();
    }
}
