// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Beacon.Security.V1;
using Google.Protobuf;
using OpenTelemetry.AutoInstrumentation.Security;

namespace OpenTelemetry.AutoInstrumentation.Tests.Security;

public class SecurityWireReceiverTests
{
    private static readonly string Root = Path.Combine(AppContext.BaseDirectory, "Security", "wire-spec", "security-wire-v1");

    public static IEnumerable<object[]> Scenarios()
    {
        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(Root, "receiver-scenarios.json")));
        return document.RootElement.GetProperty("scenarios").EnumerateArray()
            .Select(row => new object[] { row.GetProperty("name").GetString()!, row.GetRawText() }).ToArray();
    }

    [Theory]
    [MemberData(nameof(Scenarios))]
    public void SemanticReceiverRetainsTheExpectedStateAfterEveryStep(string name, string json)
    {
        _ = name;
        using var document = JsonDocument.Parse(json);
        var receiver = new Receiver();
        foreach (var step in document.RootElement.GetProperty("steps").EnumerateArray())
        {
            var fixture = step.GetProperty("request").GetString()!;
            var bytes = File.ReadAllBytes(Path.Combine(Root, fixture, "request.bin"));
            IMessage message = fixture.StartsWith("finding", StringComparison.Ordinal)
                ? ExportFindingsRequest.Parser.ParseFrom(bytes)
                : PublishSbomRequest.Parser.ParseFrom(bytes);
            // Exercise the .NET encoder, not just preloaded fixture responses.
            message = message.Descriptor.Parser.ParseFrom(message.ToByteArray());
            var rejected = receiver.Accept(message);
            var expect = step.GetProperty("expect");
            Assert.Equal(expect.GetProperty("rejected_event_ids").EnumerateArray().Select(value => value.GetString()), rejected);
            Assert.Equal(expect.GetProperty("finding_event_ids").EnumerateArray().Select(value => value.GetString()).OrderBy(value => value, StringComparer.Ordinal), receiver.Findings.Keys.OrderBy(value => value, StringComparer.Ordinal));
            var inventory = expect.GetProperty("inventory");
            if (inventory.ValueKind == JsonValueKind.Null)
            {
                Assert.Null(receiver.Inventory);
                continue;
            }

            Assert.NotNull(receiver.Inventory);
            var parts = receiver.Inventory;
            Assert.Equal(inventory.GetProperty("instance_id").GetString(), parts[0].InstanceId);
            Assert.Equal(inventory.GetProperty("collection_id").GetString(), parts[0].CollectionId);
            Assert.Equal(inventory.GetProperty("snapshot_hash").GetString(), parts[0].SnapshotHash);
            Assert.Equal(inventory.GetProperty("event_ids").EnumerateArray().Select(value => value.GetString()), parts.Select(part => part.EventId));
            var expectedDependencies = inventory.GetProperty("dependencies").EnumerateArray().Select(row => JsonParser.Default.Parse<Component>(row.GetRawText()));
            Assert.Equal(expectedDependencies, parts.SelectMany(part => part.Dependencies));
        }
    }

    // A component test adapter only. It interprets actual messages and keeps assembly state;
    // it is not shipped as a receiver or used to fabricate backend acceptance evidence.
    internal static void VerifyResponse(string name, IMessage message)
    {
        var rejected = new Receiver().Accept(message);
        var expected = new PartialSuccess();
        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(Root, name, "response.json")));
        if (document.RootElement.TryGetProperty("partial_success", out var partial))
        {
            expected = PartialSuccess.Parser.ParseJson(partial.GetRawText());
        }

        Assert.Equal((uint)rejected.Length, expected.RejectedEvents);
        Assert.Equal(expected.Rejected.Select(row => row.EventId), rejected);
        Assert.All(expected.Rejected, row =>
        {
            Assert.Equal("invalid_event", row.Code);
            Assert.False(row.Retryable);
        });
    }

    private sealed class Receiver
    {
        private readonly Dictionary<(string Instance, string Collection), SortedDictionary<uint, SbomSnapshot>> _collections = new();
        private readonly HashSet<(string Instance, string Collection)> _completed = new();

        public Dictionary<string, Finding> Findings { get; } = new(StringComparer.Ordinal);

        public SbomSnapshot[]? Inventory { get; private set; }

        public string[] Accept(IMessage request)
        {
            var rejected = new List<string>();
            if (request is ExportFindingsRequest findings)
            {
                foreach (var finding in findings.Findings)
                {
                    try
                    {
                        SecurityWireValidation.ValidateFinding(finding);
                        if (Findings.TryGetValue(finding.EventId, out var previous))
                        {
                            if (!previous.Equals(finding))
                            {
                                rejected.Add(finding.EventId);
                            }
                        }
                        else
                        {
                            Findings.Add(finding.EventId, finding.Clone());
                        }
                    }
                    catch (InvalidOperationException)
                    {
                        rejected.Add(finding.EventId);
                    }
                }
            }
            else
            {
                var snapshot = ((PublishSbomRequest)request).Snapshot;
                try
                {
                    SecurityWireValidation.ValidateSnapshot(snapshot);
                    var key = (snapshot.InstanceId, snapshot.CollectionId);
                    if (!_collections.TryGetValue(key, out var parts))
                    {
                        parts = new SortedDictionary<uint, SbomSnapshot>();
                        _collections.Add(key, parts);
                    }

                    var index = snapshot.HasPartIndex ? snapshot.PartIndex : 0;
                    if (parts.Count > 0 && !Metadata(parts.Values.First()).Equals(Metadata(snapshot)))
                    {
                        throw new InvalidOperationException("inconsistent_collection_metadata");
                    }

                    if (parts.TryGetValue(index, out var previous) && !previous.Equals(snapshot))
                    {
                        throw new InvalidOperationException("conflicting_duplicate_part");
                    }

                    parts[index] = snapshot.Clone();
                    var count = snapshot.HasPartCount ? snapshot.PartCount : 1;
                    if (parts.Count == count)
                    {
                        if (SnapshotHash.Compute(parts.Values.SelectMany(part => part.Dependencies)) != snapshot.SnapshotHash)
                        {
                            throw new InvalidOperationException("invalid_snapshot_hash");
                        }

                        if (_completed.Add(key) && (Inventory is null || snapshot.TimeUnixNano >= Inventory[0].TimeUnixNano))
                        {
                            Inventory = parts.Values.Select(part => part.Clone()).ToArray();
                        }
                    }
                }
                catch (InvalidOperationException)
                {
                    rejected.Add(snapshot.EventId);
                }
            }

            return rejected.ToArray();
        }

        private static SbomSnapshot Metadata(SbomSnapshot snapshot)
        {
            var result = snapshot.Clone();
            result.EventId = string.Empty;
            result.Dependencies.Clear();
            if (result.HasPartIndex)
            {
                result.PartIndex = 0;
            }

            return result;
        }
    }
}
