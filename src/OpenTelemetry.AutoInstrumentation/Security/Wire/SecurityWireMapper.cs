// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Collections;
using System.Globalization;
using System.Text.RegularExpressions;
using Beacon.Security.V1;
using Google.Protobuf;
using SdkResource = OpenTelemetry.Resources.Resource;
using Wire = Beacon.Security.V1;

namespace OpenTelemetry.AutoInstrumentation.Security;

internal static class SecurityWireMapper
{
    private const long UnixEpochTicks = 621355968000000000L;
    private static readonly Regex UnsafeUrl = new(@"://\S*[?@]", RegexOptions.CultureInvariant);
    private static readonly Regex SensitiveKey = new(
        @"^process\.(command|command_args|command_line|owner)$|api[._-]?key|password|token|secret|credential|authorization",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static string Version
    {
        get
        {
            var version = AutoInstrumentationVersion.Version;
            var marker = version.IndexOf("-beacon.", StringComparison.Ordinal);
            return marker < 0 ? version : version.Substring(marker + 8);
        }
    }

    public static ExportContext Context(SdkResource resource)
    {
        var result = new ExportContext
        {
            Producer = new ProducerInfo
            {
                Language = "dotnet",
                LanguageVersion = Environment.Version.ToString(),
                Implementation = "beacon-dotnet",
                ImplementationVersion = Version,
            },
            Resource = new Wire.Resource(),
            Scope = new InstrumentationScope { Name = "io.beacon.security", Version = Version },
        };
        foreach (var pair in resource.Attributes)
        {
            if (!SensitiveKey.IsMatch(pair.Key))
            {
                result.Resource.Attributes.Add(new KeyValue { Key = pair.Key, Value = Attribute(pair.Value) });
            }
        }

        return result;
    }

    public static long Nanoseconds(DateTime value) => checked((value.ToUniversalTime().Ticks - UnixEpochTicks) * 100);

    public static AttributeValue Attribute(object? value)
    {
        var result = new AttributeValue();
        switch (value)
        {
            case null:
                break;
            case string text:
                result.StringValue = UnsafeUrl.IsMatch(text) ? "[REDACTED]" : text;
                break;
            case bool flag:
                result.BoolValue = flag;
                break;
            case byte[] bytes:
                result.BytesValue = ByteString.CopyFrom(bytes);
                break;
            case float or double:
                result.DoubleValue = Convert.ToDouble(value, CultureInfo.InvariantCulture);
                break;
            case sbyte or byte or short or ushort or int or uint or long or ulong:
                result.IntValue = Convert.ToInt64(value, CultureInfo.InvariantCulture);
                break;
            case IDictionary dictionary:
                result.KvlistValue = new KeyValueList();
                foreach (DictionaryEntry pair in dictionary)
                {
                    if (pair.Key is not string key)
                    {
                        throw new InvalidOperationException("invalid_resource_key");
                    }

                    result.KvlistValue.Values.Add(new KeyValue { Key = key, Value = Attribute(pair.Value) });
                }

                break;
            case IEnumerable array:
                result.ArrayValue = new ArrayValue();
                foreach (var item in array)
                {
                    result.ArrayValue.Values.Add(Attribute(item));
                }

                break;
            default:
                throw new InvalidOperationException("invalid_resource_value");
        }

        return result;
    }

    public static Finding Finding(RequestFindings.Observation observation, bool complete, RequestDetails? request)
    {
        var finding = new Finding
        {
            EventId = observation.OccurrenceId,
            TimeUnixNano = Nanoseconds(observation.ObservedAt),
            InstanceId = SecurityIdentity.InstanceId,
            FindingId = observation.FindingId,
            FingerprintVersion = 1,
            Rule = observation.Rule,
            Precision = "exact",
            AttackEvidence = Attack(observation.Evidence),
            Sink = new SinkContext
            {
                Function = observation.Sink.Function,
                Role = observation.Sink.Role,
                Location = observation.Sink.Location,
                Operation = observation.Sink.Operation,
                PathRole = observation.Sink.PathRole,
                InputPart = observation.Sink.InputPart,
            },
            Coverage = new Coverage { EvidenceSampled = true, CollectionComplete = complete },
            Evidence = new Evidence(),
        };
        finding.Coverage.CoverageGaps.Add("query_sources_and_string_concat_only");
        if (request is not null)
        {
            finding.Request = new Wire.RequestContext
            {
                Method = request.Method ?? string.Empty,
                Route = request.Route ?? string.Empty,
                ErrorType = request.ErrorType ?? string.Empty,
            };
            if (request.StatusCode.HasValue)
            {
                finding.Request.StatusCode = request.StatusCode.Value;
            }
        }

        if (observation.Trace is { } trace)
        {
            finding.Trace = new TraceContext
            {
                TraceId = trace.TraceId.ToHexString(),
                SpanId = trace.CurrentSpanId.ToHexString(),
                TraceFlags = (uint)trace.Flags,
            };
        }

        foreach (var source in observation.Ranges.Select(range => range.Source).GroupBy(source => source.Id, StringComparer.Ordinal).Select(group => group.First()))
        {
            finding.Evidence.Sources.Add(new Source
            {
                Id = source.Id,
                Type = source.Type,
                Name = source.Name,
                Location = source.Location,
                ValueType = "string",
                ValueLength = checked((uint)source.ValueLength),
            });
        }

        foreach (var range in observation.Ranges)
        {
            finding.Evidence.Ranges.Add(new EvidenceRange
            {
                SourceId = range.Source.Id,
                Start = checked((ulong)range.Start),
                End = checked((ulong)range.End),
                Exact = true,
                Unit = "utf16_code_unit",
            });
        }

        SecurityWireValidation.ValidateFinding(finding);
        return finding;
    }

    public static IReadOnlyList<PublishSbomRequest> Snapshots(RuntimeInventory.Dependency[] dependencies, string instanceId, DateTime observedAt, DateTime? startedAt, long? uptime, ExportContext context, int maxBytes, int maxParts, long maxCollectionBytes)
    {
        var components = dependencies.Select(row => new Component { Name = row.Name, Version = row.Version }).ToArray();
        var snapshot = new SbomSnapshot
        {
            EventId = Guid.NewGuid().ToString("D"),
            CollectionId = Guid.NewGuid().ToString("D"),
            TimeUnixNano = Nanoseconds(observedAt),
            InstanceId = instanceId,
            SnapshotHash = SnapshotHash.Compute(components),
        };
        if (startedAt.HasValue)
        {
            snapshot.StartedAtUnixNano = Nanoseconds(startedAt.Value);
        }

        if (uptime.HasValue)
        {
            snapshot.UptimeMs = checked((ulong)Math.Max(0, uptime.Value));
        }

        snapshot.Dependencies.Add(components);
        var whole = new PublishSbomRequest { Context = context.Clone(), Snapshot = snapshot };
        if (whole.CalculateSize() <= maxBytes)
        {
            if (maxParts < 1 || whole.CalculateSize() > maxCollectionBytes)
            {
                throw new InvalidOperationException("snapshot_exceeds_admission_budget");
            }

            SecurityWireValidation.Validate(whole);
            return [whole];
        }

        snapshot.Dependencies.Clear();
        snapshot.PartIndex = uint.MaxValue - 1;
        snapshot.PartCount = uint.MaxValue;
        var parts = new List<PublishSbomRequest>();
        long collectionBytes = 0;
        void KeepPart(PublishSbomRequest part)
        {
            var bytes = part.CalculateSize();
            if (parts.Count >= maxParts || bytes > maxCollectionBytes - collectionBytes)
            {
                throw new InvalidOperationException("snapshot_exceeds_admission_budget");
            }

            collectionBytes += bytes;
            parts.Add(part);
        }

        var current = whole.Clone();
        foreach (var component in components)
        {
            current.Snapshot.Dependencies.Add(component);
            if (current.CalculateSize() <= maxBytes)
            {
                continue;
            }

            current.Snapshot.Dependencies.RemoveAt(current.Snapshot.Dependencies.Count - 1);
            if (current.Snapshot.Dependencies.Count == 0)
            {
                throw new InvalidOperationException("snapshot_item_exceeds_wire_budget");
            }

            KeepPart(current);
            current = whole.Clone();
            current.Snapshot.Dependencies.Add(component);
            if (current.CalculateSize() > maxBytes)
            {
                throw new InvalidOperationException("snapshot_item_exceeds_wire_budget");
            }
        }

        KeepPart(current);
        if (parts.Count < 2)
        {
            throw new InvalidOperationException("snapshot_envelope_exceeds_wire_budget");
        }

        for (var index = 0; index < parts.Count; index++)
        {
            var part = parts[index].Snapshot;
            part.EventId = Guid.NewGuid().ToString("D");
            part.PartIndex = (uint)index;
            part.PartCount = (uint)parts.Count;
            SecurityWireValidation.Validate(parts[index]);
        }

        return parts;
    }

    private static AttackEvidence Attack(RequestFindings.AttackEvidence? evidence)
    {
        if (evidence is null)
        {
            return new AttackEvidence { Status = "unknown", Reason = "analysis_unavailable" };
        }

        return new AttackEvidence
        {
            Status = evidence.Status switch
            {
                RequestFindings.EvidenceStatus.Unknown => "unknown",
                RequestFindings.EvidenceStatus.NoEvidence => "no_evidence",
                RequestFindings.EvidenceStatus.Suspected => "suspected",
                _ => throw new InvalidOperationException("invalid_attack_evidence"),
            },
            Reason = evidence.Reason,
        };
    }
}
