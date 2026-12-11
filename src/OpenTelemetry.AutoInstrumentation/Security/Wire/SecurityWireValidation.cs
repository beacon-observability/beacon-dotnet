// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Text.RegularExpressions;
using Beacon.Security.V1;
using Google.Protobuf;

namespace OpenTelemetry.AutoInstrumentation.Security;

internal static class SecurityWireValidation
{
    private static readonly Regex HashPattern = new("^[0-9a-f]{64}$", RegexOptions.CultureInvariant);
    private static readonly Regex TracePattern = new("^[0-9a-f]{32}$", RegexOptions.CultureInvariant);
    private static readonly Regex SpanPattern = new("^[0-9a-f]{16}$", RegexOptions.CultureInvariant);

    public static void Validate(IMessage request)
    {
        if (request is ExportFindingsRequest findings)
        {
            Require(findings.Context?.Resource is not null && findings.Findings.Count > 0);
            Require(findings.Findings.Select(row => row.InstanceId).Distinct(StringComparer.Ordinal).Count() == 1);
            foreach (var finding in findings.Findings)
            {
                ValidateFinding(finding);
            }
        }
        else if (request is PublishSbomRequest sbom)
        {
            Require(sbom.Context?.Resource is not null && sbom.UpdateCase == PublishSbomRequest.UpdateOneofCase.Snapshot);
            ValidateSnapshot(sbom.Snapshot);
        }
        else
        {
            throw new InvalidOperationException("invalid_security_request");
        }
    }

    public static void ValidateFinding(Finding finding)
    {
        Require(!string.IsNullOrEmpty(finding.EventId) && !string.IsNullOrEmpty(finding.InstanceId)
            && !string.IsNullOrEmpty(finding.FindingId) && !string.IsNullOrEmpty(finding.Rule)
            && finding.TimeUnixNano > 0 && finding.FingerprintVersion == 1
            && finding.Sink is not null && finding.Coverage is not null
            && finding.AttackEvidence is not null
            && finding.AttackEvidence.Status is "unknown" or "no_evidence" or "suspected");
        if (finding.Component is not null)
        {
            _ = SnapshotHash.CanonicalBytes([finding.Component]);
        }

        if (finding.Trace is { } trace)
        {
            Require(TracePattern.IsMatch(trace.TraceId) && trace.TraceId.Any(character => character != '0')
                && SpanPattern.IsMatch(trace.SpanId) && trace.SpanId.Any(character => character != '0')
                && trace.TraceFlags <= 255);
        }

        if (finding.Evidence is { } evidence)
        {
            foreach (var range in evidence.Ranges)
            {
                Require((!range.HasEnd || range.End >= range.Start)
                    && range.Unit is "utf16_code_unit" or "unicode_code_point" or "byte");
            }
        }
    }

    public static void ValidateSnapshot(SbomSnapshot snapshot)
    {
        if (snapshot is null)
        {
            throw new InvalidOperationException("invalid_security_snapshot");
        }

        Require(!string.IsNullOrEmpty(snapshot.EventId)
            && !string.IsNullOrEmpty(snapshot.CollectionId) && !string.IsNullOrEmpty(snapshot.InstanceId)
            && snapshot.TimeUnixNano > 0 && HashPattern.IsMatch(snapshot.SnapshotHash)
            && snapshot.HasPartIndex == snapshot.HasPartCount
            && (!snapshot.HasPartCount || (snapshot.PartCount >= 2 && snapshot.PartIndex < snapshot.PartCount))
            && (!snapshot.HasStartedAtUnixNano || snapshot.StartedAtUnixNano > 0));
        var hash = SnapshotHash.Compute(snapshot.Dependencies);
        Require(snapshot.HasPartCount || hash == snapshot.SnapshotHash);
    }

    public static IReadOnlyDictionary<string, RejectedEvent> Rejections(IEnumerable<string> ids, PartialSuccess? partial)
    {
        var result = new Dictionary<string, RejectedEvent>(StringComparer.Ordinal);
        if (partial is null)
        {
            return result;
        }

        var requested = new HashSet<string>(ids, StringComparer.Ordinal);
        Require(partial.RejectedEvents == partial.Rejected.Count && partial.RetryAfterMs >= 0);
        foreach (var row in partial.Rejected)
        {
            Require(requested.Contains(row.EventId) && !result.ContainsKey(row.EventId));
            result.Add(row.EventId, row);
        }

        return result;
    }

    private static void Require(bool valid)
    {
        if (!valid)
        {
            throw new InvalidOperationException("invalid_security_event");
        }
    }
}
