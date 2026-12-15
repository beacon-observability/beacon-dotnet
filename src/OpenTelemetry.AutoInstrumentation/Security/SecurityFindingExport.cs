// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

namespace OpenTelemetry.AutoInstrumentation.Security;

internal static class SecurityFindingExport
{
    public static bool ShouldExport(RequestFindings.EvidenceStatus status, bool includeNoEvidence) => includeNoEvidence || status != RequestFindings.EvidenceStatus.NoEvidence;

    public static void Complete(SecurityRequestContext scope, Exception? exception = null)
    {
        var observations = scope.Findings.Close();
        scope.Taint.Close();
        var complete = scope.Taint.Complete && scope.Findings.Complete;
        if (observations.Length == 0)
        {
            scope.Dispose();
            return;
        }

        RequestDetails? request;
        try
        {
            request = scope.RequestDetailsProvider?.Invoke(exception);
        }
        catch (Exception)
        {
            request = null;
        }

        scope.Dispose();

        try
        {
            var exporter = Instrumentation.SecurityRemoteExporter;
            var localOutput = Instrumentation.LocalSecurityOutput;
            if (exporter?.FindingsEnabled != true && localOutput is null)
            {
                return;
            }

            foreach (var observation in observations)
            {
                if (!ShouldExport(observation.Evidence?.Status ?? RequestFindings.EvidenceStatus.Unknown, SecurityRuntime.ReadBoolean(Environment.GetEnvironmentVariable, "BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED", false)))
                {
                    continue;
                }

                // Local diagnostic encoding and wire projection have separate failure budgets.
                try
                {
                    if (localOutput is not null)
                    {
                        var json = FindingEvent.Encode(observation, complete, request: request);
                        if (json is not null)
                        {
                            localOutput.PublishFinding(json);
                        }
                    }
                }
                catch (Exception)
                {
                    // A local diagnostic failure must not suppress remote delivery.
                }

                try
                {
                    if (exporter?.FindingsEnabled == true)
                    {
                        exporter.EmitFinding(SecurityWireMapper.Finding(observation, complete, request));
                    }
                }
                catch (Exception)
                {
                    // A wire failure must not suppress later local snapshots.
                }
            }
        }
        catch (Exception)
        {
            // Export is best effort. Never affect the application's response or exception.
        }
    }

    internal static bool ShouldExport(RequestFindings.EvidenceStatus status, string? setting)
    {
        return ShouldExport(status, bool.TryParse(setting, out var enabled) && enabled);
    }
}
