# .NET Security wire live evidence

<!-- cspell:words datakit Guance grpc sbom protoc wksp openway -->

Local evidence collected 2026-12-11 in the user-confirmed production **otel**
workspace `wksp_e3a26806cfd1402a86258743c2ecc6c1`, through the default owl
profile
(gateway `owl-api.guance.com`). DataKit sends to `openway.guance.com`.
No token, API key, authorization header or raw application input is included.

## Result

The actual instrumented .NET application exited successfully. Dedicated HTTP
protobuf requests received HTTP 200 and empty valid typed responses, accepting
2 findings and one complete SBOM according to the response contract. DataKit
forward counters increased consistently with the probe traffic. **Center search
acceptance remains open:** validated SL, CO and T queries returned zero items.
No backend structure/hash/Trace-join certification is inferred from the ACK.

## Build, receiver and absolute window

- Source inputs: implementation subsequently committed as `21cc9f0b`; this live
  run identifies its pre-commit candidate precisely by managed binary digest.
- Managed DLL SHA-256:
  `b55df32ea1b4998f97b5696cb9ef09183676bf4b30ebfaeb53f2e816493ace98`.
- Spec: `461017d278b84062f3c3f52d3668768b3f011072`.
- .NET runtime: 10.0.16; producer `dotnet` / `beacon-dotnet` / 1.1.4.
- DataKit: `2.20.0_iss-3465-new-proto`, commit `f0282b8b9c`.
- Process execution UTC: 2026-12-11T08:05:34.023000+00:00 through
  2026-12-11T08:05:35.484000+00:00.
- Query UTC: 2026-12-11T08:04:34.023000+00:00 through
  2026-12-11T08:08:35.484000+00:00.
- Query milliseconds: 1796976274023 through 1796976515484.
- Service/run: `dotnet-wire-v1-20261211T080534Z`.
- Security instance: `a49570c0-7e2f-49ca-8754-ffa9e621c253`.
- Logs and metrics disabled; ordinary application Trace enabled over OTLP/gRPC.

A loopback-only recording relay forwarded unchanged compressed protobuf bodies
to the existing DataKit HTTP routes. It recorded the actual .NET bytes/response;
protoc decoded those bytes using the pinned schema. It did not manufacture ACKs.
A direct replay of the same test IDs
also returned HTTP 200, application/x-protobuf and empty response bodies for
both routes; those raw ACK properties are recorded in the receipt evidence.

## Findings and expected Trace links

| Event ID | Captured invocation trace_id | Captured invocation span_id |
| --- | --- | --- |
| `b677691c-c311-41cf-b813-1e5707a1df51` | `8a8474e65b72e6ad0e5ec00f33843c3b` | `b95f746777140103` |
| `620cb933-3847-449f-98e3-ffe729327dbf` | `c2993d56ad89fa96c817fcf8f044f300` | `0288af1171ffda33` |

Both are path_traversal flow observations with fingerprint v1 and
unknown/path_boundary_policy_unavailable evidence. The native integration suite
also verifies correlation against actual SDK spans in local interpreting
receivers.
These exact IDs have not been matched to center records.

## SBOM structure

- Event: `ed57b218-53d9-468f-bf1c-18c5bd9bf888`.
- Collection: `64fa802e-c789-44bb-b589-82ad64df0027`.
- Collection time, exact nanoseconds: `1796976334607889800`.
- Complete dependency count: 72.
- Snapshot hash:
  `4b8ba9afda042467810a43011174901017edd3eab4555348449a77348ae049ea`.
- Single complete snapshot; both multipart optional fields absent. Assembly name
  and CLR version are observed; optional identity/artifact digests remain
absent.
- The complete decoded dependency list is saved in
  [expected SBOM](dotnet-wire-v1-expected-sbom.json). An independent strict
UTF-8
  canonical hash of that list matches the .NET producer hash.
- Both Security Resource copies omit process.command_line/process.command_args.

## Queries and inference limits

Tools: owl.data.show_dql_namespace, owl.data.check_dql, owl.data.query. All
handwritten queries were validated before execution, using the same absolute
window. SL/T select the fresh service; CO uses a bounded tracing_service query
because service filtering on that object schema returned DQLFieldNotFound.
The valid replacement query did not have that warning.

All three final results have internal success=true, partial=false,
is_running=false, sample=1, sampling_required=false, has_more=false and zero
items; their reported coverage is unknown. See
[query metadata](dotnet-wire-v1-query-summary.json). Earlier broad SL queries
for
the first run were also empty. Empty successful queries do not identify the
cause.

[Receipt evidence](dotnet-wire-v1-receipt.json) contains raw-request
IDs/lengths,
empty response bytes and sanitized cumulative DataKit counters. The counter
interval spans two additional probe runs after the first measurement: successful
security_logging, custom_object and tracing counts increased by
4, 2 and
8, matching 2 findings/1 SBOM/4 spans per run. These
counters have no event-ID labels and therefore do not establish exact-ID center
acceptance. The space was reconfirmed by the user during the test.

The remaining check is to locate the exact IDs above in the center and compare
stored fields, complete dependencies/hash, times and Trace joins. Current
evidence
places successful receipt/forward before an unresolved write/query boundary;
its underlying cause is undetermined. DataKit configuration was left unchanged.
