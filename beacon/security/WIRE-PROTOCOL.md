# Security protobuf wire v1

<!-- cspell:words PROTOC protoc MILLIS retryable canonicalizer -->

## Contract and generation

The authoritative contract is beacon-spec commit
`461017d278b84062f3c3f52d3668768b3f011072`, vendored under `wire-spec`.
`spec.lock.json` records every input and generated digest. Run
`PROTOC=/path/to/protoc bash beacon/scripts/generate-security-wire.sh --check`
with protoc **36.2**. Google.Protobuf **3.36.2** is a direct shared runtime
dependency;
protoc and code generators are build-only. Generated internal C# messages use
`Beacon.Security.V1`. gRPC method names and message codecs come from their
generated descriptors through public Grpc.Net.Client APIs.

The online profile is `beacon-security-proto-v1`. Retained diagnostic JSON uses
schema 2 and fingerprint v1, with its original schemas pinned separately.
No diagnostic JSON, OTLP LogRecord wrapper or schema_version field is inserted
into the wire messages.

## Runtime and deployment gates

| Runtime/platform | HTTP | gRPC | TLS/custom CA/mTLS | Native Security hooks |
| --- | --- | --- | --- | --- |
| Linux x64, .NET 10/11 | Implemented | Managed HTTP/2, including h2c | System trust, PEM CA and PEM client key/cert | Candidate tests in VALIDATION.md |
| Other modern .NET platforms | Same managed implementation | Same managed implementation | Same managed implementation | Requires platform CI/runtime validation |
| Windows .NET Framework net462-family | Implemented, platform validation pending | Disabled with local diagnostic | System trust only; custom PEM CA/mTLS disabled | Not certified by this change |
| Native AOT / cross-AppDomain | Not advertised | Not advertised | Not advertised | Not advertised |

Unsupported or invalid transport configuration disables that signal and records
a credential-free Agent warning; local diagnostics remain independent. There is
no gRPC-Web, C-core/native gRPC dependency or insecure certificate bypass.
Framework identity currently has AppDomain-static lifetime; modern .NET uses one
static identity in the Agent load context. A process-wide cross-AppDomain
identity
contract is deferred with Framework hook certification.

## Configuration

Only environment-variable bindings are added. Existing SDK setup and Security
enablement gates remain. No YAML/App.config/public plugin precedence changes are
introduced. The final initialized Trace or metrics provider Resource is reused;
when both are off, the same configured detectors/plugins build one Security
Resource. Scope is `io.beacon.security`; producer is `dotnet`/`beacon-dotnet`.
Security copies preserve typed Resource values and omit `process.command_line`
and `process.command_args` entirely, without mutating the SDK Resource.

| Environment variable | Default | Meaning |
| --- | --- | --- |
| `BEACON_SECURITY_ENABLED` | `false` | Existing Security lifecycle gate. |
| `BEACON_SECURITY_SBOM_ENABLED` | `true` | Existing inventory collection gate. |
| `BEACON_SECURITY_EXPORTER_MODE` | `none` | `none`, `http`, `grpc`. |
| `BEACON_SECURITY_EXPORTER_ENDPOINT` | unset | HTTP base URL or gRPC server authority. |
| `BEACON_SECURITY_FINDINGS_EXPORTER_ENABLED` | `true` | Finding remote signal gate. |
| `BEACON_SECURITY_SBOM_EXPORTER_ENABLED` | `true` | SBOM remote signal gate. |
| `BEACON_SECURITY_FINDINGS_EXPORTER_ENDPOINT` | unset | Full finding HTTP URL or gRPC authority override. |
| `BEACON_SECURITY_SBOM_EXPORTER_ENDPOINT` | unset | Full SBOM HTTP URL or gRPC authority override. |
| `BEACON_SECURITY_EXPORTER_HEADERS` | unset | Comma-separated header pairs; percent-decoded values. |
| `BEACON_SECURITY_EXPORTER_COMPRESSION` | `gzip` | `gzip` or `none`. |
| `BEACON_SECURITY_EXPORTER_TIMEOUT_MS` | `10000` | Absolute attempt timeout, including streamed response body. |
| `BEACON_SECURITY_EXPORTER_TLS_CA_FILE` | unset | PEM trusted roots on modern .NET. |
| `BEACON_SECURITY_EXPORTER_TLS_CERT_FILE` | unset | PEM mTLS client certificate, paired with key. |
| `BEACON_SECURITY_EXPORTER_TLS_KEY_FILE` | unset | PEM mTLS private key, paired with certificate. |
| `BEACON_SECURITY_EXPORTER_RETRY_MAX_ATTEMPTS` | `5` | Total attempts per event, including the first. |
| `BEACON_SECURITY_EXPORTER_RETRY_MAX_ELAPSED_MS` | `30000` | Delivery budget including attempts and waits. |
| `BEACON_SECURITY_EXPORTER_RETRY_INITIAL_BACKOFF_MS` | `200` | Initial jittered delay. |
| `BEACON_SECURITY_EXPORTER_RETRY_MAX_BACKOFF_MS` | `10000` | Backoff ceiling; explicit receiver hints are honored. |
| `BEACON_SECURITY_EXPORTER_BATCH_MAX_EVENTS` | `1000` | Finding events per request, capped at 1000. |
| `BEACON_SECURITY_EXPORTER_BATCH_MAX_BYTES` | `1048576` | Complete uncompressed request envelope limit, both signals. |
| `BEACON_SECURITY_EXPORTER_BATCH_FLUSH_INTERVAL_MS` | `5000` | Maximum finding batching delay. |
| `BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED` | `false` | Include no_evidence findings in both outputs. |
| `BEACON_SECURITY_SBOM_REFRESH_SECONDS` | `300` | Delay after a completed collection. |
| `BEACON_SECURITY_SBOM_RESEND_INTERVAL_SECONDS` | `1800` | Unchanged successful inventory resend interval. |
| `BEACON_SECURITY_LOCAL_OUTPUT_ENABLED` | `false` | Existing asynchronous diagnostic files. |
| `BEACON_SECURITY_OUTPUT` | temp/beacon-security | Existing per-instance snapshot directory root. |
| `BEACON_SECURITY_EVIDENCE_FILE` | unset | Optional rotated finding JSONL output. |

.NET-specific bounded-queue controls are `BEACON_SECURITY_EXPORTER_QUEUE_SIZE`
(default 1024 findings / 256 SBOM parts) and
`BEACON_SECURITY_EXPORTER_QUEUE_MAX_BYTES` (8 MiB per signal). Pending includes
in-flight work. Suspected findings have 128 additional reserved event slots and
access to the reserved final eighth of queue bytes; all entries still obey the
byte ceiling. `BEACON_SECURITY_EXPORT_CLOSE_TIMEOUT_MILLIS` defaults to 3000 and
bounds the combined final drain. Positive integer transport values are strict;
existing invalid refresh/resend settings continue to use their documented defaults.

Header values accept printable ASCII and retain literal `+`; encode a comma as
`%2C`. Duplicate names,
transport-reserved names, control characters and malformed escapes are rejected.
Use header authentication, never URL credentials. gRPC endpoints have no path;
HTTP signal overrides are already complete routes. An unset endpoint disables
remote delivery; no `OTEL_EXPORTER_OTLP_*` or Logs fallback is used.

On Windows, modern .NET imports the PEM client key into the current user's
key store for the lifetime of the transport. The service account needs access
to that store. The Agent clears the temporary import buffer and releases the
key when it disposes the certificate.

Example with a protocol-capable local receiver:

```sh
export BEACON_SECURITY_ENABLED=true
export BEACON_SECURITY_EXPORTER_MODE=http
export BEACON_SECURITY_EXPORTER_ENDPOINT=http://127.0.0.1:9529
export OTEL_DOTNET_AUTO_LOGS_ENABLED=false
export OTEL_LOGS_EXPORTER=none
# Start the application using its normal Agent installation/startup hook.
```

The base URL receives `/v1/security/findings` and `/v1/security/sbom/snapshots`.
gRPC invokes `beacon.security.v1.SecurityExportService/ExportFindings` and
`beacon.security.v1.SecurityExportService/PublishSbom`. A generic OTLP Collector
does
not automatically implement these methods/routes.

## Delivery and ownership

Each signal owns a bounded queue, worker and transport. Admission deep-clones
messages and freezes identity/time. Workers suppress request ExecutionContext
and instrumentation; request completion never waits on network I/O. No application
provider/client is disposed. HTTP disables redirects, cookies and automatic
response decompression; gzip decoding is explicit and bounded at 1 MiB compressed
and decompressed. HTTP 200 requires protobuf media and a valid typed response.

Missing partial_success accepts the request. Counts, unique rejection IDs and
request membership must validate before any acceptance. Only explicit retryable
rejections are retried with original IDs/content. HTTP 429/503 and retryable gRPC
statuses back off with receiver hints and jitter. An explicit request-size failure
splits a finding batch within original attempt/time limits; quota exhaustion does
not masquerade as a size failure. A lone oversized event/part is dropped and
counted. SBOM preflight partitions the complete frozen collection atomically;
a receiver with a lower limit requires lowering the configured producer limit.

Timeouts cover connection, TLS, request and response including trickling bodies.
Cancellation is cooperative in the OS HTTP stack; the closing caller stops
admission and aborts at one monotonic deadline. Outstanding entries are counted
once, even if an eventual worker completion races shutdown. Agent warnings
summarize losses without payloads or header/endpoint secrets. Delivery counters
are internal diagnostics, not a new OTLP metrics stream.

SBOM hashing is a separate strict UTF-8 canonicalizer, preserving duplicates and
optional empty hashes. Every part carries the complete-list SHA-256, collection
identity/time and independent stable event identity. Empty complete inventories
replace old state; failed scans publish no replacement. Queue admission advances
the scan resend baseline; it does not prove backend receipt. Local inventory is
encoded independently on each successful scan, including when remote batching
fails. Existing file schemas, rotation and local writer bounds are unchanged.

## Migration and rollback

1. Deploy a receiver supporting the pinned protocol and configure its auth/TLS.
2. Set the independent Security mode/endpoint and test with a new service/run ID.
3. Check exact event/collection IDs, complete SBOM hash, original Trace links and
   backend search separately from queue admission and transport ACK.
4. Keep ordinary OTLP signal settings for ordinary telemetry. No Security
   dual-writing to Logs is performed.
5. To stop remote Security export, set mode `none`; separately opt-in diagnostic
   files continue. To restore the historical Logs wire, roll back the Agent
   package and its previous configuration together. Changing OTEL_LOGS_EXPORTER
   on this candidate does not restore the removed Security Logs transport.
