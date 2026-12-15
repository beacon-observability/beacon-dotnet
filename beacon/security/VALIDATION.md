# Security wire candidate validation

<!-- cspell:words protoc oneofs GHSA jhxf Pkcs -->

## Scope and immutable inputs

Local verification on 2026-12-11, Linux x64, against main
`bcbc5fb89932c69a9dc3fef12bdec24a62a44564`. Implementation is on a separate
feature branch; no release or merge is performed. Spec is
`461017d278b84062f3c3f52d3668768b3f011072`, protoc 36.2,
Google.Protobuf 3.36.2 and managed Grpc.Net.Client 2.85.0.
SDKs 10.0.405 and 11.0.101 provide runtimes 10.0.16 and 11.0.1.
Historical .NET 8/9 evidence is not reused as candidate acceptance.

## Issue 45 checklist results

“Passed” below refers to the local level described, not platform CI that has not
run or
backend release certification. Test receivers interpret actual protobuf
messages;
the state adapter is test infrastructure and is not shipped as receiver storage.

| # | Acceptance area | Local result and evidence |
| --- | --- | --- |
| 1 | Pin, generation, installable inputs | Passed: all input/generated digests, protoc regeneration, checkout conversion mutation tests, ZIP contract check and managed NuGet packing. No runtime compiler dependency. |
| 2 | 33 request fixtures | Passed: known-field decode, .NET encode/decode, negative semantic checks. Cross-language bytes need not match. |
| 3 | Presence and additive fields | Passed: required empty messages, optional zero/empty hashes, oneofs, unknown fields and empty array positions. |
| 4 | Existing finding semantics | Passed: fingerprint v1 and existing model tests; native file/SQL/HTTP/process and no_evidence cases; unavailable analysis maps to unknown. |
| 5 | Time and original Trace | Passed: exact 9-digit long nanoseconds, stable retries; native concurrent requests and original server/child correlation assertions. Native DateTime retains 100-ns resolution. |
| 6 | Final Resource and privacy | Passed for SDK on/off paths and typed Resource mapping; both signals omit command lines without mutating the original. No new public/plugin precedence rule. External custom SDK deployment still needs its own acceptance. |
| 7 | Snapshot hash | Passed: all 11 valid and 5 invalid shared inputs, including strict Unicode, duplicates, escaping and empty lists. |
| 8 | Partial success | Passed: 5 shared fixtures, malformed count/duplicate/foreign IDs, actual subset retry with unchanged events. |
| 9 | Dedicated transports / Logs independence | Passed: real HTTP/gRPC for both signals, native HTTP with Logs disabled; deleted Security Logs emitter. Ordinary Trace/Logs/metrics packaged tests pass. |
| 10 | Canonical settings | Passed: defaults, independent endpoints/gates, header encoding, malformed configuration, no OTLP fallback; local diagnostics stay independent. |
| 11 | Auth, compression, TLS and replies | Passed on modern Linux: gzip/none, PEM CA/mTLS, bad trust/missing client, bounded bodies, invalid protobuf/media/partial replies. Framework TLS gates remain. |
| 12 | Attempts, hints, quota and size | Passed: actual HTTP503 send counts with max_attempts 1/2, positive 429/503 hints, per-event retries, gRPC quota versus explicit size splitting. |
| 13 | Absolute budgets | Passed: stalled TLS/headers and trickling bodies, total retry hints and bounded shutdown. OS DNS/connect cancellation remains cooperative; this is not an OS-level cancellation certification. |
| 14 | Queue bounds and independence | Passed: in-flight event/byte accounting, priority reserve, 2000 rejected admissions under a stalled send, bounded large-Resource preflight allocation, independent stalled SBOM, complete envelope limits. |
| 15 | Inventory lifecycle / partitioning | Passed: first/change/due/failure/empty existing tests, immutable multipart identity/hash, paired fields and atomic rejection of all parts when capacity is insufficient. |
| 16 | Local/remote failure isolation | Passed: fresh local inventory under remote byte failure; real native application with a broken local output directory still exports findings. Retained local format tests pass. |
| 17 | Shutdown and ownership | Passed: shared close deadline, cancellation, accepted versus abandoned accounting once, owned transport cleanup; application providers are left to their existing lifecycle. |
| 18 | Self-instrumentation and request state | Passed: worker AsyncLocal/Activity isolation, I/O suppression and native concurrent request assertions. No Security exporter spans among the four recorded application spans in the live probe. |
| 19 | Receiver state scenarios | Passed: all 10 scenarios, .NET encoded requests and inventory comparison after every step. |
| 20 | Current runtime / Framework gates | Passed for .NET 10/11 on Linux x64. Framework cross-compilation now passes after the CI follow-up below; Windows/native/AppDomain runtime support is not certified. |
| 21 | Build, deployment and platform checks | Local BuildTracer, analyzers, core/integration tests, ZIP and managed NuGet packing pass. Full cross-platform NuGet deployment and Windows/macOS/other architectures require CI; CI was not awaited. |
| 22 | Size, hot path, startup and backlog | Narrow local comparison below; bounded backlog tests pass. Not a production load/SLO or sustained-RSS certification. |
| 23 | DataKit and searchable center | DataKit ACK and successful forward counters confirmed. Center lookup remains empty; this acceptance item is open. Exact IDs/window and credential-free evidence are in the linked owl report. |
| 24 | Migration and evidence | Passed: canonical configuration, capability gates, rollback guide and this scoped validation record. |

## Reproduction

Use the SDK selected by global.json (11.0.100 with feature roll-forward; local
11.0.101), plus the declared .NET 10/11 runtimes.

```sh
./build.sh BuildTracer
PROTOC=/path/to/protoc bash beacon/scripts/generate-security-wire.sh --check
bash beacon/scripts/check-security-contract.test.sh
bash beacon/scripts/package.test.sh
for framework in net10.0 net11.0; do
  dotnet test test/OpenTelemetry.AutoInstrumentation.Tests -c Release -f "$framework"
  dotnet build test/test-applications/integrations/TestApplication.MinimalApi \
    -c Release -f "$framework" -p:Platform=x64
  dotnet build test/test-applications/integrations/TestApplication.Smoke \
    -c Release -f "$framework" -p:Platform=x64
  dotnet test test/IntegrationTests -c Release -f "$framework" -p:Platform=x64 \
    --filter FullyQualifiedName~Security
done
```

Pack with `beacon/scripts/package.sh`; extract the actual ZIP and set
`BEACON_TEST_TRACER_HOME` to that directory to repeat installed-artifact tests.
The managed NuGet package is also packed using the runtime project; this alone
is not acceptance of the complete multi-platform NuGet installation bundle.

## Local counts

| Verification | .NET 10 | .NET 11 |
| --- | ---: | ---: |
| Full core managed tests passed | 1196 | 1198 |
| Core tests skipped by existing FrameworkDistroTests gate | 0 | 2 |
| Security tests within that core suite | 218 | 218 |
| Actual ZIP: native Security plus ordinary signals | 41 | 41 |
| Application-owned protobuf/gRPC, startup-hook RPC tests | 2 | 2 |

BuildTracer, protobuf regeneration, contract/checkout mutation tests, packaging
checks, managed NuGet packing, changed-file format/analyzers, Markdown lint and
spelling checks pass. The application dependency probe uses its own
Google.Protobuf 3.36.2 and Grpc.Net.Client 2.85.0 and exercises a real RPC and
metadata capture with Security initialized and remote export disabled.
This verifies that combination; it is not an all-version NuGet certification.

The ZIP evidence below applies only to implementation commit
`21cc9f0b1634ef24a012b09cabb43d6006fb5e2b`. Later changes include transport,
Windows certificate handling, Resource filtering and size-retry behavior. Rebuild
and repeat the installed-package checks for the final commit before release.
Raw benchmark dirty flags
include the SDK patch-version generator stamp and pending evidence documents;
the baseline implementation itself is unchanged.

## Baseline comparison

Same host, SDK and application, three alternating-order runs of 500 requests per
profile using `beacon/scripts/benchmark-security.py`. This small probe excludes
startup, JIT warmup, SBOM, remote I/O and local files. Values are medians.

| Profile / metric | Baseline | Candidate |
| --- | ---: | ---: |
| Security off: allocated bytes / 500 requests | 2865504 | 2847440 |
| Security off: p95 request ms | 0.1271 | 0.1177 |
| Security on, Logs off: allocated bytes / 500 requests | 11945864 | 11957568 |
| Security on, Logs off: p95 request ms | 0.2276 | 0.2236 |
| Security on, Logs on, exporter none: allocated bytes / 500 | 44254392 | 11950008 |
| Security on, Logs on, exporter none: p95 request ms | 0.7421 | 0.2294 |

An immediately exiting Smoke Main with Security and ordinary signals disabled,
one warmup and five alternating samples per build, measured process start
through
Agent bootstrap **and shutdown**: baseline 329.04 ms, candidate 326.29 ms
median.
This is not isolated startup time. Host/JIT noise prevents an SLO conclusion;
the narrow disabled-mode sample did not show material allocation/latency change.
The old Logs-enabled profile used the removed Security Logs path; its reduction
is not a comparison of equal remote network workloads.

New modern managed dependency files are Grpc.Core.Api.dll (70296 bytes),
Grpc.Net.Client.dll (360088) and Grpc.Net.Common.dll (22168), 452552 bytes
total.
Google.Protobuf already existed in the distribution and is now a deliberate
shared direct reference. No native gRPC/TLS stack is added.

| ZIP comparison, same build tooling | Baseline | Candidate |
| --- | ---: | ---: |
| Compressed bytes | 22521514 | 22876185 |
| MiB | 21.478 | 21.816 |

Increase: 354671 bytes (346.36 KiB, 1.57%). The ZIP includes
native debug symbols in both builds. New managed networking libraries total
452552 bytes; remaining changes include generated codecs, managed code/symbols
and the pinned contract inputs/migration guide.

Candidate ZIP SHA-256:
`e593e0b76e44b029fd20a27e3abaabfaea22b318ffd4ad3105133ffd93716470`.

Raw local samples and artifact digests:
[baseline](validation/baseline-performance.json),
[candidate](validation/candidate-performance.json) and
[startup](validation/startup-performance.json). Synthetic backlog tests include
2000 rejected ordinary admissions and a large-Resource preflight that stops
within an 8-MiB allocation assertion before cloning all 256 prospective parts.
The queue byte setting bounds retained protobuf envelopes, not exact managed
RSS.

## Open gates

- Framework restore originally hit NU1903 for transitive System.Text.Json
  10.0.0, reproduced on unchanged bcbc5fb8. The CI follow-up below repairs that
  dependency and passes net462 cross-compilation. Actual Windows runtime/hook
  acceptance remains separate; gRPC/custom PEM TLS remain disabled on Framework.
- Linux tests do not certify Windows/macOS/ARM, Framework hook/AppDomain
  behavior,
  AOT, or complete NuGet self-contained/framework-dependent deployment matrices.
- A successful DataKit response/forward does not establish searchable backend
  acceptance. See [live center evidence](../../owl-reports/dotnet-wire-v1.md).
- CI results will be available on the PR; this task does not wait for them or
  merge.

## CI repair follow-up (2026-12-11)

Run 48743948266 failed before tests: Linux compiled CustomSdk with a vulnerable
System.Text.Json 11.0.0 dependency; Windows Bootstrapper restore reached the
Framework runtime dependency on 10.0.0. Both original restore failures were
reproduced locally. The official advisories GHSA-jhxf-6qff-p2jg and
GHSA-mr7c-36pq-2g89 identify 11.0.1 as the first safe 11.x version.

The shared central version now pins 11.0.1, with explicit references on the
Framework runtime and Hosting/SignalR-based test applications. The generated Framework
distribution list is refreshed for the required AsyncInterfaces, Pipelines and
Encodings.Web 11.0.1 companions. CI SDKs are 10.0.405 / 11.0.101, which carry
patched runtime versions 10.0.16 / 11.0.1. NuGet audit stays enabled at all levels.

The follow-up also fixes Framework compiler diagnostics in endpoint null checks
and the HTTP-only factory return type. Invalid URL coverage includes an empty
HTTP authority. Local net462 cross-compilation passes with zero warnings/errors;
this does not establish actual Windows execution or new Framework transport
support.

The original Linux CI command now passes locally, including its complete
application-version compilation stage and all 1197 .NET 10 core tests. The
.NET 11 core suite passes 1199 tests
with the same two existing FrameworkDistroTests skips; its Security subset
passes 219 tests. Protobuf regeneration, contract digests and native/managed
version alignment checks pass. Windows execution remains delegated to CI.

The full matrix also exposes a CoreWCF dependency on
Microsoft.Bcl.Cryptography 10.0.2 under
GHSA-jhxf-6qff-p2jg. Its test application now explicitly uses the first safe
10.x version, 10.0.16, while leaving unrelated package versions unchanged.

## Windows restore follow-up (2026-12-11)

Run 48750324091 passes Linux, macOS Security and CentOS 7 native checks.
Windows restore reaches a further dependency gap in IntegrationTests:
System.Security.Cryptography.Pkcs 11.0.0 requests Microsoft.Bcl.Cryptography
11.0.0 for net462. The 10.x constraint used by the CoreWCF application does
not override that unreferenced 11.x dependency.

The original Windows-conditioned IntegrationTests restore fails locally with
NU1903 before the fix. IntegrationTests and NuGetPackagesTests now explicitly
reference the first safe Framework patch, 11.0.1, through a target-specific
central version. Their modern net10.0/net11.0 dependency graphs remain on the
existing 9.0.21 package; CoreWCF retains its safe 10.0.16 constraint.
The SQL Client fixture uses the same Framework PKCS chain and receives the
same explicit safe cryptography reference. Both Windows-conditioned restores
and both test-project net462 cross-compilations pass after the fix. Full
Windows execution and MSI validation remain CI gates.
NuGet audit and warnings-as-errors remain enabled.

The Windows-conditioned full restore additionally identifies Azure and Elasticsearch
Framework dependencies on vulnerable System.Text.Json 10.0.3 / 10.0.0. Both
fixtures now reference the existing shared safe JSON version on Framework only.

With these fixes, the repository Restore target passes locally using Windows
TFM conditions, and the .NET 10 core suite still passes all 1197 tests. The
restore check runs on Linux: actual Windows-only legacy tooling, native builds
and MSI execution remain covered by the remote Windows jobs.
