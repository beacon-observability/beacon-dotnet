# Beacon Security for .NET (experimental)

Online findings and runtime SBOM use the dedicated `beacon.security.v1`
protobuf contract pinned at beacon-spec `461017d278b84062f3c3f52d3668768b3f011072`.
Security defaults to off; remote export additionally defaults to `none`.
Ordinary OTLP Logs settings do not enable or configure this exporter.

- [Wire configuration, runtime gates and migration](WIRE-PROTOCOL.md)
- [Candidate validation and remaining platform/backend gates](VALIDATION.md)
- [Exact compiler, runtime, source and generated digests](spec.lock.json)
- [Vendored normative protocol and fixtures](wire-spec/spec/security/wire-protocol.md)
- [Historical Logs implementation and .NET 8/9 evidence](LEGACY-LOGS.md)

Existing ASP.NET Core query sources, UTF-16 string-concatenation ranges,
request-local fingerprint v1 deduplication and file/SQL/HTTP/process sinks are
retained. A flow observation is not proof of exploitation. File-read flows stay
`unknown/path_boundary_policy_unavailable`; unavailable analysis becomes
`unknown/analysis_unavailable`. `no_evidence` is filtered before local and remote
admission unless explicitly enabled.

Inventory observes at most 4096 unique non-dynamic CLR assembly name/version
pairs. These are assembly versions, not inferred NuGet versions. Unknown artifact
digests and finding component attribution remain absent. This change does not
add source coverage, database Trace aliases, NuGet attribution or CycloneDX files.
