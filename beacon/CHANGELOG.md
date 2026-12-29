# Beacon .NET Changelog

## 1.1.2

- Adopt the pinned upstream v1.19.1 baseline and preserve its original history.
- Retain patched dependencies, adapt Security API tests, and synchronize generated .NET Framework definitions.

This file records Beacon .NET product changes only. See the root
[`CHANGELOG.md`](../CHANGELOG.md) for inherited upstream changes.

## Unreleased

## 1.1.7 - 2026-12-29

- Add [database span aliases](release-notes/1.1.7.md) independently of DBM.

## 1.1.6 - 2026-12-21

- Add opt-in DBM SQL comments for synchronous Npgsql and MySqlConnector text commands. See the [configuration and support limits](release-notes/1.1.6.md).

## 1.1.5 - 2026-12-15

- Publish runtime inventory on first scan, change and periodic resend.
  See the [upgrade and rollback instructions](release-notes/1.1.5.md).

- Load Security mTLS client keys through the Windows user key store so HTTP
  and gRPC can authenticate with PEM certificates on modern .NET.

- Split oversized Security finding batches on explicit grpc-go and ASP.NET Core
  receive limits. Honor gateway `Retry-After` in gRPC mode within the retry budget.

- Fix Windows Framework integration and NuGet test restores by constraining
  their PKCS cryptography dependency to the safe 11.0.1 patch.

- Fix Security CI restores by pinning patched JSON and cryptography packages,
  updating the .NET 10/11 CI SDK patches, and correcting Framework-only
  exporter compiler diagnostics.

- Migrate experimental Security findings and SBOM to the dedicated pinned
  `beacon.security.v1` protobuf service, with independent HTTP/managed gRPC,
  bounded delivery, strict snapshot hashing and preserved local diagnostics.
  Remote export now requires explicit Security mode/endpoint configuration;
  Security no longer emits OTLP Logs. See the Security wire migration guide.

- Add an opt-in RPM and ZIP build for the CentOS 7.9 x86_64 native profiler.
  See the [native profiler compatibility scope](../packaging/linux/centos7.md).

## 1.1.4 - 2026-12-03

- Move `observed_at` and `occurrence_id` out of the compact Security JSON Body
  into native OpenTelemetry event time and the `event_id` log attribute.
- Report the managed runtime version as `language_version` in Security findings
  and SBOM inventory logs.
- Use the same upstream version inputs in the native build driver and managed
  projects to keep their assembly identities compatible.

## 1.1.3 - 2026-11-21

- Adopted the verified OpenTelemetry source snapshot `26ca48017129cba3bf97`; Prepare Beacon 1.1.3 using the existing release workflow.

- Adopted the verified OpenTelemetry source snapshot `4e1ae853b603343d58c3`; Prepare Beacon 1.1.3 using the existing release workflow.

## 1.1.1 - 2026-11-04

- Fix release example restoration by pinning the transitive PKCS dependency to
  the lowest patched 9.x version (9.0.21), retaining NuGet vulnerability checks.
- Include the experimental Security changes prepared for 1.1.0; the 1.1.0
  release build failed before publication.

## 1.1.0 - 2026-11-04

- Add an opt-in Security runtime assembly inventory with periodic OTEL Logs
  publication and bounded multipart records. Add experimental ASP.NET Core query
  to file-read, SQL-template, HTTP-destination and process-invocation flow
  observations over OTEL Logs.
- Include experimental Security contract versions, the specification commit and
  schema/vector digests in artifact metadata, with the exact contracts bundled.
- Add separately opt-in Security diagnostic snapshots and an optional bounded
  JSONL finding file, without blocking request threads or changing OTLP export.

- Fix audited build/test dependencies and generated-output verification.
- Move macOS build and validation jobs to the supported macOS 15 runner, while
  preserving the native library's macOS 14 deployment minimum.

## 1.0.0 - 2026-09-28

- Publish the first stable Beacon .NET release.
- Provide one-command installation and complete uninstallation across supported
  Windows, Linux, and macOS environments.
- Include native MSI, DEB, and RPM packages alongside portable archives and
  standalone Shell and PowerShell installers.
- Verify downloadable artifacts with SHA-256 checksums, an SPDX SBOM, and
  GitHub artifact attestations.

## 0.2.2 - 2026-09-28

- Standardize Beacon product tags and GitHub Releases on the `vX.Y.Z` format.
- Update Shell and PowerShell installers, release workflows, and validation to
  use standard version tags without the former product-specific prefix.
- Isolate upstream-derived assembly and NuGet versioning from Beacon product
  tags so standard `vX.Y.Z` tags cannot lower runtime assembly versions.
- Refresh historical release links and make the latest release notes easier to
  scan.

## 0.2.1 - 2026-09-28

- Clear the build-time `ARCHITECTURE` override before the native Linux CLI
  starts an application, preventing an identically named host environment
  variable from interfering with runtime architecture detection.
- Use the dedicated `PACKAGE_ARCHITECTURE` variable in release and post-release
  validation workflows.

## 0.2.0 - 2026-09-28

- Add `uninstall.sh` to Linux/macOS installations and support
  `--uninstall` in the installer. Windows installations now generate
  `uninstall.ps1` to clean the current session, IIS, registered Windows
  Services, and core files in one operation.
- Add a Windows MSI, Linux DEB/RPM native packages, and the unified
  `beacon-dotnet status|version|run|uninstall` command.
- Make Windows Installer remove IIS, Windows Service, and GAC registrations
  before uninstalling files, preventing system configuration from referencing
  a removed profiler.

## 0.1.3 - 2026-09-25

- Fix the loss of the `instrument.sh` executable bit when artifacts move
  between GitHub Actions jobs.
- Make the Shell installer defensively restore the `instrument.sh` executable
  bit after extraction.

## 0.1.2 - 2026-09-24

- Require installation scripts to verify artifact attestations produced by the
  Beacon release workflow instead of depending on Immutable Releases, which
  must be enabled separately by a repository administrator.
- Use artifact attestations in post-release cross-platform download validation.

## 0.1.1 - 2026-09-24

- Add release archives for Linux glibc/musl x64 and ARM64, Windows, macOS, and
  NuGet.
- Add Shell and PowerShell installers plus post-release cross-platform
  installation and runtime validation.
- Add a unified SHA-256 manifest, an SPDX SBOM, and GitHub build attestations.
- Include Beacon version, target platform, and pinned upstream provenance
  metadata in every platform archive.

## 0.1.0 - 2026-09-24

- Establish a full-source downstream based on OpenTelemetry .NET Automatic
  Instrumentation `v1.17.0`.
- Add independent Beacon product versioning, provenance checks, and candidate
  archive packaging.
- Provide a Linux glibc x64 automatic-instrumentation archive validated with
  real-application OTLP traces, metrics, and logs.
- Add tag validation, artifact validation, and automated GitHub Release
  workflows.
