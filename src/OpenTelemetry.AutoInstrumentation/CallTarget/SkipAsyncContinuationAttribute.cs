// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

namespace OpenTelemetry.AutoInstrumentation.CallTarget;

/// <summary>
/// The integration only observes the synchronous call boundary. Leave the
/// returned task untouched and do not look for an async completion callback.
/// </summary>
[AttributeUsage(AttributeTargets.Class, Inherited = false)]
internal sealed class SkipAsyncContinuationAttribute : Attribute
{
}
