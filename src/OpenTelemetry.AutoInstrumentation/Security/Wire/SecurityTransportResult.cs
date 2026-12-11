// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Beacon.Security.V1;
using Google.Protobuf;
#if !NETFRAMEWORK
using Grpc.Core;
using Grpc.Net.Client;
#endif

namespace OpenTelemetry.AutoInstrumentation.Security;

internal sealed class SecurityTransportResult(PartialSuccess? partial, bool retryable = false, bool tooLarge = false, long retryAfterMilliseconds = 0, bool accepted = false)
{
    public PartialSuccess? Partial { get; } = partial;

    public bool Accepted { get; } = accepted;

    public bool Retryable { get; } = retryable;

    public bool TooLarge { get; } = tooLarge;

    public long RetryAfterMilliseconds { get; } = retryAfterMilliseconds;
}
