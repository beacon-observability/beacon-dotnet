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

internal interface ISecurityWireTransport : IDisposable
{
    Task<SecurityTransportResult> SendAsync(IMessage request, long deadline, CancellationToken cancellationToken);
}
