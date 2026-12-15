// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Beacon.Security.V1;
using Google.Protobuf;
#if !NETFRAMEWORK
using Grpc.Core;
using Grpc.Net.Client;
#endif

namespace OpenTelemetry.AutoInstrumentation.Security;

#if !NETFRAMEWORK
internal sealed class SecurityGrpcTransport : ISecurityWireTransport
{
    private readonly SecurityExportSettings _settings;
    private readonly List<X509Certificate2> _certificates = new();
    private readonly GrpcChannel _channel;
    private readonly Method<ExportFindingsRequest, ExportFindingsResponse> _findings;
    private readonly Method<PublishSbomRequest, PublishSbomResponse> _sbom;

    public SecurityGrpcTransport(SecurityExportSettings settings)
    {
        _settings = settings;
        try
        {
            _channel = GrpcChannel.ForAddress(settings.Endpoint!, new GrpcChannelOptions
            {
                HttpHandler = SecurityHttpTransport.CreateHandler(settings, _certificates),
                DisposeHttpClient = true,
                MaxReceiveMessageSize = 1048576,
                MaxSendMessageSize = settings.MaxBytes,
                MaxRetryAttempts = 1,
            });
            // RPC names come from the generated canonical descriptor, not a second service schema.
            var service = ExportReflection.Descriptor.Services[0];
            _findings = new Method<ExportFindingsRequest, ExportFindingsResponse>(
                MethodType.Unary,
                service.FullName,
                service.Methods[0].Name,
                Marshallers.Create(value => value.ToByteArray(), bytes => ExportFindingsRequest.Parser.ParseFrom(bytes)),
                Marshallers.Create(value => value.ToByteArray(), bytes => ExportFindingsResponse.Parser.ParseFrom(bytes)));
            _sbom = new Method<PublishSbomRequest, PublishSbomResponse>(
                MethodType.Unary,
                service.FullName,
                service.Methods[1].Name,
                Marshallers.Create(value => value.ToByteArray(), bytes => PublishSbomRequest.Parser.ParseFrom(bytes)),
                Marshallers.Create(value => value.ToByteArray(), bytes => PublishSbomResponse.Parser.ParseFrom(bytes)));
        }
        catch
        {
            foreach (var certificate in _certificates)
            {
                certificate.Dispose();
            }

            throw;
        }
    }

    public async Task<SecurityTransportResult> SendAsync(IMessage request, long deadline, CancellationToken cancellationToken)
    {
        var remaining = Math.Min(_settings.TimeoutMilliseconds, SecurityDeadline.Remaining(deadline));
        if (remaining <= 0)
        {
            throw new OperationCanceledException(cancellationToken);
        }

        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        attempt.CancelAfter(remaining);
        using var suppression = SuppressInstrumentationScope.Begin();
        var headers = new Metadata();
        foreach (var header in _settings.Headers)
        {
            headers.Add(header.Key, header.Value);
        }

        headers.Add("user-agent", "beacon-dotnet/" + SecurityWireMapper.Version);
        if (_settings.Gzip)
        {
            headers.Add("grpc-internal-encoding-request", "gzip");
        }

        var options = new CallOptions(headers, DateTime.UtcNow.AddMilliseconds(remaining), attempt.Token);
        var invoker = _channel.CreateCallInvoker();
        if (request is ExportFindingsRequest findings)
        {
            using var call = invoker.AsyncUnaryCall(_findings, null, options, findings);
            return await ReadResponseAsync(call, static response => response.PartialSuccess).ConfigureAwait(false);
        }

        using var sbomCall = invoker.AsyncUnaryCall(_sbom, null, options, (PublishSbomRequest)request);
        return await ReadResponseAsync(sbomCall, static response => response.PartialSuccess).ConfigureAwait(false);
    }

    public void Dispose()
    {
        _channel.Dispose();
        foreach (var certificate in _certificates)
        {
            certificate.Dispose();
        }
    }

    private static async Task<SecurityTransportResult> ReadResponseAsync<TResponse>(AsyncUnaryCall<TResponse> call, Func<TResponse, PartialSuccess?> getPartialSuccess)
    {
        try
        {
            var response = await call.ResponseAsync.ConfigureAwait(false);
            return new SecurityTransportResult(getPartialSuccess(response), accepted: true);
        }
        catch (RpcException exception)
        {
            var retryable = exception.StatusCode is StatusCode.Unavailable or StatusCode.ResourceExhausted or StatusCode.DeadlineExceeded;
            var sizeFailure = exception.StatusCode == StatusCode.ResourceExhausted && IsReceiveSizeLimit(call, exception.Status.Detail);

            // HTTP 429/503 become UNAVAILABLE. The gateway hint is in the initial headers, not the RPC trailers.
            var hint = exception.StatusCode == StatusCode.Unavailable
                ? await RetryAfterAsync(call.ResponseHeadersAsync).ConfigureAwait(false)
                : 0;
            return new SecurityTransportResult(null, retryable, sizeFailure, hint);
        }
    }

    private static async Task<long> RetryAfterAsync(Task<Metadata> responseHeaders)
    {
        try
        {
            var headers = await responseHeaders.ConfigureAwait(false);
            return RetryConditionHeaderValue.TryParse(headers.GetValue("retry-after"), out var value)
                ? SecurityHttpTransport.RetryAfter(value)
                : 0;
        }
        catch (RpcException)
        {
            // A connection failure can fault both the response and its headers.
            return 0;
        }
    }

    // RESOURCE_EXHAUSTED also reports quota pressure. Only split for explicit receiver limits.
    private static bool IsReceiveSizeLimit<TResponse>(AsyncUnaryCall<TResponse> call, string detail)
    {
        if (detail == "Received message exceeds the maximum configured message size.")
        {
            // Grpc.Net.Client uses the same text for a local response limit. In that case
            // reading stopped before a remote status (and its trailers) was available.
            try
            {
                _ = call.GetTrailers();
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }

        return Regex.IsMatch(detail, @"\AgRPC message exceeds maximum size [0-9]+: [0-9]+\z")
            || Regex.IsMatch(detail, @"\Agrpc: received message larger than max( length allowed on current machine)? \([0-9]+ vs\. [0-9]+\)\z")
            || Regex.IsMatch(detail, @"\Agrpc: (received )?message after decompression larger than max \([0-9]+ vs\. [0-9]+\)\z")
            || Regex.IsMatch(detail, @"\Agrpc: received message after decompression larger than max [0-9]+\z");
    }
}
#endif
