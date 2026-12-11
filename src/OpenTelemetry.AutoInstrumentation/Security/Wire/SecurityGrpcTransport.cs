// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography.X509Certificates;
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
        try
        {
            if (request is ExportFindingsRequest findings)
            {
                using var call = invoker.AsyncUnaryCall(_findings, null, options, findings);
                return new SecurityTransportResult((await call.ResponseAsync.ConfigureAwait(false)).PartialSuccess, accepted: true);
            }

            using var sbomCall = invoker.AsyncUnaryCall(_sbom, null, options, (PublishSbomRequest)request);
            return new SecurityTransportResult((await sbomCall.ResponseAsync.ConfigureAwait(false)).PartialSuccess, accepted: true);
        }
        catch (RpcException exception)
        {
            var sizeFailure = exception.StatusCode == StatusCode.ResourceExhausted
                && System.Text.RegularExpressions.Regex.IsMatch(exception.Status.Detail, "^gRPC message exceeds maximum size [0-9]+: [0-9]+$");
            return new SecurityTransportResult(
                null,
                exception.StatusCode is StatusCode.Unavailable or StatusCode.ResourceExhausted or StatusCode.DeadlineExceeded,
                sizeFailure);
        }
    }

    public void Dispose()
    {
        _channel.Dispose();
        foreach (var certificate in _certificates)
        {
            certificate.Dispose();
        }
    }
}
#endif
