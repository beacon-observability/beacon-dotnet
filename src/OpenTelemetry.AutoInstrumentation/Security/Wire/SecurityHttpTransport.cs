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

namespace OpenTelemetry.AutoInstrumentation.Security;

internal sealed class SecurityHttpTransport : ISecurityWireTransport
{
    private const int MaxResponseBytes = 1048576;
    private readonly SecurityExportSettings _settings;
    private readonly List<X509Certificate2> _certificates = new();
    private readonly HttpMessageHandler _handler;
    private readonly HttpClient _http;

    public SecurityHttpTransport(SecurityExportSettings settings)
    {
        _settings = settings;
        try
        {
            _handler = CreateHandler(settings, _certificates);
            _http = new HttpClient(_handler, false) { Timeout = Timeout.InfiniteTimeSpan };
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
        var bytes = request.ToByteArray();
        if (_settings.Gzip)
        {
            using var output = new MemoryStream();
            using (var gzip = new GZipStream(output, CompressionMode.Compress, true))
            {
#if NETFRAMEWORK
                await gzip.WriteAsync(bytes, 0, bytes.Length, attempt.Token).ConfigureAwait(false);
#else
                await gzip.WriteAsync(bytes.AsMemory(), attempt.Token).ConfigureAwait(false);
#endif
            }

            bytes = output.ToArray();
        }

        using var message = new HttpRequestMessage(HttpMethod.Post, _settings.Endpoint);
        message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/x-protobuf"));
        message.Headers.UserAgent.ParseAdd("beacon-dotnet/" + SecurityWireMapper.Version);
        message.Headers.AcceptEncoding.ParseAdd("identity");
        foreach (var header in _settings.Headers)
        {
            _ = message.Headers.TryAddWithoutValidation(header.Key, header.Value);
        }

        message.Content = new ByteArrayContent(bytes);
        message.Content.Headers.ContentType = new MediaTypeHeaderValue("application/x-protobuf");
        if (_settings.Gzip)
        {
            message.Content.Headers.ContentEncoding.Add("gzip");
        }

        attempt.Token.ThrowIfCancellationRequested();
        using var response = await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, attempt.Token).ConfigureAwait(false);
        var hint = RetryAfter(response.Headers.RetryAfter);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            return new SecurityTransportResult(null, (int)response.StatusCode is 429 or 503 or 413, (int)response.StatusCode == 413, hint);
        }

        if (!string.Equals(response.Content.Headers.ContentType?.MediaType, "application/x-protobuf", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("invalid_security_response");
        }

        // With ResponseHeadersRead neither HttpClient.Timeout nor its buffer cap protects this read.
#if NETFRAMEWORK
        using var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
#else
        using var stream = await response.Content.ReadAsStreamAsync(attempt.Token).ConfigureAwait(false);
#endif
        var body = await ReadBoundedAsync(stream, attempt.Token).ConfigureAwait(false);
        var encodings = response.Content.Headers.ContentEncoding.ToArray();
        if (encodings.Length != 0)
        {
            if (encodings.Length != 1 || !string.Equals(encodings[0], "gzip", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("invalid_security_response_encoding");
            }

            using var compressed = new MemoryStream(body);
            using var gzip = new GZipStream(compressed, CompressionMode.Decompress);
            body = await ReadBoundedAsync(gzip, attempt.Token).ConfigureAwait(false);
        }

        attempt.Token.ThrowIfCancellationRequested();
        return new SecurityTransportResult(
            request is ExportFindingsRequest
                ? ExportFindingsResponse.Parser.ParseFrom(body).PartialSuccess
                : PublishSbomResponse.Parser.ParseFrom(body).PartialSuccess,
            retryAfterMilliseconds: hint,
            accepted: true);
    }

    public void Dispose()
    {
        _http.Dispose();
        _handler.Dispose();
        foreach (var certificate in _certificates)
        {
            certificate.Dispose();
        }
    }

    internal static HttpMessageHandler CreateHandler(SecurityExportSettings settings, List<X509Certificate2> certificates)
    {
#if NETFRAMEWORK
        if (settings.CaFile.Length != 0 || settings.CertFile.Length != 0)
        {
            throw new PlatformNotSupportedException("security_custom_tls_requires_modern_dotnet");
        }

        return new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, AutomaticDecompression = DecompressionMethods.None };
#else
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            EnableMultipleHttp2Connections = true,
        };
        try
        {
            if (settings.CertFile.Length != 0)
            {
                var certificate = PrepareTlsCertificate(X509Certificate2.CreateFromPemFile(settings.CertFile, settings.KeyFile));
                certificates.Add(certificate);
                handler.SslOptions.ClientCertificates = new X509CertificateCollection { certificate };
            }

            if (settings.CaFile.Length != 0)
            {
                var roots = new X509Certificate2Collection();
                roots.ImportFromPemFile(settings.CaFile);
                if (roots.Count == 0)
                {
                    throw new InvalidOperationException("empty_security_ca_bundle");
                }

                certificates.AddRange(roots.Cast<X509Certificate2>());
                handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, suppliedChain, errors) =>
                {
                    if (certificate is null || (errors & (SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateNotAvailable)) != 0)
                    {
                        return false;
                    }

                    using var chain = new X509Chain();
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.AddRange(roots);
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
                    if (suppliedChain is not null)
                    {
                        chain.ChainPolicy.ExtraStore.AddRange(suppliedChain.ChainElements.Cast<X509ChainElement>().Select(element => element.Certificate).ToArray());
                    }

                    using var peer = new X509Certificate2(certificate);
                    return chain.Build(peer);
                };
            }

            return handler;
        }
        catch
        {
            handler.Dispose();
            throw;
        }
#endif
    }

#if !NETFRAMEWORK
    // Takes ownership of the certificate. Schannel cannot use an ephemeral PEM key.
    internal static X509Certificate2 PrepareTlsCertificate(X509Certificate2 certificate)
    {
        if (!OperatingSystem.IsWindows())
        {
            return certificate;
        }

        using (certificate)
        {
            var pkcs12 = certificate.Export(X509ContentType.Pkcs12);
            try
            {
                // Omit PersistKeySet so disposal of the imported certificate releases the key.
                return X509CertificateLoader.LoadPkcs12(pkcs12, password: null, X509KeyStorageFlags.UserKeySet);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs12);
            }
        }
    }
#endif

    internal static long RetryAfter(RetryConditionHeaderValue? value)
    {
        var milliseconds = value?.Delta?.TotalMilliseconds ?? (value?.Date - DateTimeOffset.UtcNow)?.TotalMilliseconds ?? 0;
        return (long)Math.Max(0, Math.Min(int.MaxValue, milliseconds));
    }

    private static async Task<byte[]> ReadBoundedAsync(Stream input, CancellationToken cancellationToken)
    {
        using var output = new MemoryStream();
        var buffer = new byte[8192];
        int count;
#if NETFRAMEWORK
        while ((count = await input.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false)) != 0)
#else
        while ((count = await input.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false)) != 0)
#endif
        {
            if (output.Length + count > MaxResponseBytes)
            {
                throw new InvalidDataException("security_response_size_limit");
            }

#if NETFRAMEWORK
            await output.WriteAsync(buffer, 0, count, cancellationToken).ConfigureAwait(false);
#else
            await output.WriteAsync(buffer.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
#endif
        }

        return output.ToArray();
    }
}
