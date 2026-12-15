// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#if !NETFRAMEWORK
using System.Collections.Concurrent;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using Beacon.Security.V1;
using Google.Protobuf;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenTelemetry.AutoInstrumentation.Security;

namespace OpenTelemetry.AutoInstrumentation.Tests.Security;

internal sealed class SecurityWireTestServer : IAsyncDisposable
{
    private readonly WebApplication _application;
    private readonly Channel<Received> _received = Channel.CreateUnbounded<Received>();
    private readonly ConcurrentQueue<Received> _requests = new();

    private SecurityWireTestServer(WebApplication application)
    {
        _application = application;
    }

    public Uri Endpoint => new(_application.Urls.Single());

    public IReadOnlyList<Received> Requests => _requests.ToArray();

    public Func<Received, HttpContext, Task>? Respond { get; set; }

    public static async Task<SecurityWireTestServer> StartAsync(bool grpc = false, Certificates? certificates = null, bool requireClientCertificate = false)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.Services.Configure<HostOptions>(options => options.ShutdownTimeout = TimeSpan.FromMilliseconds(200));
        builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0, listen =>
        {
            listen.Protocols = grpc ? HttpProtocols.Http2 : HttpProtocols.Http1;
            if (certificates is not null)
            {
                listen.UseHttps(https =>
                {
                    https.ServerCertificate = certificates.Server;
                    if (requireClientCertificate)
                    {
                        https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                        https.ClientCertificateValidation = (peer, _, _) =>
                        {
                            using var chain = new X509Chain();
                            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                            chain.ChainPolicy.CustomTrustStore.Add(certificates.Root);
                            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                            return chain.Build(peer);
                        };
                    }
                });
            }
        }));
        var application = builder.Build();
        var server = new SecurityWireTestServer(application);
        application.Run(async context =>
        {
            using var body = new MemoryStream();
            await context.Request.Body.CopyToAsync(body, context.RequestAborted).ConfigureAwait(false);
            var bytes = body.ToArray();
            var compressed = grpc ? bytes[0] == 1 : context.Request.Headers.ContentEncoding == "gzip";
            if (grpc)
            {
                Assert.True(bytes.Length >= 5);
                var length = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(bytes.AsSpan(1, 4));
                Assert.Equal(bytes.Length - 5, length);
                bytes = bytes.AsSpan(5).ToArray();
            }

            if (compressed)
            {
                using var input = new MemoryStream(bytes);
                using var gzip = new GZipStream(input, CompressionMode.Decompress);
                using var uncompressed = new MemoryStream();
                await gzip.CopyToAsync(uncompressed, context.RequestAborted).ConfigureAwait(false);
                bytes = uncompressed.ToArray();
            }

            var path = context.Request.Path.Value!;
            var finding = path.EndsWith("findings", StringComparison.Ordinal) || path.EndsWith("ExportFindings", StringComparison.Ordinal);
            IMessage message = finding ? ExportFindingsRequest.Parser.ParseFrom(bytes) : PublishSbomRequest.Parser.ParseFrom(bytes);
            SecurityWireValidation.Validate(message);
            var received = new Received(path, bytes, message, compressed, context.Request.Headers.ToDictionary(pair => pair.Key, pair => pair.Value.ToString(), StringComparer.OrdinalIgnoreCase));
            server._requests.Enqueue(received);
            server._received.Writer.TryWrite(received);
            if (server.Respond is { } respond)
            {
                await respond(received, context).ConfigureAwait(false);
            }
            else
            {
                await ReplyAsync(context, grpc).ConfigureAwait(false);
            }
        });
        await application.StartAsync().ConfigureAwait(false);
        return server;
    }

    public static async Task ReplyAsync(HttpContext context, bool grpc, PartialSuccess? partial = null, int grpcStatus = 0, string? grpcMessage = null)
    {
        var bytes = new ExportFindingsResponse { PartialSuccess = partial }.ToByteArray();
        context.Response.ContentType = grpc ? "application/grpc" : "application/x-protobuf";
        if (grpc)
        {
            var frame = new byte[bytes.Length + 5];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(1, 4), bytes.Length);
            bytes.CopyTo(frame, 5);
            await context.Response.Body.WriteAsync(frame, context.RequestAborted).ConfigureAwait(false);
            context.Response.AppendTrailer("grpc-status", grpcStatus.ToString(System.Globalization.CultureInfo.InvariantCulture));
            if (grpcMessage is not null)
            {
                context.Response.AppendTrailer("grpc-message", Uri.EscapeDataString(grpcMessage));
            }
        }
        else
        {
            await context.Response.Body.WriteAsync(bytes, context.RequestAborted).ConfigureAwait(false);
        }
    }

    public async Task<Received> NextAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        return await _received.Reader.ReadAsync(timeout.Token).ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(1));
        await _application.StopAsync(timeout.Token).ConfigureAwait(false);
        await _application.DisposeAsync().ConfigureAwait(false);
    }

    internal sealed record Received(string Path, byte[] Body, IMessage Message, bool Compressed, Dictionary<string, string> Headers);

    internal sealed class Certificates : IDisposable
    {
        public Certificates()
        {
            Directory = Path.Combine(Path.GetTempPath(), "beacon-security-tls-" + Guid.NewGuid().ToString("N"));
            System.IO.Directory.CreateDirectory(Directory);
            using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var rootRequest = new CertificateRequest("CN=Beacon Test Root", rootKey, HashAlgorithmName.SHA256);
            rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
            Root = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            Server = SecurityHttpTransport.PrepareTlsCertificate(Issue("server", "1.3.6.1.5.5.7.3.1", true));
            Client = Issue("client", "1.3.6.1.5.5.7.3.2", false);
            File.WriteAllText(Path.Combine(Directory, "ca.pem"), Root.ExportCertificatePem());
            File.WriteAllText(Path.Combine(Directory, "client.pem"), Client.ExportCertificatePem());
            using var clientKey = Client.GetECDsaPrivateKey()!;
            File.WriteAllText(Path.Combine(Directory, "client.key"), clientKey.ExportPkcs8PrivateKeyPem());
        }

        public string Directory { get; }

        public X509Certificate2 Root { get; }

        public X509Certificate2 Server { get; }

        public X509Certificate2 Client { get; }

        public void Dispose()
        {
            Root.Dispose();
            Server.Dispose();
            Client.Dispose();
            System.IO.Directory.Delete(Directory, true);
        }

        private X509Certificate2 Issue(string name, string usage, bool server)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(usage) }, true));
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("localhost");
            names.AddIpAddress(IPAddress.Loopback);
            if (server)
            {
                request.CertificateExtensions.Add(names.Build());
            }

            using var issued = request.Create(Root, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1), RandomNumberGenerator.GetBytes(16));
            return issued.CopyWithPrivateKey(key);
        }
    }
}
#endif
