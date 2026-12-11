// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Text.RegularExpressions;

namespace OpenTelemetry.AutoInstrumentation.Security;

internal sealed class SecurityExportSettings
{
    private const string Prefix = "BEACON_SECURITY_EXPORTER_";
    private static readonly HashSet<string> ReservedHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "content-type", "accept", "content-encoding", "content-length", "host", "user-agent",
        "grpc-timeout", "grpc-encoding", "grpc-accept-encoding", "te", "connection",
        "transfer-encoding", "trailer", "upgrade", "keep-alive", "proxy-connection",
    };

    public SecurityExportSettings(bool sbom, Func<string, string?> getValue)
    {
        var signal = sbom ? "BEACON_SECURITY_SBOM_EXPORTER_" : "BEACON_SECURITY_FINDINGS_EXPORTER_";
        Mode = getValue(Prefix + "MODE") ?? "none";
        Require(Mode is "none" or "http" or "grpc");
        var enabled = getValue(signal + "ENABLED") ?? "true";
        Require(enabled is "true" or "false");
        var specific = getValue(signal + "ENDPOINT");
        var endpoint = string.IsNullOrEmpty(specific) ? getValue(Prefix + "ENDPOINT") : specific;
        if (Mode != "none" && enabled == "true" && endpoint is not null && endpoint.Length > 0)
        {
            if (endpoint.IndexOf("://", StringComparison.Ordinal) < 0)
            {
                endpoint = "http://" + endpoint;
            }

            Require(Uri.TryCreate(endpoint, UriKind.Absolute, out var address)
                && address is not null && address.Scheme is "http" or "https" && !string.IsNullOrEmpty(address.Host)
                && address.UserInfo.Length == 0 && address.Query.Length == 0 && address.Fragment.Length == 0
                && (Mode != "grpc" || address.AbsolutePath == "/"));
            Endpoint = new Uri(Mode == "http" && string.IsNullOrEmpty(specific)
                ? endpoint.TrimEnd('/') + (sbom ? "/v1/security/sbom/snapshots" : "/v1/security/findings")
                : endpoint);
        }

        Headers = ParseHeaders(getValue(Prefix + "HEADERS") ?? string.Empty);
        Require(Mode != "grpc" || Headers.Keys.All(name => Regex.IsMatch(name, "^[0-9a-zA-Z_.-]+$") && !name.EndsWith("-bin", StringComparison.OrdinalIgnoreCase)));
        var compression = getValue(Prefix + "COMPRESSION") ?? "gzip";
        Require(compression is "gzip" or "none");
        Gzip = compression == "gzip";
        TimeoutMilliseconds = Positive("TIMEOUT_MS", 10000);
        MaxAttempts = Positive("RETRY_MAX_ATTEMPTS", 5);
        MaxElapsedMilliseconds = Positive("RETRY_MAX_ELAPSED_MS", 30000);
        InitialBackoffMilliseconds = Positive("RETRY_INITIAL_BACKOFF_MS", 200);
        MaxBackoffMilliseconds = Positive("RETRY_MAX_BACKOFF_MS", 10000);
        MaxEvents = Math.Min(1000, Positive("BATCH_MAX_EVENTS", 1000));
        MaxBytes = Positive("BATCH_MAX_BYTES", 1048576);
        FlushMilliseconds = Positive("BATCH_FLUSH_INTERVAL_MS", 5000);
        QueueSize = Positive("QUEUE_SIZE", sbom ? 256 : 1024);
        QueueBytes = Positive("QUEUE_MAX_BYTES", 8 * 1024 * 1024);
        CaFile = getValue(Prefix + "TLS_CA_FILE") ?? string.Empty;
        CertFile = getValue(Prefix + "TLS_CERT_FILE") ?? string.Empty;
        KeyFile = getValue(Prefix + "TLS_KEY_FILE") ?? string.Empty;
        Require((CertFile.Length == 0) == (KeyFile.Length == 0));

        int Positive(string key, int fallback)
        {
            var value = getValue(Prefix + key);
            if (value is null)
            {
                return fallback;
            }

            Require(int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) && parsed > 0);
            return parsed;
        }
    }

    public string Mode { get; }

    public Uri? Endpoint { get; }

    public IReadOnlyDictionary<string, string> Headers { get; }

    public bool Gzip { get; }

    public int TimeoutMilliseconds { get; }

    public int MaxAttempts { get; }

    public int MaxElapsedMilliseconds { get; }

    public int InitialBackoffMilliseconds { get; }

    public int MaxBackoffMilliseconds { get; }

    public int MaxEvents { get; }

    public int MaxBytes { get; }

    public int FlushMilliseconds { get; }

    public int QueueSize { get; }

    public int QueueBytes { get; }

    public string CaFile { get; }

    public string CertFile { get; }

    public string KeyFile { get; }

    public static IReadOnlyDictionary<string, string> ParseHeaders(string text)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (text.Length == 0)
        {
            return headers;
        }

        foreach (var pair in text.Split(','))
        {
#if NETFRAMEWORK
            var equals = pair.IndexOf('=');
#else
            var equals = pair.IndexOf('=', StringComparison.Ordinal);
#endif
            Require(equals > 0);
            var name = pair.Substring(0, equals).Trim();
            var encoded = pair.Substring(equals + 1);
            Require(!Regex.IsMatch(encoded, "%(?![0-9a-fA-F]{2})|%[89a-fA-F][0-9a-fA-F]"));
            var value = Uri.UnescapeDataString(encoded);
            Require(Regex.IsMatch(name, "^[!#$%&'*+.^_`|~0-9a-zA-Z-]+$")
                && !ReservedHeaders.Contains(name) && !name.StartsWith("grpc-", StringComparison.OrdinalIgnoreCase) && !headers.ContainsKey(name)
                && value.All(character => character is >= ' ' and < '\u007f'));
            headers.Add(name, value);
        }

        return headers;
    }

    private static void Require(bool valid)
    {
        if (!valid)
        {
            throw new InvalidOperationException("invalid_security_export_configuration");
        }
    }
}
