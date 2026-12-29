// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Text.RegularExpressions;

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;

internal sealed class DbComponentAliasMapping
{
    internal static readonly char[] WhiteSpace = [' ', '\t', '\n', '\v', '\f', '\r'];

    private readonly Dictionary<string, string?> _aliases = new(StringComparer.Ordinal);

    internal DbComponentAliasMapping(string? mapping, Action<string> warn)
    {
        var invalid = false;
        foreach (var entry in mapping?.Split(',') ?? [])
        {
            if (entry.Trim(WhiteSpace).Length == 0)
            {
                continue;
            }

            var parts = entry.Split('=');
            var system = Normalize(parts[0])!;
            var alias = parts.Length == 2 ? parts[1].Trim(WhiteSpace) : string.Empty;
            if (!Regex.IsMatch(system, "^[a-z][a-z0-9._-]*$") || alias.Length == 0 || alias.Any(c => c < ' ' || c == 127))
            {
                invalid = true;
                continue;
            }

            if (_aliases.TryGetValue(system, out var previous) && previous != alias)
            {
                invalid = true;
                _aliases[system] = null;
                continue;
            }

            _aliases[system] = alias;
        }

        Enabled = _aliases.Values.Any(value => value != null);
        if (invalid)
        {
            warn("Ignoring malformed or conflicting BEACON_SERVICE_MAPPING entries.");
        }
    }

    internal bool Enabled { get; }

    internal static DbComponentAliasMapping Load(Action<string> warn)
    {
        try
        {
            return new DbComponentAliasMapping(Environment.GetEnvironmentVariable("BEACON_SERVICE_MAPPING"), warn);
        }
        catch (Exception)
        {
            warn("Unable to load BEACON_SERVICE_MAPPING. Database component aliases disabled.");
            return new DbComponentAliasMapping(null, warn);
        }
    }

    internal static string? Normalize(string? system)
    {
        var name = system == null ? null : Lower(system.Trim(WhiteSpace));
        return name switch
        {
            "postgres" => "postgresql",
            "mssql" => "microsoft.sql_server",
            "oracle" => "oracle.db",
            "adabas" => "softwareag.adabas",
            "cosmosdb" => "azure.cosmosdb",
            "db2" => "ibm.db2",
            "dynamodb" => "aws.dynamodb",
            "firebird" => "firebirdsql",
            "h2" => "h2database",
            "hanadb" => "sap.hana",
            "informix" => "ibm.informix",
            "ingres" => "actian.ingres",
            "intersystems_cache" => "intersystems.cache",
            "maxdb" => "sap.maxdb",
            "netezza" => "ibm.netezza",
            "redshift" => "aws.redshift",
            "spanner" => "gcp.spanner",
            _ => name
        };
    }

    internal static string Lower(string text) =>
        new(text.Select(c => c is >= 'A' and <= 'Z' ? (char)(c + 32) : c).ToArray());

    internal string? Resolve(Activity? activity, string? fallback = null)
    {
        if (!Enabled)
        {
            return null;
        }

        var system = activity?.GetTagItem("db.system.name") as string;
        if (string.IsNullOrEmpty(system?.Trim(WhiteSpace)))
        {
            system = activity?.GetTagItem("db.system") as string;
        }

        var key = Normalize(system);
        if (string.IsNullOrEmpty(key))
        {
            // A prepared or unsampled DBM command may have no recorded Activity tags.
            key = fallback;
        }

        return key != null && _aliases.TryGetValue(key, out var alias) ? alias : null;
    }
}
