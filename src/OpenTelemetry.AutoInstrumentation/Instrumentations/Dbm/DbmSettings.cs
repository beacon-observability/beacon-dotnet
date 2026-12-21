// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Text.RegularExpressions;

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;

internal sealed class DbmSettings
{
    internal static readonly char[] WhiteSpace = [' ', '\t', '\n', '\v', '\f', '\r'];

    private readonly Dictionary<string, string?> _aliases = new(StringComparer.Ordinal);

    internal DbmSettings(Func<string, string?> property, Func<string, string?> environment, Action<string> warn)
    {
        string Read(string key, string variable)
        {
            var value = property(key)?.Trim(WhiteSpace);
            return (string.IsNullOrEmpty(value) ? environment(variable)?.Trim(WhiteSpace) : value) is { } text ? Lower(text) : string.Empty;
        }

        Mode = Read("beacon.dbm.propagation.mode", "BEACON_DBM_PROPAGATION_MODE");
        if (Mode is not ("service" or "full"))
        {
            if (Mode is not ("" or "disabled"))
            {
                warn("Invalid BEACON_DBM_PROPAGATION_MODE. DBM propagation disabled.");
            }

            Mode = "disabled";
        }

        var append = Read("beacon.dbm.always-append-sql-comment", "BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT");
        if (append is not ("" or "true" or "false"))
        {
            warn("Invalid BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT. Using false.");
        }

        Append = append == "true";
        if (Mode != "disabled")
        {
            ReadAliases(environment("BEACON_SERVICE_MAPPING"), warn);
        }
    }

    internal string Mode { get; }

    internal bool Append { get; }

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

    internal string? Alias(string system) => _aliases.TryGetValue(system, out var alias) ? alias : null;

    private static string Lower(string text) =>
        new(text.Select(c => c is >= 'A' and <= 'Z' ? (char)(c + 32) : c).ToArray());

    private void ReadAliases(string? mapping, Action<string> warn)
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

        if (invalid)
        {
            warn("Ignoring malformed or conflicting BEACON_SERVICE_MAPPING entries.");
        }
    }
}
