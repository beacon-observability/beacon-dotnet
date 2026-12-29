// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;

internal static class DbmComment
{
    internal static readonly string[] Keys =
    [
        "db.namespace", "db.system.alias", "db.system.name", "deployment.environment.name",
        "server.address", "service.name", "service.version", "traceparent"
    ];

    internal static string Rewrite(string sql, DbmSettings settings, IReadOnlyDictionary<string, string?> attributes, bool prepared, string? traceparent, bool supported = true, string? spanKind = null)
    {
        if (settings.Mode == "disabled" || !supported || spanKind is not (null or "CLIENT") || string.IsNullOrEmpty(sql))
        {
            return sql;
        }

        var system = DbComponentAliasMapping.Normalize(Get(attributes, "db.system.name", "db.system"));
        if (string.IsNullOrEmpty(system))
        {
            return sql;
        }

        var trace = settings.Mode == "full" && !prepared && spanKind == "CLIENT" && system is "postgresql" or "mysql" or "mariadb"
            ? traceparent
            : null;
        return SqlBoundary.Insert(sql, system!, prepared, settings.Append, Format(attributes, trace));
    }

    internal static string Format(IReadOnlyDictionary<string, string?> attributes, string? traceparent)
    {
        var result = new StringBuilder();
        foreach (var key in Keys)
        {
            var value = key switch
            {
                "db.namespace" => Get(attributes, key, "db.name"),
                "db.system.name" => DbComponentAliasMapping.Normalize(Get(attributes, key, "db.system")),
                "deployment.environment.name" => Get(attributes, key, "deployment.environment"),
                "traceparent" => ValidTrace(traceparent) ? traceparent : null,
                _ => Get(attributes, key)
            };
            if (string.IsNullOrEmpty(value))
            {
                continue;
            }

            result.Append(result.Length == 0 ? "/*" : ",").Append(key).Append("='");
            foreach (var b in Encoding.UTF8.GetBytes(value!))
            {
                var c = (char)b;
                if (c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '.' or '_' or '~')
                {
                    result.Append(c);
                }
                else
                {
                    result.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
                }
            }

            result.Append('\'');
        }

        return result.Length == 0 ? string.Empty : result.Append("*/").ToString();
    }

    private static bool ValidTrace(string? value) =>
        value is { Length: 55 } && Regex.IsMatch(value, "^00-(?!0{32}-)[0-9a-f]{32}-(?!0{16}-)[0-9a-f]{16}-0[01]$");

    private static string? Get(IReadOnlyDictionary<string, string?> attributes, string key, string? fallback = null)
    {
        if (attributes.TryGetValue(key, out var value) && value?.Trim(DbComponentAliasMapping.WhiteSpace).Length > 0)
        {
            return value;
        }

        return fallback is null ? null : Get(attributes, fallback);
    }
}
