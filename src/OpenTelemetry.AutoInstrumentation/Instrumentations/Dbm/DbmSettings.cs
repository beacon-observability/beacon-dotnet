// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using static OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm.DbComponentAliasMapping;

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;

internal sealed class DbmSettings
{
    internal DbmSettings(Func<string, string?> property, Func<string, string?> environment, Action<string> warn, DbComponentAliasMapping mapping)
    {
        Mapping = mapping;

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
    }

    internal string Mode { get; }

    internal bool Append { get; }

    internal DbComponentAliasMapping Mapping { get; }
}
