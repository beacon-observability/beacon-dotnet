// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;

internal sealed class DbComponentAliasProcessor(DbComponentAliasMapping mapping) : BaseProcessor<Activity>
{
    public override void OnEnd(Activity data)
    {
        // Drivers can add database tags after OnStart, right up to Activity.Stop.
        if (data.Kind == ActivityKind.Client && data.Source.Name is
            "Npgsql" or "MySqlConnector" or "connector-net" or
            "OpenTelemetry.AutoInstrumentation.AdoNet" or "OpenTelemetry.AutoInstrumentation.MongoDB" or
            "OpenTelemetry.Instrumentation.SqlClient" or "OpenTelemetry.Instrumentation.EntityFrameworkCore" or
            "Oracle.ManagedDataAccess" or "Oracle.ManagedDataAccess.Core" or
            "OpenTelemetry.Instrumentation.StackExchangeRedis" or "MongoDB.Driver" or
            "Elastic.Clients.Elasticsearch.ElasticsearchClient" or "Elastic.Transport" &&
            mapping.Resolve(data) is { } alias)
        {
            data.SetTag("db.system.alias", alias);
        }
    }
}
