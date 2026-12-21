// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Data.Common;
using System.Diagnostics;
using MySqlConnector;
using Npgsql;

var engine = args[0];
var postgres = engine == "postgresql";
var mode = Environment.GetEnvironmentVariable("BEACON_DBM_PROPAGATION_MODE") ?? "disabled";
var append = Environment.GetEnvironmentVariable("BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT") == "true";
var tracing = Environment.GetEnvironmentVariable("OTEL_DOTNET_AUTO_TRACES_ENABLED") != "false";
var unsampled = Environment.GetEnvironmentVariable("OTEL_TRACES_SAMPLER") == "always_off";
var activities = new List<Activity>();
using var listener = new ActivityListener
{
    ShouldListenTo = source => tracing && source.Name is "Npgsql" or "MySqlConnector",
    Sample = (ref ActivityCreationOptions<ActivityContext> options) => ActivitySamplingResult.PropagationData,
    ActivityStopped = activity => activities.Add(activity)
};
ActivitySource.AddActivityListener(listener);
var unexpectedSpan = false;
Activity.CurrentChanged += (_, change) =>
{
    if (!tracing && change.Current?.Source.Name is "Npgsql" or "MySqlConnector")
    {
        unexpectedSpan = true;
    }
};
var connectionString = Environment.GetEnvironmentVariable("DBM_TEST_CONNECTION");
using DbConnection connection = postgres ? new NpgsqlConnection(connectionString) : new MySqlConnection(connectionString);
connection.Open();
Console.WriteLine($"{engine} {connection.ServerVersion} {connection.GetType().Assembly.FullName} {mode} tracing={tracing}");
using var command = connection.CreateCommand();
if (postgres)
{
    command.CommandText = "SELECT @value, current_query() AS q_dbm_smoke";
}
else
{
    command.CommandText = "SELECT @value AS q_dbm_smoke";
}

var sql = command.CommandText;
var parameter = command.CreateParameter();
parameter.ParameterName = "value";
parameter.Value = 42;
command.Parameters.Add(parameter);

string Execute(bool prepared, bool asyncCall = false)
{
    activities.Clear();
    parameter.Value = (int)parameter.Value! + 1;
    string? observed = null;
    using (var reader = asyncCall ? command.ExecuteReaderAsync().GetAwaiter().GetResult() : command.ExecuteReader())
    {
        Check(reader.Read() && reader.GetInt32(0) == (int)parameter.Value, "Bound value changed");
        if (postgres)
        {
            observed = reader.GetString(1);
        }
    }

    Check(!unexpectedSpan, "Tracing was re-enabled");
    Check(command.CommandText == sql && command.Parameters[0] == parameter, "Command mutated");
    var spans = activities.Where(a => a.Kind == ActivityKind.Client).ToArray();
    Check(spans.Length == (tracing ? 1 : 0), $"Unexpected database span count {spans.Length}");
    if (tracing)
    {
        var span = spans.Single();
        Check(span.Recorded != unsampled, "Unexpected sampling flag");
        var tags = span.Tags.Where(t => t.Key is "db.query.text" or "db.statement" or "db.query.summary").ToList();
        if (!unsampled)
        {
            Check(tags.Any(t => t.Value == sql), "Original SQL missing from the driver span");
        }

        foreach (var tag in tags)
        {
            Check(tag.Value?.Contains("service.name=", StringComparison.Ordinal) != true, "Annotated SQL leaked into span");
        }
    }

    if (!postgres)
    {
        using var log = connection.CreateCommand();
        var kind = prepared ? "Prepare" : "Query";
        log.CommandText = "SELECT CONVERT(argument USING utf8mb4) FROM mysql.general_log WHERE thread_id=CONNECTION_ID() AND command_type=@kind AND argument LIKE '%q_dbm_smoke%' AND argument NOT LIKE '%mysql.general_log%' ORDER BY event_time DESC LIMIT 1";
        var filter = log.CreateParameter();
        filter.ParameterName = "kind";
        filter.Value = kind;
        log.Parameters.Add(filter);
        observed = Convert.ToString(log.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
    }

    Console.WriteLine(observed);
    Check(!string.IsNullOrEmpty(observed), "Missing server statement");
    var enabled = mode != "disabled" && !asyncCall;
    Check(observed!.Split("service.name='dbm-smoke'", StringSplitOptions.None).Length == (enabled ? 2 : 1), "Missing or duplicate service metadata");
    Check(observed.Contains($"db.system.name='{engine}'", StringComparison.Ordinal) == enabled, "Unexpected engine");
    Check(observed.Contains("db.system.alias='orders-db'", StringComparison.Ordinal) == enabled, "Unexpected alias");
    if (enabled)
    {
        Check(append ? observed.EndsWith("*/", StringComparison.Ordinal) : observed.StartsWith("/*", StringComparison.Ordinal), "Wrong comment position");
    }
    else
    {
        var original = postgres ? "SELECT $1, current_query() AS q_dbm_smoke" : $"SELECT {parameter.Value} AS q_dbm_smoke";
        Check(observed == (prepared && !postgres ? "SELECT ? AS q_dbm_smoke" : original), "Uninstrumented SQL changed");
    }

    if (enabled && !prepared && tracing && mode == "full")
    {
        Check(observed.Contains($"traceparent='00-{spans.Single().TraceId}-{spans.Single().SpanId}-{(spans.Single().Recorded ? "01" : "00")}'", StringComparison.Ordinal), "Trace context mismatch");
    }
    else
    {
        Check(!observed.Contains("traceparent=", StringComparison.Ordinal), "Trace context leaked");
    }

    return observed;
}

using (var extra = connection.CreateCommand())
{
    if (postgres)
    {
        extra.CommandText = "CREATE TEMP TABLE dbm_probe (sql text)";
        extra.ExecuteNonQuery();
        extra.CommandText = "INSERT INTO dbm_probe VALUES (current_query())";
        extra.ExecuteNonQuery();
        extra.CommandText = "SELECT sql FROM dbm_probe";
        var insert = (string)extra.ExecuteScalar()!;
        Check(insert.Contains("service.name=", StringComparison.Ordinal) == (mode != "disabled"), "ExecuteNonQuery failed");
        extra.CommandText = "SELECT current_query()";
        var scalar = (string)extra.ExecuteScalar()!;
        Check(scalar.Contains("service.name=", StringComparison.Ordinal) == (mode != "disabled"), "ExecuteScalar failed");
    }
    else
    {
        extra.CommandText = "SELECT 1 AS dbm_nonquery";
        extra.ExecuteNonQuery();
        extra.CommandText = "SELECT 2 AS dbm_scalar";
        extra.ExecuteScalar();
        extra.CommandText = "SELECT COUNT(*) FROM mysql.general_log WHERE thread_id=CONNECTION_ID() AND command_type='Query' AND argument LIKE '%service.name=%' AND (argument LIKE '%dbm_nonquery%' OR argument LIKE '%dbm_scalar%') AND argument NOT LIKE '%mysql.general_log%'";
        Check((long)extra.ExecuteScalar()! == (mode == "disabled" ? 0 : 2), "ExecuteScalar or ExecuteNonQuery failed");
    }
}

Execute(false);
using (var parent = new Activity("parent"))
{
    parent.Start();
    Execute(false);
    Execute(false, asyncCall: true);
}

command.Prepare();
using var first = new Activity("first");
first.Start();
var template = Execute(true);
first.Stop();
using var second = new Activity("second");
second.Start();
Check(first.TraceId != second.TraceId && Execute(true) == template, "Prepared template changed across traces");

static void Check(bool condition, string message)
{
    if (!condition)
    {
        throw new InvalidOperationException(message);
    }
}
