// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Data;
using System.Data.Common;
using System.Diagnostics;
using System.Reflection;
using OpenTelemetry.AutoInstrumentation.CallTarget;
using OpenTelemetry.AutoInstrumentation.Instrumentations.AdoNet;
using OpenTelemetry.AutoInstrumentation.Instrumentations.Npgsql;
using OpenTelemetry.AutoInstrumentation.Logging;
using OpenTelemetry.Resources;

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;

internal sealed class DbmScope
{
    private static readonly IOtelLogger Logger = OtelLogging.GetLogger();
    private static readonly Dictionary<string, string?> ResourceFields = new(StringComparer.Ordinal);

    [ThreadStatic]
    private static DbmScope? _current;

    private static DbmSettings? _settings;

    private readonly Activity? _parent = Activity.Current;
    private readonly DbCommand _command;
    private readonly DbConnection _connection;
    private readonly DbmScope? _previous = _current;
    private readonly object? _security;

    private DbmScope(DbCommand command, DbConnection connection, bool prepare, object? security)
    {
        _command = command;
        _connection = connection;
        _security = security;
        Prepare = prepare;
        Postgres = command.GetType().Assembly.GetName().Name == "Npgsql";
    }

    internal static bool Enabled => _settings?.Mode is "service" or "full";

    internal static DbmScope? Current => _current;

    internal bool Prepare { get; }

    internal bool Postgres { get; }

    internal int QueryOffset { get; set; }

    internal static void Initialize(Func<Resource> resource, Func<string, string?> property)
    {
        try
        {
            var settings = new DbmSettings(property, Environment.GetEnvironmentVariable, message => Logger.Warning(message));
            if (settings.Mode == "disabled")
            {
                return;
            }

            foreach (var pair in resource().Attributes)
            {
                if (pair.Key is "service.name" or "service.version" or "deployment.environment.name" or "deployment.environment")
                {
                    ResourceFields[pair.Key] = pair.Value as string;
                }
            }

            _settings = settings;
        }
        catch (Exception)
        {
            Logger.Warning("DBM initialization failed. SQL propagation is disabled.");
        }
    }

    // Bound to synchronous public APIs only. Do not flow into async continuations or pooled connections.
    internal static CallTargetState Enter(object? instance, bool prepare = false, object? security = null, Activity? activity = null)
    {
        // ADO.NET may have already opened a security scope. Always return its
        // state, even if a provider refuses access to command metadata.
        try
        {
            if (instance is DbCommand command && Supported(command.GetType().Assembly) &&
                command.CommandType == CommandType.Text && AdoNetInstrumentation.TryGetConnection(command) is DbConnection connection)
            {
                _current = new DbmScope(command, connection, prepare, security);
                return new CallTargetState(activity, _current);
            }
        }
        catch (Exception)
        {
            Logger.Debug("Skipping DBM propagation because command metadata is unavailable.");
        }

        return new CallTargetState(activity, security);
    }

    internal static object? Exit(in CallTargetState state)
    {
        if (state.State is not DbmScope scope)
        {
            return state.State;
        }

        _current = scope._previous;
        return scope._security;
    }

    internal string Rewrite(string sql, bool prepared)
    {
        var maria = !Postgres && _connection.ServerVersion.AsSpan().IndexOf("MariaDB".AsSpan(), StringComparison.OrdinalIgnoreCase) >= 0;
        var system = Postgres ? "postgresql" : maria ? "mariadb" : "mysql";
        var activity = Postgres ? NpgsqlTraceContextPropagator.CommandActivity(_command) as Activity : Activity.Current;
        if (activity == _parent || activity?.Source.Name != (Postgres ? "Npgsql" : "MySqlConnector"))
        {
            activity = null;
        }

        var alias = _settings!.Alias(system);
        if (alias != null && activity?.Kind == ActivityKind.Client)
        {
            activity.SetTag("db.system.alias", alias);
        }

        var fields = new Dictionary<string, string?>(ResourceFields, StringComparer.Ordinal)
        {
            ["db.system.name"] = system,
            ["db.system.alias"] = alias,
            ["db.namespace"] = _connection.Database,
            ["server.address"] = Postgres ? _connection.GetType().GetProperty("Host")?.GetValue(_connection) as string : _connection.DataSource
        };
        var trace = activity is { IdFormat: ActivityIdFormat.W3C, Kind: ActivityKind.Client }
            ? $"00-{activity.TraceId}-{activity.SpanId}-{(activity.Recorded ? "01" : "00")}"
            : null;
        return DbmComment.Rewrite(sql, _settings, fields, prepared, trace, spanKind: activity?.Kind == ActivityKind.Client ? "CLIENT" : activity?.Kind.ToString());
    }

    // MySqlConnector 2.x shares a single assembly version across package releases.
    private static bool Supported(Assembly assembly) => assembly.GetName().Name switch
    {
        "Npgsql" => assembly.GetName().Version == new Version(10, 0, 3, 0),
        "MySqlConnector" => assembly.GetCustomAttribute<AssemblyFileVersionAttribute>()?.Version == "2.6.2.0",
        _ => false
    };
}
