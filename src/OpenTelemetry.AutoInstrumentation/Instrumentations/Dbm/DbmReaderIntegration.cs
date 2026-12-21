// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#if !NETFRAMEWORK
using OpenTelemetry.AutoInstrumentation.CallTarget;

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;

/// <summary>
/// Tracks synchronous reader calls until the driver has serialized the command.
/// </summary>
[InstrumentMethod(
    "Npgsql",
    "Npgsql.NpgsqlCommand",
    "ExecuteReader",
    "Npgsql.NpgsqlDataReader",
    ["System.Data.CommandBehavior"],
    "10.0.3",
    "10.0.3",
    "Dbm",
    InstrumentationType.Dbm)]
[InstrumentMethod(
    "MySqlConnector",
    "MySqlConnector.MySqlCommand",
    "ExecuteReader",
    "MySqlConnector.MySqlDataReader",
    ["System.Data.CommandBehavior"],
    "2.0.0",
    "2.0.0",
    "Dbm",
    InstrumentationType.Dbm)]
public static class DbmReaderIntegration
{
    internal static CallTargetState OnMethodBegin<TTarget>(TTarget instance, System.Data.CommandBehavior behavior)
    {
        return DbmScope.Enter(instance);
    }

    internal static CallTargetReturn<TReturn> OnMethodEnd<TTarget, TReturn>(TTarget instance, TReturn returnValue, Exception? exception, in CallTargetState state)
    {
        DbmScope.Exit(state);
        return new CallTargetReturn<TReturn>(returnValue);
    }
}
#endif
