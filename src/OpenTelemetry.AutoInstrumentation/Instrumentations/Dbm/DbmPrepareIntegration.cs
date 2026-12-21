// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#if !NETFRAMEWORK
using OpenTelemetry.AutoInstrumentation.CallTarget;

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;

/// <summary>
/// Tracks synchronous prepare calls until the driver has serialized the command.
/// </summary>
[InstrumentMethod(
    "Npgsql",
    "Npgsql.NpgsqlCommand",
    "Prepare",
    "System.Void",
    [],
    "10.0.3",
    "10.0.3",
    "Dbm",
    InstrumentationType.Dbm)]
[InstrumentMethod(
    "MySqlConnector",
    "MySqlConnector.MySqlCommand",
    "Prepare",
    "System.Void",
    [],
    "2.0.0",
    "2.0.0",
    "Dbm",
    InstrumentationType.Dbm)]
public static class DbmPrepareIntegration
{
    internal static CallTargetState OnMethodBegin<TTarget>(TTarget instance)
    {
        return DbmScope.Enter(instance, prepare: true);
    }

    internal static CallTargetReturn OnMethodEnd<TTarget>(TTarget instance, Exception? exception, in CallTargetState state)
    {
        DbmScope.Exit(state);
        return CallTargetReturn.GetDefault();
    }
}
#endif
