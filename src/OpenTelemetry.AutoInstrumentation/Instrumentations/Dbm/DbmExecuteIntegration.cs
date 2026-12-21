// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#if !NETFRAMEWORK
using OpenTelemetry.AutoInstrumentation.CallTarget;

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;

/// <summary>
/// Tracks synchronous execute calls until the driver has serialized the command.
/// </summary>
[InstrumentMethod(
    "MySqlConnector",
    "MySqlConnector.MySqlCommand",
    "ExecuteReader",
    "MySqlConnector.MySqlDataReader",
    [],
    "2.0.0",
    "2.0.0",
    "Dbm",
    InstrumentationType.Dbm)]
public static class DbmExecuteIntegration
{
    internal static CallTargetState OnMethodBegin<TTarget>(TTarget instance)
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
