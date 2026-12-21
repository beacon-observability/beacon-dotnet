// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#if !NETFRAMEWORK
using OpenTelemetry.AutoInstrumentation.CallTarget;

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;

/// <summary>
/// Only the Parse message sees annotated text. Named statements include auto-prepare.
/// </summary>
[SkipAsyncContinuation]
[InstrumentMethod(
    "Npgsql",
    "Npgsql.Internal.NpgsqlConnector",
    "WriteParse",
    "System.Threading.Tasks.Task",
    ["System.String", "System.Byte[]", "System.Collections.Generic.List`1[Npgsql.NpgsqlParameter]", "System.Boolean", "System.Threading.CancellationToken"],
    "10.0.3",
    "10.0.3",
    "Dbm",
    InstrumentationType.Dbm)]
public static class NpgsqlParseIntegration
{
    internal static CallTargetState OnMethodBegin<TTarget, TParameters>(TTarget instance, ref string sql, byte[] name, TParameters parameters, bool async, CancellationToken cancellationToken)
    {
        if (!async && DbmScope.Current is { Postgres: true } scope)
        {
            sql = scope.Rewrite(sql, scope.Prepare || name.Length != 0);
        }

        return CallTargetState.GetDefault();
    }

    internal static CallTargetReturn<TReturn> OnMethodEnd<TTarget, TReturn>(TTarget instance, TReturn returnValue, Exception? exception, in CallTargetState state)
    {
        return new CallTargetReturn<TReturn>(returnValue);
    }
}
#endif
