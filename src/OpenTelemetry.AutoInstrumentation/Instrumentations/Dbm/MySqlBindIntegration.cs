// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#if !NETFRAMEWORK
using OpenTelemetry.AutoInstrumentation.CallTarget;

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;

/// <summary>
/// Capture the end of the binary query attributes before the driver writes SQL and parameters.
/// </summary>
[InstrumentMethod(
    "MySqlConnector",
    "MySqlConnector.Core.StatementPreparer",
    "ParseAndBindParameters",
    "System.Boolean",
    ["MySqlConnector.Protocol.Serialization.ByteBufferWriter"],
    "2.0.0",
    "2.0.0",
    "Dbm",
    InstrumentationType.Dbm)]
public static class MySqlBindIntegration
{
    internal static CallTargetState OnMethodBegin<TTarget, TWriter>(TTarget instance, TWriter writer)
    {
        if (DbmScope.Current is { Postgres: false, Prepare: false } scope &&
            typeof(TWriter).GetProperty("Position")?.GetValue(writer) is int position)
        {
            scope.QueryOffset = position;
        }

        return CallTargetState.GetDefault();
    }

    internal static CallTargetReturn<TReturn> OnMethodEnd<TTarget, TReturn>(TTarget instance, TReturn returnValue, Exception? exception, in CallTargetState state)
    {
        return new CallTargetReturn<TReturn>(returnValue);
    }
}
#endif
