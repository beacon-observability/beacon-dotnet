// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#if !NETFRAMEWORK
using System.Text;
using OpenTelemetry.AutoInstrumentation.CallTarget;
using OpenTelemetry.AutoInstrumentation.Logging;

namespace OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;

/// <summary>
/// Replaces only the outgoing COM_QUERY or COM_STMT_PREPARE payload. The driver owns
/// and disposes its original pooled buffer. COM_STMT_EXECUTE contains no SQL.
/// </summary>
[SkipAsyncContinuation]
[InstrumentMethod(
    "MySqlConnector",
    "MySqlConnector.Core.ServerSession",
    "SendAsync",
    "System.Threading.Tasks.ValueTask",
    ["MySqlConnector.Protocol.PayloadData", "MySqlConnector.Protocol.Serialization.IOBehavior", "System.Threading.CancellationToken"],
    "2.0.0",
    "2.0.0",
    "Dbm",
    InstrumentationType.Dbm)]
public static class MySqlSendIntegration
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    internal static CallTargetState OnMethodBegin<TTarget, TPayload, TBehavior>(TTarget instance, ref TPayload payload, TBehavior behavior, CancellationToken cancellationToken)
    {
        if (DbmScope.Current is { Postgres: false } scope && behavior?.ToString() == "Synchronous")
        {
            try
            {
                if (typeof(TPayload).GetProperty("Memory")?.GetValue(payload) is ReadOnlyMemory<byte> memory &&
                    !memory.IsEmpty && memory.Span[0] == (scope.Prepare ? 0x16 : 0x03))
                {
                    var offset = scope.Prepare ? 1 : scope.QueryOffset;
                    scope.QueryOffset = 0;
                    if (offset > 0 && offset < memory.Length)
                    {
                        var sql = StrictUtf8.GetString(memory.Span.Slice(offset));
                        var annotated = scope.Rewrite(sql, scope.Prepare);
                        if (!ReferenceEquals(sql, annotated))
                        {
                            var bytes = new byte[offset + StrictUtf8.GetByteCount(annotated)];
                            memory.Span.Slice(0, offset).CopyTo(bytes);
                            StrictUtf8.GetBytes(annotated.AsSpan(), bytes.AsSpan(offset));
                            payload = (TPayload)Activator.CreateInstance(typeof(TPayload), new object[] { bytes })!;
                        }
                    }
                }
            }
            catch (Exception)
            {
                OtelLogging.GetLogger().Debug("Skipping DBM propagation for an unsupported MySQL payload.");
            }
        }

        return CallTargetState.GetDefault();
    }

    internal static CallTargetReturn<TReturn> OnMethodEnd<TTarget, TReturn>(TTarget instance, TReturn returnValue, Exception? exception, in CallTargetState state)
    {
        return new CallTargetReturn<TReturn>(returnValue);
    }
}
#endif
