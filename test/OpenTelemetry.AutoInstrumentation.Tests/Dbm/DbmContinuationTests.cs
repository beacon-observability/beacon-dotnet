// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#if !NETFRAMEWORK
using System.Reflection;
using OpenTelemetry.AutoInstrumentation.CallTarget;
using OpenTelemetry.AutoInstrumentation.CallTarget.Handlers;
using OpenTelemetry.AutoInstrumentation.Instrumentations.Dbm;

namespace OpenTelemetry.AutoInstrumentation.Tests.Dbm;

public class DbmContinuationTests
{
    private delegate CallTargetReturn<T> End<T>(object target, T result, Exception? exception, in CallTargetState state);

    [Theory]
    [InlineData(typeof(NpgsqlParseIntegration))]
    [InlineData(typeof(MySqlSendIntegration))]
    public async Task SendHooksPreserveTaskIdentityAndCompletion(Type integration)
    {
        var success = new TaskCompletionSource<int>();
        var returned = EndSend(integration, success.Task);
        Assert.Same(success.Task, returned);
        success.SetResult(42);
        Assert.Equal(42, await ((Task<int>)returned).ConfigureAwait(true));

        var failure = new InvalidOperationException("Driver failed");
        var faulted = Task.FromException(failure);
        Assert.Same(failure, await Assert.ThrowsAsync<InvalidOperationException>(() => EndSend(integration, faulted)));

        var cancellation = new CancellationToken(canceled: true);
        var canceled = Task.FromCanceled(cancellation);
        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => EndSend(integration, canceled));
        Assert.Equal(cancellation, exception.CancellationToken);
    }

    private static Task EndSend(Type integration, Task task)
    {
        if (integration == typeof(NpgsqlParseIntegration))
        {
            return Handler<Task>(integration)(new object(), task, null, default).GetReturnValue()!;
        }

        return Handler<ValueTask>(integration)(new object(), new ValueTask(task), null, default).GetReturnValue().AsTask();
    }

    private static End<T> Handler<T>(Type integration)
    {
        // Static integration classes are supplied as generic arguments by the CLR profiler.
        var handler = typeof(EndMethodHandler<,,>).MakeGenericType(integration, typeof(object), typeof(T));
        return handler.GetMethod("Invoke", BindingFlags.NonPublic | BindingFlags.Static)!.CreateDelegate<End<T>>();
    }
}
#endif
