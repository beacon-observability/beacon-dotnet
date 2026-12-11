// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using Newtonsoft.Json.Linq;
using OpenTelemetry.AutoInstrumentation.Security;

namespace OpenTelemetry.AutoInstrumentation.Tests.Security;

public class SecurityRuntimeTests
{
    [Theory]
    [InlineData(null, 300)]
    [InlineData("0", 300)]
    [InlineData("-1", 300)]
    [InlineData("bad", 300)]
    [InlineData("1", 1)]
    [InlineData("2147483647", int.MaxValue)]
    public void RefreshUsesPositiveIntegers(string? configured, int expected)
    {
        Assert.Equal(expected, SecurityRuntime.ReadRefreshSeconds(_ => configured));
    }

    [Theory]
    [InlineData(null, 1800)]
    [InlineData("0", 1800)]
    [InlineData("1.5", 1800)]
    [InlineData("23", 23)]
    public void ResendUsesPositiveIntegers(string? configured, int expected)
    {
        Assert.Equal(expected, SecurityRuntime.ReadResendSeconds(_ => configured));
    }

    [Fact]
    public async Task StableCollectionSkipsPublicationAndValidEmptyCollectionPublishes()
    {
        var restored = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var attempts = 0;
        var sends = 0;
        using var runtime = new SecurityRuntime(
            record =>
            {
                if (Interlocked.Increment(ref sends) == 2)
                {
                    restored.TrySetResult(record);
                }
            },
            1,
            () => Interlocked.Increment(ref attempts) < 3 ? [new("local-library", "1")] : []);

        await AssertCompletesWithinTimeout(restored.Task).ConfigureAwait(true);
        var document = JObject.Parse(await restored.Task.ConfigureAwait(true));
        Assert.Empty((JArray)document["dependencies"]!);
        Assert.Equal(3, Volatile.Read(ref attempts));
    }

    [Fact]
    public void SecurityDefaultsOffAndSbomDefaultsOn()
    {
        Assert.False(SecurityRuntime.ReadBoolean(_ => null, "BEACON_SECURITY_ENABLED", false));
        Assert.True(SecurityRuntime.ReadBoolean(_ => null, "BEACON_SECURITY_SBOM_ENABLED", true));
        Assert.False(SecurityRuntime.ReadBoolean(_ => "invalid", "BEACON_SECURITY_ENABLED", false));
    }

    [Fact]
    public async Task InitialCollectionIsAsynchronousAndShutdownCancelsLongDelay()
    {
        var received = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var runtime = new SecurityRuntime(record => received.TrySetResult(record), int.MaxValue, () => []);
        await AssertCompletesWithinTimeout(received.Task).ConfigureAwait(true);
        var document = JObject.Parse(await received.Task.ConfigureAwait(true));
        Assert.True((long)document["uptime_ms"]! >= 0);
        runtime.Dispose();
        await AssertCompletesWithinTimeout(runtime.Completion).ConfigureAwait(true);
        await runtime.Completion.ConfigureAwait(true);
    }

    [Fact]
    public async Task FailedScanDoesNotPublishAnEmptyReplacement()
    {
        var attempted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var emitted = 0;
        using var runtime = new SecurityRuntime(_ => Interlocked.Increment(ref emitted), 300, () =>
        {
            attempted.TrySetResult(true);
            throw new InvalidOperationException("Simulated scan failure.");
        });
        await AssertCompletesWithinTimeout(attempted.Task).ConfigureAwait(true);
        runtime.Dispose();
        await AssertCompletesWithinTimeout(runtime.Completion).ConfigureAwait(true);
        await runtime.Completion.ConfigureAwait(true);
        Assert.Equal(0, emitted);
    }

    [Fact]
    public async Task FailedScanRecoversOnTheNextRound()
    {
        var received = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var attempts = 0;
        using var runtime = new SecurityRuntime(record => received.TrySetResult(record), 1, () =>
        {
            if (Interlocked.Increment(ref attempts) == 1)
            {
                throw new InvalidOperationException("Simulated transient scan failure.");
            }

            return [new RuntimeInventory.Dependency("Recovered", "1.0.0.0")];
        });
        await AssertCompletesWithinTimeout(received.Task).ConfigureAwait(true);
        runtime.Dispose();
        await AssertCompletesWithinTimeout(runtime.Completion).ConfigureAwait(true);
        await runtime.Completion.ConfigureAwait(true);
        var document = JObject.Parse(await received.Task.ConfigureAwait(true));
        Assert.Equal("Recovered", (string?)document["dependencies"]![0]!["name"]);
        Assert.True(attempts >= 2);
    }

    [Fact]
    public async Task ShutdownDuringScanPreventsLatePublication()
    {
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var emitted = 0;
        using var runtime = new SecurityRuntime(_ => Interlocked.Increment(ref emitted), 300, () =>
        {
            entered.Set();
            release.Wait(TimeSpan.FromSeconds(10));
            return [new RuntimeInventory.Dependency("Late", "1.0.0.0")];
        });
        try
        {
            Assert.True(entered.Wait(TimeSpan.FromSeconds(10)));
            runtime.Dispose();
        }
        finally
        {
            release.Set();
        }

        await AssertCompletesWithinTimeout(runtime.Completion).ConfigureAwait(true);
        await runtime.Completion.ConfigureAwait(true);
        Assert.Equal(0, emitted);
    }

    [Fact]
    public async Task FailedLocalEnqueueDoesNotSuppressOnlineInventory()
    {
        var received = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var runtime = new SecurityRuntime(
            record => received.TrySetResult(record),
            300,
            () => [],
            _ => throw new IOException("Simulated local enqueue failure."));
        await AssertCompletesWithinTimeout(received.Task).ConfigureAwait(true);
        runtime.Dispose();
        await AssertCompletesWithinTimeout(runtime.Completion).ConfigureAwait(true);
        await runtime.Completion.ConfigureAwait(true);
        Assert.Empty((JArray)JObject.Parse(await received.Task.ConfigureAwait(true))["dependencies"]!);
    }

    private static async Task AssertCompletesWithinTimeout(Task task)
    {
#if NET
        await task.WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(true);
#else
        using var timeoutCancellation = new CancellationTokenSource();
        try
        {
            Assert.Same(task, await Task.WhenAny(task, Task.Delay(TimeSpan.FromSeconds(10), timeoutCancellation.Token)).ConfigureAwait(true));
            await task.ConfigureAwait(true);
        }
        finally
        {
            timeoutCancellation.Cancel();
        }
#endif
    }
}
