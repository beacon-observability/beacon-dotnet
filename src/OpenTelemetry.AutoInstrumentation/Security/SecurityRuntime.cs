// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Globalization;
using OpenTelemetry.AutoInstrumentation.Logging;

namespace OpenTelemetry.AutoInstrumentation.Security;

internal sealed class SecurityRuntime : IDisposable
{
    private static readonly IOtelLogger Logger = OtelLogging.GetLogger();
    private readonly object _gate = new();
#pragma warning disable CA2213 // Disposed asynchronously after the worker stops using its token.
    private readonly CancellationTokenSource _cancellation = new();
#pragma warning restore CA2213
    private readonly Task _worker;
    private bool _disposed;

    internal SecurityRuntime(Action<string> emit, int refreshSeconds, Func<RuntimeInventory.Dependency[]> collect, Action<string[]>? snapshot = null, int resendSeconds = 1800, Func<RuntimeInventory.Dependency[], DateTime, DateTime?, long?, bool>? publishWire = null)
    {
        var token = _cancellation.Token;
        _worker = Task.Run(async () =>
        {
            try
            {
                DateTime? startedAt = null;
                long? baselineUptime = null;
                try
                {
                    using var process = Process.GetCurrentProcess();
                    startedAt = process.StartTime.ToUniversalTime();
                    baselineUptime = Math.Max(0, (long)(DateTime.UtcNow - startedAt.Value).TotalMilliseconds);
                }
                catch (Exception)
                {
                    // Process timing is optional on the dedicated wire, never invent a start time.
                }

                var stopwatch = Stopwatch.StartNew();
                var instanceId = SecurityIdentity.InstanceId;
                var previousObservedAt = DateTime.MinValue;
                RuntimeInventory.Dependency[]? lastAccepted = null;
                var lastPublishedAt = TimeSpan.Zero;
                var retryPublication = false;
                while (!token.IsCancellationRequested)
                {
                    try
                    {
                        var observedAt = DateTime.UtcNow;
                        if (observedAt <= previousObservedAt)
                        {
                            observedAt = previousObservedAt.AddTicks(1);
                        }

                        previousObservedAt = observedAt;
                        var collectionTime = stopwatch.Elapsed;
                        var uptime = baselineUptime + (long)collectionTime.TotalMilliseconds;
                        var dependencies = collect();
                        var publish = retryPublication || lastAccepted is null
                            || collectionTime - lastPublishedAt >= TimeSpan.FromSeconds(resendSeconds)
                            || !dependencies.Select(entry => (entry.Name, entry.Version))
                                .SequenceEqual(lastAccepted.Select(entry => (entry.Name, entry.Version)));

                        if (publish || snapshot is not null)
                        {
                            lock (_gate)
                            {
                                if (_disposed)
                                {
                                    return;
                                }

                                try
                                {
                                    if (snapshot is not null && startedAt.HasValue && uptime.HasValue)
                                    {
                                        var localRecords = RuntimeInventory.Encode(dependencies, instanceId, observedAt, startedAt.Value, uptime.Value, 65536);
                                        snapshot(localRecords);
                                    }
                                }
                                catch (Exception exception)
                                {
                                    Logger.Error(exception, "Beacon Security local inventory enqueue failed.");
                                }

                                if (publish)
                                {
                                    retryPublication = true;
                                    var accepted = true;
                                    if (publishWire is not null)
                                    {
                                        accepted = publishWire(dependencies, observedAt, startedAt, uptime);
                                    }
                                    else
                                    {
                                        var records = RuntimeInventory.Encode(dependencies, instanceId, observedAt, startedAt ?? throw new InvalidOperationException("Process timing unavailable."), uptime ?? 0, 65536);
                                        foreach (var record in records)
                                        {
                                            emit(record);
                                        }
                                    }

                                    if (accepted)
                                    {
                                        lastAccepted = dependencies;
                                        lastPublishedAt = collectionTime;
                                        retryPublication = false;
                                    }
                                }
                            }
                        }
                    }
                    catch (Exception exception)
                    {
                        // A failed scan or partial transport failure must never clear inventory.
                        Logger.Error(exception, "Beacon Security inventory collection or emission failed.");
                    }

                    // Task.Delay has a bounded millisecond range on .NET Framework.
                    // Chunk long positive intervals without changing their configured duration.
                    var remaining = (long)refreshSeconds * 1000;
                    while (remaining > 0)
                    {
                        var delay = (int)Math.Min(remaining, int.MaxValue);
                        await Task.Delay(delay, token).ConfigureAwait(false);
                        remaining -= delay;
                    }
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                // Normal shutdown; do not emit an extra event or retain a replay backlog.
            }
            catch (Exception exception)
            {
                Logger.Error(exception, "Beacon Security inventory worker failed.");
            }
        });
    }

    public static bool Enabled => ReadBoolean(Environment.GetEnvironmentVariable, "BEACON_SECURITY_ENABLED", false);

    internal Task Completion => _worker;

    public static bool ReadBoolean(Func<string, string?> getValue, string key, bool defaultValue)
    {
        return bool.TryParse(getValue(key), out var value) ? value : defaultValue;
    }

    public static int ReadRefreshSeconds(Func<string, string?> getValue)
    {
        return ReadPositiveSeconds(getValue("BEACON_SECURITY_SBOM_REFRESH_SECONDS"), 300);
    }

    public static SecurityRuntime? TryStart(SecurityLocalOutput? localOutput = null, SecurityExporter? exporter = null)
    {
        try
        {
            if (!Instrumentation.GeneralSettings.Value.SetupSdk || !Enabled || !ReadBoolean(Environment.GetEnvironmentVariable, "BEACON_SECURITY_SBOM_ENABLED", true))
            {
                return null;
            }

            if (exporter?.SbomEnabled != true && localOutput is null)
            {
                return null;
            }

            return new SecurityRuntime(
                _ => { },
                ReadRefreshSeconds(Environment.GetEnvironmentVariable),
                () => RuntimeInventory.Collect(AppDomain.CurrentDomain.GetAssemblies(), 4096),
                localOutput is null ? null : records => localOutput.PublishInventory(records),
                ReadResendSeconds(Environment.GetEnvironmentVariable),
                (dependencies, observedAt, startedAt, uptime) => exporter?.EmitInventory(dependencies, SecurityIdentity.InstanceId, observedAt, startedAt, uptime) ?? true);
        }
        catch (Exception exception)
        {
            Logger.Error(exception, "Beacon Security initialization failed.");
            return null;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _cancellation.Cancel();
            _worker.GetAwaiter().OnCompleted(_cancellation.Dispose);
        }
    }

    internal static int ReadResendSeconds(Func<string, string?> getValue)
    {
        return ReadPositiveSeconds(getValue("BEACON_SECURITY_SBOM_RESEND_INTERVAL_SECONDS"), 1800);
    }

    private static int ReadPositiveSeconds(string? configured, int defaultValue)
    {
        return int.TryParse(configured, NumberStyles.None, CultureInfo.InvariantCulture, out var value) && value > 0 ? value : defaultValue;
    }
}
