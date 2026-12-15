// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Net.Http;
using System.Security.Cryptography;
using Beacon.Security.V1;
using Google.Protobuf;
using OpenTelemetry.AutoInstrumentation.Logging;

namespace OpenTelemetry.AutoInstrumentation.Security;

internal sealed class SecurityExporter : IDisposable
{
    private static readonly IOtelLogger Logger = OtelLogging.GetLogger();
    private readonly ExportContext _context;
    private readonly Channel _findings;
    private readonly Channel _sbom;
    private readonly ConcurrentDictionary<string, long> _counters = new(StringComparer.Ordinal);
    private readonly bool _includeNoEvidence;
    private readonly int _closeMilliseconds;
    private int _closed;

    public SecurityExporter(ExportContext context, Func<string, string?> getValue, Func<SecurityExportSettings, ISecurityWireTransport>? transportFactory = null)
    {
        _context = context.Clone();
        _includeNoEvidence = SecurityRuntime.ReadBoolean(getValue, "BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED", false);
        _closeMilliseconds = int.TryParse(getValue("BEACON_SECURITY_EXPORT_CLOSE_TIMEOUT_MILLIS"), out var close) && close > 0 ? close : 3000;
        _findings = new Channel(this, false, getValue, transportFactory ?? CreateTransport);
        _sbom = new Channel(this, true, getValue, transportFactory ?? CreateTransport);
    }

    public bool FindingsEnabled => _findings.Enabled;

    public bool SbomEnabled => _sbom.Enabled;

    public IReadOnlyDictionary<string, long> Counters => new Dictionary<string, long>(_counters, StringComparer.Ordinal);

    public bool EmitFinding(Finding finding)
    {
        if (!_includeNoEvidence && finding.AttackEvidence?.Status == "no_evidence")
        {
            return true;
        }

        try
        {
            var request = new ExportFindingsRequest { Context = _context.Clone() };
            request.Findings.Add(finding.Clone());
            SecurityWireValidation.Validate(request);
            if (_findings.Enabled && request.CalculateSize() > _findings.MaxBytes && request.Findings[0].Evidence is not null)
            {
                var compact = request.Findings[0];
                compact.Evidence = null;
                compact.Coverage.EvidenceSampled = false;
                compact.Coverage.EvidenceSampleReason = "record_byte_limit";
                compact.Coverage.CollectionComplete = false;
                compact.Coverage.Truncated = true;
                compact.Coverage.TruncationReason = "record_byte_limit";
            }

            return _findings.Admit([new Pending(request)]);
        }
        catch (Exception)
        {
            Count("security.remote.invalid_event");
            Count("security.remote.dropped");
            return false;
        }
    }

    public bool EmitInventory(RuntimeInventory.Dependency[] dependencies, string instanceId, DateTime observedAt, DateTime? startedAt, long? uptime)
    {
        if (!_sbom.Enabled)
        {
            return _sbom.Admit([]);
        }

        try
        {
            var parts = SecurityWireMapper.Snapshots(dependencies, instanceId, observedAt, startedAt, uptime, _context, _sbom.MaxBytes, _sbom.QueueSize, _sbom.QueueBytes);
            return _sbom.Admit(parts.Select(part => new Pending(part)).ToArray());
        }
        catch (Exception)
        {
            Count("sbom.remote.batching_failed");
            Count("sbom.remote.collections_dropped");
            Logger.Warning("Beacon Security SBOM wire batching failed; local snapshots remain independent.");
            return false;
        }
    }

    public async Task CloseAsync()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return;
        }

        var deadline = SecurityDeadline.After(_closeMilliseconds);
        _findings.StopAdmission(deadline);
        _sbom.StopAdmission(deadline);
        var completion = Task.WhenAll(_findings.Completion, _sbom.Completion);
        using var timer = new CancellationTokenSource();
        await Task.WhenAny(completion, Task.Delay(Math.Max(1, SecurityDeadline.Remaining(deadline)), timer.Token)).ConfigureAwait(false);
#if NETFRAMEWORK
        timer.Cancel();
#else
        await timer.CancelAsync().ConfigureAwait(false);
#endif
        if (!completion.IsCompleted)
        {
            _findings.Dispose();
            _sbom.Dispose();
        }

        var findingsLost = _counters.TryGetValue("security.remote.dropped", out var findings) ? findings : 0;
        var inventoryLost = _counters.TryGetValue("sbom.remote.dropped", out var inventory) ? inventory : 0;
        var collectionsLost = _counters.TryGetValue("sbom.remote.collections_dropped", out var collections) ? collections : 0;
        if (findingsLost + inventoryLost + collectionsLost > 0)
        {
            Logger.Warning($"Beacon Security bounded delivery loss: findings={findingsLost}, SBOM parts={inventoryLost}, collections before admission={collectionsLost}.");
        }
    }

    public void Dispose() => CloseAsync().GetAwaiter().GetResult();

#if NETFRAMEWORK
    private static SecurityHttpTransport CreateTransport(SecurityExportSettings settings)
#else
    private static ISecurityWireTransport CreateTransport(SecurityExportSettings settings)
#endif
    {
        if (settings.Mode == "grpc")
        {
#if NETFRAMEWORK
            throw new PlatformNotSupportedException("security_grpc_requires_modern_dotnet");
#else
            return new SecurityGrpcTransport(settings);
#endif
        }

        return new SecurityHttpTransport(settings);
    }

    private static Task Background(Func<Task> work)
    {
        if (ExecutionContext.IsFlowSuppressed())
        {
            return Task.Run(work);
        }

        using var flow = ExecutionContext.SuppressFlow();
        return Task.Run(work);
    }

    private void Count(string name) => _counters.AddOrUpdate(name, 1, (_, value) => value + 1);

    private sealed class Pending
    {
        public Pending(IMessage request)
        {
            Request = request;
            Bytes = request.CalculateSize();
            var finding = request as ExportFindingsRequest;
            Id = finding?.Findings[0].EventId ?? ((PublishSbomRequest)request).Snapshot.EventId;
            Priority = finding?.Findings[0].AttackEvidence.Status == "suspected";
        }

        public IMessage Request { get; }

        public int Bytes { get; }

        public string Id { get; }

        public bool Priority { get; }
    }

    private sealed class Channel : IDisposable
    {
        private readonly SecurityExporter _owner;
        private readonly bool _inventory;
        private readonly string _name;
        private readonly object _gate = new();
        private readonly Queue<Pending> _ordinary = new();
        private readonly Queue<Pending> _priority = new();
        private readonly HashSet<Pending> _pending = new();
#pragma warning disable CA2213 // The worker releases these only after queued/in-flight work stops.
        private readonly SemaphoreSlim _available = new(0);
        private readonly CancellationTokenSource _abort = new();
        private readonly CancellationTokenSource _flush = new();
#pragma warning restore CA2213
        private readonly SecurityExportSettings? _settings;
        private readonly ISecurityWireTransport? _transport;
        private readonly bool _invalid;
        private long _bytes;
        private volatile bool _accepting = true;
        private bool _cleaned;
        private long _closeDeadline = long.MaxValue;

        public Channel(SecurityExporter owner, bool inventory, Func<string, string?> getValue, Func<SecurityExportSettings, ISecurityWireTransport> factory)
        {
            _owner = owner;
            _inventory = inventory;
            _name = inventory ? "sbom.remote." : "security.remote.";
            try
            {
                _settings = new SecurityExportSettings(inventory, getValue);
                if (_settings.Endpoint is not null)
                {
                    _transport = factory(_settings);
                }
            }
            catch (Exception)
            {
                _invalid = true;
                _owner.Count(_name + "configuration_error");
                Logger.Warning("Beacon Security remote signal disabled: invalid or unsupported configuration.");
            }

            Completion = Background(RunAsync);
        }

        public bool Enabled => _transport is not null;

        public int MaxBytes => _settings?.MaxBytes ?? 0;

        public int QueueSize => _settings?.QueueSize ?? 0;

        public long QueueBytes => _settings?.QueueBytes ?? 0;

        public Task Completion { get; }

        public bool Admit(Pending[] entries)
        {
            if (!Enabled)
            {
                return !_invalid;
            }

            lock (_gate)
            {
                var extraBytes = entries.Sum(entry => (long)entry.Bytes);
                var priority = entries.Any(entry => entry.Priority);
                var countLimit = (long)_settings!.QueueSize + (priority && !_inventory ? 128 : 0);
                var byteLimit = _settings.QueueBytes - (!_inventory && !priority ? _settings.QueueBytes / 8 : 0);
                if (!_accepting || _pending.Count + entries.Length > countLimit || _bytes + extraBytes > byteLimit
                    || entries.Any(entry => entry.Bytes > _settings.MaxBytes))
                {
                    foreach (var entry in entries)
                    {
                        _owner.Count(_name + "admission_rejected");
                        _owner.Count(_name + "dropped");
                    }

                    return false;
                }

                foreach (var entry in entries)
                {
                    _pending.Add(entry);
                    (entry.Priority ? _priority : _ordinary).Enqueue(entry);
                    _bytes += entry.Bytes;
                    _owner.Count(_name + "queued");
                    Signal();
                }

                return true;
            }
        }

        public void StopAdmission(long deadline)
        {
            lock (_gate)
            {
                _accepting = false;
                Interlocked.Exchange(ref _closeDeadline, deadline);
                if (!_cleaned)
                {
                    _flush.Cancel();
                    Signal();
                }
            }
        }

        public void Dispose() => Cancel();

        public void Cancel()
        {
            lock (_gate)
            {
                if (!_cleaned)
                {
                    _abort.Cancel();
                }

                foreach (var entry in _pending.ToArray())
                {
                    Finish(entry, "shutdown_abandoned", true);
                }

                _ordinary.Clear();
                _priority.Clear();
            }
        }

        private static IMessage Request(List<Pending> batch)
        {
            if (batch[0].Request is PublishSbomRequest)
            {
                return batch[0].Request;
            }

            var first = (ExportFindingsRequest)batch[0].Request;
            var request = new ExportFindingsRequest { Context = first.Context };
            foreach (var entry in batch)
            {
                request.Findings.Add(((ExportFindingsRequest)entry.Request).Findings[0]);
            }

            return request;
        }

        private static int Jitter(int maximum)
        {
#if NETFRAMEWORK
            using var random = RandomNumberGenerator.Create();
            var bytes = new byte[4];
            random.GetBytes(bytes);
            return (int)(BitConverter.ToUInt32(bytes, 0) % (uint)maximum);
#else
            return RandomNumberGenerator.GetInt32(maximum);
#endif
        }

        // Binary notification: batches may consume many entries per wake-up.
        private void Signal()
        {
            if (_available.CurrentCount == 0)
            {
                _available.Release();
            }
        }

        private async Task RunAsync()
        {
            if (_transport is null)
            {
                Cleanup();
                return;
            }

            try
            {
                while (true)
                {
                    bool wait;
                    lock (_gate)
                    {
                        wait = Peek() is null;
                        if (wait && !_accepting)
                        {
                            return;
                        }
                    }

                    if (wait)
                    {
                        await _available.WaitAsync(_abort.Token).ConfigureAwait(false);
                    }

                    Pending? first;
                    lock (_gate)
                    {
                        first = Take();
                        if (first is null && !_accepting)
                        {
                            return;
                        }
                    }

                    if (first is null)
                    {
                        continue;
                    }

                    if (!_inventory && _accepting)
                    {
                        var flushDeadline = SecurityDeadline.After(_settings!.FlushMilliseconds);
                        while (SecurityDeadline.Remaining(flushDeadline) > 0 && _accepting)
                        {
                            lock (_gate)
                            {
                                if (_priority.Count > 0 || _ordinary.Count + _priority.Count + 1 >= _settings.MaxEvents)
                                {
                                    break;
                                }
                            }

                            try
                            {
                                if (!await _available.WaitAsync(SecurityDeadline.Remaining(flushDeadline), _flush.Token).ConfigureAwait(false))
                                {
                                    break;
                                }
                            }
                            catch (OperationCanceledException) when (_flush.IsCancellationRequested)
                            {
                                break;
                            }
                        }
                    }

                    var batch = new List<Pending> { first };
                    lock (_gate)
                    {
                        while (!_inventory && batch.Count < _settings!.MaxEvents)
                        {
                            var next = Peek();
                            if (next is null || ((ExportFindingsRequest)first.Request).Findings[0].InstanceId != ((ExportFindingsRequest)next.Request).Findings[0].InstanceId)
                            {
                                break;
                            }

                            batch.Add(next);
                            if (Request(batch).CalculateSize() > _settings.MaxBytes)
                            {
                                batch.RemoveAt(batch.Count - 1);
                                break;
                            }

                            _ = Take();
                        }
                    }

                    await DeliverAsync(batch, 1, SecurityDeadline.After(_settings!.MaxElapsedMilliseconds)).ConfigureAwait(false);
                    lock (_gate)
                    {
                        if (!_accepting && _ordinary.Count + _priority.Count == 0)
                        {
                            return;
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (_abort.IsCancellationRequested)
            {
                // The closing caller accounts for abandoned entries exactly once.
            }
            catch (Exception)
            {
                Logger.Warning("Beacon Security signal worker failed.");
            }
            finally
            {
                lock (_gate)
                {
                    _accepting = false;
                    foreach (var entry in _pending.ToArray())
                    {
                        Finish(entry, _abort.IsCancellationRequested ? "shutdown_abandoned" : "worker_failed", true);
                    }
                }

                Cleanup();
            }
        }

        private async Task DeliverAsync(List<Pending> entries, int attempt, long deadline)
        {
            var batch = entries;
            while (batch.Count > 0)
            {
                _abort.Token.ThrowIfCancellationRequested();
                deadline = Math.Min(deadline, Interlocked.Read(ref _closeDeadline));
                if (attempt > _settings!.MaxAttempts || SecurityDeadline.Remaining(deadline) == 0)
                {
                    Finish(batch, "retry_exhausted", true);
                    return;
                }

                SecurityTransportResult result;
                try
                {
                    _owner.Count(_name + "attempted");
                    result = await _transport!.SendAsync(Request(batch), deadline, _abort.Token).ConfigureAwait(false);
                    _abort.Token.ThrowIfCancellationRequested();
                }
                catch (Exception exception) when (exception is InvalidDataException or InvalidProtocolBufferException)
                {
                    Finish(batch, "invalid_response", true);
                    return;
                }
                catch (Exception exception) when (exception is HttpRequestException or IOException or OperationCanceledException)
                {
                    _abort.Token.ThrowIfCancellationRequested();
                    result = new SecurityTransportResult(null, retryable: true);
                }

                var hint = result.RetryAfterMilliseconds;
                if (result.Accepted)
                {
                    IReadOnlyDictionary<string, RejectedEvent> rejected;
                    try
                    {
                        rejected = SecurityWireValidation.Rejections(batch.Select(entry => entry.Id), result.Partial);
                    }
                    catch (InvalidOperationException)
                    {
                        Finish(batch, "invalid_response", true);
                        return;
                    }

                    var retry = new List<Pending>();
                    foreach (var entry in batch)
                    {
                        if (!rejected.TryGetValue(entry.Id, out var rejection))
                        {
                            Finish(entry, "accepted", false);
                        }
                        else if (rejection.Retryable)
                        {
                            retry.Add(entry);
                        }
                        else
                        {
                            Finish(entry, "rejected", true);
                        }
                    }

                    batch = retry;
                    hint = Math.Max(hint, result.Partial?.RetryAfterMs ?? 0);
                }
                else if (result.TooLarge && batch.Count < 2)
                {
                    Finish(batch, "too_large", true);
                    return;
                }
                else if (!result.TooLarge && !result.Retryable)
                {
                    Finish(batch, "transport_rejected", true);
                    return;
                }

                if (batch.Count == 0)
                {
                    return;
                }

                if (attempt++ >= _settings.MaxAttempts)
                {
                    Finish(batch, "retry_exhausted", true);
                    return;
                }

                var backoff = (int)Math.Min(_settings.MaxBackoffMilliseconds, (long)_settings.InitialBackoffMilliseconds * (1L << Math.Min(30, attempt - 2)));
                var delay = Math.Max(hint, (backoff / 2) + Jitter((backoff / 2) + 1));
                if (delay >= SecurityDeadline.Remaining(deadline))
                {
                    Finish(batch, "retry_exhausted", true);
                    return;
                }

                await Task.Delay((int)delay, _abort.Token).ConfigureAwait(false);
                if (result.TooLarge)
                {
                    var middle = batch.Count / 2;
                    await DeliverAsync(batch.GetRange(0, middle), attempt, deadline).ConfigureAwait(false);
                    await DeliverAsync(batch.GetRange(middle, batch.Count - middle), attempt, deadline).ConfigureAwait(false);
                    return;
                }
            }
        }

        private Pending? Peek() => _priority.Count > 0 ? _priority.Peek() : _ordinary.Count > 0 ? _ordinary.Peek() : null;

        private Pending? Take() => _priority.Count > 0 ? _priority.Dequeue() : _ordinary.Count > 0 ? _ordinary.Dequeue() : null;

        private void Finish(IEnumerable<Pending> entries, string reason, bool loss)
        {
            foreach (var entry in entries)
            {
                Finish(entry, reason, loss);
            }
        }

        private void Finish(Pending entry, string reason, bool loss)
        {
            lock (_gate)
            {
                if (!_pending.Remove(entry))
                {
                    return;
                }

                _bytes -= entry.Bytes;
                _owner.Count(_name + reason);
                if (loss)
                {
                    _owner.Count(_name + "dropped");
                }
            }
        }

        private void Cleanup()
        {
            lock (_gate)
            {
                if (_cleaned)
                {
                    return;
                }

                _cleaned = true;
            }

            _transport?.Dispose();
            _available.Dispose();
            _flush.Dispose();
            _abort.Dispose();
        }
    }
}
