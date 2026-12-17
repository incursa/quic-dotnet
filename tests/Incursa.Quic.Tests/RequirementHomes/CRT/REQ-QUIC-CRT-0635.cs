// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0635
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(6);
    private const string WriteMetric = "incursa.quic.runtime.stream_write.completion.ms";
    private const string ReceiveMetric = "incursa.quic.packet.application.receive.phase_time.ms";

    [ThreadStatic]
    private static bool onOwner;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0635")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task WriteGate()
    {
        using var runtime = Create();
        var measured = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var listener = Listen(WriteMetric, () => measured.TrySetResult(onOwner));
        runtime.SetLocalApiEventDispatcher(input =>
        {
            onOwner = true;
            try
            {
                _ = runtime.Transition(input, 20);
                return true;
            }
            finally
            {
                onOwner = false;
            }
        });
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out var id, out _));
        await runtime.WriteStreamAsync(id.Value, new byte[20]).AsTask().WaitAsync(Timeout);
        Assert.False(await measured.Task.WaitAsync(Timeout));
        Assert.Equal(20UL, runtime.StreamRegistry.Bookkeeping.ConnectionUniqueBytesSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0636")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task PacketTurn()
    {
        using var runtime = Create();
        var packet = Packet(runtime);
        var measured = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var listener = Listen(ReceiveMetric, () => measured.TrySetResult(onOwner));
        onOwner = true;
        try
        {
            _ = runtime.ReducePacketReceived(new(packet), 20, deferApplicationAckFinalization: false);
        }
        finally
        {
            onOwner = false;
        }

        Assert.False(await measured.Task.WaitAsync(Timeout));
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0637")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task ShardProgress()
    {
        await Progress(shared: true);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0638")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task DedicatedProgress()
    {
        await Progress(shared: false);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0639")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Samples()
    {
        using var runtime = Create();
        using var meter = new Meter(nameof(Samples));
        var durations = meter.CreateHistogram<double>("duration");
        var sizes = meter.CreateHistogram<long>("size");
        var observed = new ConcurrentQueue<(string Name, double Value, string Role)>();
        using var listener = new MeterListener();
        listener.SetMeasurementEventCallback<double>((instrument, value, tags, _) =>
            observed.Enqueue((instrument.Name, value, (string)tags[0].Value!)));
        listener.SetMeasurementEventCallback<long>((instrument, value, tags, _) =>
            observed.Enqueue((instrument.Name, value, (string)tags[0].Value!)));
        listener.EnableMeasurementEvents(durations);
        listener.EnableMeasurementEvents(sizes);
        TagList tags = default;
        tags.Add("role", "server");
        using (QuicMetricDelivery.Enter(runtime))
        {
            QuicMetricDelivery.Record(durations, 3.125, in tags);
            tags[0] = new("role", "client");
            QuicMetricDelivery.Record(sizes, 573, in tags);
            Assert.Empty(observed);
        }

        await Drained(runtime);
        Assert.Equal(new[] { ("duration", 3.125, "server"), ("size", 573d, "client") }, observed);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0640")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Deltas()
    {
        using var runtime = Create();
        using var meter = new Meter(nameof(Deltas));
        var positive = meter.CreateCounter<long>("positive");
        var signed = meter.CreateUpDownCounter<long>("signed");
        var seen = new ConcurrentQueue<(string Name, long Value, object? Role)>();
        using var listener = new MeterListener();
        listener.SetMeasurementEventCallback<long>((instrument, value, tags, _) =>
            seen.Enqueue((instrument.Name, value, tags[0].Value)));
        listener.EnableMeasurementEvents(positive);
        listener.EnableMeasurementEvents(signed);
        TagList tags = default;
        tags.Add("role", "server");
        using (QuicMetricDelivery.Enter(runtime))
        {
            QuicMetricDelivery.Add(positive, long.MaxValue, in tags);
            QuicMetricDelivery.Add(signed, -3, in tags);
        }

        await Drained(runtime);
        Assert.Equal(new (string, long, object?)[] { ("positive", long.MaxValue, "server"), ("signed", -3, "server") }, seen);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0641")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Ordered()
    {
        using var runtime = Create();
        using var probe = new Probe();
        for (int i = 0; i < 40; i++)
        {
            using var scope = QuicMetricDelivery.Enter(runtime);
            probe.Send(i * 2);
            probe.Send(i * 2 + 1);
        }

        await Drained(runtime);
        Assert.Equal(Enumerable.Range(0, 80).Select(i => (long)i), probe.Values);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0642")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Fault()
    {
        using var runtime = Create();
        using var probe = new Probe();
        probe.After = v =>
        {
            if (v == 1)
            {
                throw new InvalidOperationException("Listener rejected observation.");
            }
        };
        using (QuicMetricDelivery.Enter(runtime))
        {
            probe.Send(1);
            probe.Send(2);
        }

        await Drained(runtime);
        Assert.Equal(new long[] { 1, 2 }, probe.Values);
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0643")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Bounded()
    {
        using var runtime = Create();
        using var probe = new Probe();
        using var release = new ManualResetEventSlim();
        var blocked = Signal();
        probe.After = v =>
        {
            if (v == 0)
            {
                blocked.TrySetResult();
                release.Wait(Timeout);
            }
        };
        try
        {
            using (QuicMetricDelivery.Enter(runtime))
            {
                probe.Send(0);
            }

            await blocked.Task.WaitAsync(Timeout);
            using (QuicMetricDelivery.Enter(runtime))
            {
                for (int i = 1; i < QuicMetricDelivery.Capacity + 9; i++)
                {
                    probe.Send(i);
                }
            }

            Assert.Equal(QuicMetricDelivery.Capacity, runtime.MetricDelivery!.Retained);
            Assert.Equal(9L, runtime.MetricDelivery.Omitted);
        }
        finally
        {
            release.Set();
        }

        await Drained(runtime);
        Assert.Equal(QuicMetricDelivery.Capacity, probe.Values.Count);
        using (QuicMetricDelivery.Enter(runtime))
        {
            probe.Send(-1);
        }

        await Drained(runtime);
        Assert.Equal(-1L, probe.Values.Last());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0644")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Disabled()
    {
        using var runtime = Create();
        using var meter = new Meter(nameof(Disabled));
        var unused = meter.CreateCounter<long>("off");
        using var scope = QuicMetricDelivery.Enter(runtime);
        TagList tags = default;
        QuicMetricDelivery.Add(unused, 1, in tags);
        Assert.Null(runtime.MetricDelivery);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0645")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Lifetime()
    {
        using var runtime = Create();
        using var probe = new Probe();
        using var release = new ManualResetEventSlim();
        var blocked = Signal();
        probe.After = value =>
        {
            if (value == 1)
            {
                blocked.TrySetResult();
                release.Wait(Timeout);
            }
        };
        using (QuicMetricDelivery.Enter(runtime))
        {
            probe.Send(1);
            probe.Send(2);
        }

        try
        {
            await blocked.Task.WaitAsync(Timeout);
            await runtime.DisposeAsync().AsTask().WaitAsync(Timeout);
        }
        finally
        {
            release.Set();
        }

        await Drained(runtime);
        Assert.Equal(new long[] { 1, 2 }, probe.Values);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0646")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Scopes()
    {
        using var first = Create();
        using var second = Create();
        using var probe = new Probe();
        using (QuicMetricDelivery.Enter(first))
        {
            probe.Send(1);
            Assert.Throws<InvalidOperationException>((Action)(() =>
            {
                using var inner = QuicMetricDelivery.Enter(second);
                probe.Send(2);
                throw new InvalidOperationException("Stop nested turn.");
            }));
            using (QuicMetricDelivery.Enter(first))
            {
                probe.Send(3);
            }

            Assert.Equal(2, first.MetricDelivery!.Retained);
        }

        await Drained(first);
        await Drained(second);
        probe.Send(4);
        Assert.Equal(new long[] { 1, 2, 3, 4 }, probe.Values.OrderBy(x => x));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0647")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task Race()
    {
        using var runtime = Create();
        using var probe = new Probe();
        var random = new Random(647);
        long count = 0;
        for (int i = 0; i < 100; i++)
        {
            using (QuicMetricDelivery.Enter(runtime))
            {
                int length = random.Next(1, 9);
                for (int j = 0; j < length; j++)
                {
                    probe.Send(count++);
                }
            }

            if (random.Next(3) == 0)
            {
                await Task.Yield();
            }
        }

        await Drained(runtime);
        Assert.Equal(Enumerable.Range(0, (int)count).Select(i => (long)i), probe.Values);
    }

    private static async Task Progress(bool shared)
    {
        await using var runtime = Create();
        await using var other = Create();
        using var release = new ManualResetEventSlim();
        var started = Signal();
        var done = Signal();
        var progress = Signal();
        using var listener = Listen(WriteMetric, () =>
        {
            if (started.TrySetResult())
            {
                release.Wait(Timeout);
                done.TrySetResult();
            }
        });
        using var stop = new CancellationTokenSource();
        await using var shard = shared ? new QuicConnectionRuntimeShard(0, new FakeMonotonicClock(1000)) : null;
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out var id, out _));
        if (shard is not null)
        {
            runtime.SetStreamWriteDispatcher((request, kind, stream, bytes, suffix) =>
                shard.TryPostStreamWrite(new QuicConnectionHandle(1), runtime, request, kind, stream, bytes, suffix));
        }

        var pump = shard is null
            ? runtime.RunAsync(Observe, cancellationToken: stop.Token)
            : shard.RunAsync((_, turn) => Observe(turn), cancellationToken: stop.Token);
        try
        {
            var write = runtime.WriteStreamAsync(id.Value, new byte[24]).AsTask();
            await started.Task.WaitAsync(Timeout);
            await write.WaitAsync(Timeout);
            var close = new QuicConnectionLocalCloseRequestedEvent(30, QuicCrtLifecycleRequirementTestSupport.CreateLocalClose());
            Assert.True(shard is null
                ? runtime.TryPostLocalApiEvent(close)
                : shard.TryPost(new QuicConnectionHandle(2), other, close));
            await progress.Task.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.False(done.Task.IsCompleted);
        }
        finally
        {
            release.Set();
            await stop.CancelAsync();
            await pump.WaitAsync(Timeout);
            if (started.Task.IsCompleted)
            {
                await done.Task.WaitAsync(Timeout);
            }
        }

        void Observe(QuicConnectionTransitionResult result)
        {
            if (result.EventKind == QuicConnectionEventKind.LocalCloseRequested)
            {
                progress.TrySetResult();
            }
        }
    }

    private static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private static QuicConnectionRuntime Create() =>
        QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath();

    private static QuicConnectionPacketReceivedEvent Packet(QuicConnectionRuntime runtime)
    {
        QuicHandshakeFlowCoordinator peer = new(new byte[] { 0x0A, 0x0B, 0x0C });
        peer.ContinueApplicationSequence(runtime);
        Assert.True(peer.TryBuildProtectedApplicationDataPacket(
            QuicFrameTestData.BuildMaxStreamsFrame(new(true, 20)),
            runtime.TlsState.OneRttOpenPacketProtectionMaterial!.Value, out var datagram));
        return new(20, runtime.ActivePath!.Value.Identity, datagram);
    }

    private static MeterListener Listen(string name, Action onMeasurement)
    {
        var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, owner) =>
        {
            if (instrument.Meter.Name == QuicMetrics.MeterName && instrument.Name == name)
            {
                owner.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<double>((_, _, _, _) => onMeasurement());
        listener.Start();
        return listener;
    }

    private static async Task Drained(QuicConnectionRuntime runtime)
    {
        using var timeout = new CancellationTokenSource(Timeout);
        while (runtime.MetricDelivery is { Retained: > 0 })
        {
            await Task.Delay(1, timeout.Token);
        }
    }

    private sealed class Probe : IDisposable
    {
        private readonly Meter meter = new(nameof(Probe));
        private readonly MeterListener listener = new();
        private readonly Histogram<long> histogram;
        internal ConcurrentQueue<long> Values { get; } = new();
        internal Action<long>? After { get; set; }

        internal Probe()
        {
            histogram = meter.CreateHistogram<long>("sequence");
            listener.SetMeasurementEventCallback<long>((_, value, _, _) =>
            {
                Values.Enqueue(value);
                After?.Invoke(value);
            });
            listener.EnableMeasurementEvents(histogram);
        }

        internal void Send(long value)
        {
            TagList tags = default;
            QuicMetricDelivery.Record(histogram, value, in tags);
        }

        public void Dispose()
        {
            listener.Dispose();
            meter.Dispose();
        }
    }
}
