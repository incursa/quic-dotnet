// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using PathFixture = Incursa.Quic.Tests.QuicPathMigrationRecoveryTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0605
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(8);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0605")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Event()
    {
        var sink = new Sink();
        using var runtime = Create(sink);
        int delivered = 0;
        sink.Handle = _ => delivered++;
        var result = runtime.ReduceEvent(CandidatePacket(), 20);
        Assert.NotEmpty(result.Effects.OfType<QuicConnectionEmitDiagnosticEffect>());
        Assert.Equal(0, delivered);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0606")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Packet()
    {
        var sink = new Sink();
        using var runtime = Create(sink);
        int delivered = 0;
        sink.Handle = _ => delivered++;
        var result = runtime.ReducePacketReceived(new(CandidatePacket()), 20, deferApplicationAckFinalization: false);
        Assert.NotEmpty(result.Effects.OfType<QuicConnectionEmitDiagnosticEffect>());
        Assert.Equal(0, delivered);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0607")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Manual()
    {
        var sink = new Sink();
        using var runtime = Create(sink);
        List<QuicDiagnosticEvent> delivered = [];
        sink.Handle = delivered.Add;
        var result = runtime.Transition(CandidatePacket(), 20);
        Assert.NotEmpty(delivered);
        Assert.Equal(result.Effects.OfType<QuicConnectionEmitDiagnosticEffect>().Select(x => x.Diagnostic), delivered);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0608")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Dedicated()
    {
        await Progress(false);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0609")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Shared()
    {
        await Progress(true);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0610")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Failure()
    {
        var sink = new Sink();
        using var runtime = Create(sink);
        sink.Handle = _ => throw new InvalidOperationException("observer");
        var result = runtime.Transition(CandidatePacket(), 20);
        Assert.NotEmpty(result.Effects.OfType<QuicConnectionEmitDiagnosticEffect>());
        Assert.Null(runtime.TerminalState);
        var delivered = Signal();
        sink.Handle = item =>
        {
            if (item.DatagramLength == 1)
            {
                throw new InvalidOperationException("first");
            }

            delivered.TrySetResult();
        };
        runtime.DispatchObserverEffect(Diagnostic(1));
        runtime.DispatchObserverEffect(Diagnostic(2));
        await delivered.Task.WaitAsync(Timeout);
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0611")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task Order()
    {
        var sink = new Sink();
        using var runtime = Create(sink);
        ConcurrentQueue<int> delivered = new();
        var finished = Signal();
        int active = 0;
        int overlap = 0;
        sink.Handle = item =>
        {
            if (Interlocked.Increment(ref active) != 1)
            {
                Interlocked.Increment(ref overlap);
            }

            delivered.Enqueue(item.DatagramLength!.Value);
            Interlocked.Decrement(ref active);
            if (item.DatagramLength == 255)
            {
                finished.TrySetResult();
            }
        };
        var random = new Random(611);
        for (int i = 0; i < 256; i++)
        {
            runtime.DispatchObserverEffect(Diagnostic(i));
            if (random.Next(5) == 0)
            {
                await Task.Yield();
            }
        }

        await finished.Task.WaitAsync(Timeout);
        Assert.Equal(Enumerable.Range(0, 256), delivered);
        Assert.Equal(0, overlap);
        Assert.Equal(0, runtime.OmittedDiagnosticCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0612")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Bound()
    {
        await HoldAndDrain(QuicHostedDiagnostics.Capacity + 7);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0613")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Shutdown()
    {
        await HoldAndDrain(2);
    }

    private static async Task HoldAndDrain(int number)
    {
        var sink = new Sink();
        await using var runtime = Create(sink);
        using var release = new ManualResetEventSlim();
        var started = Signal();
        var drained = Signal();
        int last = Math.Min(number, QuicHostedDiagnostics.Capacity);
        ConcurrentQueue<int> delivered = new();
        sink.Handle = item =>
        {
            int index = item.DatagramLength!.Value;
            delivered.Enqueue(index);
            if (index == 0)
            {
                started.TrySetResult();
                release.Wait(Timeout);
            }

            if (index == last)
            {
                drained.TrySetResult();
            }
        };

        try
        {
            runtime.DispatchObserverEffect(Diagnostic(0));
            await started.Task.WaitAsync(Timeout);
            for (int i = 1; i <= number; i++)
            {
                runtime.DispatchObserverEffect(Diagnostic(i));
            }

            Assert.Equal(number - last, runtime.OmittedDiagnosticCount);
            await runtime.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
            Assert.False(drained.Task.IsCompleted);
        }
        finally
        {
            release.Set();
        }

        await drained.Task.WaitAsync(Timeout);
        Assert.Equal(Enumerable.Range(0, last + 1), delivered);
    }

    private static async Task Progress(bool shared)
    {
        var sink = new Sink();
        await using var runtime = Create(sink);
        await using var other = PathFixture.CreateRuntime();
        using var release = new ManualResetEventSlim();
        var started = Signal();
        var done = Signal();
        var progress = Signal();
        sink.Handle = _ =>
        {
            if (started.TrySetResult())
            {
                release.Wait(Timeout);
                done.TrySetResult();
            }
        };
        using var stop = new CancellationTokenSource();
        await using var shard = shared ? new QuicConnectionRuntimeShard(0, new FakeMonotonicClock(1_000)) : null;
        var first = new QuicConnectionHandle(1);
        var second = new QuicConnectionHandle(2);
        var pump = shard is null
            ? runtime.RunAsync(Observe, cancellationToken: stop.Token)
            : shard.RunAsync((_, turn) => Observe(turn), cancellationToken: stop.Token);
        try
        {
            Assert.True(shard is null ? runtime.TryPostNetworkEvent(CandidatePacket())
                : shard.TryPostPacketReceived(first, runtime, new(CandidatePacket()), null, default));
            await started.Task.WaitAsync(Timeout);
            var close = new QuicConnectionLocalCloseRequestedEvent(30, QuicCrtLifecycleRequirementTestSupport.CreateLocalClose());
            Assert.True(shard is null ? runtime.TryPostLocalApiEvent(close) : shard.TryPost(second, other, close));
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

    private static QuicConnectionRuntime Create(Sink sink)
        => PathFixture.CreateRuntimeWithConfirmedHandshakeAndActivePath(new("203.0.113.1", RemotePort: 443), sink);

    private static QuicConnectionPacketReceivedEvent CandidatePacket()
        => new(20, new("203.0.113.2", RemotePort: 443), new byte[1200]);

    private static QuicConnectionEmitDiagnosticEffect Diagnostic(int index)
        => new(new QuicDiagnosticEvent("connection", "packet", "test") { DatagramLength = index });

    private sealed class Sink : IQuicDiagnosticsSink
    {
        public bool IsEnabled => true;

        internal Action<QuicDiagnosticEvent>? Handle { get; set; }

        public void Emit(QuicDiagnosticEvent diagnosticEvent) => Handle?.Invoke(diagnosticEvent);
    }
}
