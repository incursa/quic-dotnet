// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Concurrent;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_1043
{
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(8);
    private static readonly TimeSpan ProgressDeadline = TimeSpan.FromSeconds(3);

    [Fact]
    [Requirement("REQ-QUIC-CRT-1044")]
    [Requirement("REQ-QUIC-CRT-1045")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ReductionIsPrivate()
    {
        int calls = 0;
        using var runtime = Create(() => Interlocked.Increment(ref calls));
        var result = runtime.ReduceEvent(Notification(), 1);
        Assert.Equal(0, Volatile.Read(ref calls));
        Assert.Empty(result.Effects);
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1044")]
    [Requirement("REQ-QUIC-CRT-1048")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task ManualProgress()
    {
        using var gate = new BlockedObserver();
        await using var runtime = Create(gate.Observe);
        var first = Task.Run(() => runtime.Transition(Notification(), 1));
        try
        {
            await gate.Started.Task.WaitAsync(Deadline);
            var transition = await first.WaitAsync(ProgressDeadline);
            Assert.Empty(transition.Effects);
            Assert.False(gate.Completed.Task.IsCompleted);
        }
        finally
        {
            gate.Release();
            await first.WaitAsync(Deadline);
            await gate.Completed.Task.WaitAsync(Deadline);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1049")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public Task DedicatedProgress() => ReaderProgress(shared: false);

    [Fact]
    [Requirement("REQ-QUIC-CRT-1050")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public Task ShardProgress() => ReaderProgress(shared: true);

    [Fact]
    [Requirement("REQ-QUIC-CRT-1054")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task FailureIsLocal()
    {
        var done = Signal();
        int calls = 0;
        await using var runtime = Create(() =>
        {
            if (Interlocked.Increment(ref calls) == 1)
            {
                throw new InvalidOperationException("First notification failed.");
            }

            done.TrySetResult();
        });

        runtime.Transition(Notification(), 1);
        runtime.Transition(Notification(), 2);
        await done.Task.WaitAsync(Deadline);
        Assert.Equal(2, Volatile.Read(ref calls));
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1058")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task NoContextFlow()
    {
        var ambient = new AsyncLocal<object?> { Value = new object() };
        var result = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var runtime = Create(() => result.TrySetResult(ambient.Value is null));
        runtime.Transition(Notification(), 1);
        Assert.True(await result.Task.WaitAsync(Deadline));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1043")]
    [Requirement("REQ-QUIC-CRT-1045")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Disabled()
    {
        using var runtime = new QuicConnectionRuntime(QuicConnectionStreamStateTestHelpers.CreateState());
        Assert.Null(runtime.OmittedTlsObservationCount);
        Assert.Empty(runtime.Transition(Notification(), 1).Effects);
        Assert.Null(runtime.OmittedTlsObservationCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1046")]
    [Requirement("REQ-QUIC-CRT-1047")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task UnpublishedTurn()
    {
        var seen = new ConcurrentQueue<int>();
        var done = Signal();
        var pending = new QuicDeferredObserver<int>(value =>
        {
            seen.Enqueue(value);
            if (value == 5)
            {
                done.TrySetResult();
            }
        });

        pending.Capture(1, 1);
        pending.Publish(2);
        pending.Capture(3, 3);
        pending.Capture(4, 4);
        pending.Publish(4);
        pending.Publish(4);
        pending.Capture(5, 5);
        pending.Publish(5);
        await done.Task.WaitAsync(Deadline);
        Assert.Equal([4, 5], seen.ToArray());
        Assert.Equal(2L, pending.Omitted);
        Assert.Equal(0, pending.Retained);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1051")]
    [Requirement("REQ-QUIC-CRT-1052")]
    [Requirement("REQ-QUIC-CRT-1053")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task BlockedAndOrdered()
    {
        using var gate = new BlockedObserver();
        var done = Signal();
        var seen = new ConcurrentQueue<int>();
        var delivery = new QuicDeferredObserver<int>(value =>
        {
            seen.Enqueue(value);
            if (value == 0)
            {
                gate.Observe();
            }
            else if (value == QuicDeferredObserver<int>.Capacity)
            {
                done.TrySetResult();
            }
        });

        delivery.Capture(1, 0);
        delivery.Publish(1);
        await gate.Started.Task.WaitAsync(Deadline);
        try
        {
            for (int index = 1; index <= 12; index++)
            {
                ulong sequence = index <= 3 ? 2UL : 3UL;
                delivery.Capture(sequence, index);
                if (index == 3)
                {
                    delivery.Publish(sequence);
                }
            }

            Assert.Equal(8, delivery.Retained);
            Assert.Equal(4L, delivery.Omitted);
            delivery.Publish(3);
            Assert.Equal([0], seen.ToArray());
        }
        finally
        {
            gate.Release();
            await gate.Completed.Task.WaitAsync(Deadline);
        }

        await done.Task.WaitAsync(Deadline);
        Assert.Equal(Enumerable.Range(0, 9), seen);
        Assert.Equal(0, delivery.Retained);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1046")]
    [Requirement("REQ-QUIC-CRT-1047")]
    [Requirement("REQ-QUIC-CRT-1051")]
    [Requirement("REQ-QUIC-CRT-1052")]
    [Requirement("REQ-QUIC-CRT-1053")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task GeneratedTurns()
    {
        var random = new Random(1052);
        var observed = new ConcurrentQueue<int>();
        var signals = new ConcurrentQueue<TaskCompletionSource>();
        var delivery = new QuicDeferredObserver<int>(value =>
        {
            observed.Enqueue(value);
            if (value < 0 && signals.TryDequeue(out var signal))
            {
                signal.TrySetResult();
            }
        });

        var expected = new List<int>();
        long omissions = 0;
        for (int turn = 1; turn <= 256; turn++)
        {
            ulong sequence = (ulong)turn;
            int count = random.Next(1, 24);
            int last = Math.Min(QuicDeferredObserver<int>.Capacity, count);
            var done = Signal();
            signals.Enqueue(done);
            for (int index = 1; index <= count; index++)
            {
                int value = index == last ? -turn : (turn * 100) + index;
                delivery.Capture(sequence, value);
                if (index <= last)
                {
                    expected.Add(value);
                }
            }

            omissions += count - last;
            Assert.Equal(last, delivery.Retained);
            delivery.Publish(sequence);
            delivery.Publish(sequence);
            await done.Task.WaitAsync(Deadline);
        }

        Assert.Equal(omissions, delivery.Omitted);
        Assert.Equal(expected, observed.ToList());
        Assert.Equal(0, delivery.Retained);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1055")]
    [Requirement("REQ-QUIC-CRT-1056")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task DisposeWhileBlocked()
    {
        using var gate = new BlockedObserver();
        await using var runtime = Create(gate.Observe);
        runtime.Transition(Notification(), 1);
        await gate.Started.Task.WaitAsync(Deadline);
        try
        {
            runtime.Transition(Notification(), 2);
            Assert.Equal(0L, runtime.OmittedTlsObservationCount);
            await runtime.DisposeAsync().AsTask().WaitAsync(ProgressDeadline);
            Assert.False(gate.Completed.Task.IsCompleted);
            Assert.Equal(1L, runtime.OmittedTlsObservationCount);
        }
        finally
        {
            gate.Release();
            await gate.Completed.Task.WaitAsync(Deadline);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1056")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task StopDropsWaiting()
    {
        using var gate = new BlockedObserver();
        var deliveries = new ConcurrentQueue<int>();
        var pending = new QuicDeferredObserver<int>(value =>
        {
            deliveries.Enqueue(value);
            gate.Observe();
        });
        pending.Capture(1, 1);
        pending.Publish(1);
        await gate.Started.Task.WaitAsync(Deadline);
        try
        {
            pending.Capture(2, 2);
            pending.Publish(2);
            pending.Capture(3, 3);
            pending.Stop();
            pending.Stop();
            pending.Capture(4, 4);
            pending.Publish(4);
            Assert.Equal(0, pending.Retained);
            Assert.Equal(3L, pending.Omitted);
        }
        finally
        {
            gate.Release();
            await gate.Completed.Task.WaitAsync(Deadline);
        }

        Assert.Equal([1], deliveries.ToArray());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1057")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void TerminalUpdate()
    {
        int calls = 0;
        using var runtime = Create(() => Interlocked.Increment(ref calls));
        runtime.Transition(Close(), 30);
        Assert.NotNull(runtime.TerminalState);
        var late = runtime.ReduceEvent(Notification(), 31);
        runtime.Dispose();
        Assert.False(late.StateChanged);
        Assert.Equal(0, Volatile.Read(ref calls));
        Assert.Equal(0L, runtime.OmittedTlsObservationCount);
    }

    private static async Task ReaderProgress(bool shared)
    {
        using var gate = new BlockedObserver();
        await using var runtime = Create(gate.Observe);
        await using var other = new QuicConnectionRuntime(QuicConnectionStreamStateTestHelpers.CreateState());
        var progress = Signal();
        using var stop = new CancellationTokenSource();
        await using var shard = shared ? new QuicConnectionRuntimeShard(0, new FakeMonotonicClock(1_000)) : null;
        var pump = shard is null
            ? runtime.RunAsync(Observe, cancellationToken: stop.Token)
            : shard.RunAsync((_, turn) => Observe(turn), cancellationToken: stop.Token);
        try
        {
            Assert.True(shard is null ? runtime.TryPostNetworkEvent(Notification())
                : shard.TryPost(new QuicConnectionHandle(1), runtime, Notification()));
            await gate.Started.Task.WaitAsync(Deadline);
            Assert.True(shard is null ? runtime.TryPostLocalApiEvent(Close())
                : shard.TryPost(new QuicConnectionHandle(2), other, Close()));
            await progress.Task.WaitAsync(ProgressDeadline);
            Assert.False(gate.Completed.Task.IsCompleted);
        }
        finally
        {
            gate.Release();
            await stop.CancelAsync();
            await pump.WaitAsync(Deadline);
            if (gate.Started.Task.IsCompleted)
            {
                await gate.Completed.Task.WaitAsync(Deadline);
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

    private static QuicConnectionRuntime Create(Action observe)
        => new(QuicConnectionStreamStateTestHelpers.CreateState(), tlsKeyLogSecretObserver: _ => observe());

    // A present, empty value exercises dispatch without a handshake or key material.
    private static QuicConnectionTlsStateUpdatedEvent Notification()
        => new(1, new(QuicTlsUpdateKind.KeyLogSecretAvailable, KeyLogSecret: default(QuicTlsKeyLogSecret)));

    private static QuicConnectionLocalCloseRequestedEvent Close()
        => new(30, QuicCrtLifecycleRequirementTestSupport.CreateLocalClose());

    private static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private sealed class BlockedObserver : IDisposable
    {
        private readonly ManualResetEventSlim gate = new();
        internal TaskCompletionSource Started { get; } = Signal();
        internal TaskCompletionSource Completed { get; } = Signal();

        internal void Observe()
        {
            Started.TrySetResult();
            gate.Wait(Deadline);
            Completed.TrySetResult();
        }

        internal void Release() => gate.Set();
        public void Dispose() => gate.Dispose();
    }
}
