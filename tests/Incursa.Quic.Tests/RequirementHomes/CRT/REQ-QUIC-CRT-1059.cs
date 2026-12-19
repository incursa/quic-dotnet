// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics.Metrics;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_1059
{
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(10);

    [Fact]
    [Requirement("REQ-QUIC-CRT-1061")]
    [Requirement("REQ-QUIC-CRT-1064")]
    [Requirement("REQ-QUIC-CRT-1072")]
    [Requirement("REQ-QUIC-CRT-1075")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Unstarted()
    {
        using var pool = Pool();
        var runtime = Create();
        Assert.True(PostPacket(runtime, pool));
        Assert.True(PostPacket(runtime, pool));
        Assert.True(runtime.TryPostLocalApiEvent(Close()));

        await runtime.DisposeAsync();
        await runtime.DisposeAsync();

        Assert.False(runtime.TryPostNetworkEvent(Signal(1)));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => runtime.RunAsync().WaitAsync(Deadline));
        Assert.Null(runtime.TerminalState);
        Assert.Null(await runtime.TerminalCompletion.WaitAsync(Deadline));
        Returned(pool, 2);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1065")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task RejectedPacket()
    {
        using var pool = Pool();
        var runtime = Create();
        await runtime.DisposeAsync();
        Assert.False(PostPacket(runtime, pool));
        Returned(pool, 1);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1061")]
    [Requirement("REQ-QUIC-CRT-1062")]
    [Requirement("REQ-QUIC-CRT-1063")]
    [Requirement("REQ-QUIC-CRT-1070")]
    [Requirement("REQ-QUIC-CRT-1073")]
    [Requirement("REQ-QUIC-CRT-1074")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public Task ActiveReader() => HoldReader(preloaded: false);

    [Fact]
    [Requirement("REQ-QUIC-CRT-1059")]
    [Requirement("REQ-QUIC-CRT-1062")]
    [Requirement("REQ-QUIC-CRT-1063")]
    [Requirement("REQ-QUIC-CRT-1074")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public Task PreloadedReader() => HoldReader(preloaded: true);

    [Fact]
    [Requirement("REQ-QUIC-CRT-1060")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task DuplicateStart()
    {
        await using var runtime = Create();
        using var stop = new CancellationTokenSource(Deadline);
        int seen = 0;
        Task reader = runtime.RunAsync(_ => Interlocked.Increment(ref seen), cancellationToken: stop.Token);
        await Assert.ThrowsAsync<InvalidOperationException>(() => runtime.RunAsync().WaitAsync(Deadline));
        Assert.True(runtime.TryPostNetworkEvent(Signal(1)));
        await stop.CancelAsync();
        await reader.WaitAsync(Deadline);
        Assert.Equal(1, Volatile.Read(ref seen));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1066")]
    [Requirement("REQ-QUIC-CRT-1067")]
    [Requirement("REQ-QUIC-CRT-1068")]
    [Requirement("REQ-QUIC-CRT-1070")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task ReaderFailure()
    {
        using var pool = Pool();
        var runtime = Create();
        var accept = runtime.AcceptInboundStreamAsync().AsTask();
        var failure = new InvalidDataException("Dispatch failed.");
        Assert.True(PostPacket(runtime, pool));
        Assert.True(PostPacket(runtime, pool));

        Task reader = runtime.RunAsync(_ => throw failure);
        var reported = await Assert.ThrowsAsync<InvalidDataException>(() => reader.WaitAsync(Deadline));
        bool admitted = runtime.TryPostNetworkEvent(Signal(1));
        var stopped = await Assert.ThrowsAsync<InvalidDataException>(() => runtime.DisposeAsync().AsTask().WaitAsync(Deadline));

        Assert.Same(failure, reported);
        Assert.Same(failure, stopped);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => accept.WaitAsync(Deadline));
        Assert.False(admitted);
        Assert.Null(await runtime.TerminalCompletion.WaitAsync(Deadline));
        Returned(pool, 2);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1069")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task TerminalResult()
    {
        var runtime = Create();
        Assert.True(runtime.TryPostLocalApiEvent(Close()));
        using var stop = new CancellationTokenSource(Deadline);
        Task reader = runtime.RunAsync(cancellationToken: stop.Token);
        var terminal = await runtime.TerminalCompletion.WaitAsync(Deadline);
        Assert.NotNull(terminal);
        await runtime.DisposeAsync().AsTask().WaitAsync(Deadline);
        await reader.WaitAsync(Deadline);
        Assert.Equal(terminal, runtime.TerminalState);
        Assert.Equal(terminal, await runtime.TerminalCompletion);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1070")]
    [Requirement("REQ-QUIC-CRT-1071")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task CancellationDrain()
    {
        using var pool = Pool();
        await using var runtime = Create();
        using var stop = new CancellationTokenSource();
        var seen = new List<ulong>();
        for (int i = 0; i < 4; i++)
        {
            Assert.True(PostPacket(runtime, pool));
        }

        await stop.CancelAsync();
        await runtime.RunAsync(result => seen.Add(result.Sequence), cancellationToken: stop.Token)
            .WaitAsync(Deadline);
        Assert.Equal([1UL, 2UL, 3UL, 4UL], seen);
        Assert.False(runtime.TryPostNetworkEvent(Signal(1)));
        Returned(pool, 4);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1059")]
    [Requirement("REQ-QUIC-CRT-1060")]
    [Requirement("REQ-QUIC-CRT-1061")]
    [Requirement("REQ-QUIC-CRT-1063")]
    [Requirement("REQ-QUIC-CRT-1072")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task StartRace()
    {
        using var pool = Pool();
        for (int index = 1; index <= 64; index++)
        {
            var runtime = Create();
            Assert.True(PostPacket(runtime, pool));
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            int hits = 0;
            int starts = 0;
            async Task TryRun()
            {
                await start.Task;
                Task reader;
                try
                {
                    reader = runtime.RunAsync(_ => Interlocked.Increment(ref hits));
                }
                catch (InvalidOperationException)
                {
                    // Either another reader won or the runtime already stopped.
                    return;
                }

                Interlocked.Increment(ref starts);
                await reader;
            }

            async Task Dispose()
            {
                await start.Task;
                await runtime.DisposeAsync();
            }

            var operations = Task.WhenAll(TryRun(), Dispose(), TryRun(), Dispose());
            start.SetResult();
            await operations.WaitAsync(Deadline);
            Assert.InRange(starts, 0, 1);
            Assert.InRange(hits, 0, starts);
            Assert.False(runtime.TryPostNetworkEvent(Signal(index)));
            Returned(pool, index);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1064")]
    [Requirement("REQ-QUIC-CRT-1065")]
    [Requirement("REQ-QUIC-CRT-1066")]
    [Requirement("REQ-QUIC-CRT-1067")]
    [Requirement("REQ-QUIC-CRT-1070")]
    [Requirement("REQ-QUIC-CRT-1073")]
    [Requirement("REQ-QUIC-CRT-1075")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task GeneratedSequences()
    {
        using var pool = Pool();
        var random = new Random(1059);
        int total = 0;
        for (int iteration = 0; iteration < 96; iteration++)
        {
            var runtime = Create();
            using var stop = new CancellationTokenSource();
            int count = random.Next(1, 12);
            for (int item = 0; item < count; item++)
            {
                Assert.True(PostPacket(runtime, pool));
            }

            total += count;
            int seen = 0;
            int mode = random.Next(3);
            int failAt = random.Next(1, count + 1);
            if (mode == 1)
            {
                Task reader = runtime.RunAsync(_ =>
                {
                    if (++seen == failAt)
                    {
                        throw new InvalidDataException();
                    }
                });
                await Assert.ThrowsAsync<InvalidDataException>(() => reader.WaitAsync(Deadline));
                await Assert.ThrowsAsync<InvalidDataException>(() => runtime.DisposeAsync().AsTask().WaitAsync(Deadline));
                Assert.Equal(failAt, seen);
            }
            else
            {
                if (mode == 2)
                {
                    await stop.CancelAsync();
                    await runtime.RunAsync(_ => seen++, cancellationToken: stop.Token).WaitAsync(Deadline);
                }

                await runtime.DisposeAsync();
                await runtime.DisposeAsync();
                Assert.Equal(mode == 2 ? count : 0, seen);
            }

            Assert.False(PostPacket(runtime, pool));
            Returned(pool, ++total);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1067")]
    [Requirement("REQ-QUIC-CRT-1076")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    [Requirement("REQ-QUIC-CRT-0642")]
    public async Task BrokenCloseMeter()
    {
        var runtime = Create();
        var delivered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var listener = ListenForClose(() =>
        {
            delivered.TrySetResult();
            throw new InvalidOperationException("Listener failed.");
        });
        var failure = new InvalidDataException("Reader failed.");
        Assert.True(runtime.TryPostNetworkEvent(Signal(1)));
        Task reader = runtime.RunAsync(_ => throw failure);
        Assert.Same(failure, await Assert.ThrowsAsync<InvalidDataException>(() => reader.WaitAsync(Deadline)));
        var error = await Assert.ThrowsAsync<InvalidDataException>(() => runtime.DisposeAsync().AsTask().WaitAsync(Deadline));
        Assert.Same(failure, error);
        await delivered.Task.WaitAsync(Deadline);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1063")]
    [Requirement("REQ-QUIC-CRT-1076")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    [Requirement("REQ-QUIC-CRT-0645")]
    public async Task ReentrantCloseMeter()
    {
        var runtime = Create();
        var entered = new TaskCompletionSource<Task>(TaskCreationOptions.RunContinuationsAsynchronously);
        var completed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        using var listener = ListenForClose(() =>
        {
            entered.TrySetResult(runtime.DisposeAsync().AsTask());
            release.Wait(Deadline);
            completed.TrySetResult();
        });
        Task stopping = Task.Run(() => runtime.DisposeAsync().AsTask());
        Task joined = await entered.Task.WaitAsync(Deadline);
        try
        {
            await Task.WhenAll(stopping, joined).WaitAsync(TimeSpan.FromSeconds(3));
            Assert.False(completed.Task.IsCompleted);
        }
        finally
        {
            release.Set();
            await completed.Task.WaitAsync(Deadline);
            await stopping.WaitAsync(Deadline);
        }
    }

    private static MeterListener ListenForClose(Action callback)
    {
        var listener = new MeterListener
        {
            InstrumentPublished = static (instrument, owner) =>
            {
                if (instrument.Meter.Name == QuicMetrics.MeterName
                    && instrument.Name == "incursa.quic.connections.closed")
                {
                    owner.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>((_, _, _, _) => callback());
        listener.Start();
        return listener;
    }

    private static async Task HoldReader(bool preloaded)
    {
        using var pool = Pool();
        using var release = new ManualResetEventSlim();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var runtime = Create();
        var accept = runtime.AcceptInboundStreamAsync().AsTask();
        int seen = 0;
        void Observe(QuicConnectionTransitionResult result)
        {
            if (Interlocked.Increment(ref seen) == 1)
            {
                entered.TrySetResult();
                if (!release.Wait(Deadline))
                {
                    throw new TimeoutException();
                }
            }
        }

        if (preloaded)
        {
            Assert.True(PostPacket(runtime, pool));
        }

        Task reader = preloaded ? Task.Run(() => runtime.RunAsync(Observe)) : runtime.RunAsync(Observe);
        if (!preloaded)
        {
            Assert.True(PostPacket(runtime, pool));
        }

        await entered.Task.WaitAsync(Deadline);
        Assert.True(PostPacket(runtime, pool));
        Task first = runtime.DisposeAsync().AsTask();
        Task second = runtime.DisposeAsync().AsTask();
        try
        {
            Assert.True(runtime.HasProcessingTask);
            Assert.False(first.IsCompleted);
            Assert.False(second.IsCompleted);
            Assert.False(accept.IsCompleted);
            Assert.False(runtime.TerminalCompletion.IsCompleted);
            Assert.False(runtime.TryPostNetworkEvent(Signal(3)));
            Assert.Equal(2, pool.Snapshot.CurrentOutstanding);
        }
        finally
        {
            release.Set();
            await Task.WhenAll(reader, first, second).WaitAsync(Deadline);
            await Assert.ThrowsAsync<ObjectDisposedException>(() => accept.WaitAsync(Deadline));
        }

        Assert.Equal(1, Volatile.Read(ref seen));
        Returned(pool, 2);
    }

    private static QuicConnectionRuntime Create()
    {
        var runtime = new QuicConnectionRuntime(QuicConnectionStreamStateTestHelpers.CreateState());
        runtime.SetPhaseForTesting(QuicConnectionPhase.Active);
        return runtime;
    }

    private static QuicConnectionFlowControlCreditUpdatedEvent Signal(long ticks) => new(ticks);

    private static QuicConnectionLocalCloseRequestedEvent Close()
        => new(1, QuicCrtLifecycleRequirementTestSupport.CreateLocalClose());

    private static QuicReceiveBufferPool Pool() => new(bufferSize: 32, ringSize: 2);

    private static bool PostPacket(QuicConnectionRuntime runtime, QuicReceiveBufferPool pool)
    {
        var lease = pool.Rent();
        try
        {
            lease.Buffer[0] = 0;
            var packet = new QuicConnectionPacketReceivedEvent(
                1,
                new QuicConnectionPathIdentity("203.0.113.10", RemotePort: 443),
                lease.Buffer.AsMemory(0, 1),
                OwnedDatagramBuffer: lease.Buffer,
                OwnedDatagramBufferOwnership: lease.Ownership);
            if (!runtime.TryPostNetworkEvent(packet))
            {
                Assert.True(pool.Snapshot.CurrentOutstanding > 0);
                return false;
            }

            lease.TransferToRuntime();
            return true;
        }
        finally
        {
            lease.Dispose();
        }
    }

    private static void Returned(QuicReceiveBufferPool pool, int total)
    {
        var snapshot = pool.Snapshot;
        Assert.Equal(total, snapshot.Returns);
        Assert.Equal(0, snapshot.CurrentOutstanding);
        Assert.Equal(0, snapshot.DoubleReturnAttempts);
    }
}
