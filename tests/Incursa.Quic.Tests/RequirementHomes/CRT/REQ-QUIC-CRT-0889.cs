// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Immutable;
using System.Runtime.CompilerServices;
using Window = Incursa.Quic.Tests.REQ_QUIC_CRT_0708.Window;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0889
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0889")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Readers()
    {
        using var stream = Open();
        var targets = Enumerable.Range(0, 4).Select(_ => new byte[1]).ToArray();
        var reads = targets.Select(target => stream.ReadAsync(target.AsMemory()).AsTask()).ToArray();
        Assert.All(reads, read => Assert.False(read.IsCompleted));
        Arrive(stream, [5, 7, 11, 13]);
        var lengths = await Task.WhenAll(reads).WaitAsync(Limit);
        Assert.All(lengths, length => Assert.Equal(1, length));
        Assert.Equal(new byte[] { 5, 7, 11, 13 }, targets.Select(t => t[0]).Order());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0890")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Isolated()
    {
        using var stream = Open();
        using var stop = new CancellationTokenSource();
        var first = new byte[1];
        var last = new byte[1];
        var a = stream.ReadAsync(first.AsMemory()).AsTask();
        var canceled = stream.ReadAsync(new byte[2].AsMemory(), stop.Token).AsTask();
        var b = stream.ReadAsync(last.AsMemory()).AsTask();
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled.WaitAsync(Limit));
        Arrive(stream, [1, 2]);
        Assert.Equal(new[] { 1, 1 }, await Task.WhenAll(a, b).WaitAsync(Limit));
        Assert.Equal(3, first[0] + last[0]);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0891")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Notify()
    {
        using var stream = Open();
        var pending = stream.ReadAsync(new byte[1].AsMemory()).AsTask();
        var signal = ReadSignal(stream);
        Assert.NotNull(signal);
        using var release = new ManualResetEventSlim();
        var held = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var waiter = Task.Factory.StartNew(() =>
        {
            lock (signal)
            {
                held.SetResult();
                Assert.True(release.Wait(Limit + Limit));
            }
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        await held.Task.WaitAsync(Limit);
        var dispatch = Task.Run(() => Arrive(stream, [9]));
        try
        {
            await dispatch.WaitAsync(Limit);
        }
        finally
        {
            release.Set();
            await Task.WhenAll(waiter, dispatch).WaitAsync(Limit);
        }

        Assert.Equal(1, await pending.WaitAsync(Limit));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0892")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Terminal()
    {
        using var stream = Open();
        var readers = Enumerable.Range(0, 5)
            .Select(_ => stream.ReadAsync(new byte[1].AsMemory()).AsTask()).ToArray();
        var drain = stream.TryReadTerminalAsync(new byte[1], default);
        var error = new QuicException(QuicError.ConnectionAborted, 71, "closed");
        stream.HandleRuntimeNotification(new(QuicStreamNotificationKind.ConnectionTerminated, error));
        Assert.Equal(0, await drain.AsTask().WaitAsync(Limit));
        foreach (var read in readers)
        {
            Assert.Same(error, await Assert.ThrowsAsync<QuicException>(() => read.WaitAsync(Limit)));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0893")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Direct()
    {
        using var stream = Open();
        using var earlier = new CancellationTokenSource();
        byte[] first = new byte[1];
        var a = stream.TryReadTerminalAsync(first, earlier.Token);
        Arrive(stream, [23]);
        Assert.True(a.IsCompletedSuccessfully);
        earlier.Cancel();
        var next = new byte[1];
        var b = stream.TryReadTerminalAsync(next, default);
        Arrive(stream, [42], 1);
        Assert.Equal(1, await b.AsTask().WaitAsync(Limit));
        Assert.Equal(1, await a);
        Assert.Equal(23, first[0]);
        Assert.Equal(42, next[0]);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0894")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Handoff()
    {
        using var writes = new Writes();
        var first = writes.Start(0);
        var second = writes.Start(1);
        var third = writes.Start(2);
        var fin = writes.Stream.CompleteWritesAsync().AsTask();
        await writes.Advance(4);
        await fin.WaitAsync(Limit);
        Assert.False(writes.Stream.WritesClosed.IsCompleted);
        Assert.Equal(3UL, writes.Window.Snapshot.FinalSize);
        writes.Window.VerifyPrefix(3);
        QuicStreamLifecycleTestSupport.AcknowledgeStreamPackets(writes.Window.Runtime, writes.Stream);
        Assert.True(writes.Stream.WritesClosed.IsCompletedSuccessfully);
        await third;
        await second;
        await first;
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0895")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Cancel()
    {
        using var writes = new Writes();
        using var stop = new CancellationTokenSource();
        var first = writes.Start(0);
        var rejected = writes.Start(24, stop.Token).AsTask();
        var next = writes.Start(1);
        stop.Cancel();
        var error = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => rejected.WaitAsync(Limit));
        Assert.Equal(stop.Token, error.CancellationToken);
        await writes.Advance(2);
        await next;
        await first;
        writes.Window.VerifyPrefix(2);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0896")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Finish()
    {
        using var writes = new Writes();
        await REQ_QUIC_CRT_0870.DuringRead(writes.Window.Book, async () =>
        {
            var finish = writes.Stream.CompleteWritesAsync().AsTask();
            await writes.Advance(1);
            await finish.WaitAsync(Limit);
        });
        Assert.True(writes.Window.Snapshot.HasFinalSize);
        Assert.Equal(0UL, writes.Window.Snapshot.FinalSize);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0897")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Dispose()
    {
        using var writes = new Writes();
        var first = writes.Start(0);
        var queued = Enumerable.Range(1, 12).Select(i => writes.Start(i).AsTask()).ToArray();
        var dispose = writes.Stream.DisposeAsync().AsTask();
        await writes.Advance(2);
        await dispose.WaitAsync(Limit);
        await first;
        foreach (var item in queued)
        {
            await Assert.ThrowsAsync<ObjectDisposedException>(() => item.WaitAsync(Limit));
        }

        writes.Window.VerifyPrefix(1);
        Assert.False(writes.Stream.WritesClosed.IsCompleted);
        QuicStreamLifecycleTestSupport.AcknowledgeStreamPackets(writes.Window.Runtime, writes.Stream);
        Assert.True(writes.Stream.WritesClosed.IsCompletedSuccessfully);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0898")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Closure()
    {
        using var stream = Open();
        var read = stream.ReadsClosed;
        var write = stream.WritesClosed;
        var subscribed = await Task.WhenAll(Enumerable.Range(0, 32)
            .Select(_ => Task.Run(() => (stream.ReadsClosed, stream.WritesClosed))));
        var first = new QuicException(QuicError.StreamAborted, 54, "first");
        var later = new QuicException(QuicError.StreamAborted, 55, "second");
        stream.HandleRuntimeNotification(new(QuicStreamNotificationKind.ReadAborted, first));
        stream.HandleRuntimeNotification(new(QuicStreamNotificationKind.WriteAborted, later));
        stream.HandleRuntimeNotification(new(QuicStreamNotificationKind.ReadAborted, later));
        stream.HandleRuntimeNotification(new(QuicStreamNotificationKind.WriteAborted, first));
        await stream.DisposeAsync();
        foreach (var item in subscribed.Append((read, write)).Append((stream.ReadsClosed, stream.WritesClosed)))
        {
            Assert.Same(first, await Assert.ThrowsAsync<QuicException>(() => item.Item1.WaitAsync(Limit)));
            Assert.Same(later, await Assert.ThrowsAsync<QuicException>(() => item.Item2.WaitAsync(Limit)));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0899")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task History()
    {
        var random = new Random(899);
        for (int round = 0; round < 16; round++)
        {
            using var writes = new Writes();
            using var stop = new CancellationTokenSource();
            var accepted = new List<Task> { writes.Start(0).AsTask() };
            var rejected = new List<Task>();
            for (int i = 1; i < 24; i++)
            {
                if (random.Next(3) == 0)
                {
                    rejected.Add(writes.Start(50 + i, stop.Token).AsTask());
                }
                else
                {
                    accepted.Add(writes.Start(accepted.Count).AsTask());
                }
            }

            stop.Cancel();
            foreach (var task in rejected)
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(Limit));
            }

            await writes.Advance(accepted.Count);
            await Task.WhenAll(accepted).WaitAsync(Limit);
            writes.Window.VerifyPrefix(accepted.Count);
            Assert.Null(WriteQueue(writes.Stream));
        }
    }

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "readGateSignal")]
    private static extern ref TaskCompletionSource<object?>? ReadSignal(QuicStream stream);

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "writeGateSignal")]
    private static extern ref ImmutableList<TaskCompletionSource>? WriteQueue(QuicStream stream);

    private static QuicStream Open()
    {
        var state = new QuicConnectionStreamState(new QuicConnectionStreamStateOptions(
            false, 512, 512, 4, 4, 4, 4, 512, 512, 512, 512, 512, 512));
        Assert.True(state.TryOpenLocalStream(true, out _, out _));
        return new QuicStream(state, 0);
    }

    private static void Arrive(QuicStream stream, byte[] bytes, ulong offset = 0)
    {
        var wire = QuicStreamTestData.BuildStreamFrame(0x0e, 0, bytes, offset);
        Assert.True(QuicStreamParser.TryParseStreamFrame(wire, out var frame));
        Assert.True(stream.Bookkeeping.TryReceiveStreamFrame(frame, out _));
        stream.HandleRuntimeNotification(new(QuicStreamNotificationKind.DataAvailable, null));
    }

    private sealed class Writes : IDisposable
    {
        internal Window Window { get; } = new(1024);
        internal QuicStream Stream { get; }

        internal Writes() => Stream = new(Window.Book, 0, Window.Runtime);

        internal ValueTask Start(int offset, CancellationToken token = default)
            => Stream.WriteAsync(Window.Source.AsMemory(offset, 1), token);

        internal async Task Advance(int count)
        {
            for (int i = 0; i < count; i++)
            {
                await Window.Turn();
            }
        }

        public void Dispose()
        {
            Window.Dispose();
            Stream.Dispose();
        }
    }
}
