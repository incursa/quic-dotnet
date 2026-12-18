// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Offer = Incursa.Quic.QuicPendingWrites.Publication;
using Source = Incursa.Quic.QuicConnectionRuntime.StreamActionRequestCompletionSource;
using Write = Incursa.Quic.QuicConnectionStreamActionEvent;
using Kind = Incursa.Quic.QuicConnectionStreamActionKind;
using Window = Incursa.Quic.Tests.REQ_QUIC_CRT_0708.Window;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0860
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);
    private static readonly byte[] Payload = [3, 5, 7, 11];

    [Fact]
    [Requirement("REQ-QUIC-CRT-0860")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Progress()
    {
        using var fixture = new Window(32);
        var runtime = fixture.Runtime;
        using var release = new ManualResetEventSlim();
        using var stop = new CancellationTokenSource();
        var parked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        runtime.SetStreamWriteDispatcher((id, kind, stream, data, suffix) =>
        {
            if (stream == 4)
            {
                parked.SetResult();
                return release.Wait(Timeout);
            }

            _ = runtime.Transition(new Write(90, id, kind, StreamId: stream, StreamData: data, StreamDataSuffix: suffix));
            return true;
        });
        var producer = Task.Run(() => runtime.WriteStreamAsync(4, Payload, stop.Token).AsTask());
        try
        {
            await parked.Task.WaitAsync(Timeout);
            await Task.Run(() => runtime.WriteStreamAsync(0, Payload).AsTask()).WaitAsync(Timeout);
            Assert.False(producer.IsCompleted);
            Assert.Equal(4UL, fixture.Snapshot.UniqueBytesSent);
        }
        finally
        {
            stop.Cancel();
            release.Set();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => producer.WaitAsync(Timeout));
        }
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [Requirement("REQ-QUIC-CRT-0861")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Rejected(bool typed, bool throws)
    {
        using var fixture = new Window(32);
        var runtime = fixture.Runtime;
        runtime.SetStreamWriteDispatcher((id, kind, stream, data, suffix) =>
        {
            _ = runtime.Transition(new Write(90, id, kind, StreamId: stream, StreamData: data, StreamDataSuffix: suffix));
            if (throws)
            {
                throw new InvalidOperationException("The dispatcher failed after delivering the event.");
            }

            return false;
        });
        if (typed)
        {
            Assert.True(await runtime.TryWriteStreamAsync(0, Payload));
            Assert.True(await runtime.TryCompleteStreamWritesAsync(0));
        }
        else
        {
            await runtime.WriteStreamAsync(0, Payload);
            await runtime.CompleteStreamWritesAsync(0);
        }

        Assert.Equal(4UL, fixture.Snapshot.UniqueBytesSent);
        Assert.True(fixture.Snapshot.HasFinalSize);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0862")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Thrown()
    {
        using var fixture = new Window(32);
        var error = new InvalidOperationException("Write dispatcher unavailable.");
        var runtime = fixture.Runtime;
        Write? late = null;
        int completed = 0;
        runtime.SetStreamWriteDispatcher((id, kind, stream, data, suffix) =>
        {
            late = new Write(90, id, kind, StreamId: stream, StreamData: data, StreamDataSuffix: suffix);
            throw error;
        });
        var observed = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await runtime.WriteStreamAsync(0, Payload, () => completed++));
        Assert.Same(error, observed);
        Assert.NotNull(late);
        _ = runtime.Transition(late);
        Assert.Equal(0, completed);
        Assert.Equal(0UL, fixture.Snapshot.UniqueBytesSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0863")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Reposted()
    {
        using var fixture = new Window(2);
        var runtime = fixture.Runtime;
        runtime.SetStreamWriteDispatcher((id, kind, stream, data, suffix) =>
        {
            _ = runtime.Transition(new Write(90, id, kind, StreamId: stream, StreamData: data, StreamDataSuffix: suffix));
            return false;
        });
        var write = runtime.WriteLogicalStreamAsync(0, Payload, false, null, default).AsTask();
        Assert.False(write.IsCompleted);
        Assert.Equal(2UL, fixture.Snapshot.UniqueBytesSent);
        fixture.Stream(4);
        await write.WaitAsync(Timeout);
        Assert.Equal(4UL, fixture.Snapshot.UniqueBytesSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0863")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task OrdinaryInboxPreservesContinuationIdentity()
    {
        const int length = (5 * 32 * 1024) + 19;
        using var fixture = new Window(length, length, multiplex: true);
        var payload = new byte[length];
        new Random(863).NextBytes(payload);
        Assert.True(fixture.Book.TryOpenLocalStream(true, out var stream, out _));
        Assert.NotEqual(0UL, stream.Value);
        var posts = new Queue<Write>();
        var runtime = fixture.Runtime;
        // Select the multiplexed path, then leave only the ordinary inbox
        // available when the owner needs to post the next fragment.
        runtime.SetStreamWriteDispatcher((id, kind, sid, data, suffix) =>
        {
            posts.Enqueue(new(90, id, kind, StreamId: sid, StreamData: data, StreamDataSuffix: suffix));
            return true;
        });
        var task = runtime.WriteFinalStreamAsync(stream.Value, payload, default).AsTask();
        var first = posts.Dequeue();
        runtime.SetLocalApiEventDispatcher(input =>
        {
            posts.Enqueue(Assert.IsType<Write>(input));
            return true;
        });

        Assert.Equal(stream.Value, first.StreamId);
        runtime.Transition(first, 100);
        Assert.Single(posts);
        long ticks = 101;
        while (posts.TryDequeue(out var continuation))
        {
            Assert.Equal(first.RequestId, continuation.RequestId);
            Assert.Equal(stream.Value, continuation.StreamId);
            Assert.Equal(Kind.Finish, continuation.ActionKind);
            Assert.True(fixture.Book.TryGetStreamSnapshot(stream.Value, out var prefix));
            Assert.False(continuation.StreamData.IsEmpty);
            Assert.True(continuation.StreamData.Span.SequenceEqual(
                payload.AsSpan(checked((int)prefix.UniqueBytesSent), continuation.StreamData.Length)));
            runtime.Transition(continuation, ticks++);
        }

        await task.WaitAsync(Timeout);
        Assert.True(fixture.Book.TryGetStreamSnapshot(stream.Value, out var final));
        Assert.Equal((ulong)length, final.FinalSize);
        Assert.Equal(0UL, fixture.Snapshot.UniqueBytesSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0864")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Eligibility()
    {
        using var fixture = new Window(2);
        var runtime = fixture.Runtime;
        var store = new QuicPendingWrites();
        var pending = NewOffer(runtime, 0, Kind.Finish);
        Assert.True(store.TryPublish(42, pending, true));
        Assert.False(store.TryClaim(42, 0, Kind.Finish, out _));
        Assert.False(store.TryPublish(42, NewOffer(runtime, 4), false));
        Assert.True(store.TryWithdraw(42, pending));
        Assert.False(store.TryWithdraw(42, pending));
        Assert.Empty(store.Retries);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0865")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Order()
    {
        using var fixture = new Window(32);
        var store = new QuicPendingWrites();
        foreach (long id in new long[] { 41, 32, 65, 7 })
        {
            Assert.True(store.TryPublish(id, NewOffer(fixture.Runtime, 0), true));
        }

        var pass = store.Retries;
        Assert.True(store.TryCancel(32, out var selected));
        Assert.True(store.TryPublish(32, new Offer(selected), true));
        Assert.True(store.TryPublish(2, NewOffer(fixture.Runtime, 4), true));
        var taken = new List<long>();
        foreach (var (id, offer) in pass)
        {
            if (store.TryWithdraw(id, offer))
            {
                taken.Add(id);
            }
        }

        Assert.Equal([7L, 41L, 65L], taken);
        Assert.Equal([2L, 32L], store.Retries.Keys);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0866")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Cancellation()
    {
        using var fixture = new Window(1);
        using var stop = new CancellationTokenSource();
        var runtime = fixture.Runtime;
        runtime.SetStreamWriteDispatcher((id, kind, stream, data, suffix) =>
        {
            _ = runtime.Transition(new Write(90, id, kind, StreamId: stream, StreamData: data, StreamDataSuffix: suffix));
            stop.Cancel();
            return false;
        });
        var pending = runtime.WriteLogicalStreamAsync(0, Payload, false, null, stop.Token).AsTask();
        var failure = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending.WaitAsync(Timeout));
        Assert.Equal(stop.Token, failure.CancellationToken);
        fixture.Stream(8);
        Assert.Equal(1UL, fixture.Snapshot.UniqueBytesSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0867")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Reset()
    {
        using var fixture = new Window(32);
        var store = new QuicPendingWrites();
        var error = new InvalidOperationException("Stopped");
        var first = NewOffer(fixture.Runtime, 0);
        var second = NewOffer(fixture.Runtime, 0, Kind.Finish);
        var other = NewOffer(fixture.Runtime, 4);
        bool detached = false;
        first.Source.ConfigureCompletionAction(() =>
        {
            detached = !store.TryCancel(2, out _) && store.TryClaim(3, 4, Kind.Write, out _);
        });
        Assert.True(store.TryPublish(1, first, false));
        Assert.True(store.TryPublish(2, second, true));
        Assert.True(store.TryPublish(3, other, false));
        store.FailStream(0, error);
        Assert.True(detached);
        Assert.Same(error, await Assert.ThrowsAsync<InvalidOperationException>(() => first.Source.Task.AsTask()));
        Assert.Same(error, await Assert.ThrowsAsync<InvalidOperationException>(() => second.Source.Task.AsTask()));
        Assert.Empty(store.Posted);
        Assert.Empty(store.Retries);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0868")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Terminal()
    {
        using var fixture = new Window(32);
        var store = new QuicPendingWrites();
        var first = NewOffer(fixture.Runtime, 0);
        var second = NewOffer(fixture.Runtime, 4);
        var closed = new ObjectDisposedException("connection");
        bool sealedAtCompletion = false;
        first.Source.ConfigureCompletionAction(() =>
        {
            sealedAtCompletion = !store.TryPublish(3, NewOffer(fixture.Runtime, 4), false)
                && store.Posted.IsEmpty && store.Retries.IsEmpty;
        });
        Assert.True(store.TryPublish(1, first, false));
        Assert.True(store.TryPublish(2, second, true));
        store.Close(closed);
        store.Close(new InvalidOperationException());
        Assert.True(sealedAtCompletion);
        Assert.Same(closed, store.Terminal);
        Assert.Same(closed, await Assert.ThrowsAsync<ObjectDisposedException>(() => first.Source.Task.AsTask()));
        Assert.Same(closed, await Assert.ThrowsAsync<ObjectDisposedException>(() => second.Source.Task.AsTask()));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0869")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task History()
    {
        using var fixture = new Window(32);
        var random = new Random(869);
        for (int i = 0; i < 256; i++)
        {
            var store = new QuicPendingWrites();
            var request = NewOffer(fixture.Runtime, 0);
            bool retry = random.Next(2) == 0;
            Assert.True(store.TryPublish(i, request, retry));
            var terminal = new ObjectDisposedException("connection");
            int winners = 0;
            void Claim(bool won)
            {
                if (won)
                {
                    Interlocked.Increment(ref winners);
                    request.Source.TrySetResult();
                }
            }

            Action[] actions =
            [
                () => Claim(store.TryClaim(i, 0, Kind.Write, out _)),
                () => Claim(store.TryWithdraw(i, request)),
                () => Claim(store.TryCancel(i, out _)),
                () => store.Close(terminal),
            ];
            random.Shuffle(actions);
            Parallel.Invoke(actions);
            if (winners == 0)
            {
                Assert.Same(terminal, await Assert.ThrowsAsync<ObjectDisposedException>(() => request.Source.Task.AsTask()));
            }
            else
            {
                Assert.Equal(1, winners);
                Assert.True(await request.Source.Task);
            }

            Assert.Empty(store.Posted);
            Assert.Empty(store.Retries);
        }
    }

    private static Offer NewOffer(QuicConnectionRuntime runtime, ulong stream, Kind kind = Kind.Write)
    {
        var source = new Source(runtime);
        source.Prepare();
        source.ConfigureWrite(kind, stream, Payload.Length);
        return new Offer(source);
    }
}
