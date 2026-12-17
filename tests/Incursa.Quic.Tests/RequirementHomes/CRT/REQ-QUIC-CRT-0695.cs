// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Runtime.CompilerServices;
using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;
using AppPackets = Incursa.Quic.Tests.QuicS13AckPiggybackTestSupport;
using Write = Incursa.Quic.QuicConnectionStreamActionEvent;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0695
{
    private const int Chunk = 32 * 1024;
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);
    private static readonly byte[] Bytes = [9, 8, 7, 6];

    [Fact]
    [Requirement("REQ-QUIC-CRT-0695")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Identity()
    {
        using var queue = new Writes();
        Task first = queue.Send();
        var input = queue.Next();
        queue.Run(input with { StreamId = 4 });
        queue.Run(input with { ActionKind = QuicConnectionStreamActionKind.Finish });
        Assert.False(first.IsCompleted);
        Assert.Equal(0UL, queue.Sent);
        queue.Run(input);
        await first.WaitAsync(Limit);
        Assert.Equal(4UL, queue.Sent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0696")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Exclusive()
    {
        using var queue = new Writes();
        Task first = queue.Send();
        var input = queue.Next();
        await queue.WhileSelected(input, input.RequestId, () =>
        {
            Assert.False(first.IsCompleted);
            Assert.False(Directory(queue.Runtime).ContainsKey(input.RequestId));
        });
        queue.Run(input);
        await first.WaitAsync(Limit);
        Assert.Equal(4UL, queue.Sent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0697")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Independent()
    {
        using var queue = new Writes();
        using var canceled = new CancellationTokenSource();
        Task first = queue.Send();
        var input = queue.Next();
        int otherCompleted = 0;
        Task other = queue.Runtime.WriteStreamAsync(4, Bytes, () => otherCompleted++, canceled.Token).AsTask();
        var stale = queue.Next();
        Task? replacement = null;
        await queue.WhileSelected(input, input.RequestId, () =>
        {
            canceled.Cancel();
            Assert.Equal(1, otherCompleted);
            Assert.False(Directory(queue.Runtime).ContainsKey(stale.RequestId));
            replacement = queue.Send(4);
        });
        queue.Run(stale);
        Assert.NotNull(replacement);
        Assert.False(replacement.IsCompleted);
        queue.Run(queue.Next());
        await Task.WhenAll(first, replacement).WaitAsync(Limit);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => other);
        Assert.Equal(8UL, queue.Sent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0698")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task RetryGate()
    {
        using var queue = new Writes(0);
        using var canceled = new CancellationTokenSource();
        Task first = queue.Send(0, canceled.Token);
        var input = queue.Next();
        queue.Run(input);
        var packet = Assert.Single(queue.Runtime.SendRuntime.SentPackets.Values, p => p.AckEliciting);
        var ack = AppPackets.ReceiveOneRttAckOnly(queue.Runtime, 30, 15, packet.PacketNumber);
        var timer = Assert.Single(ack.Effects.OfType<QuicConnectionArmTimerEffect>(),
            t => t.TimerKind == QuicConnectionTimerKind.FlowControlBlocked);
        var retry = new QuicConnectionTimerExpiredEvent(timer.Priority.DueTicks, timer.TimerKind, timer.Generation);
        await queue.WhileSelected(retry, input.RequestId, () =>
        {
            canceled.Cancel();
            Assert.False(first.IsCompleted);
        });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(Limit));
        Assert.Empty(Directory(queue.Runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0699")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Before()
    {
        using var queue = new Writes();
        using var canceled = new CancellationTokenSource();
        Task write = queue.Runtime.WriteFinalStreamAsync(0, Bytes, canceled.Token).AsTask();
        var stale = queue.Next();
        canceled.Cancel();
        queue.Run(stale);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => write);
        Assert.Equal(0UL, queue.Sent);
        Assert.True(queue.Book.TryGetStreamSnapshot(0, out var snapshot));
        Assert.False(snapshot.HasFinalSize);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0700")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Committed()
    {
        using var queue = new Writes();
        using var canceled = new CancellationTokenSource();
        Task write = queue.Send(0, canceled.Token);
        var input = queue.Next();
        await queue.WhileSelected(input, input.RequestId, () =>
        {
            canceled.Cancel();
            Assert.False(write.IsCompleted);
        });
        await write.WaitAsync(Limit);
        Assert.Equal(4UL, queue.Sent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0701")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Blocked()
    {
        using var queue = new Writes(0);
        using var canceled = new CancellationTokenSource();
        Task write = queue.Send(0, canceled.Token);
        var input = queue.Next();
        await queue.WhileSelected(input, input.RequestId, () => canceled.Cancel());
        var error = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => write.WaitAsync(Limit));
        Assert.Equal(canceled.Token, error.CancellationToken);
        queue.Grant();
        Assert.Empty(Directory(queue.Runtime));
        Assert.Equal(0UL, queue.Sent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0702")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Handoff()
    {
        using var queue = new Writes(multiplex: true);
        using var canceled = new CancellationTokenSource();
        Task write = queue.Runtime.WriteStreamAsync(0, new byte[Chunk * 5], canceled.Token).AsTask();
        var input = queue.Next();
        await queue.WhileSelected(input, input.RequestId, () => canceled.Cancel());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => write.WaitAsync(Limit));
        Assert.InRange(queue.Sent, 1UL, 2UL * Chunk);
        Assert.Empty(queue.Posts);
        Assert.Empty(Directory(queue.Runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0703")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Terminal()
    {
        using var queue = new Writes(0);
        Task write = queue.Send();
        var input = queue.Next();
        var closed = new ObjectDisposedException(nameof(QuicConnectionRuntime));
        await queue.WhileSelected(input, input.RequestId, () => Drain(queue.Runtime, closed));
        Assert.Same(closed, await Assert.ThrowsAsync<ObjectDisposedException>(() => write.WaitAsync(Limit)));
        Assert.Empty(Directory(queue.Runtime));
        Assert.Equal(0UL, queue.Sent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0704")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Completion()
    {
        foreach (bool fail in new[] { false, true })
        {
            using var queue = new Writes();
            bool? locked = null;
            Task write = queue.Runtime.WriteStreamAsync(fail ? 100UL : 0UL, Bytes,
                () => locked = Monitor.IsEntered(RequestGate(queue.Runtime))).AsTask();
            queue.Run(queue.Next());
            if (fail)
            {
                await Assert.ThrowsAsync<InvalidOperationException>(() => write.WaitAsync(Limit));
            }
            else
            {
                await write.WaitAsync(Limit);
            }

            Assert.False(locked);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0705")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task PostFailure()
    {
        using var queue = new Writes(multiplex: true);
        int completions = 0;
        var write = queue.Runtime.WriteStreamAsync(0, new byte[5 * Chunk], () => completions++).AsTask();
        var first = queue.Next();
        Task other = queue.Send(4);
        queue.Accept = false;
        queue.Run(first);
        await Assert.ThrowsAsync<InvalidOperationException>(() => write.WaitAsync(Limit));
        queue.Run(first);
        queue.Run(queue.Next());
        await other.WaitAsync(Limit);
        Assert.Equal(1, completions);
        Assert.Empty(Directory(queue.Runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0706")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Recycle()
    {
        using var queue = new Writes(multiplex: true);
        using var canceled = new CancellationTokenSource();
        Task write = queue.Runtime.WriteStreamAsync(0, new byte[5 * Chunk], canceled.Token).AsTask();
        var first = queue.Next();
        var completion = Directory(queue.Runtime)[first.RequestId];
        queue.Run(first);
        var delayed = queue.Next();
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => write);
        ulong before = queue.Sent;
        Task replacement = queue.Send(4);
        var next = queue.Next();
        Assert.Same(completion, Directory(queue.Runtime)[next.RequestId]);
        queue.Run(delayed);
        Assert.False(replacement.IsCompleted);
        Assert.Equal(before, queue.Sent);
        queue.Run(next);
        await replacement.WaitAsync(Limit);
        Assert.Equal(before + 4, queue.Sent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0707")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Orders()
    {
        var random = new Random(695);
        for (int i = 0; i < 48; i++)
        {
            using var queue = new Writes(0);
            using var canceled = new CancellationTokenSource();
            int settled = 0;
            Task write = queue.Runtime.WriteStreamAsync(0, Bytes, () => settled++, canceled.Token).AsTask();
            var input = queue.Next();
            queue.Run(input);
            bool granted = false;
            foreach (int op in Enumerable.Range(0, 5).OrderBy(_ => random.Next()))
            {
                switch (op)
                {
                    case 0:
                        granted = !canceled.IsCancellationRequested;
                        queue.Grant();
                        break;
                    case 1:
                        canceled.Cancel();
                        break;
                    default:
                        queue.Run(input);
                        break;
                }
            }

            if (granted)
            {
                await write.WaitAsync(Limit);
            }
            else
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => write.WaitAsync(Limit));
            }

            Assert.Equal(1, settled);
            Assert.Equal(granted ? 4UL : 0UL, queue.Sent);
            Assert.Empty(Directory(queue.Runtime));
        }
    }

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "syncRoot")]
    private static extern ref object StreamGate(QuicConnectionStreamState state);

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "pendingStreamActionRequestsGate")]
    private static extern ref object RequestGate(QuicConnectionRuntime runtime);

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "pendingStreamActionRequests")]
    private static extern ref Dictionary<long, QuicConnectionRuntime.StreamActionRequestCompletionSource> Directory(
        QuicConnectionRuntime runtime);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "CompletePendingStreamActionRequests")]
    private static extern void Drain(QuicConnectionRuntime runtime, Exception error);

    private sealed class Writes : IDisposable
    {
        internal Writes(ulong credit = 512 * 1024, bool multiplex = false)
        {
            Runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(
                connectionSendLimit: 1024 * 1024, localBidirectionalSendLimit: credit, peerMaxStreamDataBidiRemote: credit);
            foreach (var key in Runtime.SendRuntime.SentPackets.Keys.ToArray())
            {
                Runtime.SendRuntime.TryAcknowledgePacket(key.PacketNumberSpace, key.PacketNumber);
            }

            if (multiplex)
            {
                for (int i = 0; i < 16; i++)
                {
                    _ = Runtime.RegisterStreamObserver((ulong)i * 4, static _ => { });
                }
            }

            Runtime.SetStreamWriteDispatcher((id, kind, stream, data, suffix) =>
            {
                if (!Accept)
                {
                    return false;
                }

                Posts.Enqueue(new(20, id, kind, StreamId: stream, StreamData: data, StreamDataSuffix: suffix));
                return true;
            });
            Assert.True(Book.TryOpenLocalStream(true, out _, out _));
            Assert.True(Book.TryOpenLocalStream(true, out _, out _));
        }

        internal QuicConnectionRuntime Runtime { get; }
        internal QuicConnectionStreamState Book => Runtime.StreamRegistry.Bookkeeping;
        internal ulong Sent => Book.ConnectionUniqueBytesSent;
        internal Queue<Write> Posts { get; } = new();
        internal bool Accept { get; set; } = true;
        internal Task Send(ulong id = 0, CancellationToken token = default)
            => Runtime.WriteStreamAsync(id, Bytes, token).AsTask();
        internal Write Next() => Posts.Dequeue();
        internal void Run(QuicConnectionEvent input) => Runtime.Transition(input, input.ObservedAtTicks);
        internal void Grant() => Receive(Runtime, Credit(0, 8));

        internal Task WhileSelected(QuicConnectionEvent input, long requestId, Action inspect)
        {
            // Stop the reducer just before reservation. Do not depend on how long packet protection takes.
            lock (StreamGate(Book))
            {
                var worker = Task.Run(() => Run(input));
                Assert.True(SpinWait.SpinUntil(() => IsSelected(requestId) || worker.IsCompleted, Limit));
                Assert.False(worker.IsCompleted);
                inspect();
                return worker.WaitAsync(Limit);
            }
        }

        private bool IsSelected(long requestId)
        {
            object gate = RequestGate(Runtime);
            if (!Monitor.TryEnter(gate))
            {
                return false;
            }

            try
            {
                return !Directory(Runtime).ContainsKey(requestId);
            }
            finally
            {
                Monitor.Exit(gate);
            }
        }

        public void Dispose() => Runtime.Dispose();
    }
}
