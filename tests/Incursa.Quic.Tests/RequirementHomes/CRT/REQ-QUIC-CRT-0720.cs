// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0720
{
    private const QuicConnectionTimerKind Reminder = QuicConnectionTimerKind.FlowControlBlocked;
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);
    private static readonly byte[] Segment = [1, 2, 3, 4];

    [Fact]
    [Requirement("REQ-QUIC-CRT-0720")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task StreamQueue()
    {
        using var test = new Backlog();
        await test.Queue();
        var waiting = test.Block(0);
        Assert.Empty(test.Notices());
        await test.Cancel(waiting);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0721")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task ConnectionQueue()
    {
        using var test = new Backlog(connection: true);
        await test.Queue();
        var waiting = test.Block(4);
        Assert.Empty(test.Notices());
        await test.Cancel(waiting);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0722")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Other()
    {
        using var test = new Backlog();
        await test.Queue();
        var waiting = test.Block(4, 5);
        var packet = Assert.Single(test.Notices());
        Assert.True(QuicFrameCodec.TryParseStreamDataBlockedFrame(
            packet.PlaintextPayload.Span, out var blocked, out _));
        Assert.Equal(4UL, blocked.StreamId);
        await test.Cancel(waiting);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0723")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Deadline()
    {
        using var test = new Backlog();
        await test.Queue();
        var waiting = test.Block(0);
        var armed = Assert.Single(test.Last.Effects.OfType<QuicConnectionArmTimerEffect>(),
            arm => arm.TimerKind == Reminder);
        Assert.Equal(test.Due, armed.Priority.DueTicks);
        Assert.True(test.Due > test.Now);
        var recheck = test.Expire();
        Assert.Empty(recheck.Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.True(test.Due > armed.Priority.DueTicks);
        await test.Cancel(waiting);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0724")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Earliest()
    {
        using var test = new Backlog(connection: true);
        await test.Queue();
        var first = test.Block(4);
        long due = test.Due;
        var second = test.Block(0);
        Assert.Equal(due, test.Due);
        Assert.DoesNotContain(test.Last.Effects.OfType<QuicConnectionArmTimerEffect>(), x => x.TimerKind == Reminder);
        await test.Cancel(first);
        await test.Cancel(second);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0725")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Cancel()
    {
        using var test = new Backlog();
        await test.Queue();
        var waiting = test.Block(0);
        _ = test.Due;
        await test.Cancel(waiting);
        var stale = test.Expire();
        Assert.Empty(stale.Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.Empty(test.Notices());
        Assert.Null(test.Runtime.TimerState.GetDueTicks(Reminder));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0726")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task NoPost()
    {
        using var test = new Backlog();
        var waiting = test.Block(0, 65539);
        Assert.Equal(1, test.Posts);
        Assert.Equal(4UL, test.Runtime.StreamRegistry.Bookkeeping.ConnectionUniqueBytesSent);
        Assert.Empty(test.Notices());
        await test.Cancel(waiting);
        Assert.Equal(1, test.Posts);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0727")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Resume()
    {
        using var test = new Backlog();
        await test.Queue();
        var waiting = test.Block(0);
        long deadline = test.Due;
        Assert.True(deadline > test.Now + 1);
        Receive(test.Runtime, Credit(0, 5), test.Now + 1);
        await waiting.WaitAsync(Limit);
        Assert.Equal(5UL, test.Runtime.StreamRegistry.Bookkeeping.ConnectionUniqueBytesSent);
        Assert.Empty(test.Notices());
        Assert.Null(test.Runtime.TimerState.GetDueTicks(Reminder));
    }

    private sealed class Backlog : IDisposable
    {
        private readonly CancellationTokenSource stop = new();

        internal Backlog(bool connection = false)
        {
            ulong stream = connection ? 64UL : 4UL;
            ulong total = connection ? 4UL : 64UL;
            Runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(
                connectionSendLimit: total, peerInitialMaxData: total,
                localBidirectionalSendLimit: stream, peerMaxStreamDataBidiRemote: stream);
            foreach (var key in Runtime.SendRuntime.SentPackets.Keys.ToArray())
            {
                Runtime.SendRuntime.TryAcknowledgePacket(key.PacketNumberSpace, key.PacketNumber);
            }

            Assert.True(Runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out _, out _));
            Assert.True(Runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out _, out _));
            Runtime.SetLocalApiEventDispatcher(input =>
            {
                Posts++;
                Last = Runtime.Transition(input, ++Now);
                return true;
            });
        }

        internal long Now { get; private set; } = 20;
        internal int Posts { get; private set; }
        internal QuicConnectionRuntime Runtime { get; }
        internal QuicConnectionTransitionResult Last { get; private set; } = default!;
        internal long Due => Assert.IsType<long>(Runtime.TimerState.GetDueTicks(Reminder));

        internal async Task Queue()
        {
            await Runtime.WriteStreamAsync(0, Segment).AsTask().WaitAsync(Limit);
            Assert.True(Runtime.CaptureApplicationSendRetentionSnapshot().RetainedByteCount > 0);
            Assert.False(Runtime.SendRuntime.HasAckElicitingPacketsInFlight);
        }

        internal Task Block(ulong stream, int length = 1)
        {
            var pending = Runtime.WriteStreamAsync(stream, new byte[length], stop.Token).AsTask();
            Assert.False(pending.IsCompleted);
            return pending;
        }

        internal QuicConnectionSentPacket[] Notices()
            => Runtime.SendRuntime.SentPackets.Values
                .Where(p => !p.PlaintextPayload.IsEmpty && p.PlaintextPayload.Span[0] is 0x14 or 0x15)
                .ToArray();

        internal QuicConnectionTransitionResult Expire()
        {
            Now = Due;
            var timer = new QuicConnectionTimerExpiredEvent(Now, Reminder, Runtime.TimerState.GetGeneration(Reminder));
            return Runtime.Transition(timer, Now);
        }

        internal async Task Cancel(Task task)
        {
            stop.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(Limit));
        }

        public void Dispose()
        {
            stop.Cancel();
            Runtime.Dispose();
            stop.Dispose();
        }
    }
}
