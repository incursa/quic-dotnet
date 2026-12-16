// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;
using AppPackets = Incursa.Quic.Tests.QuicS13AckPiggybackTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0595
{
    private static readonly byte[] Data = [1, 2, 3, 4];

    [Fact]
    [Requirement("REQ-QUIC-CRT-0595")]
    [Requirement("REQ-QUIC-RFC9000-0177")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void StreamAck()
    {
        using var test = new BlockedWrite(streamLimited: true);
        Assert.Empty(Notices(test.Runtime, test.Ack()));
        Assert.False(test.Write.IsCompleted);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0596")]
    [Requirement("REQ-QUIC-RFC9000-0177")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ConnectionAck()
    {
        using var test = new BlockedWrite(streamLimited: false);
        var second = test.Begin(4);
        Assert.Empty(Notices(test.Runtime, test.Ack()));
        Assert.False(second.IsCompleted);
        Assert.False(test.Write.IsCompleted);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0602")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task OtherStream()
    {
        using var test = new BlockedWrite(streamLimited: true);
        var second = test.Begin(4);
        _ = test.Grant(4, 4);
        await second.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.False(test.Write.IsCompleted);
        Assert.Equal(4UL, test.Runtime.StreamRegistry.Bookkeeping.ConnectionAccountedBytesSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0597")]
    [Requirement("REQ-QUIC-RFC9000-0177")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Reminder()
    {
        foreach (bool byStream in new[] { true, false })
        {
            using var test = new BlockedWrite(byStream);
            var timer = test.Schedule();
            Assert.True(timer.ObservedAtTicks > 30);
            var reminder = test.Runtime.Transition(timer, timer.ObservedAtTicks);
            Assert.Single(Notices(test.Runtime, reminder));
            Assert.False(test.Write.IsCompleted);
            Assert.True(test.Runtime.SendRuntime.HasAckElicitingPacketsInFlight);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0598")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void CurrentLimit()
    {
        using var test = new BlockedWrite(streamLimited: true);
        var timer = test.Schedule();
        Assert.Empty(Notices(test.Runtime, test.Grant(3)));
        var result = test.Runtime.Transition(timer, timer.ObservedAtTicks);
        byte[] payload = Assert.Single(Notices(test.Runtime, result));
        Assert.True(QuicFrameCodec.TryParseStreamDataBlockedFrame(payload, out var notice, out _));
        Assert.Equal(0UL, notice.StreamId);
        Assert.Equal(3UL, notice.MaximumStreamData);
        Assert.False(test.Write.IsCompleted);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0599")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Credit()
    {
        foreach (bool byStream in new[] { true, false })
        {
            using var test = new BlockedWrite(byStream);
            var timer = test.Schedule();
            _ = test.Grant(4);
            await test.Write.WaitAsync(TimeSpan.FromSeconds(2));
            Assert.True(test.Runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(0, out var snapshot));
            Assert.Equal(QuicStreamSendState.DataSent, snapshot.SendState);
            Assert.Equal(4UL, test.Runtime.StreamRegistry.Bookkeeping.ConnectionUniqueBytesSent);
            Assert.Null(test.Runtime.TimerState.GetDueTicks(Kind));
            Assert.Empty(Notices(test.Runtime, test.Runtime.Transition(timer, timer.ObservedAtTicks)));
            var packet = Assert.Single(test.Runtime.SendRuntime.SentPackets.Values, p => p.Retransmittable);
            CheckFinal(packet.PlaintextPayload);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0600")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Cancellation()
    {
        for (int i = 0; i < 3; i++)
        {
            using var test = new BlockedWrite(streamLimited: true);
            var timer = test.Schedule();
            if (i == 0)
            {
                test.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => test.Write);
            }
            else
            {
                _ = i == 1 ? Receive(test.Runtime, Stop(0), 40)
                    : QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(test.Runtime, 40);
                await Assert.ThrowsAsync<QuicException>(() => test.Write.WaitAsync(TimeSpan.FromSeconds(2)));
            }

            var wake = test.Runtime.Transition(timer, timer.ObservedAtTicks);
            Assert.Empty(Notices(test.Runtime, wake));
            Assert.Null(test.Runtime.TimerState.GetDueTicks(Kind));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0601")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void EarlyAndStale()
    {
        using var test = new BlockedWrite(streamLimited: true);
        var timer = test.Schedule();
        long due = timer.ObservedAtTicks;
        Assert.Empty(Notices(test.Runtime, test.Runtime.Transition(timer, due - 1)));
        Assert.Equal(due, test.Runtime.TimerState.GetDueTicks(Kind));
        Assert.Single(Notices(test.Runtime, test.Runtime.Transition(timer, due)));
        Assert.Empty(Notices(test.Runtime, test.Runtime.Transition(timer, due)));
        Assert.Null(test.Runtime.TimerState.GetDueTicks(Kind));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0603")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Flight()
    {
        foreach (bool lost in new[] { false, true })
        {
            using var test = new BlockedWrite(streamLimited: true);
            var timer = test.Schedule();
            var other = test.Begin(4);
            var sender = test.Runtime.SendRuntime;
            var packet = Assert.Single(sender.SentPackets.Values, p => p.AckEliciting);
            if (lost)
            {
                Assert.True(sender.TryRegisterLoss(App, packet.PacketNumber));
                Assert.True(sender.PendingRetransmissionCount > 0);
            }

            Assert.Empty(Notices(test.Runtime, test.Runtime.Transition(timer, timer.ObservedAtTicks)));
            Assert.False(other.IsCompleted);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0604")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task Orders()
    {
        var random = new Random(604);
        for (int i = 0; i < 32; i++)
        {
            using var test = new BlockedWrite(streamLimited: true);
            var timer = test.Schedule();
            var book = test.Runtime.StreamRegistry.Bookkeeping;
            for (int step = 0; step < 12; step++)
            {
                long ticks = 40 + step;
                var result = random.Next(3) switch
                {
                    0 => test.Grant((ulong)random.Next(4), ticks: ticks),
                    1 => test.Ack(ticks),
                    _ => test.Runtime.Transition(timer, ticks),
                };
                Assert.Empty(Notices(test.Runtime, result));
                Assert.False(test.Write.IsCompleted);
                Assert.Equal(0UL, book.ConnectionAccountedBytesSent);
            }

            _ = test.Grant(4);
            await test.Write.WaitAsync(TimeSpan.FromSeconds(2));
            Assert.Equal(4UL, book.ConnectionAccountedBytesSent);
            Assert.Equal(4UL, book.ConnectionUniqueBytesSent);
        }
    }

    private const QuicConnectionTimerKind Kind = QuicConnectionTimerKind.FlowControlBlocked;

    private static void CheckFinal(ReadOnlyMemory<byte> payload)
    {
        Assert.True(QuicStreamParser.TryParseStreamFrame(payload.Span, out var frame));
        Assert.True(frame.IsFin);
        Assert.Equal(0UL, frame.Offset);
        Assert.True(frame.StreamData.SequenceEqual(Data));
    }

    private static List<byte[]> Notices(QuicConnectionRuntime runtime, QuicConnectionTransitionResult turn)
    {
        List<byte[]> notices = [];
        foreach (var send in turn.Effects.OfType<QuicConnectionSendDatagramEffect>())
        {
            ReadOnlySpan<byte> body = AppPackets.OpenOutgoingApplicationPayload(runtime, send);
            if (QuicFrameCodec.TryConsumeAckFrame(body, out int used))
            {
                body = body[used..];
            }

            if (!body.IsEmpty && body[0] is 0x14 or 0x15)
            {
                notices.Add(body.ToArray());
            }
        }

        return notices;
    }

    internal sealed class BlockedWrite : IDisposable
    {
        private readonly CancellationTokenSource stop = new();
        private readonly bool streamLimited;
        private readonly ulong original;
        private ulong peerNumber = 15;

        internal BlockedWrite(bool streamLimited)
        {
            this.streamLimited = streamLimited;
            Runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(
                connectionSendLimit: streamLimited ? 64UL : 0UL,
                localBidirectionalSendLimit: streamLimited ? 0UL : 64UL,
                peerMaxStreamDataBidiRemote: streamLimited ? 0UL : 64UL);
            foreach (var key in Runtime.SendRuntime.SentPackets.Keys.ToArray())
            {
                Runtime.SendRuntime.TryAcknowledgePacket(key.PacketNumberSpace, key.PacketNumber);
            }

            Runtime.SetLocalApiEventDispatcher(e =>
            {
                Runtime.Transition(e, 20);
                return true;
            });
            Write = Begin(0);
            var first = Assert.Single(Runtime.SendRuntime.SentPackets.Values, packet => packet.AckEliciting);
            original = first.PacketNumber;
            Assert.Equal(streamLimited ? 0x15 : 0x14, first.PlaintextPayload.Span[0]);
        }

        internal QuicConnectionRuntime Runtime { get; }
        internal Task Write { get; }

        internal Task Begin(ulong id)
        {
            Assert.True(Runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out var streamId, out _));
            Assert.Equal(id, streamId.Value);
            var write = Runtime.WriteFinalStreamAsync(id, Data, stop.Token).AsTask();
            Assert.False(write.IsCompleted);
            return write;
        }

        internal QuicConnectionTransitionResult Ack(long ticks = 30)
            => AppPackets.ReceiveOneRttAckOnly(Runtime, ticks, peerNumber++, original);

        internal QuicConnectionTransitionResult Grant(ulong limit, ulong stream = 0, long ticks = 60)
            => Receive(Runtime, streamLimited
                ? QuicFrameTestData.BuildMaxStreamDataFrame(new(stream, limit))
                : QuicFrameTestData.BuildMaxDataFrame(new(limit)), ticks);

        internal void Cancel() => stop.Cancel();

        internal QuicConnectionTimerExpiredEvent Schedule()
        {
            var result = Ack();
            Assert.Empty(Notices(Runtime, result));
            var arm = Assert.Single(result.Effects.OfType<QuicConnectionArmTimerEffect>(), a => a.TimerKind == Kind);
            return new(arm.Priority.DueTicks, Kind, arm.Generation);
        }

        public void Dispose()
        {
            stop.Cancel();
            stop.Dispose();
            Runtime.Dispose();
        }
    }
}
