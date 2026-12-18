// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0366
{
    private const QuicConnectionTimerKind Timer = QuicConnectionTimerKind.ApplicationSendDelay;
    private static readonly QuicConnectionPathIdentity PathA = new("192.0.2.1");

    [Fact]
    [Requirement("REQ-QUIC-CRT-0366")]
    [Requirement("REQ-QUIC-CRT-0370")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void RepeatedDrains()
    {
        QuicApplicationPacer pacer = new();
        for (int i = 0; i < 12; i++)
        {
            Assert.Equal(0UL, pacer.GetDelayMicros(PathA, 20, 1200, 12000, 80000));
            ulong before = pacer.AvailableBytes;
            Assert.Equal(0UL, pacer.GetDelayMicros(PathA, 20, 1200, 12000, 80000));
            Assert.Equal(before, pacer.AvailableBytes);
            pacer.RecordSend(i == 11 ? 1200 : 980);
        }

        Assert.Equal(20UL, pacer.AvailableBytes);
        Assert.Equal(6294UL, pacer.GetDelayMicros(PathA, 20, 1200, 12000, 80000));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0367")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Refill()
    {
        QuicApplicationPacer pacer = new();
        Assert.Equal(0UL, pacer.GetDelayMicros(PathA, 0, 1200, 12000, 80000));
        pacer.RecordSend(12000);
        for (ulong now = 0; now < 6400; now++)
        {
            Assert.Equal(6400 - now, pacer.GetDelayMicros(PathA, now, 1200, 12000, 80000));
        }

        Assert.Equal(0UL, pacer.GetDelayMicros(PathA, 6400, 1200, 24000, 80000));
        Assert.Equal(1200UL, pacer.AvailableBytes);
        pacer.RecordSend(1200);
        Assert.Equal(3200UL, pacer.GetDelayMicros(PathA, 6400, 1200, 24000, 80000));
        Assert.Equal(0UL, pacer.GetDelayMicros(PathA, ulong.MaxValue, 1200, 24000, 80000));
        Assert.Equal(12000UL, pacer.AvailableBytes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0369")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void ClockEdges()
    {
        Random random = new(369);
        for (int i = 0; i < 256; i++)
        {
            QuicApplicationPacer pacer = new();
            ulong rtt = i % 4 == 0 ? ulong.MaxValue : (ulong)random.NextInt64(1, 999999);
            ulong window = i % 3 == 0 ? ulong.MaxValue : (ulong)random.NextInt64(1, 80000);
            Assert.Equal(0UL, pacer.GetDelayMicros(PathA, 100, 1200, window, rtt));
            pacer.RecordSend(12000);
            ulong delay = pacer.GetDelayMicros(PathA, 100, 1200, window, rtt);
            Assert.True(delay > 0);
            Assert.Equal(delay, pacer.GetDelayMicros(PathA, 0, 1200, window, rtt));
            Assert.Equal(0UL, pacer.AvailableBytes);
            if (delay < ulong.MaxValue - 100)
            {
                Assert.Equal(1UL, pacer.GetDelayMicros(PathA, 99 + delay, 1200, window, rtt));
                Assert.Equal(0UL, pacer.GetDelayMicros(PathA, 100 + delay, 1200, window, rtt));
            }

            _ = pacer.GetDelayMicros(PathA, ulong.MaxValue, 1200, window, rtt);
            Assert.InRange(pacer.AvailableBytes, 0UL, 12000UL);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0372")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void PathChange()
    {
        QuicApplicationPacer pacer = new();
        _ = pacer.GetDelayMicros(PathA, 1, 1400, 14000, 40000);
        pacer.RecordSend(14000);
        Assert.NotEqual(0UL, pacer.GetDelayMicros(PathA, 1, 1200, 12000, 40000));
        Assert.Equal(0UL, pacer.GetDelayMicros(new("192.0.2.2"), 1, 1200, 12000, 40000));
        Assert.Equal(12000UL, pacer.AvailableBytes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0368")]
    [Requirement("REQ-QUIC-CRT-0373")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task WakeUp()
    {
        var (connection, stream, sent) = await SaturateAsync();
        using var runtime = connection;
        Assert.InRange(sent, 10801, 12000);
        Assert.True(runtime.DelayedApplicationSendCount > 0);
        long due = runtime.TimerState.GetDueTicks(Timer)!.Value;
        ulong generation = runtime.TimerState.GetGeneration(Timer);
        var early = runtime.Transition(new QuicConnectionTimerExpiredEvent(due - 1, Timer, generation), due - 1);
        Assert.Empty(early.Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.Equal(due, runtime.TimerState.GetDueTicks(Timer));
        var wake = runtime.Transition(new QuicConnectionTimerExpiredEvent(due, Timer, generation), due);
        Assert.Single(wake.Effects.OfType<QuicConnectionSendDatagramEffect>());
        var stale = runtime.Transition(new QuicConnectionTimerExpiredEvent(due, Timer, generation), due);
        Assert.Empty(stale.Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.True(runtime.DelayedApplicationSendCount > 0);
        await runtime.AbortStreamWritesAsync((ulong)stream.Id, 7);
        Assert.Equal(0, runtime.DelayedApplicationSendCount);
        Assert.Null(runtime.TimerState.GetDueTicks(Timer));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0371")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Bypass()
    {
        var (connection, _, _) = await SaturateAsync();
        using var runtime = connection;
        var first = QuicS13AckPiggybackTestSupport.ReceiveOneRttPing(runtime, 21, 6);
        var second = QuicS13AckPiggybackTestSupport.ReceiveOneRttPing(runtime, 22, 7);
        var acks = first.Effects.Concat(second.Effects).OfType<QuicConnectionSendDatagramEffect>();
        Assert.Contains(acks, effect =>
        {
            var bytes = QuicS13AckPiggybackTestSupport.OpenOutgoingApplicationPayload(runtime, effect);
            return QuicFrameCodec.TryConsumeAckFrame(bytes, out _);
        });

        var sender = runtime.SendRuntime;
        byte[] frame = QuicStreamTestData.BuildStreamFrame(0x0B, 8, [1]);
        sender.TrackSentPacket(new(QuicPacketNumberSpace.ApplicationData, 400, 40, 22, StreamId: 8, PlaintextPayload: frame));
        Assert.True(sender.TryQueueProbeCopy(new(QuicPacketNumberSpace.ApplicationData, 400)));
        List<QuicConnectionEffect>? effects = [];
        Assert.True(runtime.TryFlushPendingRetransmissions(QuicPacketNumberSpace.ApplicationData, 23, true, ref effects));
        Assert.Single(effects!.OfType<QuicConnectionSendDatagramEffect>());
    }

    [Theory]
    [InlineData(16)]
    [InlineData(40)]
    [InlineData(80)]
    [Requirement("REQ-QUIC-CRT-0900")]
    [Requirement("REQ-QUIC-CRT-0367")]
    [Requirement("REQ-QUIC-CRT-0368")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task ProtectedAckUpdatesPacingDeadline(int rttMilliseconds)
    {
        const ulong datagram = 1200;
        const QuicPacketNumberSpace space = QuicPacketNumberSpace.ApplicationData;
        var (connection, _, _) = await SaturateAsync();
        using var runtime = connection;
        var pathRtt = runtime.RecoveryController.GetRttEstimator(space);
        Assert.False(pathRtt.HasRttSample);
        Assert.Equal(QuicRttEstimator.DefaultInitialRttMicros, pathRtt.SmoothedRttMicros);

        long sentAt = runtime.TimerState.GetDueTicks(Timer)!.Value;
        ulong generation = runtime.TimerState.GetGeneration(Timer);
        var send = runtime.Transition(new QuicConnectionTimerExpiredEvent(sentAt, Timer, generation), sentAt);
        Assert.Single(send.Effects.OfType<QuicConnectionSendDatagramEffect>());
        ulong number = runtime.SendRuntime.SentPackets.Values
            .Where(packet => packet.PacketNumberSpace == space && packet.AckEliciting)
            .Max(packet => packet.PacketNumber);
        var ack = QuicFrameTestData.BuildAckFrame(new QuicAckFrame
        {
            FrameType = 0x02,
            LargestAcknowledged = number,
            AckDelay = 0,
            FirstAckRange = 0,
            AdditionalRanges = [],
        });
        long receivedAt = sentAt + (System.Diagnostics.Stopwatch.Frequency * rttMilliseconds / 1000);
        var receive = QuicStreamLifecycleTestSupport.Receive(runtime, ack, receivedAt);
        Assert.True(receive.StateChanged);
        ulong sample = (ulong)rttMilliseconds * 1000;
        Assert.Equal(sample, pathRtt.SmoothedRttMicros);

        // Even an empty allowance earns one full datagram in this interval.
        ulong window = runtime.SendRuntime.FlowController.CongestionControlState.CongestionWindowBytes;
        ulong rate = 5 * window;
        ulong maximumWait = ((datagram * 4 * sample) + rate - 1) / rate;
        long due = runtime.TimerState.GetDueTicks(Timer)!.Value;
        Assert.True(due > receivedAt);
        ulong delay = runtime.GetElapsedMicros(due) - runtime.GetElapsedMicros(receivedAt);
        Assert.InRange(delay, 1UL, maximumWait + 1);
        generation = runtime.TimerState.GetGeneration(Timer);
        var early = runtime.Transition(new QuicConnectionTimerExpiredEvent(due - 1, Timer, generation), due - 1);
        Assert.Empty(early.Effects.OfType<QuicConnectionSendDatagramEffect>());
        var wake = runtime.Transition(new QuicConnectionTimerExpiredEvent(due, Timer, generation), due);
        Assert.Single(wake.Effects.OfType<QuicConnectionSendDatagramEffect>());
    }

    private static async Task<(QuicConnectionRuntime Runtime, QuicStream Stream, int Bytes)> SaturateAsync()
    {
        var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(
            connectionSendLimit: 100000, localBidirectionalSendLimit: 100000, peerInitialMaxData: 100000);
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(1200));
        int sent = 0;
        long nowTicks = 20;
        runtime.SetLocalApiEventDispatcher(e =>
        {
            var result = runtime.Transition(e, nowTicks);
            sent += result.Effects.OfType<QuicConnectionSendDatagramEffect>().Sum(d => d.Datagram.Length);
            return true;
        });
        var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        sent = 0;
        for (int i = 0; i < 5; i++)
        {
            var sender = runtime.SendRuntime;
            foreach (var (key, packet) in sender.SentPackets.ToArray())
            {
                sender.FlowController.TryRegisterExternallyRetainedAcknowledgment(packet, 100);
                sender.TryAcknowledgePacket(key.PacketNumberSpace, key.PacketNumber);
            }

            await stream.WriteAsync(new byte[4000]);
        }

        nowTicks = runtime.TimerState.GetDueTicks(Timer)!.Value + 1;
        return (runtime, stream, sent);
    }
}
