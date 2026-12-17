// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Ack = Incursa.Quic.Tests.QuicS13AckPiggybackTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0802
{
    private const QuicPacketNumberSpace Space = QuicPacketNumberSpace.ApplicationData;
    private const int PathLimit = 1472;
    private const int Reserve = 64;
    private const int AckLength = 68;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0802")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Oversize()
    {
        using var test = await SendAsync(PathLimit, Reserve);
        Assert.Equal(PathLimit - Reserve, test.Packet.Datagram.Length);
        Assert.True(QuicStreamParser.TryParseStreamFrame(test.Payload, out var frame));
        Assert.True(frame.StreamData.SequenceEqual(test.Data));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0803")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task ExactFit()
    {
        using var test = await SendAsync(PathLimit, AckLength);
        Assert.Equal(PathLimit, test.Packet.Datagram.Length);
        Assert.True(QuicFrameCodec.TryParseAckFrame(test.Payload, out var ack, out int size));
        using (ack)
        {
            Assert.Equal(AckLength, size);
            Assert.Equal(31UL, ack.AckRangeCount);
        }

        Assert.True(QuicStreamParser.TryParseStreamFrame(test.Payload.AsSpan(size), out var frame));
        Assert.True(frame.StreamData.SequenceEqual(test.Data));
        Assert.Null(test.Runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.AckDelay));
    }

    [Theory]
    [InlineData(1200, 67, false)]
    [InlineData(1200, 68, true)]
    [InlineData(1450, 69, true)]
    [InlineData(1472, 67, false)]
    [Requirement("REQ-QUIC-CRT-0804")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task PathBudget(int limit, int available, bool fits)
    {
        using var test = await SendAsync(limit, available);
        Assert.Equal(fits ? limit - available + AckLength : limit - available, test.Packet.Datagram.Length);
        Assert.Equal(fits, QuicFrameCodec.TryParseAckFrame(test.Payload, out var ack, out _));
        ack?.Dispose();
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0805")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Deadline()
    {
        using var test = await SendAsync(PathLimit, Reserve);
        var runtime = test.Runtime;
        Assert.Equal(test.Due, runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.AckDelay));
        var timer = new QuicConnectionTimerExpiredEvent(test.Due, QuicConnectionTimerKind.AckDelay,
            runtime.TimerState.GetGeneration(QuicConnectionTimerKind.AckDelay));
        var effects = runtime.Transition(timer, test.Due).Effects;
        var packet = Assert.Single(effects.OfType<QuicConnectionSendDatagramEffect>());
        var payload = Ack.OpenOutgoingApplicationPayload(runtime, packet);
        Assert.True(QuicFrameCodec.TryParseAckFrame(payload, out var frame, out _));
        using (frame)
        {
            Assert.Equal(64UL, frame.LargestAcknowledged);
            Assert.Equal(31UL, frame.AckRangeCount);
        }

        Assert.Null(runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.AckDelay));
        Assert.Empty(runtime.Transition(timer, test.Due).Effects.OfType<QuicConnectionSendDatagramEffect>());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0806")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Fin()
    {
        using var test = await SendAsync(PathLimit, Reserve);
        Assert.True(QuicStreamParser.TryParseStreamFrame(test.Payload, out var frame));
        Assert.Equal(0UL, frame.Offset);
        Assert.True(frame.IsFin);
        Assert.Equal((ulong)test.Data.Length, frame.Offset + frame.Length);
        Assert.True(frame.StreamData.SequenceEqual(test.Data));
        Assert.Equal(test.Payload.Length, frame.ConsumedLength);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0807")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Charge()
    {
        using var test = await SendAsync(PathLimit, Reserve);
        var controller = test.Runtime.SendRuntime.FlowController.CongestionControlState;
        Assert.Equal(test.Before + (ulong)test.Packet.Datagram.Length, controller.BytesInFlightBytes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0808")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Retain()
    {
        using var test = await SendAsync(PathLimit, Reserve);
        var flow = test.Runtime.SendRuntime.FlowController;
        Assert.True(flow.ShouldIncludeAckFrameWithOutgoingPacket(Space, 0, 0));
        Assert.True(flow.TryBuildWireAckFrame(Space, 0, out var frame));
        using (frame)
        {
            Assert.Equal(64UL, frame.LargestAcknowledged);
            Assert.Equal(31, frame.AdditionalRangeCount);
            for (int i = 0; i < 31; i++)
            {
                ulong expected = i == 30 ? 1UL : 62UL - (2UL * (ulong)i);
                var range = frame.GetAdditionalRange(i);
                Assert.Equal(expected, range.SmallestAcknowledged);
                Assert.Equal(expected, range.LargestAcknowledged);
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0809")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void FuzzFit()
    {
        var random = new Random(802);
        byte[] data = new byte[1443];
        for (int count = 1; count <= 32; count++)
        {
            var flow = new QuicSenderFlowController();
            ulong packet = 0;
            for (int i = 0; i < count; i++)
            {
                packet += (ulong)random.Next(2, 256);
                flow.RecordIncomingPacket(Space, packet, ackEliciting: true, receivedAtMicros: 0);
            }

            ulong now = (ulong)random.Next(0, 25000);
            Assert.True(flow.TryBuildWireAckFrame(Space, now, out var expected));
            using (expected)
            {
                Assert.True(QuicFrameCodec.TryGetAckFramePayloadLength(expected, out int length));
                int budget = random.Next(1160, data.Length + 1);
                for (int delta = -2; delta <= 2; delta++)
                {
                    int payload = budget - length + delta;
                    bool fits = QuicConnectionAckHelpers.TryBuildApplicationAckPiggybackFrame(
                        data.AsMemory(0, payload), flow, now, budget, out int prefix, out var ack);
                    using (ack)
                    {
                        Assert.Equal(delta <= 0, fits);
                        Assert.Equal(fits ? length : 0, prefix);
                        Assert.True(payload + prefix <= budget);
                        Assert.Equal(fits, ack is not null);
                    }
                }
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0808")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task PendingAckFitsOnNextFinOnlyWrite()
    {
        using var test = await SendAsync(PathLimit, Reserve);
        var runtime = test.Runtime;
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out var id, out _));
        test.Sends.Clear();
        await runtime.CompleteStreamWritesAsync(id.Value);
        var packet = Assert.Single(test.Sends);
        var payload = Ack.OpenOutgoingApplicationPayload(runtime, packet);
        Assert.True(QuicFrameCodec.TryParseAckFrame(payload, out var ack, out int size));
        using (ack)
        {
            Assert.Equal(31UL, ack.AckRangeCount);
            Assert.Equal(64UL, ack.LargestAcknowledged);
        }

        Assert.True(QuicStreamParser.TryParseStreamFrame(payload.AsSpan(size), out var fin));
        Assert.Equal(id.Value, fin.StreamId.Value);
        Assert.True(fin.IsFin);
        Assert.True(fin.StreamData.IsEmpty);
        Assert.Null(runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.AckDelay));
    }

    private static async Task<Attempt> SendAsync(int limit, int space)
    {
        var runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath(
            connectionSendLimit: 8192, localBidirectionalSendLimit: 8192);
        try
        {
            Assert.True(runtime.TrySetActivePathMaximumDatagramSize((ulong)limit));
            var sends = new List<QuicConnectionSendDatagramEffect>();
            runtime.SetLocalApiEventDispatcher(input =>
            {
                sends.AddRange(runtime.Transition(input).Effects.OfType<QuicConnectionSendDatagramEffect>());
                return true;
            });
            var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
            sends.Clear();
            var flow = runtime.SendRuntime.FlowController;
            flow.TryDiscardAckGenerationState(Space, true);
            _ = Ack.ReceiveOneRttPing(runtime, observedAtTicks: 10, packetNumber: 1);
            long? due = runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.AckDelay);
            Assert.NotNull(due);
            for (ulong i = 1; i < 32; i++)
            {
                flow.RecordIncomingPacket(Space, 2 + (2 * i), ackEliciting: false, receivedAtMicros: 0);
            }

            Assert.True(flow.TryBuildWireAckFrame(Space, 0, out var ack));
            using (ack)
            {
                Assert.True(QuicFrameCodec.TryGetAckFramePayloadLength(ack, out int length));
                Assert.Equal(AckLength, length);
            }

            int overhead = 1 + runtime.CurrentPeerDestinationConnectionId.Length + 4 + 16;
            byte[] data = new byte[limit - overhead - space - 4];
            new Random(17).NextBytes(data);
            ulong before = flow.CongestionControlState.BytesInFlightBytes;
            await runtime.WriteFinalStreamAsync((ulong)stream.Id, data);
            var packet = Assert.Single(sends);
            return new Attempt(runtime, packet, Ack.OpenOutgoingApplicationPayload(runtime, packet), data, due.Value, before, sends);
        }
        catch
        {
            runtime.Dispose();
            throw;
        }
    }

    private sealed record Attempt(
        QuicConnectionRuntime Runtime,
        QuicConnectionSendDatagramEffect Packet,
        byte[] Payload,
        byte[] Data,
        long Due,
        ulong Before,
        List<QuicConnectionSendDatagramEffect> Sends) : IDisposable
    {
        public void Dispose() => Runtime.Dispose();
    }
}
