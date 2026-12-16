// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0307
{
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0307")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void NonElicitingCeDoesNotSolicitAck()
    {
        var state = new QuicAckGenerationState();
        state.RecordProcessedPacket(App, 1, false, 0);
        state.RecordProcessedPacket(App, 5, false, 10, congestionExperienced: true);
        Assert.False(state.ShouldSendAckImmediately(App));
        Assert.False(state.CanSendAckOnlyPacket(App, 50_000, 0));
        Assert.False(state.ShouldIncludeAckFrameWithOutgoingPacket(App, 50_000, 0));
        state.RecordProcessedPacket(App, 6, true, 20, congestionExperienced: true);
        Assert.True(state.ShouldSendAckImmediately(App));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0308")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void AckRetirementPreservesReordering()
    {
        var state = new QuicAckGenerationState();
        state.RecordProcessedPacket(App, 8, true, 100);
        Assert.True(state.TryBuildAckFrame(App, 101, out var frame));
        using (frame)
        {
            state.MarkAckFrameSent(App, 30, frame, 101, true);
        }

        Assert.True(state.TryRetireAcknowledgedAckRanges(App, 30));
        Assert.False(state.CanSendAckOnlyPacket(App, 102, 1_000));
        state.RecordProcessedPacket(App, 6, true, 103);
        Assert.True(state.ShouldSendAckImmediately(App));
        state.MarkAckFrameSent(App, 104, true);
        state.RecordProcessedPacket(App, 7, true, 105);
        Assert.True(state.ShouldSendAckImmediately(App));
        Assert.False(state.ShouldSendAckImmediately(QuicPacketNumberSpace.Initial));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0322")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void StandaloneAckRetiresOnlyItsOwnRanges()
    {
        using var runtime = QuicS13AckPiggybackTestSupport.CreateAckDelayRuntimeWithValidatedActivePath(
            localMaxAckDelayMicros: 0);
        var received = QuicS13AckPiggybackTestSupport.ReceiveOneRttPing(runtime, 100, packetNumber: 1);
        var packet = Assert.Single(received.Effects.OfType<QuicConnectionSendDatagramEffect>());
        ulong number = QuicS13AckPiggybackTestSupport.ReadOutgoingApplicationPacketNumber(runtime, packet);
        var state = runtime.SendRuntime.FlowController.AckGenerationState;
        Assert.NotNull(state.GetAckSentAtMicros(App, number));
        Assert.Empty(runtime.SendRuntime.SentPackets);
        var result = QuicS13AckPiggybackTestSupport.ReceiveOneRttAckOnly(runtime, 200, 2, number);
        Assert.Empty(result.Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.Null(state.GetAckSentAtMicros(App, number));
        Assert.True(state.TryBuildAckFrame(App, 300, out var ack));
        using (ack)
        {
            Assert.Equal(2UL, ack.LargestAcknowledged);
            Assert.Equal(0UL, ack.FirstAckRange);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0322")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void EvictedSnapshotDoesNotConfirmReceipt()
    {
        var state = new QuicAckGenerationState();
        state.RecordProcessedPacket(App, 12, true, 10);
        Assert.True(state.TryBuildAckFrame(App, 50, out var ack));
        using (ack)
        {
            for (ulong i = 0; i < 64; i++)
            {
                state.MarkAckFrameSent(App, i, ack, 50 + i, true);
            }
        }

        Assert.False(state.TryRetireAcknowledgedAckRanges(App, 31));
        Assert.True(state.TryBuildAckFrame(App, 150, out var retained));
        retained.Dispose();
        Assert.True(state.TryRetireAcknowledgedAckRanges(App, 32));
        Assert.False(state.TryBuildAckFrame(App, 151, out _));
        Assert.True(state.TryDiscardPacketNumberSpace(App));
    }
}
