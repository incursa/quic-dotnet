// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0309
{
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0309")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void PacketZeroSamplesOnce()
    {
        var recovery = new QuicRecoveryController();
        recovery.RecordPacketSent(App, 0, 500);
        Assert.True(recovery.RecordAcknowledgment(App, 0, 2_000, [0]));
        Assert.Equal(1_500UL, recovery.GetRttEstimator(App).LatestRttMicros);
        Assert.False(recovery.RecordAcknowledgment(App, 0, 4_000, [0]));
        Assert.Equal(1_500UL, recovery.GetRttEstimator(App).LatestRttMicros);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0310")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void MixedAckUsesLargestTimestamp()
    {
        var recovery = new QuicRecoveryController();
        recovery.RecordPacketSent(App, 1, 1_000);
        Assert.False(recovery.RecordAcknowledgment(App, 2, 10_000, [1]));
        Assert.False(recovery.GetRttEstimator(App).HasRttSample);
        Assert.False(recovery.HasAnyAckElicitingPacketsInFlight);

        var state = new QuicAckGenerationState();
        state.RecordProcessedPacket(App, 12, true, 10_001);
        Assert.True(state.TryBuildAckFrame(App, 11_000, out var ack));
        using (ack)
        {
            state.MarkAckFrameSent(App, 4, ack, 11_000, true);
        }

        recovery.RecordPacketSent(App, 3, 10_100);
        Assert.True(recovery.RecordAcknowledgment(App, 4, 13_000, [3],
            largestAckSentAtMicros: state.GetAckSentAtMicros(App, 4)));
        Assert.Equal(2_000UL, recovery.GetRttEstimator(App).LatestRttMicros);
        Assert.True(state.TryRetireAcknowledgedAckRanges(App, 4));
        Assert.Null(state.GetAckSentAtMicros(App, 4));
    }
}
