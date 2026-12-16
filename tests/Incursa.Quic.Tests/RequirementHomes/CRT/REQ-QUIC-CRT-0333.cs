// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0333
{
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;
    private const QuicPacketNumberSpace Handshake = QuicPacketNumberSpace.Handshake;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0333")]
    [Requirement("REQ-QUIC-CRT-0334")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void PersistentIntervals()
    {
        Random random = new(762);
        for (int trial = 0; trial < 512; trial++)
        {
            List<QuicPersistentCongestionPacket> packets = [];
            for (int i = 0; i < 12; i++)
            {
                bool ack = random.Next(5) == 0;
                packets.Add(new(i % 2 == 0 ? App : Handshake, (ulong)(1 + i * 1_000 + random.Next(3)),
                    100, random.Next(4) > 0, true, ack, !ack));
            }

            var candidates = packets.Where(p => p.Lost && p.AckEliciting && p.SentAtMicros > 1_001).ToArray();
            bool expected = candidates.Any(a => candidates.Any(b => b.SentAtMicros > a.SentAtMicros + 6_000
                && !packets.Any(p => p.Acknowledged && p.SentAtMicros > a.SentAtMicros && p.SentAtMicros < b.SentAtMicros)));
            QuicPersistentCongestionPacket[] shuffled = packets.ToArray();
            random.Shuffle(shuffled);
            Assert.Equal(expected, QuicCongestionControlState.HasPersistentLoss(shuffled, 1_001, 6_000));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0333")]
    [Requirement("REQ-QUIC-CRT-0334")]
    [Requirement("REQ-QUIC-CRT-0335")]
    [Requirement("REQ-QUIC-CRT-0336")]
    [Requirement("REQ-QUIC-CRT-0337")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void CrossSpaceLoss()
    {
        QuicRecoveryController path = SamplePath();
        QuicCongestionControlState state = new();
        state.RegisterPacketSent(3_600);
        path.RecordCongestionOutcome(Handshake, 1, 5_000, false);
        Assert.True(state.TryRegisterLoss(1_200, 5_000, true, detectedAtMicros: 6_000));
        Assert.False(path.TryApplyPersistentCongestion(state, 6_000, 25_000));
        path.RecordProbeTimeoutExpired();
        path.RecordCongestionOutcome(App, 1, 200_000, false);
        Assert.True(state.TryRegisterLoss(1_200, 200_000, true, detectedAtMicros: 201_000));
        Assert.True(path.TryApplyPersistentCongestion(state, 201_000, 25_000));
        Assert.Equal(2_400UL, state.CongestionWindowBytes);
        Assert.Equal(1_200UL, state.BytesInFlightBytes);
        Assert.Equal(2_000UL, path.GetRttEstimator(Handshake).MinRttMicros);
        Assert.False(path.TryApplyPersistentCongestion(state, 202_000, 25_000));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0333")]
    [Requirement("REQ-QUIC-CRT-0334")]
    [Requirement("REQ-QUIC-CRT-0335")]
    [Requirement("REQ-QUIC-CRT-0336")]
    [Requirement("REQ-QUIC-CRT-0337")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void BarriersAndReset()
    {
        QuicRecoveryController path = SamplePath();
        QuicCongestionControlState state = new();
        path.RecordCongestionOutcome(Handshake, 0, 1_000, false);
        path.RecordCongestionOutcome(Handshake, 1, 200_000, false);
        Assert.False(path.TryApplyPersistentCongestion(state, 201_000, 0));
        path.RecordCongestionOutcome(Handshake, 2, 201_000, false);
        path.RecordLateAcknowledgment(Handshake, 2);
        path.RecordCongestionOutcome(App, 2, 400_000, false);
        Assert.False(path.TryApplyPersistentCongestion(state, 401_000, 0));
        Assert.Equal(1_000UL, path.GetRttEstimator(App).MinRttMicros);
        path.Reset();
        path.RecordCongestionOutcome(App, 3, 600_000, false);
        Assert.False(path.TryApplyPersistentCongestion(state, 601_000, 0));
        Assert.Equal(12_000UL, state.CongestionWindowBytes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0333")]
    [Requirement("REQ-QUIC-CRT-0335")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void LostHistoryCannotBridgeEvictedReceipt()
    {
        QuicRecoveryController path = SamplePath();
        for (ulong i = 0; i < 257; i++)
        {
            path.RecordCongestionOutcome(App, i, 200_000 + i, true);
        }

        path.RecordCongestionOutcome(Handshake, 3, 5_000, false);
        path.RecordCongestionOutcome(Handshake, 4, 500_000, false);
        Assert.False(path.TryApplyPersistentCongestion(new(), 501_000, 0));
    }

    private static QuicRecoveryController SamplePath()
    {
        QuicRecoveryController path = new();
        path.RecordPacketSent(App, 0, 0);
        Assert.True(path.RecordAcknowledgment(App, 0, 1_000, [0]));
        path.RecordPacketSent(App, 1, 2_000);
        Assert.True(path.RecordAcknowledgment(App, 1, 4_000, [1]));
        return path;
    }
}
