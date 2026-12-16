// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0324
{
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0324")]
    [Requirement("REQ-QUIC-CRT-0325")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ControllerAndDatagramSize()
    {
        Assert.Equal(QuicCongestionControlAlgorithm.NewReno, new QuicConnectionSendRuntime().FlowController.CongestionControlState.CongestionControlAlgorithm);
        foreach (var algorithm in Enum.GetValues<QuicCongestionControlAlgorithm>())
        {
            QuicConnectionSendRuntime sender = new(congestionControlAlgorithm: algorithm);
            var state = sender.FlowController.CongestionControlState;
            state.UpdateMaxDatagramSize(1_472, resetToInitialWindow: false);
            Assert.Equal(2_944UL, state.MinimumCongestionWindowBytes);
            state.RegisterPacketSent(1_472);
            Assert.True(state.TryRegisterLoss(1_472, 1, true, detectedAtMicros: 100));
            Assert.True(state.CongestionWindowBytes >= 2_944);
            sender.ResetPathRecoveryState();
            Assert.Equal(algorithm, state.CongestionControlAlgorithm);
            Assert.Null(state.RecoveryStartTimeMicros);
            Assert.True(state.TryProcessEcn(App, 1, 1, true));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0326")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void FullWindowAckRanges()
    {
        QuicSenderFlowController sender = new();
        for (ulong i = 0; i < 10; i++)
        {
            sender.RecordPacketSent(App, i, 1_200, i, true);
        }

        using var ack = QuicS19P3AckFrameTestSupport.CreateAckFrameWithAdditionalRange(
            largestAcknowledged: 9, firstAckRange: 1, gap: 0, ackRangeLength: 0);
        Assert.True(sender.TryProcessAckFrame(App, ack, 100));
        Assert.Equal(15_600UL, sender.CongestionControlState.CongestionWindowBytes);
        Assert.Equal(8_400UL, sender.CongestionControlState.BytesInFlightBytes);
        Assert.False(sender.TryProcessAckFrame(App, ack, 101));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0326")]
    [Requirement("REQ-QUIC-CRT-0327")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void LimitedWindow()
    {
        foreach (bool application in new[] { false, true })
        {
            QuicCongestionControlState state = new();
            state.RegisterPacketSent(12_000);
            Assert.True(state.TryRegisterAcknowledgedPacket(12_000, 1, applicationLimited: application,
                flowControlLimited: !application, pacingLimited: true));
            Assert.Equal(12_000UL, state.CongestionWindowBytes);
            Assert.Equal(0UL, state.BytesInFlightBytes);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0328")]
    [Requirement("REQ-QUIC-CRT-0329")]
    [Requirement("REQ-QUIC-CRT-0330")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void RecoveryCutoff()
    {
        QuicCongestionControlState state = new();
        state.RegisterPacketSent(12_000);
        Assert.True(state.TryRegisterLoss(1_200, 1, true, detectedAtMicros: 50));
        Assert.Equal(6_000UL, state.SlowStartThresholdBytes);
        Assert.Equal(50UL, state.RecoveryStartTimeMicros);
        Assert.True(state.TryRegisterLoss(1_200, 40, true, detectedAtMicros: 60));
        Assert.False(state.TryProcessEcn(App, 1, 50, true, 61));
        Assert.Equal(6_000UL, state.CongestionWindowBytes);
        state.RegisterPacketSent(1_200, isProbePacket: true);
        Assert.True(state.TryRegisterAcknowledgedPacket(1_200, 51, ackReceivedAtMicros: 70));
        Assert.Null(state.RecoveryStartTimeMicros);
        ulong afterExit = state.CongestionWindowBytes;
        Assert.True(state.TryRegisterAcknowledgedPacket(1_200, 45, pacingLimited: true));
        Assert.True(state.TryRegisterLoss(1_200, 46, true, detectedAtMicros: 80));
        Assert.Equal(afterExit, state.CongestionWindowBytes);
        Assert.True(state.TryProcessEcn(App, 2, 60, true, 90));
        Assert.Equal(afterExit / 2, state.CongestionWindowBytes);
        Assert.Equal(90UL, state.RecoveryStartTimeMicros);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0328")]
    [Requirement("REQ-QUIC-CRT-0331")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void AvoidanceBound()
    {
        Random random = new(702);
        for (int trial = 0; trial < 256; trial++)
        {
            QuicCongestionControlState state = new();
            state.RegisterPacketSent(7_200);
            Assert.True(state.TryRegisterLoss(1_200, 1, true));
            ulong before = state.CongestionWindowBytes;
            while (state.BytesInFlightBytes > 0)
            {
                ulong bytes = Math.Min((ulong)random.Next(1, 1_201), state.BytesInFlightBytes);
                Assert.True(state.TryRegisterAcknowledgedPacket(bytes, 2, pacingLimited: true));
            }

            Assert.InRange(state.CongestionWindowBytes, before + 1, before + 1_200);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0332")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void LateOriginal()
    {
        QuicConnectionSendRuntime sender = new();
        sender.TrackSentPacket(new(App, 1, 1_200, 10));
        sender.TrackSentPacket(new(App, 2, 1_200, 11));
        Assert.True(sender.TryRegisterLoss(App, 1, detectedAtMicros: 100));
        Assert.Equal(1, sender.PendingRetransmissionCount);
        Assert.True(sender.TryAcknowledgePacket(App, 1));
        Assert.False(sender.TryAcknowledgePacket(App, 1));
        Assert.Equal(0, sender.PendingRetransmissionCount);
        Assert.Equal(1_200UL, sender.FlowController.CongestionControlState.BytesInFlightBytes);
        Assert.Equal(6_000UL, sender.FlowController.CongestionControlState.CongestionWindowBytes);
    }
}
