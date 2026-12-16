// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0338
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0338")]
    [Requirement("REQ-QUIC-CRT-0339")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void PendingSendBudget()
    {
        Random random = new(77);
        for (int trial = 0; trial < 512; trial++)
        {
            ulong size = (ulong)random.Next(1_200, 9_001);
            ulong reserved = (ulong)random.Next(0, 120_000);
            QuicSendPolicySnapshot snapshot = new(true, true, size, (int)size - 50,
                100_000, 10_000, 0, false, 80_000, false, true, true, 50, 12, reserved);
            var budget = QuicSendPolicy.ComputeQueuedApplicationSendBudget(snapshot);
            Assert.Equal(reserved < 90_000, budget.CanSendQueuedApplicationData);
            Assert.True((ulong)budget.MaxDatagrams * size <= Math.Min(10 * size, Math.Max(14_720UL, 2 * size)));
            if (reserved < 90_000)
            {
                Assert.True((ulong)budget.MaxPayloadBytes <= Math.Min(90_000 - reserved, 80_000UL));
            }

            Assert.False(QuicSendPolicy.ComputeQueuedApplicationSendBudget(
                snapshot with { ReservedSendBytes = ulong.MaxValue }).CanSendQueuedApplicationData);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0338")]
    [Requirement("REQ-QUIC-CRT-0340")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ProbeFlight()
    {
        const QuicPacketNumberSpace space = QuicPacketNumberSpace.ApplicationData;
        QuicConnectionSendRuntime sender = new();
        var controller = sender.FlowController.CongestionControlState;
        Assert.True(controller.TryReservePacketSend(12_000));
        Assert.False(controller.CanSend(1));
        Assert.True(controller.TryCommitReservedPacketSend(12_000));
        Assert.Equal(0UL, controller.ReservedSendBytes);
        Assert.True(controller.CanSend(1_200, isProbePacket: true));
        sender.TrackSentPacket(new(space, 3, 1_200, 5, ProbePacket: true, Retransmittable: false, RecoveryProbe: true));
        Assert.Equal(13_200UL, controller.BytesInFlightBytes);
        Assert.True(sender.TryRegisterLoss(space, 3, detectedAtMicros: 100));
        Assert.Equal(12_000UL, controller.BytesInFlightBytes);
        Assert.Equal(6_000UL, controller.CongestionWindowBytes);
        sender.TrackSentPacket(new(space, 4, 1_400, 105, ProbePacket: true, Retransmittable: false));
        Assert.True(sender.TryRegisterLoss(space, 4, detectedAtMicros: 120));
        Assert.Equal(6_000UL, controller.CongestionWindowBytes);
        Assert.Equal(12_000UL, controller.BytesInFlightBytes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0341")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ServerInitialBudget()
    {
        REQ_QUIC_CRT_0147.VerifyServerInitialBudget();
    }
}
