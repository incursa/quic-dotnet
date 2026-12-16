// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

/// <workbench-requirements generated="true" source="workbench quality sync">
///   <workbench-requirement requirementId="REQ-QUIC-RFC9002-SAP5-0003">When a sent packet is in flight, the sender MUST account for `sent_bytes` in congestion control and set the loss detection timer.</workbench-requirement>
/// </workbench-requirements>
[Requirement("REQ-QUIC-RFC9002-SAP5-0003")]
public sealed class REQ_QUIC_RFC9002_SAP5_0003
{
    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void QuicCongestionControlState_AccountsInFlightBytesAndRestartsPtoOnAckElicitingSend()
    {
        QuicCongestionControlState state = new();

        Assert.Equal(0UL, state.BytesInFlightBytes);

        state.RegisterPacketSent(1_200);

        Assert.Equal(1_200UL, state.BytesInFlightBytes);
        var recovery = new QuicRecoveryController(1_000);
        recovery.RecordProbeTimeoutExpired();
        recovery.RecordPacketSent(QuicPacketNumberSpace.Initial, 1, 100);
        Assert.True(recovery.TrySelectPtoTimeAndSpace(100, 0, false, false, out ulong deadline, out _));
        Assert.Equal(6_100UL, deadline);
        Assert.Equal(1, recovery.ProbeTimeoutBackoffCount);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ClientBootstrapInitialArmsTheRecoveryTimerWhenItBecomesInFlight()
    {
        using QuicConnectionRuntime runtime = QuicS17P2P5P2TestSupport.CreateClientRuntime();

        QuicConnectionTransitionResult bootstrapResult = runtime.Transition(
            new QuicConnectionHandshakeBootstrapRequestedEvent(
                ObservedAtTicks: 0,
                LocalTransportParameters: QuicLoopbackEstablishmentTestSupport.CreateSupportedTransportParameters(
                    QuicS17P2P5P2TestSupport.InitialSourceConnectionId)),
            nowTicks: 0);

        Assert.True(bootstrapResult.StateChanged);
        Assert.Contains(bootstrapResult.Effects, effect => effect is QuicConnectionSendDatagramEffect);
        Assert.Contains(bootstrapResult.Effects, effect =>
            effect is QuicConnectionArmTimerEffect armEffect
            && armEffect.TimerKind == QuicConnectionTimerKind.Recovery);
        Assert.NotNull(runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.Recovery));
        Assert.Single(
            runtime.SendRuntime.SentPackets.Values,
            packet => packet.PacketNumberSpace == QuicPacketNumberSpace.Initial && packet.AckEliciting);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void QuicCongestionControlState_DoesNotCountAckOnlyPacketsOrRestartPtoWithoutASend()
    {
        QuicCongestionControlState state = new();

        state.RegisterPacketSent(1_200, isAckOnlyPacket: true);

        Assert.Equal(0UL, state.BytesInFlightBytes);
        Assert.Equal(3, QuicRecoveryTiming.ResetProbeTimeoutBackoffCount(ptoCount: 3));
    }
}
