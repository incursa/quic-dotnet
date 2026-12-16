// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0314
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0314")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ProbeKeepsOriginalInFlight()
    {
        using var runtime = QuicS17P2P5P2TestSupport.CreateBootstrappedClientRuntime();
        var original = Assert.Single(runtime.SendRuntime.SentPackets);
        var congestion = runtime.SendRuntime.FlowController.CongestionControlState;
        ulong window = congestion.CongestionWindowBytes;
        ulong bytes = congestion.BytesInFlightBytes;
        const QuicConnectionTimerKind kind = QuicConnectionTimerKind.Recovery;
        long due = runtime.TimerState.GetDueTicks(kind)!.Value;
        var timer = new QuicConnectionTimerExpiredEvent(due, kind, runtime.TimerState.GetGeneration(kind));
        var result = runtime.Transition(timer, due);
        Assert.Equal(2, result.Effects.OfType<QuicConnectionSendDatagramEffect>().Count());
        Assert.Equal(window, congestion.CongestionWindowBytes);
        Assert.True(congestion.BytesInFlightBytes > bytes);
        Assert.True(runtime.SendRuntime.SentPackets.ContainsKey(original.Key));
        Assert.Equal(1, runtime.RecoveryController.ProbeTimeoutBackoffCount);

        List<QuicConnectionEffect>? effects = null;
        byte[] payload = QuicS13AckPiggybackTestSupport.CreateAckFramePayload(original.Key.PacketNumber);
        Assert.True(runtime.TryProcessHandshakePacketPayload(
            payload, QuicTlsEncryptionLevel.Initial, due + 1, out _, out _, ref effects));
        Assert.False(runtime.SendRuntime.SentPackets.ContainsKey(original.Key));
        Assert.Equal(1, runtime.RecoveryController.ProbeTimeoutBackoffCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0315")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void BackoffSurvivesSends()
    {
        var controller = new QuicRecoveryController(2_000);
        const QuicPacketNumberSpace initial = QuicPacketNumberSpace.Initial;
        const QuicPacketNumberSpace handshake = QuicPacketNumberSpace.Handshake;
        controller.RecordPacketSent(initial, 0, 0);
        controller.RecordProbeTimeoutExpired();
        controller.RecordProbeTimeoutExpired();
        controller.RecordPacketSent(handshake, 0, 10_000);
        Assert.True(controller.TrySelectPtoTimeAndSpace(10_000, 25_000, false, true, out ulong due, out var space));
        Assert.Equal(initial, space);
        Assert.Equal(24_000UL, due);
        Assert.True(controller.RecordAcknowledgment(initial, 0, 11_000, [0]));
        Assert.Equal(2, controller.ProbeTimeoutBackoffCount);
        Assert.True(controller.RecordAcknowledgment(handshake, 0, 12_000, [0]));
        Assert.Equal(0, controller.ProbeTimeoutBackoffCount);
        controller.RecordProbeTimeoutExpired();
        Assert.False(controller.RecordAcknowledgment(handshake, 0, 13_000, [0]));
        Assert.Equal(1, controller.ProbeTimeoutBackoffCount);
        controller.RecordPacketSent(initial, 1, 14_000);
        Assert.True(controller.RecordAcknowledgment(initial, 1, 15_000, [1], isServer: true));
        Assert.Equal(0, controller.ProbeTimeoutBackoffCount);
    }
}
