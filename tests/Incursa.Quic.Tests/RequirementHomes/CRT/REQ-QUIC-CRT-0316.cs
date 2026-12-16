// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0316
{
    private const QuicPacketNumberSpace Initial = QuicPacketNumberSpace.Initial;
    private const QuicPacketNumberSpace Handshake = QuicPacketNumberSpace.Handshake;
    private const QuicConnectionTimerKind Recovery = QuicConnectionTimerKind.Recovery;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0316")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ValidationDeadlineDoesNotSlide()
    {
        var controller = new QuicRecoveryController(1_000);
        Assert.True(controller.TrySelectLossDetectionTimer(100, 25_000, false, false, false, false,
            out ulong due, out var space, armClientValidation: true));
        Assert.Equal(3_100UL, due);
        Assert.Equal(Initial, space);
        Assert.True(controller.TrySelectLossDetectionTimer(1_100, 25_000, false, false, false, false,
            out ulong same, out _, armClientValidation: true));
        Assert.Equal(due, same);
        Assert.True(controller.TrySelectLossDetectionTimer(1_200, 25_000, false, false, false, true,
            out ulong changed, out var next, armClientValidation: true));
        Assert.Equal(Handshake, next);
        Assert.Equal(4_200UL, changed);
        controller.RecordPacketSent(Handshake, 0, 1_200);
        Assert.True(controller.RecordAcknowledgment(Handshake, 0, 1_300, [0]));
        Assert.False(controller.TrySelectLossDetectionTimer(1_300, 25_000, false, false, false, true,
            out _, out _, armClientValidation: true));
        controller.Reset();
        Assert.False(controller.TrySelectLossDetectionTimer(0, 25_000, true, false, true, true,
            out _, out _, armClientValidation: true));
        Assert.False(controller.TrySelectLossDetectionTimer(0, 25_000, false, true, false, false, out _, out _));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0317")]
    [Requirement("REQ-QUIC-CRT-0323")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void InitialProbeIsPadded()
    {
        using var runtime = QuicS17P2P5P2TestSupport.CreateBootstrappedClientRuntime();
        var probe = FireAfterInitialAck(runtime);
        Assert.Equal(1_200, probe.Datagram.Length);
        Assert.True(QuicPacketParser.TryGetPacketNumberSpace(probe.Datagram.Span, out var space));
        Assert.Equal(Initial, space);
        Assert.True(runtime.RecoveryController.HasAckElicitingPacketsInFlight(Initial));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0318")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void HandshakeProbeUsesHandshakeKeys()
    {
        using var runtime = QuicS17P2P5P2TestSupport.CreateBootstrappedClientRuntime();
        var material = QuicS13AckPiggybackTestSupport.CreateHandshakeMaterial();
        Assert.True(runtime.TlsState.TryApply(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.KeysAvailable, QuicTlsEncryptionLevel.Handshake)));
        Assert.True(runtime.TlsState.TryApply(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.PacketProtectionMaterialAvailable, PacketProtectionMaterial: material)));
        var probe = FireAfterInitialAck(runtime);
        Assert.True(QuicPacketParser.TryGetPacketNumberSpace(probe.Datagram.Span, out var space));
        Assert.Equal(Handshake, space);
        Assert.True(runtime.RecoveryController.HasAckElicitingPacketsInFlight(Handshake));
        Assert.Null(runtime.InitialPacketProtection);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0319")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void DiscardAndRetryClearRecovery()
    {
        using var runtime = QuicS17P2P5P2TestSupport.CreateBootstrappedClientRuntime();
        var controller = runtime.RecoveryController;
        var first = Assert.Single(runtime.SendRuntime.SentPackets).Key;
        controller.RecordProbeTimeoutExpired();
        var retry = QuicS17P2P5P2TestSupport.CreateRetryReceivedEvent(1);
        Assert.True(runtime.Transition(retry, 1).StateChanged);
        Assert.Equal(0, controller.ProbeTimeoutBackoffCount);
        Assert.False(runtime.SendRuntime.SentPackets.ContainsKey(first));
        Assert.True(controller.HasAckElicitingPacketsInFlight(Initial));
        controller.RecordPacketSent(Handshake, 0, 10);
        controller.RecordProbeTimeoutExpired();
        Assert.True(controller.TryDiscardPacketNumberSpace(Initial, resetProbeTimeoutBackoff: true));
        Assert.False(controller.HasAckElicitingPacketsInFlight(Initial));
        Assert.True(controller.HasAckElicitingPacketsInFlight(Handshake));
        Assert.Equal(0, controller.ProbeTimeoutBackoffCount);
    }

    private static QuicConnectionSendDatagramEffect FireAfterInitialAck(QuicConnectionRuntime runtime)
    {
        var original = Assert.Single(runtime.SendRuntime.SentPackets).Key;
        byte[] ack = QuicS13AckPiggybackTestSupport.CreateAckFramePayload(original.PacketNumber);
        List<QuicConnectionEffect>? effects = null;
        long now = Stopwatch.Frequency / 100;
        Assert.True(runtime.TryProcessHandshakePacketPayload(
            ack, QuicTlsEncryptionLevel.Initial, now, out _, out _, ref effects));
        Assert.False(runtime.RecoveryController.HasAnyAckElicitingPacketsInFlight);
        Assert.True(runtime.TrySelectRecoveryTimer(now, out ulong micros, out _));
        long due = (long)micros * Stopwatch.Frequency / 1_000_000;
        _ = runtime.SetTimerDeadline(Recovery, due);
        var timer = new QuicConnectionTimerExpiredEvent(due, Recovery, runtime.TimerState.GetGeneration(Recovery));
        var result = runtime.Transition(timer, due);
        Assert.Equal(1, runtime.RecoveryController.ProbeTimeoutBackoffCount);
        Assert.True(runtime.TimerState.GetDueTicks(Recovery) > due);
        return Assert.Single(result.Effects.OfType<QuicConnectionSendDatagramEffect>());
    }
}
