// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.REQ_QUIC_RFC9000_S14P3_0001;
using Support = Incursa.Quic.Tests.QuicS8P2PathValidationTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0914
{
    private const QuicConnectionTimerKind Discovery = QuicConnectionTimerKind.PathMtuProbe;
    private const QuicConnectionTimerKind Recovery = QuicConnectionTimerKind.Recovery;
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0915")]
    [Requirement("REQ-QUIC-CRT-0917")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void TimeoutTrialEligibility()
    {
        using var runtime = CreateServer(out _);
        var validated = runtime.ActivePath!.Value;
        var confirmed = new QuicConnectionPathMaximumDatagramSizeState(1472).WithDiscoveryProbeSent();
        foreach (var space in new[] { QuicPacketNumberSpace.Initial, QuicPacketNumberSpace.Handshake, App })
        {
            for (int state = 0; state < 128; state++)
            {
                var path = validated with
                {
                    IsValidated = (state & 1) == 0,
                    AmplificationState = (state & 2) == 0 ? validated.AmplificationState : default,
                    MaximumDatagramSizeState = confirmed with
                    {
                        IsProvisional = (state & 4) != 0,
                        HasDiscoveryProbeBeenSent = (state & 8) == 0,
                        MaximumDatagramSizeBytes = (state & 16) == 0 ? 1201UL : 1200UL,
                    },
                };
                foreach (int previous in new[] { 0, 1, 2, 3, int.MaxValue })
                {
                    bool eligible = QuicConnectionRuntime.CanTrySmallerPackets(
                        space, previous, (state & 32) == 0, path, (state & 64) != 0);
                    Assert.Equal(state == 0 && previous >= 2 && space == App, eligible);
                }
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0916")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void TimeoutTrialPacketEligibility()
    {
        foreach (var space in new[] { QuicPacketNumberSpace.Initial, QuicPacketNumberSpace.Handshake, App })
        {
            foreach (ulong size in new ulong[] { 1, 1199, 1200, 1201, 1472 })
            {
                for (int bits = 0; bits < 32; bits++)
                {
                    var packet = new QuicConnectionSentPacket(space, 2, size, 1,
                        AckEliciting: (bits & 1) == 0,
                        Retransmittable: (bits & 2) == 0,
                        ProbePacket: (bits & 4) != 0,
                        StreamId: (bits & 8) != 0 ? 0UL : null,
                        StreamIds: (bits & 16) != 0 ? [4, 8] : []);
                    bool expected = space == App && size > 1200 && bits is 8 or 16 or 24;
                    Assert.Equal(expected, packet.IsLargeStreamPacket);
                }
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0911")]
    [Requirement("REQ-QUIC-CRT-0914")]
    [Requirement("REQ-QUIC-CRT-0917")]
    [Requirement("REQ-QUIC-CRT-0918")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void TimeoutTrialPreservesRecovery()
    {
        using var runtime = CreateServer(out var peer);
        StartDiscovery(runtime, peer);
        long discoveryDue = runtime.TimerState.GetDueTicks(Discovery)!.Value;
        Fire(runtime, Discovery, discoveryDue);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, discoveryDue + 1);
        Assert.Equal(1472UL, runtime.ActivePath!.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);

        var payload = QuicStreamTestData.BuildStreamFrame(0x0b, streamId: 1, streamData: new byte[1350]);
        runtime.TrackApplicationPacket(Reserve(runtime), new byte[1400], streamId: 1, plaintextPayload: payload);
        runtime.RecomputeLifecycleTimerEffects();
        var controller = runtime.SendRuntime.FlowController.CongestionControlState;
        for (int timeout = 1; timeout <= 3; timeout++)
        {
            long due = runtime.TimerState.GetDueTicks(Recovery)!.Value;
            ulong window = controller.CongestionWindowBytes;
            ulong flight = controller.BytesInFlightBytes;
            var early = Fire(runtime, Recovery, due - 1);
            Assert.Empty(early.Effects.OfType<QuicConnectionSendDatagramEffect>());
            Assert.Equal(timeout - 1, runtime.RecoveryController.ProbeTimeoutBackoffCount);
            Assert.Equal(1472UL, runtime.ActivePath.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);

            var result = Fire(runtime, Recovery, due);
            var probes = result.Effects.OfType<QuicConnectionSendDatagramEffect>().ToArray();
            Assert.InRange(probes.Length, 1, 2);
            var size = runtime.ActivePath.Value.MaximumDatagramSizeState;
            Assert.Equal(timeout == 3 ? 1200UL : 1472UL, size.MaximumDatagramSizeBytes);
            Assert.Equal(timeout == 3, size.IsProvisional);
            Assert.Equal(timeout != 3, size.HasDiscoveryProbeBeenSent);
            Assert.All(probes, packet => Assert.True((ulong)packet.Datagram.Length <= size.MaximumDatagramSizeBytes));
            Assert.Equal(timeout, runtime.RecoveryController.ProbeTimeoutBackoffCount);
            Assert.Equal(window, controller.CongestionWindowBytes);
            Assert.Equal(flight + (ulong)probes.Sum(packet => packet.Datagram.Length), controller.BytesInFlightBytes);
            Assert.True(runtime.TimerState.GetDueTicks(Recovery) > due);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("REQ-QUIC-CRT-0919")]
    [Requirement("REQ-QUIC-CRT-0920")]
    [Requirement("REQ-QUIC-CRT-0921")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void LastControlAckRearmsDeferredDiscovery(bool provisional)
    {
        using var runtime = CreateServer(out var peer);
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(1200, isProvisional: provisional));
        StartDiscovery(runtime, peer);
        long first = DeferWhileBusy(runtime);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, first + 1);
        long next = runtime.TimerState.GetDueTicks(Discovery)!.Value;
        Assert.True(next > first);
        var idle = Fire(runtime, Discovery, next);
        Assert.Single(idle.Effects.OfType<QuicConnectionSendDatagramEffect>(), e => e.Datagram.Length == 1472);
        var state = runtime.ActivePath!.Value.MaximumDatagramSizeState;
        Assert.Equal(1200UL, state.MaximumDatagramSizeBytes);
        Assert.Equal(provisional, state.IsProvisional);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0920")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void BusyDiscoveryDoesNotPoll()
    {
        using var runtime = CreateServer(out var peer);
        StartDiscovery(runtime, peer);
        long first = DeferWhileBusy(runtime);
        for (int i = 1; i <= 16; i++)
        {
            var stale = Fire(runtime, Discovery, first + i);
            Assert.Empty(stale.Effects.OfType<QuicConnectionSendDatagramEffect>());
            Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("REQ-QUIC-CRT-0922")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void LastControlAckAloneDoesNotStartDiscovery(bool provisional)
    {
        using var runtime = CreateServer(out var peer);
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(1200, isProvisional: provisional));
        runtime.TrackApplicationPacket(Reserve(runtime), new byte[50], retransmittable: false);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, 2);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        Assert.False(runtime.ActivePath!.Value.MaximumDatagramSizeState.HasDiscoveryProbeBeenSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0924")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void OnlyMatchingProbeAckRaisesLimit()
    {
        using var runtime = CreateServer(out var peer);
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(1200, isProvisional: true));
        StartDiscovery(runtime, peer);
        long first = DeferWhileBusy(runtime);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, first + 1);
        long next = runtime.TimerState.GetDueTicks(Discovery)!.Value;
        Fire(runtime, Discovery, next);
        var probe = Assert.Single(runtime.SendRuntime.SentPackets.Values, p => p.IsPathProbe);
        Assert.Equal(1472UL, probe.PayloadBytes);
        var duplicate = QuicFrameTestData.BuildAckFrame(QuicS19P3AckFrameTestSupport.CreateSinglePacketAckFrame(probe.PacketNumber - 1));
        var packet = CreateProtectedPeerPacket(runtime, peer, duplicate);
        runtime.Transition(new QuicConnectionPacketReceivedEvent(next + 1, runtime.ActivePath!.Value.Identity, packet), next + 1);
        Assert.Equal(1200UL, runtime.ActivePath.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, next + 2);
        Assert.Equal(1472UL, runtime.ActivePath.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
        Assert.False(runtime.ActivePath.Value.MaximumDatagramSizeState.IsProvisional);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("REQ-QUIC-CRT-0923")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void DiscardDeferredProbeOnPathChangeOrClose(bool migrate)
    {
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath();
        ulong number = Reserve(runtime);
        runtime.TrackApplicationPacket(number, new byte[100], streamId: 0);
        QuicStreamLifecycleTestSupport.Receive(runtime, QuicS13AckPiggybackTestSupport.CreateAckFramePayload(number), 50);
        long due = runtime.TimerState.GetDueTicks(Discovery)!.Value;
        ulong generation = runtime.TimerState.GetGeneration(Discovery);
        if (migrate)
        {
            var candidate = new QuicConnectionPathIdentity("203.0.113.119", RemotePort: 443);
            Support.StartCandidatePath(runtime, candidate, 60);
            var response = runtime.CandidatePaths[candidate].Validation.ChallengePayload.ToArray();
            Support.ReceiveProtectedPathResponse(runtime, candidate, response, 0x61, 61);
            Assert.Equal(candidate, runtime.ActivePath!.Value.Identity);
        }
        else
        {
            var close = new QuicConnectionCloseMetadata(QuicTransportErrorCode.ProtocolViolation, null, 0x1c, null);
            runtime.Transition(new QuicConnectionLocalCloseRequestedEvent(60, close), 60);
            Assert.NotNull(runtime.TerminalState);
        }

        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        var stale = runtime.Transition(new QuicConnectionTimerExpiredEvent(due, Discovery, generation), due);
        Assert.Empty(stale.Effects.OfType<QuicConnectionSendDatagramEffect>());
    }

    private static QuicConnectionRuntime CreateServer(out QuicHandshakeFlowCoordinator peer)
    {
        var runtime = QuicS19P20HandshakeDoneTestSupport.CreateServerRuntimeReadyToEvaluateHandshakeDoneSend();
        Assert.True(runtime.TlsState.TryApply(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.OneRttOpenPacketProtectionMaterialAvailable,
            PacketProtectionMaterial: QuicS9P3TokenEmissionTestSupport.CreateOneRttMaterial())));
        _ = QuicS19P20HandshakeDoneTestSupport.CompletePeerHandshakeTranscript(runtime, observedAtTicks: 1);
        byte[] destination = runtime.CurrentPeerDestinationConnectionId.ToArray();
        peer = new(destination);
        Assert.True(peer.TrySetDestinationConnectionId(destination));
        return runtime;
    }

    private static void StartDiscovery(QuicConnectionRuntime runtime, QuicHandshakeFlowCoordinator peer)
    {
        runtime.TrackApplicationPacket(Reserve(runtime), new byte[100], streamId: 0);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, 2);
        Assert.NotNull(runtime.TimerState.GetDueTicks(Discovery));
    }

    private static long DeferWhileBusy(QuicConnectionRuntime runtime)
    {
        long first = runtime.TimerState.GetDueTicks(Discovery)!.Value;
        runtime.TrackApplicationPacket(Reserve(runtime), new byte[50], retransmittable: false);
        var busy = Fire(runtime, Discovery, first);
        Assert.DoesNotContain(busy.Effects.OfType<QuicConnectionSendDatagramEffect>(), e => e.Datagram.Length == 1472);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        return first;
    }

    private static ulong Reserve(QuicConnectionRuntime runtime)
    {
        Assert.True(runtime.HandshakeFlowCoordinator.TryReserveApplicationPacketNumber(out ulong number));
        return number;
    }

    private static QuicConnectionTransitionResult Fire(QuicConnectionRuntime runtime, QuicConnectionTimerKind kind, long ticks)
        => runtime.Transition(new QuicConnectionTimerExpiredEvent(ticks, kind, runtime.TimerState.GetGeneration(kind)), ticks);
}
