// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.REQ_QUIC_RFC9000_S14P3_0001;

namespace Incursa.Quic.Tests;

internal static class QuicPathMtuTestSupport
{
    private const QuicConnectionTimerKind Discovery = QuicConnectionTimerKind.PathMtuProbe;

    internal static QuicConnectionRuntime CreateServer(out QuicHandshakeFlowCoordinator peer)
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

    internal static void StartDiscovery(QuicConnectionRuntime runtime, QuicHandshakeFlowCoordinator peer)
    {
        runtime.TrackApplicationPacket(Reserve(runtime), new byte[100], streamId: 0);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, 2);
        Assert.NotNull(runtime.TimerState.GetDueTicks(Discovery));
    }

    internal static long DeferWhileBusy(QuicConnectionRuntime runtime)
    {
        long first = runtime.TimerState.GetDueTicks(Discovery)!.Value;
        runtime.TrackApplicationPacket(Reserve(runtime), new byte[50], retransmittable: false);
        var busy = Fire(runtime, Discovery, first);
        Assert.DoesNotContain(busy.Effects.OfType<QuicConnectionSendDatagramEffect>(), e => e.Datagram.Length == 1472);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        return first;
    }

    internal static ulong Reserve(QuicConnectionRuntime runtime)
    {
        Assert.True(runtime.HandshakeFlowCoordinator.TryReserveApplicationPacketNumber(out ulong number));
        return number;
    }

    internal static QuicConnectionTransitionResult Fire(QuicConnectionRuntime runtime, QuicConnectionTimerKind kind, long ticks)
        => runtime.Transition(new QuicConnectionTimerExpiredEvent(ticks, kind, runtime.TimerState.GetGeneration(kind)), ticks);
}
