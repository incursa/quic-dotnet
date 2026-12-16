// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0342
{
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;
    private const QuicPacketNumberSpace Handshake = QuicPacketNumberSpace.Handshake;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0342")]
    [Requirement("REQ-QUIC-CRT-0345")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task StreamCopies()
    {
        foreach (bool acknowledgeCopy in new[] { false, true })
        {
            var sent = await QuicS13RetransmissionTestSupport.SendSingleStreamDataPacketAsync();
            using var runtime = sent.Runtime;
            var sender = runtime.SendRuntime;
            var congestion = sender.FlowController.CongestionControlState;
            ulong before = congestion.BytesInFlightBytes;
            Assert.True(sender.TryQueueProbeCopy(sent.PacketKey));
            var copy = QuicS13RetransmissionTestSupport.FlushSingleApplicationRetransmission(runtime);
            Assert.NotEqual(sent.PacketKey, copy.PacketKey);
            Assert.Equal(sent.StreamFrame.StreamId, copy.StreamFrame.StreamId);
            Assert.Equal(sent.StreamFrame.Offset, copy.StreamFrame.Offset);
            Assert.Equal(sent.Payload, copy.StreamFrame.StreamData);
            Assert.Equal(before + copy.Packet.PayloadBytes, congestion.BytesInFlightBytes);

            var delivered = acknowledgeCopy ? copy.PacketKey : sent.PacketKey;
            var remaining = acknowledgeCopy ? sent.PacketKey : copy.PacketKey;
            _ = QuicS13AckPiggybackTestSupport.ReceiveOneRttAckOnly(runtime, 30, 10, delivered.PacketNumber);
            Assert.False(sender.SentPackets.ContainsKey(delivered));
            Assert.False(sender.SentPackets[remaining].Retransmittable);
            Assert.False(sender.TryQueueProbeCopy(remaining));
            Assert.Equal(0, sender.GetOutstandingSentStreamPacketCount(sent.StreamFrame.StreamId));
            Assert.Equal(before - sent.Packet.PayloadBytes + sender.SentPackets[remaining].PayloadBytes, congestion.BytesInFlightBytes);
            Assert.True(sender.TryRegisterLoss(App, remaining.PacketNumber));
            Assert.Equal(0, sender.PendingRetransmissionCount);
            Assert.Equal(before - sent.Packet.PayloadBytes, congestion.BytesInFlightBytes);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0343")]
    [Requirement("REQ-QUIC-CRT-0345")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void CryptoCopies()
    {
        using var runtime = QuicS13AckPiggybackTestSupport.CreateRuntimeWithActivePath();
        var material = QuicS13AckPiggybackTestSupport.CreateHandshakeMaterial();
        Assert.True(runtime.TlsState.TryApply(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.KeysAvailable, QuicTlsEncryptionLevel.Handshake)));
        Assert.True(runtime.TlsState.TryApply(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.PacketProtectionMaterialAvailable, PacketProtectionMaterial: material)));
        byte[] data = QuicS12P3TestSupport.CreateSequentialBytes(0xA0, 28);
        var result = runtime.Transition(new QuicConnectionTlsStateUpdatedEvent(4, new QuicTlsStateUpdate(
            QuicTlsUpdateKind.CryptoDataAvailable, QuicTlsEncryptionLevel.Handshake,
            CryptoDataOffset: 0, CryptoData: data)), 4);
        var original = QuicS13AckPiggybackTestSupport.FindTrackedPacket(runtime,
            Assert.Single(result.Effects.OfType<QuicConnectionSendDatagramEffect>()).Datagram);
        Assert.True(runtime.SendRuntime.TryQueueProbeCopy(original.Key));
        List<QuicConnectionEffect>? effects = [];
        Assert.True(runtime.TryFlushPendingRetransmissions(Handshake, 20, true, ref effects));
        var copied = QuicS13AckPiggybackTestSupport.FindTrackedPacket(runtime,
            Assert.Single(effects!.OfType<QuicConnectionSendDatagramEffect>()).Datagram);
        Assert.NotEqual(original.Key, copied.Key);
        Assert.True(runtime.SendRuntime.TryAcknowledgePacket(Handshake, copied.Key.PacketNumber));
        Assert.False(runtime.SendRuntime.SentPackets[original.Key].Retransmittable);
        Assert.True(runtime.SendRuntime.TryRegisterLoss(Handshake, original.Key.PacketNumber));
        Assert.Equal(0, runtime.SendRuntime.PendingRetransmissionCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0342")]
    [Requirement("REQ-QUIC-CRT-0344")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task LateDelivery()
    {
        var sent = await QuicS13RetransmissionTestSupport.SendSingleStreamDataPacketAsync();
        using var runtime = sent.Runtime;
        var sender = runtime.SendRuntime;
        Assert.True(sender.TryRegisterLoss(App, sent.PacketKey.PacketNumber));
        var first = QuicS13RetransmissionTestSupport.FlushSingleApplicationRetransmission(runtime);
        Assert.True(sender.TryRegisterLoss(App, first.PacketKey.PacketNumber));
        var second = QuicS13RetransmissionTestSupport.FlushSingleApplicationRetransmission(runtime);
        Assert.True(sender.TryRegisterLoss(App, second.PacketKey.PacketNumber));
        Assert.Equal(1, sender.PendingRetransmissionCount);
        ulong before = sender.FlowController.CongestionControlState.BytesInFlightBytes;
        _ = QuicS13AckPiggybackTestSupport.ReceiveOneRttAckOnly(runtime, 40, 9, sent.PacketKey.PacketNumber);
        Assert.Equal(0, sender.PendingRetransmissionCount);
        Assert.Equal(0, sender.TrackedDeliveryPacketCount);
        Assert.Equal(before, sender.FlowController.CongestionControlState.BytesInFlightBytes);
        Assert.False(sender.TryAcknowledgePacket(App, first.PacketKey.PacketNumber));
    }
}
