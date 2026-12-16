// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0346
{
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;
    private const QuicPacketNumberSpace Handshake = QuicPacketNumberSpace.Handshake;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0344")]
    [Requirement("REQ-QUIC-CRT-0346")]
    [Requirement("REQ-QUIC-CRT-0347")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void DeliveryOrder()
    {
        Random random = new(133);
        for (int run = 0; run < 256; run++)
        {
            QuicConnectionSendRuntime sender = new();
            int count = random.Next(2, 10);
            sender.TrackSentPacket(new(App, 0, 100, 1, StreamId: 4));
            for (int i = 1; i < count; i++)
            {
                sender.TrackSentPacket(new(App, (ulong)i, 100, 1, StreamId: 4));
                sender.RegisterRebuiltPacket(new(App, (ulong)random.Next(i), 100, 1), (ulong)i);
            }

            int[] order = Enumerable.Range(0, count).ToArray();
            random.Shuffle(order);
            int lost = random.Next(count + 1);
            for (int i = 0; i < lost; i++)
            {
                Assert.True(sender.TryRegisterLoss(App, (ulong)order[i]));
                Assert.Equal(1, sender.PendingRetransmissionCount);
            }

            Assert.False(sender.TryAcknowledgePacket(App, (ulong)count));
            ulong firstAck = (ulong)random.Next(count);
            Assert.True(sender.TryAcknowledgePacket(App, firstAck));
            Assert.False(sender.TryAcknowledgePacket(App, firstAck));
            Assert.Equal(0, sender.PendingRetransmissionCount);
            foreach (var key in sender.SentPackets.Keys.ToArray())
            {
                Assert.False(sender.TryQueueProbeCopy(key));
                Assert.True(sender.TryRegisterLoss(App, key.PacketNumber));
            }

            Assert.Equal(0, sender.TrackedDeliveryPacketCount);
            Assert.Equal(0, sender.PendingRetransmissionCount);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0347")]
    [Requirement("REQ-QUIC-CRT-0348")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void IndependentPayloads()
    {
        QuicConnectionSendRuntime sender = new();
        byte[] data = QuicStreamTestData.BuildStreamFrame(0x0B, 4, [0x11]);
        sender.TrackSentPacket(new(App, 0, 100, 1, StreamId: 4, PlaintextPayload: data));
        sender.TrackSentPacket(new(App, 1, 100, 2, StreamId: 4, PlaintextPayload: data));
        sender.TrackSentPacket(new(App, 2, 100, 3, StreamId: 4, PlaintextPayload: data));
        sender.RegisterRebuiltPacket(new(App, 0, 100, 1), 2);
        sender.TrackSentPacket(new(Handshake, 0, 100, 1));
        Assert.True(sender.TryQueueProbeCopy(new(App, 0)));
        Assert.False(sender.TryQueueProbeCopy(new(App, 2)));
        Assert.True(sender.TryRegisterLoss(App, 1));
        Assert.True(sender.TryRegisterLoss(Handshake, 0));
        Assert.True(sender.TryAcknowledgePacket(App, 2));
        Assert.Equal(2, sender.PendingRetransmissionCount);
        Assert.True(sender.TryDequeueRetransmission(out var first));
        Assert.Equal(1UL, first.PacketNumber);
        Assert.Equal(App, first.PacketNumberSpace);
        Assert.True(sender.TryDequeueRetransmission(out var next));
        Assert.Equal(Handshake, next.PacketNumberSpace);
        Assert.Equal(0UL, next.PacketNumber);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0349")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void HistoryBound()
    {
        QuicConnectionSendRuntime sender = new();
        sender.TrackSentPacket(new(App, 0, 100, 1));
        ulong last = QuicPacketDeliveryHistory.RetiredCapacity + 20;
        for (ulong i = 1; i <= last; i++)
        {
            Assert.True(sender.TryRegisterLoss(App, i - 1));
            Assert.True(sender.TryDequeueRetransmission(out var plan));
            sender.TrackSentPacket(new(App, i, 100, i));
            sender.RegisterRebuiltPacket(plan, i);
            Assert.InRange(sender.TrackedDeliveryPacketCount, 2, QuicPacketDeliveryHistory.RetiredCapacity + 1);
        }

        Assert.False(sender.TryAcknowledgePacket(App, 0));
        Assert.True(sender.SentPackets[new(App, last)].Retransmittable);
        Assert.True(sender.TryAcknowledgePacket(App, last - 1));
        Assert.False(sender.SentPackets[new(App, last)].Retransmittable);
        Assert.Equal(0, sender.TrackedDeliveryPacketCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0349")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ExpiredPlansReleaseProtectedHistoryEntries()
    {
        QuicConnectionSendRuntime sender = new();
        const int total = QuicPacketDeliveryHistory.RetiredCapacity + 4;
        for (ulong i = 0; i < total; i++)
        {
            sender.TrackSentPacket(new(App, i, 100, 1));
            sender.TrackSentPacket(new(App, i + total, 100, 2));
            sender.RegisterRebuiltPacket(new(App, i, 100, 1), i + total);
            Assert.True(sender.TryRegisterLoss(App, i));
        }

        Assert.Equal(total, sender.PendingRetransmissionCount);
        Assert.Equal(total * 2, sender.TrackedDeliveryPacketCount);
        Assert.True(sender.TryDiscardPendingRetransmissionsOlderThan(3));
        Assert.Equal(total + QuicPacketDeliveryHistory.RetiredCapacity, sender.TrackedDeliveryPacketCount);
        Assert.False(sender.TryAcknowledgePacket(App, 0));
        Assert.True(sender.SentPackets[new(App, total)].Retransmittable);
        Assert.True(sender.TryAcknowledgePacket(App, total - 1));
        Assert.False(sender.SentPackets[new(App, 2 * total - 1)].Retransmittable);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0348")]
    [Requirement("REQ-QUIC-CRT-0350")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void DiscardAndReuse()
    {
        QuicConnectionSendRuntime sender = new();
        foreach (var space in new[] { App, Handshake })
        {
            sender.TrackSentPacket(new(space, 0, 100, 1));
            sender.TrackSentPacket(new(space, 1, 100, 2));
            sender.RegisterRebuiltPacket(new(space, 0, 100, 1), 1);
        }

        Assert.True(sender.TryDiscardPacketNumberSpace(Handshake));
        sender.TrackSentPacket(new(Handshake, 1, 100, 3));
        Assert.False(sender.TryAcknowledgePacket(Handshake, 0));
        Assert.True(sender.SentPackets[new(Handshake, 1)].Retransmittable);
        Assert.True(sender.TryAcknowledgePacket(App, 0));
        Assert.False(sender.SentPackets[new(App, 1)].Retransmittable);
        Assert.Equal(0, sender.TrackedDeliveryPacketCount);
    }
}
