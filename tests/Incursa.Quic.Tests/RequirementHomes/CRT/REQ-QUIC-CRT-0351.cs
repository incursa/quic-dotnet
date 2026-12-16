// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0351
{
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0351")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Migration()
    {
        QuicConnectionSendRuntime sender = new();
        byte[] data = QuicStreamTestData.BuildStreamFrame(0x0B, 4, [0x11]);
        sender.TrackSentPacket(new(App, 0, 100, 1, StreamId: 4, PlaintextPayload: data));
        sender.TrackSentPacket(new(App, 1, 100, 2, StreamId: 4, PlaintextPayload: data));
        sender.RegisterRebuiltPacket(new(App, 0, 100, 1), 1);
        Assert.True(sender.TryQueueProbeCopy(new(App, 0)));
        Assert.True(sender.TryDiscardPacketNumberSpaceForPathMigration(App));
        Assert.Empty(sender.SentPackets);
        Assert.Equal(1, sender.PendingRetransmissionCount);
        Assert.True(sender.TryAcknowledgePacket(App, 1));
        Assert.Equal(0, sender.PendingRetransmissionCount);
        Assert.Equal(0, sender.CaptureRetransmissionRetentionSnapshot(100).RetainedBufferCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0345")]
    [Requirement("REQ-QUIC-CRT-0352")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void OwnerRelease()
    {
        QuicConnectionSendRuntime sender = new();
        for (ulong i = 0; i < 3; i++)
        {
            byte[] owner = QuicBufferPool.RentBytes(8, QuicBufferPoolOwner.SentPacketRetention);
            owner.AsSpan(0, 8).Clear();
            sender.TrackSentPacket(new(App, i, 100, i, StreamId: 4,
                PlaintextPayload: owner.AsMemory(0, 8), PlaintextPayloadOwner: owner));
            if (i != 0)
            {
                sender.RegisterRebuiltPacket(new(App, 0, 100, 0), i);
            }
        }

        Assert.True(sender.TryRegisterLoss(App, 0));
        Assert.Equal(1, sender.CaptureRetransmissionRetentionSnapshot(100).RetainedBufferCount);
        Assert.True(sender.TryAcknowledgePacket(App, 1));
        Assert.False(sender.TryAcknowledgePacket(App, 1));
        Assert.Equal(0, sender.CaptureRetransmissionRetentionSnapshot(100).RetainedBufferCount);
        Assert.Equal(1, sender.CaptureSentPacketRetentionSnapshot(100).RetainedBufferCount);
        Assert.True(sender.TryRegisterLoss(App, 2));
        Assert.Equal(0, sender.CaptureSentPacketRetentionSnapshot(100).RetainedBufferCount);
        Assert.Equal(0, sender.PendingRetransmissionCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0353")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void CanceledStream()
    {
        QuicConnectionSendRuntime sender = new();
        sender.TrackSentPacket(new(App, 0, 100, 1, StreamId: 4));
        sender.TrackSentPacket(new(App, 1, 100, 2, StreamId: 4));
        sender.RegisterRebuiltPacket(new(App, 0, 100, 1), 1);
        Assert.True(sender.TryRegisterLoss(App, 0));
        Assert.True(sender.TrySuppressRetransmissionForStream(4));
        Assert.False(sender.TryQueueProbeCopy(new(App, 1)));
        Assert.True(sender.TryRegisterLoss(App, 1));
        Assert.Equal(0, sender.PendingRetransmissionCount);
        sender.ReleaseAllOwnedPacketResources(QuicBufferReleaseReason.Terminal);
        Assert.Equal(0, sender.TrackedDeliveryPacketCount);
    }
}
