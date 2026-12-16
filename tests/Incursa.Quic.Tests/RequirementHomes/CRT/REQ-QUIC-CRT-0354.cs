// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0354
{
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;
    private const QuicPacketNumberSpace Handshake = QuicPacketNumberSpace.Handshake;
    private const ulong Original = 40;
    private static readonly byte[] Data = Enumerable.Range(0, 1330).Select(i => (byte)(i % 251)).ToArray();

    [Fact]
    [Requirement("REQ-QUIC-CRT-0354")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void SmallerPath()
    {
        using var runtime = Prepare();
        var sends = Flush(runtime);
        Assert.Equal(2, sends.Length);
        List<byte> restored = [];
        foreach (var send in sends)
        {
            Assert.InRange(send.Datagram.Length, 1, 1200);
            byte[] payload = QuicS13AckPiggybackTestSupport.OpenOutgoingApplicationPayload(runtime, send);
            Assert.True(QuicStreamParser.TryParseStreamFrame(payload, out var frame));
            Assert.Equal(4UL, frame.StreamId.Value);
            Assert.Equal(61UL + (ulong)restored.Count, frame.Offset);
            restored.AddRange(frame.StreamData.ToArray());
            Assert.Equal(restored.Count == Data.Length, frame.IsFin);
        }

        Assert.Equal(Data, restored.ToArray());
        Assert.Equal(0, runtime.SendRuntime.PendingRetransmissionCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0355")]
    [Requirement("REQ-QUIC-CRT-0356")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void StreamBoundaries()
    {
        Random random = new(354);
        ulong[] offsets = [0, 62, 63, 64, 16381, 16384, (1UL << 30) - 2];
        for (int i = 0; i < 256; i++)
        {
            int size = random.Next(1, Data.Length);
            int limit = random.Next(24, 270);
            ulong start = offsets[i % offsets.Length];
            bool final = (i & 1) != 0;
            byte[] pending = QuicStreamTestData.BuildStreamFrame(
                (byte)(final ? 0x0F : 0x0E), 64, Data.AsSpan(0, size), start);
            int cursor = 0;
            while (pending.Length > 0)
            {
                Assert.True(QuicRepairPayload.TryPartition(pending, limit, out var first, out var tail));
                Assert.InRange(first.Length, 1, limit);
                Assert.True(QuicStreamParser.TryParseStreamFrame(first, out var frame));
                Assert.Equal(64UL, frame.StreamId.Value);
                Assert.Equal(start + (ulong)cursor, frame.Offset);
                Assert.True(frame.StreamDataLength > 0);
                Assert.True(frame.StreamData.SequenceEqual(Data.AsSpan(cursor, frame.StreamDataLength)));
                cursor += frame.StreamDataLength;
                Assert.Equal(final && cursor == size, frame.IsFin);
                pending = tail;
            }

            Assert.Equal(size, cursor);
        }

        byte[] data = QuicStreamTestData.BuildStreamFrame(0x0A, 4, Data);
        byte[] fin = QuicStreamTestData.BuildStreamFrame(0x0F, 4, [], (ulong)Data.Length);
        Assert.True(QuicRepairPayload.TryPartition([.. data, .. fin], data.Length, out var head, out var rest));
        Assert.Equal(data, head);
        Assert.Equal(fin, rest);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0357")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void CryptoBoundaries()
    {
        using var runtime = QuicS13AckPiggybackTestSupport.CreateRuntimeWithActivePath();
        var material = QuicS13AckPiggybackTestSupport.CreateHandshakeMaterial();
        Assert.True(runtime.TlsState.TryApply(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.KeysAvailable, QuicTlsEncryptionLevel.Handshake)));
        Assert.True(runtime.TlsState.TryApply(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.PacketProtectionMaterialAvailable, PacketProtectionMaterial: material)));
        var coordinator = runtime.HandshakeFlowCoordinator;
        var destination = QuicS17P2P2TestSupport.InitialDestinationConnectionId;
        var source = QuicS17P2P2TestSupport.InitialSourceConnectionId;
        Assert.True(coordinator.TryBuildProtectedHandshakePacketForRetransmission(
            Data, 63, destination, source, ReadOnlySpan<byte>.Empty, material, out var number, out var packet));
        runtime.SendRuntime.QueueRetransmission(new(Handshake, number, (ulong)packet.Length, 1,
            PacketBytes: packet, PacketProtectionLevel: QuicTlsEncryptionLevel.Handshake));
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(1200));
        List<QuicConnectionEffect>? effects = [];
        Assert.True(runtime.TryFlushPendingRetransmissions(Handshake, 25, false, ref effects));
        int delivered = 0;
        foreach (var send in effects!.OfType<QuicConnectionSendDatagramEffect>())
        {
            Assert.InRange(send.Datagram.Length, 1, 1200);
            Assert.True(coordinator.TryOpenHandshakePacket(
                send.Datagram.Span, material, out var opened, out int start, out int length));
            var payload = opened.AsSpan(start, length);
            Assert.True(QuicFrameCodec.TryParseCryptoFrame(payload, out var crypto, out _));
            Assert.Equal(63UL + (ulong)delivered, crypto.Offset);
            Assert.True(crypto.CryptoData.SequenceEqual(Data.AsSpan(delivered, crypto.CryptoData.Length)));
            delivered += crypto.CryptoData.Length;
        }

        Assert.Equal(Data.Length, delivered);
        Assert.True(QuicInitialPacketProtection.TryCreate(QuicTlsRole.Client, destination, out var protection));
        Assert.True(coordinator.TryBuildProtectedInitialPacketForRetransmission(
            Data.AsSpan(0, 64), 0, destination, destination, source, new byte[80],
            ReadOnlySpan<byte>.Empty, protection, out _, out byte[] initial));
        Assert.Equal(1200, initial.Length);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0358")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void FragmentLoss()
    {
        using var runtime = Prepare();
        var sends = Flush(runtime);
        var first = Key(runtime, sends[0]);
        var last = Key(runtime, sends[1]);
        var sender = runtime.SendRuntime;
        Assert.True(sender.TryAcknowledgePacket(App, first.PacketNumber));
        Assert.False(sender.TryAcknowledgePacket(App, first.PacketNumber));
        Assert.True(sender.SentPackets[last].Retransmittable);
        Assert.True(sender.TryRegisterLoss(App, last.PacketNumber));
        var retry = Assert.Single(Flush(runtime));
        var payload = QuicS13AckPiggybackTestSupport.OpenOutgoingApplicationPayload(runtime, retry);
        Assert.True(QuicStreamParser.TryParseStreamFrame(payload, out var frame));
        Assert.True(frame.Offset > 61);
        Assert.True(frame.IsFin);
        Assert.True(frame.StreamData.SequenceEqual(Data.AsSpan((int)frame.Offset - 61)));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0359")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void LateSource()
    {
        using var runtime = Prepare();
        var sender = runtime.SendRuntime;
        var sends = Flush(runtime);
        var first = Key(runtime, sends[0]);
        var last = Key(runtime, sends[1]);
        Assert.True(sender.TryRegisterLoss(App, first.PacketNumber));
        var retry = Key(runtime, Assert.Single(Flush(runtime)));
        Assert.True(sender.TryRegisterLoss(App, last.PacketNumber));
        ulong before = sender.FlowController.CongestionControlState.BytesInFlightBytes;
        Assert.True(sender.TryAcknowledgePacket(App, Original));
        Assert.Equal(0, sender.PendingRetransmissionCount);
        Assert.Equal(before, sender.FlowController.CongestionControlState.BytesInFlightBytes);
        Assert.False(sender.SentPackets[retry].Retransmittable);
        Assert.True(sender.TryRegisterLoss(App, retry.PacketNumber));
        Assert.Equal(0, sender.PendingRetransmissionCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0360")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void MixedReset()
    {
        foreach (bool queueFirst in new[] { true, false })
        {
            QuicConnectionSendRuntime sender = new();
            byte[] left = QuicStreamTestData.BuildStreamFrame(0x0B, 4, [0xBB]);
            byte[] right = QuicStreamTestData.BuildStreamFrame(0x0F, 8, [], 500);
            byte[] payload = [.. left, .. right, .. left];
            sender.TrackSentPacket(new(App, Original, 100, 1, StreamIds: [4, 8], PlaintextPayload: payload));
            if (queueFirst)
            {
                Assert.True(sender.TryQueueProbeCopy(new(App, Original)));
            }

            Assert.False(sender.TrySuppressRetransmissionForStream(12));
            Assert.True(sender.TrySuppressRetransmissionForStream(4));
            Assert.Equal(0, sender.GetOutstandingSentStreamPacketCount(4));
            Assert.True(sender.TryRegisterLoss(App, Original));
            Assert.True(sender.TryDequeueRetransmission(out var plan));
            Assert.Equal(8UL, plan.StreamId);
            Assert.Equal(right, plan.PlaintextPayload.ToArray());
            Assert.Equal(0, sender.PendingRetransmissionCount);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0361")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void BlockedRepair()
    {
        using var runtime = Prepare();
        var sender = runtime.SendRuntime;
        sender.TrackSentPacket(new(App, 41, sender.FlowController.CongestionControlState.CongestionWindowBytes,
            10, Retransmittable: false));
        List<QuicConnectionEffect>? effects = [];
        Assert.False(runtime.TryFlushPendingRetransmissions(App, 11, false, ref effects));
        Assert.Empty(effects!.OfType<QuicConnectionSendDatagramEffect>());
        Assert.Equal(1, sender.PendingRetransmissionCount);
        Assert.True(sender.TryDequeueRetransmission(out var plan));
        Assert.False(plan.IsFragment);
        Assert.Equal(Frame(), plan.PlaintextPayload.ToArray());
        sender.QueueRetransmission(plan);
        Assert.True(sender.TryRegisterLoss(App, 41));
        Assert.Equal(2, Flush(runtime).Length);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0362")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ProbeRemainder()
    {
        using var runtime = Prepare(probe: true);
        var sender = runtime.SendRuntime;
        var first = Key(runtime, Assert.Single(Flush(runtime, probe: true)));
        Assert.Equal(1, sender.PendingRetransmissionCount);
        Assert.True(sender.TryRegisterLoss(App, Original));
        Assert.Equal(1, sender.PendingRetransmissionCount);
        Assert.True(sender.TryAcknowledgePacket(App, Original));
        Assert.Equal(0, sender.PendingRetransmissionCount);
        Assert.False(sender.SentPackets[first].Retransmittable);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0363")]
    [Requirement("REQ-QUIC-CRT-0364")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void MigrateParts()
    {
        using var runtime = Prepare(probe: true);
        var sender = runtime.SendRuntime;
        var first = Key(runtime, Assert.Single(Flush(runtime, probe: true)));
        Assert.True(sender.TryDiscardPacketNumberSpaceForPathMigration(App));
        Assert.Equal(2, sender.PendingRetransmissionCount);
        Assert.True(sender.TryAcknowledgePacket(App, first.PacketNumber));
        Assert.Equal(1, sender.PendingRetransmissionCount);
        Assert.True(sender.TryDequeueRetransmission(out var tail));
        Assert.True(QuicStreamParser.TryParseStreamFrame(tail.PlaintextPayload.Span, out var frame));
        Assert.True(frame.IsFin);
        Assert.True(frame.StreamData.SequenceEqual(Data.AsSpan((int)frame.Offset - 61)));
        sender.QueueRetransmission(tail);
        Assert.True(sender.TryDiscardPacketNumberSpace(App));
        Assert.Equal(0, sender.PendingRetransmissionCount);
        Assert.Equal(0, sender.TrackedDeliveryPacketCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0365")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void NoPartialOutput()
    {
        byte[] valid = QuicStreamTestData.BuildStreamFrame(0x0A, 4, [1, 2]);
        for (int i = 0; i < valid.Length; i++)
        {
            byte[] invalid = [.. valid, 0xFF, .. valid.AsSpan(0, i)];
            Assert.False(QuicRepairPayload.TryPartition(invalid, 3, out var first, out var rest));
            Assert.Empty(first);
            Assert.Empty(rest);
        }

        Assert.False(QuicRepairPayload.TryPartition(Frame(), 1, out _, out _));
    }

    private static byte[] Frame() => QuicStreamTestData.BuildStreamFrame(0x0F, 4, Data, 61);

    private static QuicConnectionRuntime Prepare(bool probe = false)
    {
        var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(
            connectionSendLimit: 4096, localBidirectionalSendLimit: 4096);
        var sender = runtime.SendRuntime;
        foreach (var key in sender.SentPackets.Keys.ToArray())
        {
            sender.TryAcknowledgePacket(key.PacketNumberSpace, key.PacketNumber);
        }

        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(1450));
        byte[] payload = Frame();
        sender.TrackSentPacket(new(App, Original, (ulong)payload.Length + 30, 1, StreamId: 4, PlaintextPayload: payload));
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(1200));
        Assert.True(probe ? sender.TryQueueProbeCopy(new(App, Original)) : sender.TryRegisterLoss(App, Original));
        return runtime;
    }

    private static QuicConnectionSendDatagramEffect[] Flush(QuicConnectionRuntime runtime, bool probe = false)
    {
        List<QuicConnectionEffect>? effects = [];
        Assert.True(runtime.TryFlushPendingRetransmissions(App, 20, probe, ref effects));
        return effects!.OfType<QuicConnectionSendDatagramEffect>().ToArray();
    }

    private static QuicConnectionSentPacketKey Key(QuicConnectionRuntime runtime, QuicConnectionSendDatagramEffect send)
        => QuicS13AckPiggybackTestSupport.FindTrackedPacket(runtime, send.Datagram).Key;
}
