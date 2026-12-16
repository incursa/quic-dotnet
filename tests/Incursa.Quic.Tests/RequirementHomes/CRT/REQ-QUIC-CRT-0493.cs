// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0493
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0493")]
    [Requirement("REQ-QUIC-RFC9000-S3P1-0013")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Protected()
    {
        using var runtime = Create();
        Open(runtime);
        Track(runtime, 11, Data(0, 0, 4, true));
        Ack(runtime, 11);
        Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime));
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(0, out var snapshot));
        Assert.Equal(QuicStreamReceiveState.Recv, snapshot.ReceiveState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0494")]
    [Requirement("REQ-QUIC-RFC9000-S3P4-0003")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Gap()
    {
        using var runtime = Create();
        Open(runtime);
        Track(runtime, 11, Data(0, 0, 2));
        Track(runtime, 12, Data(0, 2, 2, true));
        Ack(runtime, 12);
        Assert.Equal(QuicStreamSendState.DataSent, State(runtime));
        Ack(runtime, 12, 2);
        Assert.Equal(QuicStreamSendState.DataSent, State(runtime));
        Ack(runtime, 11, 3);
        Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0495")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void SeparateFin()
    {
        using var runtime = Create();
        Open(runtime);
        Track(runtime, 11, Data(0, 0, 4));
        Track(runtime, 12, Data(0, 4, 0, true));
        Ack(runtime, 11);
        Assert.Equal(QuicStreamSendState.DataSent, State(runtime));
        Ack(runtime, 12, 2);
        Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0496")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void EmptyFin()
    {
        using var runtime = Create();
        Open(runtime, 0);
        Track(runtime, 11, Data(0, 0, 0, true));
        Ack(runtime, 11);
        Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0497")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Isolation()
    {
        using var runtime = Create();
        Open(runtime);
        Open(runtime);
        byte[] payload = [0, 1, .. Data(0, 0, 2), .. Data(4, 0, 4, true), .. Data(0, 3, 1, true)];
        runtime.SendRuntime.TrackSentPacket(new(App, 11, 90, 10, StreamIds: [0, 4], PlaintextPayload: payload));
        Track(runtime, 12, Data(0, 2, 1));
        Ack(runtime, 11);
        Assert.Equal(QuicStreamSendState.DataSent, State(runtime));
        Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime, 4));
        Ack(runtime, 12, 2);
        Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0498")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void LateQueue()
    {
        using var runtime = Create();
        Open(runtime);
        Track(runtime, 11, Data(0, 0, 4, true));
        Assert.True(runtime.SendRuntime.TryRegisterLoss(App, 11));
        Assert.Equal(1, runtime.SendRuntime.PendingRetransmissionCount);
        Ack(runtime, 11);
        Assert.Equal(0, runtime.SendRuntime.PendingRetransmissionCount);
        Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0499")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Split()
    {
        using var runtime = Create();
        SplitRepair(runtime);
        Ack(runtime, 13);
        Assert.Equal(QuicStreamSendState.DataSent, State(runtime));
        Assert.True(runtime.SendRuntime.SentPackets[new(App, 12)].Retransmittable);
        Ack(runtime, 12, 2);
        Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0500")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Original()
    {
        using var runtime = Create();
        SplitRepair(runtime);
        Assert.True(runtime.SendRuntime.TryRegisterLoss(App, 13));
        Ack(runtime, 11);
        Assert.Equal(0, runtime.SendRuntime.PendingRetransmissionCount);
        Assert.False(runtime.SendRuntime.SentPackets[new(App, 12)].Retransmittable);
        Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0501")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Permutations()
    {
        var random = new Random(493);
        for (int trial = 0; trial < 24; trial++)
        {
            using var runtime = Create();
            Open(runtime, 8);
            bool[] received = new bool[8];
            bool final = false;
            (int Start, int Length, bool Fin)[] packets = [(0, 3, false), (2, 4, false), (6, 2, false), (8, 0, true)];
            int[] order = [0, 1, 2, 3, random.Next(4)];
            random.Shuffle(order);
            ulong sequence = 1;
            foreach (int index in order)
            {
                var (start, length, fin) = packets[index];
                ulong number = 10 + sequence;
                Track(runtime, number, Data(0, (ulong)start, length, fin));
                Ack(runtime, number, sequence++);
                Array.Fill(received, true, start, length);
                final |= fin;
                Assert.Equal(final && received.All(b => b) ? QuicStreamSendState.DataRecvd : QuicStreamSendState.DataSent, State(runtime));
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0502")]
    [Requirement("REQ-QUIC-RFC9000-S3P1-0017")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Reset()
    {
        using var runtime = Create();
        Open(runtime);
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryAbortLocalStreamWrites(0, out ulong size, out _));
        Track(runtime, 11, Data(0, 0, 4, true));
        Ack(runtime, 11);
        Assert.Equal(QuicStreamSendState.ResetSent, State(runtime));
        Track(runtime, 12, QuicFrameTestData.BuildResetStreamFrame(new(0, 12, size)));
        Ack(runtime, 12, 2);
        Assert.Equal(QuicStreamSendState.ResetRecvd, State(runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0503")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Unrelated()
    {
        using var runtime = Create();
        Open(runtime);
        runtime.SendRuntime.TrackSentPacket(new(QuicPacketNumberSpace.Handshake, 11, 90, 10, PlaintextPayload: Data(0, 0, 4, true)));
        Track(runtime, 11, [1]);
        Ack(runtime, 11);
        Assert.Equal(QuicStreamSendState.DataSent, State(runtime));
        Assert.True(runtime.SendRuntime.SentPackets.ContainsKey(new(QuicPacketNumberSpace.Handshake, 11)));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0504")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Credit()
    {
        using var runtime = Create();
        Open(runtime);
        var streams = runtime.StreamRegistry.Bookkeeping;
        ulong before = streams.ConnectionAccountedBytesSent;
        Track(runtime, 11, Data(0, 0, 4, true));
        Ack(runtime, 11);
        Ack(runtime, 11, 2);
        Assert.Equal(4UL, before);
        Assert.Equal(before, streams.ConnectionAccountedBytesSent);
        Assert.Equal(before, streams.ConnectionUniqueBytesSent);
        Assert.True(streams.TryGetStreamSnapshot(0, out var snapshot));
        Assert.True(snapshot.HasFinalSize);
        Assert.Equal(4UL, snapshot.FinalSize);
        Assert.Equal(QuicStreamSendState.DataRecvd, snapshot.SendState);
    }

    private static void Open(QuicConnectionRuntime runtime, int length = 4)
    {
        var streams = runtime.StreamRegistry.Bookkeeping;
        Assert.True(streams.TryOpenLocalStream(true, out var stream, out _));
        Assert.True(streams.TryReserveSendCapacity(stream.Value, 0, length, true, out _, out _, out _));
    }

    private static byte[] Data(ulong id, ulong offset, int count, bool fin = false)
        => QuicStreamTestData.BuildStreamFrame(fin ? (byte)0x0F : (byte)0x0E, id, new byte[count], offset);

    private static void Track(QuicConnectionRuntime runtime, ulong number, byte[] data)
        => runtime.SendRuntime.TrackSentPacket(new(App, number, 90, 10, StreamId: 0, PlaintextPayload: data));

    private static void Ack(QuicConnectionRuntime runtime, ulong number, ulong sequence = 1)
    {
        _ = QuicS13AckPiggybackTestSupport.ReceiveOneRttAckOnly(runtime, 20 + (long)sequence, sequence, number);
        Assert.Null(runtime.TerminalState);
    }

    private static QuicStreamSendState State(QuicConnectionRuntime runtime, ulong id = 0)
    {
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(id, out var snapshot));
        return snapshot.SendState;
    }

    private static void SplitRepair(QuicConnectionRuntime runtime)
    {
        Open(runtime);
        var sender = runtime.SendRuntime;
        Track(runtime, 11, Data(0, 0, 4, true));
        Assert.True(sender.TryRegisterLoss(App, 11));
        Assert.True(sender.TryDequeueRetransmission(out var original));
        Track(runtime, 12, Data(0, 0, 2));
        sender.RegisterRebuiltPacket(original with { IsFragment = true }, 12);
        Track(runtime, 13, Data(0, 2, 2, true));
        sender.RegisterRebuiltPacket(original with { IsFragment = true }, 13);
    }
}
