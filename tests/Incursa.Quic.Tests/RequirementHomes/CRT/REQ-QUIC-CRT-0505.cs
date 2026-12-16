// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicConnectionStreamStateTestHelpers;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0505
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0505")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task LastOwner()
    {
        using var runtime = QuicStreamLifecycleTestSupport.Create();
        var state = runtime.StreamRegistry.Bookkeeping;
        Assert.True(state.TryReceiveResetStreamFrame(new(3, 42, 0), out _, out _));
        Assert.True(state.TryAcknowledgeReset(3));
        Commit(state, 3);
        await using var stream = new QuicStream(state, 3, runtime);
        var error = await Assert.ThrowsAsync<QuicException>(() => stream.ReadAsync(new byte[1]).AsTask());
        Assert.Equal(42L, error.ApplicationErrorCode);
        Assert.Equal(1, state.CaptureStreamStorage().Live);
        await stream.DisposeAsync();
        Assert.False(state.TryGetStreamSnapshot(3, out _));
        Assert.Equal((0, 1, 1), state.CaptureStreamStorage());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0506")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task AckAfterDispose()
    {
        using var runtime = QuicStreamLifecycleTestSupport.Create();
        var state = runtime.StreamRegistry.Bookkeeping;
        Assert.True(state.TryOpenLocalStream(false, out var id, out _));
        await using var stream = new QuicStream(state, id.Value, runtime);
        await stream.CompleteWritesAsync();
        await stream.DisposeAsync();
        Assert.True(state.TryGetStreamSnapshot(id.Value, out var sent));
        Assert.Equal(QuicStreamSendState.DataSent, sent.SendState);
        var packet = Assert.Single(runtime.SendRuntime.SentPackets, p =>
            QuicStreamParser.TryParseStreamFrame(p.Value.PlaintextPayload.Span, out var frame) && frame.IsFin);
        _ = QuicS13AckPiggybackTestSupport.ReceiveOneRttAckOnly(runtime, 60, 2, packet.Key.PacketNumber);
        Assert.Equal((0, 1, 0), state.CaptureStreamStorage());
        Assert.False(state.TryGetStreamSnapshot(id.Value, out _));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0507")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Unread()
    {
        var state = CreateState();
        Assert.True(state.TryOpenLocalStream(true, out _, out _));
        Assert.True(state.TryReserveSendCapacity(0, 0, 0, true, out _, out _, out _));
        Assert.True(Receive(state, 0, [1, 2, 3], out _));
        Assert.True(state.TryAcknowledgeSendCompletion(0));
        state.ReleaseApplicationStream(0);
        Assert.Equal(1, state.CaptureStreamStorage().Live);
        byte[] destination = new byte[3];
        Assert.True(state.TryReadStreamData(0, destination, out int count, out bool complete, out _, out _, out _));
        Assert.Equal(3, count);
        Assert.True(complete);
        Assert.Equal(new byte[] { 1, 2, 3 }, destination);
        Assert.Equal((0, 1, 1), state.CaptureStreamStorage());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0508")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void CreditPending()
    {
        var state = CreateState();
        Assert.True(Receive(state, 3, [], out _));
        state.ReleaseApplicationStream(3);
        Assert.True(state.TryPeekPeerStreamCapacityRelease(3, out var next));
        Assert.False(state.TryCommitPeerStreamCapacityRelease(3, new(true, 6)));
        Assert.Equal(1, state.CaptureStreamStorage().Live);
        Assert.True(state.TryCommitPeerStreamCapacityRelease(3, next));
        Assert.False(state.TryCommitPeerStreamCapacityRelease(3, next));
        Assert.False(state.TryPeekPeerStreamCapacityRelease(3, out _));
        Assert.Equal(0, state.CaptureStreamStorage().Live);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0509")]
    [Requirement("REQ-QUIC-CRT-0097")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Churn()
    {
        foreach (bool server in new[] { false, true })
        {
            var state = CreateState(server, incomingUnidirectionalStreamLimit: 1);
            ulong first = server ? 2UL : 3UL;
            for (ulong index = 0; index < 4096; index++)
            {
                ulong id = first + (4 * index);
                RetirePeer(state, id);
                Assert.False(state.TryGetStreamSnapshot(id, out _));
                Assert.Equal(0, state.CaptureStreamStorage().Live);
            }

            Assert.Equal((0, 1, 256), state.CaptureStreamStorage());
            Assert.Equal(4097UL, state.IncomingUnidirectionalStreamLimit);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0510")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Sparse()
    {
        var state = CreateState(incomingUnidirectionalStreamLimit: 1UL << 60);
        Assert.True(Receive(state, QuicVariableLengthInteger.MaxValue, [], out _));
        state.ReleaseApplicationStream(QuicVariableLengthInteger.MaxValue);
        Assert.False(state.TryGetStreamSnapshot(QuicVariableLengthInteger.MaxValue, out _));
        Assert.True(state.TryGetStreamSnapshot(3, out _));
        Assert.True(state.TryReceiveStreamDataBlockedFrame(new(1, 1), out _));
        Assert.True(state.TryGetStreamSnapshot(1, out _));
        foreach (ulong id in new ulong[] { 11, 3, 7 })
        {
            Assert.True(Receive(state, id, [], out _));
            state.ReleaseApplicationStream(id);
        }

        Assert.Equal((1, 2, 4), state.CaptureStreamStorage());
        Assert.True(state.TryGetStreamSnapshot(15, out _));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0511")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void LateData()
    {
        var state = CreateState();
        Assert.True(state.TryReceiveResetStreamFrame(new(3, 8, 2), out _, out _));
        Assert.True(state.TryAcknowledgeReset(3));
        Commit(state, 3);
        state.ReleaseApplicationStream(3);
        Assert.True(Receive(state, 3, [4, 5], out _));
        Assert.True(state.TryReceiveResetStreamFrame(new(3, 9, 2), out var update, out _));
        Assert.Equal(default, update);
        Assert.False(state.TryMarkPeerAcceptQueued(3));
        Assert.Equal(2UL, state.ConnectionAccountedBytesReceived);
        Assert.Equal((0, 1, 1), state.CaptureStreamStorage());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0512")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void LateControls()
    {
        var state = CreateState();
        RetirePeer(state, 1);
        Assert.False(state.TryApplyMaxStreamDataFrame(new(1, 50), out var maxError));
        Assert.Equal(default, maxError);
        Assert.True(state.TryReceiveStreamDataBlockedFrame(new(1, 0), out _));
        Assert.False(state.TryReceiveStopSendingFrame(new(1, 22), out var reset, out var stopError));
        Assert.Equal(default, stopError);
        Assert.Equal(default, reset);
        Assert.False(state.TryMarkPeerAcceptQueued(1));
        Assert.False(state.TryGetStreamSnapshot(1, out _));
        Assert.Equal((0, 1, 1), state.CaptureStreamStorage());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0513")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void WrongDirection()
    {
        var state = CreateState();
        RetirePeer(state, 3);
        Assert.False(state.TryApplyMaxStreamDataFrame(new(3, 10), out var error));
        Assert.Equal(QuicTransportErrorCode.StreamStateError, error);
        Assert.False(state.TryReceiveStopSendingFrame(new(3, 1), out _, out error));
        Assert.Equal(QuicTransportErrorCode.StreamStateError, error);
        Assert.True(state.TryOpenLocalStream(false, out _, out _));
        Assert.True(state.TryAbortLocalStreamWrites(2, out _, out _));
        state.ReleaseApplicationStream(2);
        Assert.True(state.TryAcknowledgeSendCompletion(2, resetOnly: true));
        Assert.False(Receive(state, 2, [], out error));
        Assert.Equal(QuicTransportErrorCode.StreamStateError, error);
        Assert.False(state.TryReceiveResetStreamFrame(new(2, 42, 0), out _, out error));
        Assert.Equal(QuicTransportErrorCode.StreamStateError, error);
        Assert.Equal((0, 2, 1), state.CaptureStreamStorage());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0514")]
    [Requirement("RFC9000-S4-5-P5-S2-R01")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void FinalConflict()
    {
        var state = CreateState();
        RetirePeer(state, 3);
        Assert.False(Receive(state, 3, [1], out var error, fin: false));
        Assert.Equal(QuicTransportErrorCode.FinalSizeError, error);
        Assert.False(Receive(state, 3, [], out error, offset: 1));
        Assert.Equal(QuicTransportErrorCode.FinalSizeError, error);
        Assert.False(state.TryReceiveResetStreamFrame(new(3, 1, 2), out _, out error));
        Assert.Equal(QuicTransportErrorCode.FinalSizeError, error);
        Assert.Equal(0UL, state.ConnectionAccountedBytesReceived);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0515")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Eviction()
    {
        var state = CreateState();
        for (ulong i = 0; i < 257; i++)
        {
            RetirePeer(state, (i * 4) + 3);
        }

        Assert.True(Receive(state, 3, [1], out _));
        Assert.False(Receive(state, 7, [1], out var error));
        Assert.Equal(QuicTransportErrorCode.FinalSizeError, error);
        Assert.False(state.TryGetStreamSnapshot(3, out _));
        Assert.False(state.TryPeekPeerStreamCapacityRelease(3, out _));
        Assert.Equal(0UL, state.ConnectionAccountedBytesReceived);
        Assert.Equal((0, 1, 256), state.CaptureStreamStorage());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0516")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Capacity()
    {
        var state = CreateState();
        RetirePeer(state, 13);
        RetirePeer(state, 15);
        var snapshot = state.CapturePeerStreamCapacityStateSnapshot();
        Assert.Equal(4, snapshot.TrackedBidirectional);
        Assert.Equal(4, snapshot.TrackedUnidirectional);
        Assert.Equal(1, snapshot.ReleaseReportedBidirectional);
        Assert.Equal(1, snapshot.ReleaseReportedUnidirectional);
        Assert.Equal(3, snapshot.ReceiveOpenUnreleasedUnidirectional);
        Assert.Equal(3, snapshot.SendOpenUnreleasedBidirectional);
        Assert.Equal(0, snapshot.MaterializedPeerStreams);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0517")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Orders()
    {
        var random = new Random(505);
        var state = CreateState(incomingBidirectionalStreamLimit: 1);
        for (ulong index = 0; index < 512; index++)
        {
            ulong id = 1 + (4 * index);
            Assert.True(Receive(state, id, [], out _));
            Assert.True(state.TryReserveSendCapacity(id, 0, 0, true, out _, out _, out _));
            int[] actions = [0, 1, 2, 0];
            random.Shuffle(actions);
            foreach (int action in actions)
            {
                switch (action)
                {
                    case 0:
                        state.ReleaseApplicationStream(id);
                        break;
                    case 1:
                        Assert.True(state.TryAcknowledgeSendCompletion(id));
                        break;
                    case 2:
                        Commit(state, id);
                        break;
                }
            }

            Assert.False(state.TryGetStreamSnapshot(id, out _));
            Assert.Equal(index + 2, state.IncomingBidirectionalStreamLimit);
        }

        Assert.Equal((0, 1, 256), state.CaptureStreamStorage());
    }

    private static bool Receive(QuicConnectionStreamState state, ulong id, byte[] data, out QuicTransportErrorCode error, ulong offset = 0, bool fin = true)
    {
        byte[] payload = QuicStreamTestData.BuildStreamFrame(fin ? (byte)0x0F : (byte)0x0E, id, data, offset);
        Assert.True(QuicStreamParser.TryParseStreamFrame(payload, out var frame));
        return state.TryReceiveStreamFrame(frame, out error);
    }

    private static void RetirePeer(QuicConnectionStreamState state, ulong id)
    {
        Assert.True(Receive(state, id, [], out _));
        if (new QuicStreamId(id).IsBidirectional)
        {
            Assert.True(state.TryReserveSendCapacity(id, 0, 0, true, out _, out _, out _));
            Assert.True(state.TryAcknowledgeSendCompletion(id));
        }

        Commit(state, id);
        state.ReleaseApplicationStream(id);
    }

    private static void Commit(QuicConnectionStreamState state, ulong id)
    {
        Assert.True(state.TryPeekPeerStreamCapacityRelease(id, out var next));
        Assert.True(state.TryCommitPeerStreamCapacityRelease(id, next));
    }
}
