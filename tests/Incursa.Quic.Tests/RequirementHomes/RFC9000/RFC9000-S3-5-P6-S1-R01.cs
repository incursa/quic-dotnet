// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

/// <workbench-requirements generated="true" source="manual">
///   <workbench-requirement requirementId="RFC9000-S3-5-P6-S1-R01">STOP_SENDING SHOULD only be sent for a stream that has not been reset by the peer.</workbench-requirement>
/// </workbench-requirements>
[Requirement("RFC9000-S3-5-P6-S1-R01")]
public sealed class REQ_QUIC_RFC9000_0152
{
    private static readonly byte[] PacketConnectionId = [0x0A, 0x0B, 0x0C];

    [Fact]
    [Requirement("RFC9000-S3-5-P6-S1-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void TryReceiveStopSendingFrame_AllowsStreamsThatHaveNotBeenResetByThePeer()
    {
        QuicConnectionStreamState state = QuicConnectionStreamStateTestHelpers.CreateState();

        Assert.True(state.TryOpenLocalStream(
            bidirectional: true,
            out QuicStreamId streamId,
            out QuicStreamsBlockedFrame blockedFrame));
        Assert.Equal(default, blockedFrame);

        Assert.True(state.TryReceiveStopSendingFrame(
            new QuicStopSendingFrame(streamId.Value, 0x44),
            out QuicResetStreamFrame resetStreamFrame,
            out QuicTransportErrorCode errorCode));
        Assert.Equal(default, errorCode);
        Assert.Equal(streamId.Value, resetStreamFrame.StreamId);
        Assert.Equal(0x44UL, resetStreamFrame.ApplicationProtocolErrorCode);

        Assert.True(state.TryGetStreamSnapshot(streamId.Value, out QuicConnectionStreamSnapshot snapshot));
        Assert.Equal(QuicStreamSendState.ResetSent, snapshot.SendState);
        Assert.Equal(QuicStreamReceiveState.Recv, snapshot.ReceiveState);
        Assert.True(snapshot.HasFinalSize);
        Assert.Equal(0UL, snapshot.FinalSize);
    }

    [Fact]
    [Requirement("RFC9000-S3-5-P6-S1-R01")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void TryReceiveStopSendingFrame_ResetsOnlyTheRemainingSendingDirection()
    {
        QuicConnectionStreamState state = QuicConnectionStreamStateTestHelpers.CreateState();

        Assert.True(state.TryOpenLocalStream(
            bidirectional: true,
            out QuicStreamId streamId,
            out QuicStreamsBlockedFrame blockedFrame));
        Assert.Equal(default, blockedFrame);

        Assert.True(state.TryReceiveResetStreamFrame(
            new QuicResetStreamFrame(streamId.Value, 0x99, 0),
            out QuicMaxDataFrame maxDataFrame,
            out QuicTransportErrorCode errorCode));
        Assert.Equal(default, errorCode);
        Assert.Equal(default, maxDataFrame);

        Assert.True(state.TryGetStreamSnapshot(streamId.Value, out QuicConnectionStreamSnapshot snapshot));
        Assert.Equal(QuicStreamReceiveState.ResetRecvd, snapshot.ReceiveState);

        Assert.True(state.TryReceiveStopSendingFrame(
            new QuicStopSendingFrame(streamId.Value, 0x44),
            out QuicResetStreamFrame resetStreamFrame,
            out errorCode));
        Assert.Equal(new QuicResetStreamFrame(streamId.Value, 0x44, 0), resetStreamFrame);
        Assert.Equal(default, errorCode);

        Assert.True(state.TryGetStreamSnapshot(streamId.Value, out snapshot));
        Assert.Equal(QuicStreamSendState.ResetSent, snapshot.SendState);
        Assert.Equal(QuicStreamReceiveState.ResetRecvd, snapshot.ReceiveState);
    }

    [Fact]
    [Requirement("RFC9000-S3-5-P6-S1-R01")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task AbortStreamReadsAsync_DoesNotSendStopSendingAfterPeerResetStream()
    {
        using QuicConnectionRuntime runtime = QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime();
        List<QuicConnectionEffect> outboundEffects = [];
        runtime.SetLocalApiEventDispatcher(connectionEvent =>
        {
            QuicConnectionTransitionResult transition = runtime.Transition(connectionEvent);
            outboundEffects.AddRange(transition.Effects);
            return true;
        });

        QuicStream stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        Assert.Equal(0L, stream.Id);
        outboundEffects.Clear();

        QuicConnectionTransitionResult resetResult = ReceiveProtectedApplicationPayload(
            runtime,
            QuicFrameTestData.BuildResetStreamFrame(new QuicResetStreamFrame(
                streamId: (ulong)stream.Id,
                applicationProtocolErrorCode: 0x22,
                finalSize: 0)));
        Assert.True(resetResult.StateChanged);

        Assert.True(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(
            (ulong)stream.Id,
            out QuicConnectionStreamSnapshot resetSnapshot));
        Assert.Equal(QuicStreamReceiveState.ResetRead, resetSnapshot.ReceiveState);

        outboundEffects.Clear();
        int sentPacketCount = runtime.SendRuntime.SentPackets.Count;

        await runtime.AbortStreamReadsAsync((ulong)stream.Id, 0x99);

        Assert.Empty(outboundEffects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.Equal(sentPacketCount, runtime.SendRuntime.SentPackets.Count);
        Assert.False(runtime.SendRuntime.TryDequeueRetransmission(out _));

        Assert.True(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(
            (ulong)stream.Id,
            out QuicConnectionStreamSnapshot snapshot));
        Assert.Equal(QuicStreamReceiveState.ResetRead, snapshot.ReceiveState);
    }

    [Fact]
    [Requirement("RFC9000-S3-5-P6-S1-R01")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Fuzz_TryReceiveStopSendingFrame_AcceptsIndependentSendersRegardlessOfReceiveReset()
    {
        for (int streamIndex = 0; streamIndex < 5; streamIndex++)
        {
            QuicConnectionStreamState allowedState = QuicConnectionStreamStateTestHelpers.CreateState(
                peerBidirectionalStreamLimit: 8);
            QuicStreamId allowedStreamId = OpenLocalBidirectionalStreamAtIndex(allowedState, streamIndex);

            Assert.True(allowedState.TryReceiveStopSendingFrame(
                new QuicStopSendingFrame(allowedStreamId.Value, 0x40UL + (ulong)streamIndex),
                out QuicResetStreamFrame allowedResetStreamFrame,
                out QuicTransportErrorCode errorCode));
            Assert.Equal(default, errorCode);
            Assert.Equal(allowedStreamId.Value, allowedResetStreamFrame.StreamId);
            Assert.Equal(0x40UL + (ulong)streamIndex, allowedResetStreamFrame.ApplicationProtocolErrorCode);

            QuicConnectionStreamState resetState = QuicConnectionStreamStateTestHelpers.CreateState(
                peerBidirectionalStreamLimit: 8);
            QuicStreamId resetStreamId = OpenLocalBidirectionalStreamAtIndex(resetState, streamIndex);

            Assert.True(resetState.TryReceiveResetStreamFrame(
                new QuicResetStreamFrame(resetStreamId.Value, 0x90UL + (ulong)streamIndex, 0),
                out QuicMaxDataFrame maxDataFrame,
                out errorCode));
            Assert.Equal(default, errorCode);
            Assert.Equal(default, maxDataFrame);

            Assert.True(resetState.TryReceiveStopSendingFrame(
                new QuicStopSendingFrame(resetStreamId.Value, 0x50UL + (ulong)streamIndex),
                out QuicResetStreamFrame independentReset,
                out errorCode));
            Assert.Equal(new QuicResetStreamFrame(resetStreamId.Value, 0x50UL + (ulong)streamIndex, 0), independentReset);
            Assert.Equal(default, errorCode);
        }
    }

    private static QuicConnectionTransitionResult ReceiveProtectedApplicationPayload(
        QuicConnectionRuntime runtime,
        ReadOnlySpan<byte> payload)
    {
        QuicHandshakeFlowCoordinator coordinator = new(PacketConnectionId);
        coordinator.ContinueApplicationSequence(runtime);
        Assert.True(coordinator.TryBuildProtectedApplicationDataPacket(
            payload,
            runtime.TlsState.OneRttOpenPacketProtectionMaterial!.Value,
            out byte[] protectedPacket));

        Assert.NotNull(runtime.ActivePath);
        return runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 1,
                runtime.ActivePath.Value.Identity,
                protectedPacket),
            nowTicks: 1);
    }

    private static QuicStreamId OpenLocalBidirectionalStreamAtIndex(QuicConnectionStreamState state, int streamIndex)
    {
        QuicStreamId streamId = default;
        for (int index = 0; index <= streamIndex; index++)
        {
            Assert.True(state.TryOpenLocalStream(
                bidirectional: true,
                out streamId,
                out QuicStreamsBlockedFrame blockedFrame));
            Assert.Equal(default, blockedFrame);
        }

        return streamId;
    }
}
