// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0374
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0374")]
    [Requirement("REQ-QUIC-CRT-0377")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ZeroCredit()
    {
        foreach (bool streamLimited in new[] { false, true })
        {
            var state = QuicConnectionStreamStateTestHelpers.CreateState(
                connectionSendLimit: streamLimited ? 4UL : 0UL,
                localBidirectionalSendLimit: streamLimited ? 0UL : 4UL);
            Assert.Equal(QuicConnectionStreamWritePreparationStatus.Blocked,
                state.PrepareStreamWrite(0, 1, false, out _, out var connection, out var stream, out var error, out bool byStream));
            Assert.Equal(default, error);
            Assert.Equal(streamLimited, byStream);
            Assert.Equal(0UL, connection.MaximumData);
            Assert.Equal(0UL, stream.MaximumStreamData);
            Assert.Equal(0UL, state.ConnectionAccountedBytesSent);
            Assert.False(state.TryApplyMaxDataFrame(new(0)));
            Assert.False(state.TryApplyMaxStreamDataFrame(new(0, 0), out _));
            Assert.True(state.TryApplyMaxDataFrame(new(5)));
            Assert.True(state.TryApplyMaxStreamDataFrame(new(0, 5), out _));
            Assert.False(state.TryApplyMaxDataFrame(new(4)));
            Assert.False(state.TryApplyMaxStreamDataFrame(new(0, 3), out _));
            Assert.True(state.TryReserveSendCapacity(0, 0, 5, true, out _, out _, out _));
            Assert.Equal(5UL, state.ConnectionAccountedBytesSent);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0375")]
    [Requirement("REQ-QUIC-CRT-0376")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task BlockedWrite()
    {
        foreach (bool streamLimited in new[] { false, true })
        {
            using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(
                connectionSendLimit: streamLimited ? 64UL : 0UL,
                localBidirectionalSendLimit: streamLimited ? 0UL : 64UL,
                peerMaxStreamDataBidiRemote: streamLimited ? 0UL : 64UL);
            List<QuicConnectionSendDatagramEffect> sent = [];
            runtime.SetLocalApiEventDispatcher(e =>
            {
                sent.AddRange(runtime.Transition(e, 20).Effects.OfType<QuicConnectionSendDatagramEffect>());
                return true;
            });
            var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
            Assert.Equal(0L, stream.Id);
            foreach (var key in runtime.SendRuntime.SentPackets.Keys.ToArray())
            {
                runtime.SendRuntime.TryAcknowledgePacket(key.PacketNumberSpace, key.PacketNumber);
            }

            sent.Clear();
            byte[] original = [1, 2, 3, 4];
            var pending = stream.WriteAsync(original, 0, original.Length);
            Assert.False(pending.IsCompleted, $"streamLimited={streamLimited}, status={pending.Status}, error={pending.Exception}");
            byte[] payload = QuicS13AckPiggybackTestSupport.OpenOutgoingApplicationPayload(runtime, Assert.Single(sent));
            if (streamLimited)
            {
                Assert.True(QuicFrameCodec.TryParseStreamDataBlockedFrame(payload, out var block, out _));
                Assert.Equal(0UL, block.StreamId);
                Assert.Equal(0UL, block.MaximumStreamData);
            }
            else
            {
                Assert.True(QuicFrameCodec.TryParseDataBlockedFrame(payload, out var block, out _));
                Assert.Equal(0UL, block.MaximumData);
            }

            byte[] grant = streamLimited
                ? QuicFrameTestData.BuildMaxStreamDataFrame(new(0, 4))
                : QuicFrameTestData.BuildMaxDataFrame(new(4));
            var progress = QuicStreamControlFrameTestSupport.ReceiveProtectedApplicationPayload(runtime, grant, nowTicks: 50);
            await pending.WaitAsync(TimeSpan.FromSeconds(3));
            var sends = progress.Effects.OfType<QuicConnectionSendDatagramEffect>().ToList();
            var timer = QuicConnectionTimerKind.ApplicationSendDelay;
            if (runtime.TimerState.GetDueTicks(timer) is long due)
            {
                var wake = runtime.Transition(new QuicConnectionTimerExpiredEvent(
                    due, timer, runtime.TimerState.GetGeneration(timer)), due);
                sends.AddRange(wake.Effects.OfType<QuicConnectionSendDatagramEffect>());
            }

            Assert.Single(sends, d =>
            {
                ReadOnlySpan<byte> bytes = QuicS13AckPiggybackTestSupport.OpenOutgoingApplicationPayload(runtime, d);
                if (QuicFrameCodec.TryConsumeAckFrame(bytes, out int consumed))
                {
                    bytes = bytes[consumed..];
                }

                return QuicStreamParser.TryParseStreamFrame(bytes, out var data)
                    && data.Offset == 0 && data.StreamData.SequenceEqual(original);
            });
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0378")]
    [Requirement("REQ-QUIC-CRT-0379")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void SparseSend()
    {
        Random random = new(379);
        for (int i = 0; i < 256; i++)
        {
            int extent = random.Next(3, 128);
            var state = QuicConnectionStreamStateTestHelpers.CreateState(
                connectionSendLimit: (ulong)extent, localBidirectionalSendLimit: 256);
            Assert.True(state.TryOpenLocalStream(true, out _, out _));
            Assert.True(state.TryOpenLocalStream(true, out _, out _));
            Assert.True(state.TryReserveSendCapacity(0, (ulong)extent - 1, 1, false, out _, out _, out _));
            Assert.Equal(1UL, state.ConnectionUniqueBytesSent);
            Assert.Equal((ulong)extent, state.ConnectionAccountedBytesSent);
            Assert.False(state.TryReserveSendCapacity(4, 0, 1, false, out var blocked, out _, out _));
            Assert.Equal((ulong)extent, blocked.MaximumData);
            Assert.True(state.TryReserveSendCapacity(0, 0, extent, false, out _, out _, out _));
            Assert.True(state.TryReserveSendCapacity(0, 0, extent, true, out _, out _, out _));
            Assert.Equal((ulong)extent, state.ConnectionUniqueBytesSent);
            Assert.Equal((ulong)extent, state.ConnectionAccountedBytesSent);
            Assert.False(state.TryReserveSendCapacity(4, 1, 0, true, out _, out _, out _));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0380")]
    [Requirement("REQ-QUIC-CRT-0385")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Rollback()
    {
        var state = QuicConnectionStreamStateTestHelpers.CreateState(connectionSendLimit: 8);
        Assert.True(state.TryOpenLocalStream(true, out _, out _));
        Assert.True(state.TryOpenLocalStream(true, out _, out _));
        Assert.True(state.TryReserveSendCapacity(0, 3, 1, false, out _, out _, out _));
        Assert.Equal(QuicConnectionStreamWritePreparationStatus.Reserved,
            state.PrepareStreamWrite(0, 2, true, out var reservation, out _, out _, out _));
        Assert.Equal(4UL, reservation.WriteOffset);
        Assert.True(state.TryReserveSendCapacity(4, 0, 2, false, out _, out _, out _));
        Assert.True(state.TryRestoreSendState(reservation.SendStateBeforeWrite));
        Assert.Equal(3UL, state.ConnectionUniqueBytesSent);
        Assert.Equal(6UL, state.ConnectionAccountedBytesSent);
        Assert.False(state.TryReserveSendCapacity(0, 4, 3, true, out _, out _, out _));
        Assert.True(state.TryReserveSendCapacity(0, 6, 0, true, out _, out _, out _));
        Assert.Equal(8UL, state.ConnectionAccountedBytesSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0381")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void SparseReceive()
    {
        var random = new Random(381);
        for (int iteration = 0; iteration < 128; iteration++)
        {
            var state = QuicConnectionStreamStateTestHelpers.CreateState(
                connectionReceiveLimit: 32, peerBidirectionalReceiveLimit: 32);
            int[] order = Enumerable.Range(0, 32).ToArray();
            random.Shuffle(order);
            int high = 0;
            foreach (int index in order)
            {
                var frame = Frame(1, (ulong)index, [(byte)index]);
                Assert.True(state.TryReceiveStreamFrame(frame, out _));
                Assert.True(state.TryReceiveStreamFrame(frame, out _));
                high = Math.Max(high, index + 1);
                Assert.Equal((ulong)high, state.ConnectionAccountedBytesReceived);
            }

            Assert.True(state.TryGetStreamSnapshot(1, out var snapshot));
            Assert.Equal(32UL, snapshot.UniqueBytesReceived);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0382")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ReceiveLimit()
    {
        var state = QuicConnectionStreamStateTestHelpers.CreateState(connectionReceiveLimit: 6);
        Assert.True(state.TryReceiveStreamFrame(Frame(1, 4, [1]), out _));
        Assert.False(state.TryReceiveStreamFrame(Frame(5, 1, [2]), out var error));
        Assert.Equal(QuicTransportErrorCode.FlowControlError, error);
        Assert.Equal(5UL, state.ConnectionAccountedBytesReceived);
        Assert.True(state.TryReceiveStreamFrame(Frame(5, 0, [3]), out _));
        Assert.True(state.TryReceiveStreamFrame(Frame(1, 0, [4, 5, 6, 7]), out _));
        Assert.Equal(6UL, state.ConnectionAccountedBytesReceived);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0383")]
    [Requirement("REQ-QUIC-CRT-0384")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void FinalSize()
    {
        var state = QuicConnectionStreamStateTestHelpers.CreateState(connectionReceiveLimit: 8);
        Assert.True(state.TryReceiveStreamFrame(Frame(1, 3, [1]), out _));
        Assert.True(state.TryReceiveResetStreamFrame(new(1, 0, 7), out var credit, out var error));
        Assert.Equal(default, error);
        Assert.Equal(7UL, state.ConnectionAccountedBytesReceived);
        Assert.Equal(15UL, credit.MaximumData);
        Assert.True(state.TryReceiveResetStreamFrame(new(1, 0, 7), out var duplicate, out _));
        Assert.Equal(default, duplicate);
        Assert.Equal(15UL, state.ConnectionReceiveLimit);
        Assert.False(state.TryReceiveResetStreamFrame(new(1, 0, 6), out _, out error));
        Assert.Equal(QuicTransportErrorCode.FinalSizeError, error);
        Assert.True(state.TryReceiveStreamFrame(Frame(5, 8, [], true), out _));
        Assert.Equal(15UL, state.ConnectionAccountedBytesReceived);
    }

    private static QuicStreamFrame Frame(ulong stream, ulong offset, byte[] bytes, bool fin = false)
    {
        byte[] payload = QuicStreamTestData.BuildStreamFrame((byte)(fin ? 0x0F : 0x0E), stream, bytes, offset);
        Assert.True(QuicStreamParser.TryParseStreamFrame(payload, out var frame));
        return frame;
    }
}
