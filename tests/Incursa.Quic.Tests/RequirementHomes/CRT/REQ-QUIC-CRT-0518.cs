// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0518
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0518")]
    [Requirement("RFC9000-S3-5-P2-S1-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task ReleaseBuffer()
    {
        using var runtime = Create();
        Receive(runtime, Data(3, 0, 3));
        var state = runtime.StreamRegistry.Bookkeeping;
        var stream = await Accept(runtime);
        Assert.Equal(3, state.CaptureReceiveRetentionSnapshot().BufferedBytes);
        await runtime.AbortStreamReadsAsync(3, 77);
        Assert.Contains(runtime.SendRuntime.SentPackets.Values, p =>
            QuicFramePayloadInspector.ContainsStopSendingFrameForStream(p.PlaintextPayload.Span, 3));
        Assert.Equal(default, state.CaptureReceiveRetentionSnapshot());
        var failure = await Assert.ThrowsAsync<QuicException>(() => stream.ReadsClosed);
        Assert.Equal(QuicError.OperationAborted, failure.QuicError);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0519")]
    [Requirement("RFC9000-S3-5-P3-S1-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task LateOverlap()
    {
        using var runtime = Create();
        await StopReader(runtime);
        Receive(runtime, Data(3, 0, 4), 200);
        Receive(runtime, Data(3, 2, 4), 300);
        var state = runtime.StreamRegistry.Bookkeeping;
        Assert.Equal(default, state.CaptureReceiveRetentionSnapshot());
        Assert.Equal(6UL, state.ConnectionAccountedBytesReceived);
        Assert.True(state.TryGetStreamSnapshot(3, out var snapshot));
        Assert.Equal(6UL, snapshot.UniqueBytesReceived);
        Assert.Equal(QuicStreamReceiveState.Recv, snapshot.ReceiveState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0520")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Gap()
    {
        using var runtime = Create();
        var state = runtime.StreamRegistry.Bookkeeping;
        ulong initial = state.IncomingUnidirectionalStreamLimit;
        await StopReader(runtime);
        Receive(runtime, Data(3, 2, 2, true), 200);
        Assert.Equal(initial, state.IncomingUnidirectionalStreamLimit);
        Assert.True(state.TryGetStreamSnapshot(3, out var gap));
        Assert.Equal(QuicStreamReceiveState.SizeKnown, gap.ReceiveState);
        Receive(runtime, Data(3, 0, 2), 300);
        Assert.Equal(initial + 1, state.IncomingUnidirectionalStreamLimit);
        Assert.Equal(default, state.CaptureReceiveRetentionSnapshot());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0521")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task ReturnCredit()
    {
        using var runtime = Create();
        var state = runtime.StreamRegistry.Bookkeeping;
        ulong initial = state.ConnectionReceiveLimit;
        Receive(runtime, Data(3, 0, 4));
        var stream = await Accept(runtime);
        Assert.Equal(2, await stream.ReadAsync(new byte[2]));
        await runtime.AbortStreamReadsAsync(3, 42);
        Receive(runtime, Data(3, 4, 2, true), 200);
        Receive(runtime, Data(3, 0, 6, true), 300);
        Assert.Equal(initial + 6, state.ConnectionReceiveLimit);
        Assert.Equal(6UL, state.ConnectionAccountedBytesReceived);
        Assert.Equal(default, state.CaptureReceiveRetentionSnapshot());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0522")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task LateReset()
    {
        using var runtime = Create();
        var state = runtime.StreamRegistry.Bookkeeping;
        ulong initial = state.ConnectionReceiveLimit;
        var stream = await StopReader(runtime);
        Receive(runtime, Data(3, 0, 4, true), 200);
        Assert.Equal(initial + 4, state.ConnectionReceiveLimit);
        Receive(runtime, QuicFrameTestData.BuildResetStreamFrame(new(3, 11, 4)), 300);
        Assert.Equal(initial + 4, state.ConnectionReceiveLimit);
        var error = await Assert.ThrowsAsync<QuicException>(() => stream.ReadsClosed);
        Assert.Equal(QuicError.OperationAborted, error.QuicError);
        Receive(runtime, QuicFrameTestData.BuildResetStreamFrame(new(3, 11, 5)), 400);
        AssertClose(runtime, 4, QuicTransportErrorCode.FinalSizeError);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0523")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task DisposeBuffered()
    {
        using var runtime = Create();
        var state = runtime.StreamRegistry.Bookkeeping;
        ulong initial = state.ConnectionReceiveLimit;
        ulong limit = state.IncomingUnidirectionalStreamLimit;
        Receive(runtime, Data(3, 0, 5, true));
        var stream = await Accept(runtime);
        Assert.Equal(5, state.CaptureReceiveRetentionSnapshot().BufferedBytes);
        await stream.DisposeAsync();
        await stream.DisposeAsync();
        Assert.Equal(default, state.CaptureReceiveRetentionSnapshot());
        Assert.Equal(limit + 1, state.IncomingUnidirectionalStreamLimit);
        Assert.Equal(initial + 5, state.ConnectionReceiveLimit);
        Assert.False(state.TryGetStreamSnapshot(3, out _));
        await AssertNoDuplicate(runtime);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0524")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task DisposeFirst()
    {
        using var runtime = Create();
        var state = runtime.StreamRegistry.Bookkeeping;
        ulong initial = state.ConnectionReceiveLimit;
        Receive(runtime, Data(3, 2, 3, true));
        var stream = await Accept(runtime);
        await stream.DisposeAsync();
        Assert.Equal(default, state.CaptureReceiveRetentionSnapshot());
        Assert.True(state.TryGetStreamSnapshot(3, out _));
        Receive(runtime, Data(3, 0, 2), 200);
        Assert.Equal(initial + 5, state.ConnectionReceiveLimit);
        Assert.False(state.TryGetStreamSnapshot(3, out _));
        Receive(runtime, Data(3, 0, 5, true), 300);
        Assert.Equal(initial + 5, state.ConnectionReceiveLimit);
        await AssertNoDuplicate(runtime);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0525")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Opposite()
    {
        using var runtime = Create();
        Receive(runtime, Data(1, 0, 1));
        var stream = await Accept(runtime);
        await runtime.AbortStreamReadsAsync(1, 92);
        Receive(runtime, Data(1, 1, 2, true), 200);
        Assert.True(stream.CanWrite);
        await stream.WriteAsync([1], 0, 1);
        Assert.Equal(1UL, runtime.StreamRegistry.Bookkeeping.ConnectionUniqueBytesSent);
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0526")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Excess()
    {
        using var runtime = Create();
        var state = runtime.StreamRegistry.Bookkeeping;
        await StopReader(runtime);
        Assert.True(state.TryGetStreamSnapshot(3, out var snapshot));
        ulong before = state.ConnectionReceiveLimit;
        Receive(runtime, Data(3, snapshot.ReceiveLimit, 1), 200);
        AssertClose(runtime, 0x0E, QuicTransportErrorCode.FlowControlError);
        Assert.Equal(before, state.ConnectionReceiveLimit);
        Assert.Equal(0UL, state.ConnectionAccountedBytesReceived);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0527")]
    [Requirement("REQ-QUIC-RFC9000-S13P3-0013")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task EmptyFin()
    {
        using var runtime = Create();
        await StopReader(runtime);
        var sender = runtime.SendRuntime;
        var stop = Assert.Single(sender.SentPackets, p =>
            QuicFramePayloadInspector.ContainsStopSendingFrameForStream(p.Value.PlaintextPayload.Span, 3));
        Assert.True(sender.TryRegisterLoss(App, stop.Key.PacketNumber));
        Assert.Equal(1, sender.PendingRetransmissionCount);
        Receive(runtime, Data(3, 0, 0, true), 200);
        Assert.Equal(0, sender.PendingRetransmissionCount);
        Assert.DoesNotContain(sender.SentPackets.Values, p =>
            p.Retransmittable && QuicFramePayloadInspector.ContainsStopSendingFrameForStream(p.PlaintextPayload.Span, 3));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0528")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task Permutation()
    {
        var random = new Random(518);
        for (int i = 0; i < 24; i++)
        {
            using var runtime = Create();
            var state = runtime.StreamRegistry.Bookkeeping;
            await StopReader(runtime);
            ulong initial = state.ConnectionReceiveLimit;
            byte[][] packets = [Data(3, 0, 3), Data(3, 2, 4), Data(3, 3, 1), Data(3, 6, 0, true), Data(3, 0, 3)];
            random.Shuffle(packets);
            for (int j = 0; j < packets.Length; j++)
            {
                Receive(runtime, packets[j], 200 + j);
                Assert.Null(runtime.TerminalState);
                Assert.Equal(default, state.CaptureReceiveRetentionSnapshot());
            }

            Assert.Equal(initial + 6, state.ConnectionReceiveLimit);
            Assert.Equal(6UL, state.ConnectionAccountedBytesReceived);
            Assert.True(state.TryGetStreamSnapshot(3, out var snapshot));
            Assert.Equal(6UL, snapshot.UniqueBytesReceived);
        }
    }

    private static byte[] Data(ulong id, ulong offset, int count, bool fin = false)
        => QuicStreamTestData.BuildStreamFrame(fin ? (byte)0x0F : (byte)0x0E, id, new byte[count], offset);

    private static Task<QuicStream> Accept(QuicConnectionRuntime runtime)
        => runtime.AcceptInboundStreamAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));

    private static async Task<QuicStream> StopReader(QuicConnectionRuntime runtime)
    {
        Receive(runtime, QuicFrameTestData.BuildStreamDataBlockedFrame(new(3, 0)));
        var stream = await Accept(runtime);
        await runtime.AbortStreamReadsAsync(3, 77);
        return stream;
    }
}
