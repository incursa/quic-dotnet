// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0444
{
    private static byte[] Reset(ulong id, ulong size = 0) =>
        QuicFrameTestData.BuildResetStreamFrame(new(id, 31, size));

    private static byte[] Blocked(ulong id) =>
        QuicFrameTestData.BuildStreamDataBlockedFrame(new(id, 8));

    private static async Task<QuicStream> Accept(QuicConnectionRuntime runtime, ulong id)
    {
        var stream = await runtime.AcceptInboundStreamAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal((long)id, stream.Id);
        return stream;
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0444")]
    [Requirement("REQ-QUIC-CRT-0446")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task FirstReset()
    {
        using var runtime = Create();
        Receive(runtime, Reset(3, 2));
        var stream = await Accept(runtime, 3);
        Assert.False(stream.CanWrite);
        var error = await Assert.ThrowsAsync<QuicException>(() =>
            stream.ReadAsync(new byte[1]).AsTask().WaitAsync(TimeSpan.FromSeconds(3)));
        Assert.Equal(QuicError.StreamAborted, error.QuicError);
        Assert.Equal(31L, error.ApplicationErrorCode);
        await AssertNoDuplicate(runtime);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0445")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task FirstBlocked()
    {
        using var runtime = Create();
        var accepting = runtime.AcceptInboundStreamAsync().AsTask();
        Receive(runtime, Blocked(1));
        var stream = await accepting.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(1L, stream.Id);
        Assert.True(stream.CanRead);
        Assert.True(stream.CanWrite);
        Receive(runtime, QuicStreamTestData.BuildStreamFrame(0x0B, 1, [4, 5]));
        byte[] data = new byte[2];
        await stream.ReadExactlyAsync(data).AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(new byte[] { 4, 5 }, data);
        await AssertNoDuplicate(runtime);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0447")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task BidirectionalReset()
    {
        using var runtime = Create();
        Receive(runtime, Reset(1));
        var stream = await Accept(runtime, 1);
        Assert.True(stream.CanWrite);
        await stream.WriteAsync([3, 2], 0, 2).WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(2UL, runtime.StreamRegistry.Bookkeeping.ConnectionUniqueBytesSent);
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0448")]
    [Requirement("REQ-QUIC-RFC9000-0098")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task ControlOrder()
    {
        Random random = new(448);
        for (int iteration = 0; iteration < 24; iteration++)
        {
            using var runtime = Create();
            ulong id = (iteration & 1) == 0 ? 1UL : 3UL;
            byte[][] frames = [Reset(id, 2), Blocked(id), QuicStreamTestData.BuildStreamFrame(0x0A, id, [1, 2])];
            random.Shuffle(frames);
            Receive(runtime, frames[0]);
            await Accept(runtime, id);
            Receive(runtime, [.. frames[1], .. frames[2], .. frames[0]]);
            Assert.Null(runtime.TerminalState);
            Assert.Equal(2UL, runtime.StreamRegistry.Bookkeeping.ConnectionAccountedBytesReceived);
            await AssertNoDuplicate(runtime);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0449")]
    [Requirement("REQ-RFC9000-S19-N13-P2-R-0001")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void IllegalControl()
    {
        foreach (var type in new ulong[] { 4, 0x15 })
        {
            foreach (ulong id in new ulong[] { 0, 2, 17, 19 })
            {
                using var runtime = Create();
                Receive(runtime, type == 4 ? Reset(id) : Blocked(id));
                AssertClose(runtime, type, id >= 17 ? QuicTransportErrorCode.StreamLimitError : QuicTransportErrorCode.StreamStateError);
                Assert.Equal(0, runtime.StreamRegistry.Count);
                Assert.False(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(id, out _));
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0450")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ResetCredit()
    {
        using var runtime = Create();
        var state = runtime.StreamRegistry.Bookkeeping;
        var initialLimit = state.ConnectionReceiveLimit;
        Receive(runtime, Reset(3, 7));
        Receive(runtime, Reset(3, 7));
        Assert.Equal(7UL, state.ConnectionAccountedBytesReceived);
        Assert.Equal(initialLimit + 7, state.ConnectionReceiveLimit);
        Assert.Equal(5UL, state.IncomingUnidirectionalStreamLimit);
        Receive(runtime, Reset(3, 6));
        AssertClose(runtime, 4, QuicTransportErrorCode.FinalSizeError);
        Assert.Equal(initialLimit + 7, state.ConnectionReceiveLimit);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0451")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void StopOnFatal()
    {
        using var runtime = Create();
        Receive(runtime, [.. Reset(1, 9), .. Blocked(5), .. Reset(3, 4)]);
        AssertClose(runtime, 4, QuicTransportErrorCode.FlowControlError);
        var state = runtime.StreamRegistry.Bookkeeping;
        Assert.False(state.TryGetStreamSnapshot(5, out _));
        Assert.False(state.TryGetStreamSnapshot(3, out _));
        Assert.Equal(0UL, state.ConnectionAccountedBytesReceived);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0452")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task LocalReset()
    {
        using var runtime = Create();
        var local = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        Assert.Equal(0L, local.Id);
        Receive(runtime, [.. Blocked(0), .. Reset(0)]);
        Assert.Null(runtime.TerminalState);
        await AssertNoDuplicate(runtime);
    }
}
