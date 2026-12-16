// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0404
{
    [Fact]
    [Requirement("REQ-QUIC-RFC9000-S3P5-0005")]
    [Requirement("RFC9000-S3-5-P5-S1-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ReadyAndSending()
    {
        foreach (int length in new[] { 0, 5 })
        {
            using var runtime = Create();
            var state = runtime.StreamRegistry.Bookkeeping;
            Assert.True(state.TryOpenLocalStream(true, out _, out _));
            if (length > 0)
            {
                Assert.True(state.TryReserveSendCapacity(0, 0, length, false, out _, out _, out _));
            }

            var reset = Assert.Single(Resets(runtime, Receive(runtime, Stop(0, 130))));
            Assert.Equal(new QuicResetStreamFrame(0, 130, (ulong)length), reset);
            Assert.True(state.TryGetStreamSnapshot(0, out var snapshot));
            Assert.Equal(QuicStreamSendState.ResetSent, snapshot.SendState);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0404")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Directions()
    {
        using var runtime = Create();
        var state = runtime.StreamRegistry.Bookkeeping;
        Assert.True(state.TryOpenLocalStream(true, out _, out _));
        byte[] reset = QuicFrameTestData.BuildResetStreamFrame(new(0, 22, 0));
        var response = Receive(runtime, [.. reset, .. Stop(0)]);
        Assert.Equal(55UL, Assert.Single(Resets(runtime, response)).ApplicationProtocolErrorCode);
        Assert.True(state.TryGetStreamSnapshot(0, out var snapshot));
        Assert.Equal(QuicStreamReceiveState.ResetRead, snapshot.ReceiveState);
        Assert.Equal(QuicStreamSendState.ResetSent, snapshot.SendState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0405")]
    [Requirement("REQ-QUIC-CRT-0410")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void TerminalReplay()
    {
        var random = new Random(404);
        for (int i = 0; i < 256; i++)
        {
            var state = QuicConnectionStreamStateTestHelpers.CreateState(
                localBidirectionalSendLimit: 256, connectionSendLimit: 256);
            Assert.True(state.TryOpenLocalStream(true, out _, out _));
            int size = random.Next(1, 256);
            Assert.True(state.TryReserveSendCapacity(0, 0, size, true, out _, out _, out _));
            if (i % 3 == 0)
            {
                Assert.True(state.TryAcknowledgeSendCompletion(0));
            }
            else
            {
                Assert.True(state.TryReceiveStopSendingFrame(new(0, (ulong)i), out var reset, out _));
                Assert.Equal((ulong)size, reset.FinalSize);
                if (i % 3 == 1)
                {
                    Assert.True(state.TryAcknowledgeSendCompletion(0));
                }
            }

            Assert.True(state.TryGetStreamSnapshot(0, out var before));
            Assert.False(state.TryReceiveStopSendingFrame(new(0, 999), out var duplicate, out var error));
            Assert.Equal(default, error);
            Assert.Equal(default, duplicate);
            Assert.True(state.TryGetStreamSnapshot(0, out var after));
            Assert.Equal(before, after);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0406")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void TrailingCredit()
    {
        using var runtime = Create();
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out _, out _));
        var response = Receive(runtime, [.. Stop(0), .. Stop(0, 66), .. QuicFrameTestData.BuildMaxDataFrame(new(500))]);
        Assert.Equal(55UL, Assert.Single(Resets(runtime, response)).ApplicationProtocolErrorCode);
        Assert.Equal(500UL, runtime.StreamRegistry.Bookkeeping.ConnectionSendLimit);
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0407")]
    [Requirement("REQ-QUIC-CRT-0408")]
    [Requirement("REQ-QUIC-CRT-0412")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task BlockedPeerWrite()
    {
        foreach (ulong code in new[] { 0UL, 27UL })
        {
            using var runtime = Create(0);
            var stopped = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
            var other = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
            var first = stopped.WriteAsync([1], 0, 1);
            var second = other.WriteAsync([2], 0, 1);
            Assert.False(first.IsCompleted);
            Assert.False(second.IsCompleted);
            var result = Receive(runtime, Stop((ulong)stopped.Id, code));
            var exception = await Assert.ThrowsAsync<QuicException>(() => first.WaitAsync(TimeSpan.FromSeconds(3)));
            Assert.Equal(QuicError.StreamAborted, exception.QuicError);
            Assert.Equal((long)code, exception.ApplicationErrorCode);
            Assert.Equal(code, Assert.Single(Resets(runtime, result)).ApplicationProtocolErrorCode);
            Assert.False(second.IsCompleted);
            Receive(runtime, QuicFrameTestData.BuildMaxDataFrame(new(64)), 200);
            await second.WaitAsync(TimeSpan.FromSeconds(3));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0409")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task AbandonData()
    {
        using var runtime = Create();
        var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        await stream.WriteAsync([1, 2], 0, 2);
        TrackData(runtime, 0, 80);
        TrackData(runtime, 0, 81);
        Assert.True(runtime.SendRuntime.TryRegisterLoss(App, 80));
        Assert.True(runtime.SendRuntime.PendingRetransmissionCount > 0);
        var result = Receive(runtime, Stop(0));
        Assert.Equal(2UL, Assert.Single(Resets(runtime, result)).FinalSize);
        Assert.Equal(0, runtime.DelayedApplicationSendCount);
        Assert.True(runtime.SendRuntime.TryRegisterLoss(App, 81));
        Assert.Equal(0, runtime.SendRuntime.PendingRetransmissionCount);
    }

    [Fact]
    [Requirement("RFC9000-S19-5-P2-R01")]
    [Requirement("RFC9000-S19-5-P2-R02")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void InvalidStop()
    {
        foreach (ulong id in new[] { 0UL, 2UL, 3UL })
        {
            using var runtime = Create();
            Receive(runtime, [.. Stop(id), .. QuicFrameTestData.BuildMaxDataFrame(new(500))]);
            AssertClose(runtime, 5, QuicTransportErrorCode.StreamStateError);
            Assert.Equal(64UL, runtime.StreamRegistry.Bookkeeping.ConnectionSendLimit);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0411")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void StopLimit()
    {
        using var runtime = Create();
        ulong id = (runtime.StreamRegistry.Bookkeeping.IncomingBidirectionalStreamLimit * 4) + 1;
        Receive(runtime, Stop(id));
        AssertClose(runtime, 5, QuicTransportErrorCode.StreamLimitError);
    }
}
