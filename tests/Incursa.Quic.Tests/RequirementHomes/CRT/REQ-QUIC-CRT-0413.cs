// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0413
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0413")]
    [Requirement("REQ-QUIC-CRT-0414")]
    [Requirement("REQ-QUIC-CRT-0418")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void PeerRetry()
    {
        foreach (ulong code in new[] { 0UL, 63UL, 64UL, 16383UL, 16384UL, QuicVariableLengthInteger.MaxValue })
        {
            using var runtime = Create();
            var state = runtime.StreamRegistry.Bookkeeping;
            Assert.True(state.TryOpenLocalStream(true, out _, out _));
            Assert.True(state.TryReserveSendCapacity(0, 0, 7, false, out _, out _, out _));
            Block(runtime);
            Assert.Empty(Resets(runtime, Receive(runtime, [.. Stop(0, code), .. Stop(0, 2)])));
            Assert.Equal(1, runtime.PendingStreamResetCount);
            Assert.Equal(new QuicResetStreamFrame(0, code, 7), Assert.Single(Resets(runtime, Resume(runtime))));
            Assert.Equal(0, runtime.PendingStreamResetCount);
            Assert.Empty(Resets(runtime, Receive(runtime, Stop(0, 88), 600)));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0415")]
    [Requirement("REQ-QUIC-CRT-0420")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task LocalRetry()
    {
        List<QuicConnectionSendDatagramEffect> effects = [];
        using var runtime = Create(sent: effects);
        var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        Block(runtime);
        effects.Clear();
        await runtime.AbortStreamWritesAsync((ulong)stream.Id, 42);
        Assert.Empty(effects);
        Assert.Equal(0, runtime.DelayedApplicationSendCount);
        Assert.Equal(1, runtime.PendingStreamResetCount);
        var reset = Assert.Single(Resets(runtime, Resume(runtime)));
        Assert.Equal(new QuicResetStreamFrame(0, 42, 0), reset);
        var sent = Assert.Single(runtime.SendRuntime.SentPackets.Values, packet =>
            QuicFrameCodec.TryParseResetStreamFrame(packet.PlaintextPayload.Span, out _, out _));
        Assert.True(runtime.SendRuntime.TryRegisterLoss(App, sent.PacketNumber));
        Assert.True(runtime.SendRuntime.TryDequeueRetransmission(out var repair));
        Assert.True(QuicFrameCodec.TryParseResetStreamFrame(repair.PlaintextPayload.Span, out var recovered, out _));
        Assert.Equal(reset, recovered);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0416")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task LocalBlocked()
    {
        using var runtime = Create(0);
        var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        var writer = stream.WriteAsync([5], 0, 1);
        Assert.False(writer.IsCompleted);
        Block(runtime);
        await runtime.AbortStreamWritesAsync((ulong)stream.Id, 3);
        var error = await Assert.ThrowsAsync<QuicException>(() => writer.WaitAsync(TimeSpan.FromSeconds(3)));
        Assert.Equal(QuicError.OperationAborted, error.QuicError);
        Assert.Null(error.ApplicationErrorCode);
        Assert.Equal(1, runtime.PendingStreamResetCount);
        Assert.Equal(3UL, Assert.Single(Resets(runtime, Resume(runtime))).ApplicationProtocolErrorCode);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0417")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void TerminalReset()
    {
        using var runtime = Create();
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out _, out _));
        Block(runtime);
        Receive(runtime, Stop(0));
        Assert.Equal(1, runtime.PendingStreamResetCount);
        var close = runtime.Transition(new QuicConnectionLocalCloseRequestedEvent(
            200, new(QuicTransportErrorCode.NoError, null, 0, "Finished")), 200);
        Assert.NotNull(runtime.TerminalState);
        Assert.Equal(0, runtime.PendingStreamResetCount);
        Assert.Empty(Resets(runtime, close));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0419")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void MultipleResets()
    {
        using var runtime = Create();
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out _, out _));
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out _, out _));
        Block(runtime);
        Receive(runtime, [.. Stop(4, 13), .. Stop(0, 8), .. Stop(4, 7)]);
        Assert.Equal(2, runtime.PendingStreamResetCount);
        Assert.Equal(new[] { new QuicResetStreamFrame(4, 13, 0), new QuicResetStreamFrame(0, 8, 0) },
            Resets(runtime, Resume(runtime)));
        Assert.Equal(0, runtime.PendingStreamResetCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0421")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task InvalidCode()
    {
        using var runtime = Create();
        var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            () => runtime.AbortStreamWritesAsync((ulong)stream.Id, QuicVariableLengthInteger.MaxValue + 1).AsTask());
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot((ulong)stream.Id, out var snapshot));
        Assert.Equal(QuicStreamSendState.Ready, snapshot.SendState);
        await stream.WriteAsync([1], 0, 1);
    }
}
