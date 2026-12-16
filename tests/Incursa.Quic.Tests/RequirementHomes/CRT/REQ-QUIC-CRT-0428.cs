// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0428
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0428")]
    [Requirement("REQ-QUIC-CRT-0088")]
    [Requirement("REQ-QUIC-CRT-0089")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Registry()
    {
        using var runtime = Create();
        var registry = runtime.StreamRegistry;
        var local = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        Assert.True(registry.TryGetStream((ulong)local.Id, out var first));
        Assert.Equal(QuicConnectionStreamOwnership.Local, first.Ownership);
        Assert.Equal(QuicConnectionStreamDirection.Bidirectional, first.Direction);
        Receive(runtime, [.. Credit(1), .. Credit(1, 99)]);
        Assert.Same(registry, runtime.StreamRegistry);
        Assert.IsType<Dictionary<ulong, QuicConnectionStreamRecord>>(registry.Streams);
        Assert.Equal(2, registry.Count);
        Assert.True(registry.TryGetStream(1, out var second));
        Assert.Equal(QuicConnectionStreamOwnership.Remote, second.Ownership);
        Assert.True(registry.Bookkeeping.TryGetStreamSnapshot(second.StreamId, out _));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0429")]
    [Requirement("REQ-QUIC-CRT-0087")]
    [Requirement("REQ-QUIC-CRT-0092")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task TerminalOwner()
    {
        using var runtime = Create(0);
        var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        var writing = stream.WriteAsync([7], 0, 1);
        var reading = stream.ReadAsync(new byte[1], 0, 1);
        Assert.False(writing.IsCompleted);
        Assert.False(reading.IsCompleted);
        Receive(runtime, Stop(0, 24));
        var aborted = await Assert.ThrowsAsync<QuicException>(() => writing.WaitAsync(TimeSpan.FromSeconds(3)));
        Assert.Equal(24L, aborted.ApplicationErrorCode);
        Assert.False(reading.IsCompleted);
        runtime.Transition(new QuicConnectionLocalCloseRequestedEvent(
            200, new(QuicTransportErrorCode.NoError, null, 0, "Closed")), 200);
        await Assert.ThrowsAsync<QuicException>(() => reading.WaitAsync(TimeSpan.FromSeconds(3)));
        Assert.Equal(0, runtime.StreamRegistry.Count);
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(0, out var snapshot));
        Assert.Equal(0UL, snapshot.FinalSize);
        Assert.Equal(24UL, snapshot.SendAbortErrorCode);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0430")]
    [Requirement("REQ-QUIC-RFC9000-S3P1-0017")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void ResetAck()
    {
        for (int i = 0; i < 8; i++)
        {
            using var runtime = Create();
            var state = runtime.StreamRegistry.Bookkeeping;
            Assert.True(state.TryOpenLocalStream(true, out _, out _));
            Assert.True(state.TryOpenLocalStream(true, out _, out _));
            Receive(runtime, [.. Stop(0, (ulong)i), .. Stop(4, (ulong)i + 1)]);
            var packets = runtime.SendRuntime.SentPackets.Values.Where(p =>
                QuicFrameCodec.TryParseResetStreamFrame(p.PlaintextPayload.Span, out _, out _)).OrderBy(p => p.PacketNumber).ToArray();
            Assert.Equal(2, packets.Length);
            int index = i % 2;
            byte number = checked((byte)packets[index].PacketNumber);
            Receive(runtime, [0x02, number, 0, 0, 0], 300);
            Assert.True(state.TryGetStreamSnapshot((ulong)index * 4, out var acknowledged));
            Assert.Equal(QuicStreamSendState.ResetRecvd, acknowledged.SendState);
            Assert.True(state.TryGetStreamSnapshot((ulong)(1 - index) * 4, out var pending));
            Assert.Equal(QuicStreamSendState.ResetSent, pending.SendState);
            Assert.Null(runtime.TerminalState);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0431")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void LateResetAck()
    {
        using var runtime = Create();
        var state = runtime.StreamRegistry.Bookkeeping;
        Assert.True(state.TryOpenLocalStream(true, out _, out _));
        Receive(runtime, Stop(0));
        var packet = Assert.Single(runtime.SendRuntime.SentPackets.Values, p =>
            QuicFrameCodec.TryParseResetStreamFrame(p.PlaintextPayload.Span, out _, out _));
        Assert.True(runtime.SendRuntime.TryRegisterLoss(App, packet.PacketNumber));
        Assert.Equal(1, runtime.SendRuntime.PendingRetransmissionCount);
        var ack = Receive(runtime, [0x02, checked((byte)packet.PacketNumber), 0, 0, 0], 300);
        Assert.Equal(0, runtime.SendRuntime.PendingRetransmissionCount);
        Assert.Empty(Resets(runtime, ack));
        Assert.True(state.TryGetStreamSnapshot(0, out var snapshot));
        Assert.Equal(QuicStreamSendState.ResetRecvd, snapshot.SendState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0432")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Retire()
    {
        using var runtime = Create();
        var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        Receive(runtime, Stop((ulong)stream.Id));
        Assert.Equal(1, runtime.StreamRegistry.Count);
        Receive(runtime, QuicFrameTestData.BuildResetStreamFrame(new((ulong)stream.Id, 6, 0)), 200);
        Assert.Equal(0, runtime.StreamRegistry.Count);
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot((ulong)stream.Id, out var snapshot));
        Assert.Equal(QuicStreamReceiveState.ResetRead, snapshot.ReceiveState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0090")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task PhaseRules()
    {
        using var runtime = Create();
        var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        Receive(runtime, Stop((ulong)stream.Id));
        var error = await Assert.ThrowsAsync<QuicException>(() => stream.WriteAsync([7], 0, 1));
        Assert.Equal(QuicError.StreamAborted, error.QuicError);
        Assert.Null(runtime.TerminalState);
        Receive(runtime, Credit(3), 200);
        AssertClose(runtime, 0x11, QuicTransportErrorCode.StreamStateError);
        await Assert.ThrowsAsync<QuicException>(() => runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional).AsTask());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0091")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task ApiActions()
    {
        using var runtime = Create();
        List<QuicConnectionStreamActionKind> calls = [];
        runtime.SetLocalApiEventDispatcher(e =>
        {
            if (e is QuicConnectionStreamActionEvent action)
            {
                calls.Add(action.ActionKind);
            }

            runtime.Transition(e, 100);
            return true;
        });
        var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        await stream.WriteAsync([1], 0, 1);
        await stream.CompleteWritesAsync();
        await runtime.AbortStreamReadsAsync((ulong)stream.Id, 15);
        var other = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        await runtime.AbortStreamWritesAsync((ulong)other.Id, 10);
        Assert.Contains(QuicConnectionStreamActionKind.Open, calls);
        Assert.Contains(QuicConnectionStreamActionKind.Write, calls);
        Assert.Contains(QuicConnectionStreamActionKind.Finish, calls);
        Assert.Contains(QuicConnectionStreamActionKind.StopSending, calls);
        Assert.Contains(QuicConnectionStreamActionKind.Reset, calls);
    }
}
