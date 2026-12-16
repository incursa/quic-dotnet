// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0422
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0422")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task StopOpens()
    {
        using var runtime = Create();
        var result = Receive(runtime, Stop(1));
        Assert.Equal(1UL, Assert.Single(Resets(runtime, result)).StreamId);
        var peer = await runtime.AcceptInboundStreamAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(1L, peer.Id);
        Assert.True(peer.CanRead);
        Receive(runtime, QuicStreamTestData.BuildStreamFrame(0x0B, 1, [44]), 200);
        byte[] data = new byte[1];
        Assert.Equal(1, await peer.ReadAsync(data, 0, 1).WaitAsync(TimeSpan.FromSeconds(3)));
        Assert.Equal(44, data[0]);
        await AssertNoDuplicate(runtime);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0423")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task CreditOpens()
    {
        using var runtime = Create();
        Receive(runtime, Credit(1));
        var peer = await runtime.AcceptInboundStreamAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(1L, peer.Id);
        Assert.True(peer.CanWrite);
        Assert.True(peer.CanRead);
        await AssertNoDuplicate(runtime);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0424")]
    [Requirement("REQ-QUIC-RFC9000-0097")]
    [Requirement("REQ-QUIC-RFC9000-S3P2-0007")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task OnceOnly()
    {
        var random = new Random(424);
        for (int i = 0; i < 12; i++)
        {
            using var runtime = Create();
            byte[][] controls = [Credit(1, 7), Stop(1), Credit(1, 9), Stop(1, 60)];
            random.Shuffle(controls);
            byte[] stream = QuicStreamTestData.BuildStreamFrame(0x0A, 1, [77]);
            Receive(runtime, [.. controls[0], .. controls[1], .. stream, .. controls[2], .. controls[3]]);
            var accepted = await runtime.AcceptInboundStreamAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(1L, accepted.Id);
            Assert.True(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(1, out var state));
            Assert.Equal(1UL, state.UniqueBytesReceived);
            Assert.Equal(QuicStreamSendState.ResetSent, state.SendState);
            await AssertNoDuplicate(runtime);
            Assert.Null(runtime.TerminalState);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0425")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task LocalStream()
    {
        using var runtime = Create();
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out _, out _));
        Receive(runtime, [.. Credit(0, 200), .. Stop(0)]);
        await AssertNoDuplicate(runtime);
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0426")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task ReadAbort()
    {
        using var runtime = Create();
        var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        TrackData(runtime, (ulong)stream.Id, 80);
        await runtime.AbortStreamReadsAsync((ulong)stream.Id, 42);
        Assert.True(runtime.SendRuntime.TryRegisterLoss(App, 80));
        Assert.True(runtime.SendRuntime.TryDequeueRetransmission(out var repair));
        Assert.True(QuicStreamParser.TryParseStreamFrame(repair.PlaintextPayload.Span, out var frame));
        Assert.Equal(0UL, frame.StreamId.Value);
        Assert.Equal(new byte[] { 8, 9 }, frame.StreamData.ToArray());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0427")]
    [Requirement("REQ-RFC9000-S19-N10-P2-S1-R-0001")]
    [Requirement("REQ-RFC9000-S19-N10-P2-S2-R-0001")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void InvalidCredit()
    {
        foreach (ulong id in new[] { 0UL, 2UL, 3UL, 40001UL })
        {
            using var runtime = Create();
            Receive(runtime, Credit(id, 9000));
            AssertClose(runtime, 0x11, id == 40001 ? QuicTransportErrorCode.StreamLimitError : QuicTransportErrorCode.StreamStateError);
            Assert.False(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(id, out _));
        }
    }
}
