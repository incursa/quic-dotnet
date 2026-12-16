// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Paths = Incursa.Quic.Tests.QuicS8P2PathValidationTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0590
{
    private static readonly QuicConnectionPathIdentity Next = new("203.0.113.123", RemotePort: 443);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0590")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Final()
    {
        await WriteCandidate(1330, final: true, rebind: false);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0591")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Queued()
    {
        await WriteCandidate(2300, final: false, rebind: true);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0592")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Limited()
    {
        await WriteCandidate(1250, final: true, rebind: false, limited: true);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0593")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Resume()
    {
        await WriteCandidate(2200, final: true, rebind: true, limited: true);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0594")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task Bounds()
    {
        foreach (int length in new[] { 1100, 1150, 1160, 1170, 1180, 1199, 1200, 1201, 1300, 2361 })
        {
            await WriteCandidate(length, final: true, rebind: true);
            await WriteCandidate(length, final: false, rebind: false);
        }
    }

    private static async Task WriteCandidate(int length, bool final, bool rebind, bool limited = false)
    {
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath(
            connectionSendLimit: 8192, localBidirectionalSendLimit: 4096);
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(1450));
        var active = runtime.ActivePath!.Value.Identity;
        var target = rebind ? active with { RemotePort = 8443 } : Next;
        Paths.StartCandidatePath(runtime, target, 20, receivedPayloadBytes: limited ? 3 : 3000);
        QuicS19P16RetireConnectionIdTestSupport.TransitionOneRttPacket(
            runtime, target, [0x0A, 0x0B, 0x0C], [1], 30);
        var candidate = runtime.CandidatePaths[target];
        Assert.True(candidate.HasHighestNonProbingPacketNumber);
        Assert.False(candidate.Validation.IsValidated);
        Assert.Equal(1200UL, candidate.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
        var before = runtime.ActivePath!.Value.AmplificationState;

        List<QuicConnectionSendDatagramEffect> sends = [];
        runtime.SetLocalApiEventDispatcher(input =>
        {
            Capture(runtime.Transition(input, 40));
            return true;
        });
        var streams = runtime.StreamRegistry.Bookkeeping;
        Assert.True(streams.TryOpenLocalStream(true, out var id, out _));
        var data = new byte[length];
        new Random(length).NextBytes(data);
        var write = final ? runtime.WriteFinalStreamAsync(id.Value, data) : runtime.WriteStreamAsync(id.Value, data);
        if (limited)
        {
            Assert.Empty(sends);
            Assert.Equal(before, runtime.ActivePath!.Value.AmplificationState);
            Assert.Equal(candidate.AmplificationState.SentPayloadBytes, runtime.CandidatePaths[target].AmplificationState.SentPayloadBytes);
            Capture(QuicPathMigrationRecoveryTestSupport.ValidatePath(runtime, target, 50));
        }

        await write.AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        if (!final)
        {
            await runtime.CompleteStreamWritesAsync(id.Value).AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        }

        Assert.Null(runtime.TerminalState);
        Assert.Equal((ulong)length, streams.ConnectionUniqueBytesSent);
        Assert.Equal(0, runtime.DelayedApplicationSendCount);
        Assert.NotEmpty(sends);
        int offset = 0;
        int ends = 0;
        foreach (var send in sends)
        {
            Assert.Equal(target, send.PathIdentity);
            Assert.InRange(send.Datagram.Length, 1, 1200);
            byte[] clear = QuicS13AckPiggybackTestSupport.OpenOutgoingApplicationPayload(runtime, send);
            int start = 0;
            while (start < clear.Length && QuicStreamParser.TryParseStreamFrame(clear.AsSpan(start), out var frame))
            {
                Assert.Equal(id.Value, frame.StreamId.Value);
                Assert.Equal((ulong)offset, frame.Offset);
                Assert.True(frame.StreamData.SequenceEqual(data.AsSpan(offset, frame.StreamDataLength)));
                offset += frame.StreamDataLength;
                start += frame.ConsumedLength;
                if (frame.IsFin)
                {
                    Assert.Equal(length, offset);
                    ends++;
                }
            }
        }

        Assert.Equal(length, offset);
        Assert.Equal(1, ends);

        void Capture(QuicConnectionTransitionResult result)
            => sends.AddRange(result.Effects.OfType<QuicConnectionSendDatagramEffect>());
    }
}
