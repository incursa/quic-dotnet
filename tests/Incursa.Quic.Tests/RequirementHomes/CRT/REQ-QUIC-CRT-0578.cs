// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Paths = Incursa.Quic.Tests.QuicS8P2PathValidationTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0578
{
    private static readonly QuicConnectionPathIdentity Next = new("203.0.113.123", RemotePort: 443);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0578")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Fresh()
    {
        using var runtime = Moved(out var original, out var peer);
        var turn = Receive(runtime, original, Make(runtime, peer, [1]), 60);
        Assert.Equal(original, runtime.ActivePath!.Value.Identity);
        Assert.Equal(original, Assert.Single(turn.Effects.OfType<QuicConnectionPromoteActivePathEffect>()).PathIdentity);
        Assert.False(runtime.CandidatePaths.ContainsKey(original));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0579")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void OnlyProbes()
    {
        using var runtime = Moved(out var original, out var peer);
        var padding = Make(runtime, peer, [0, 0, 0, 0]);
        AssertStayed(runtime, Receive(runtime, original, padding, 61));
        AssertStayed(runtime, Receive(runtime, original, Make(runtime, peer, [0, 0, 0]), 62));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0580")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Repeat()
    {
        using var runtime = Moved(out var original, out var peer);
        var ping = Make(runtime, peer, [1]);
        Receive(runtime, Next, ping, 61);
        for (int i = 0; i < 4; i++)
        {
            AssertStayed(runtime, Receive(runtime, original, ping, 62 + i));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0581")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Delayed()
    {
        using var runtime = Moved(out var original, out var peer);
        var first = Make(runtime, peer, [1]);
        var second = Make(runtime, peer, [1]);
        Receive(runtime, Next, Make(runtime, peer, [1]), 60);
        AssertStayed(runtime, Receive(runtime, original, second, 61));
        AssertStayed(runtime, Receive(runtime, original, first, 62));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0582")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Interleave()
    {
        using var runtime = Moved(out var original, out var peer);
        var ping = Make(runtime, peer, [1]);
        var padding = Make(runtime, peer, [0, 0, 0]);
        AssertStayed(runtime, Receive(runtime, Next, padding, 60));
        var turn = Receive(runtime, original, ping, 61);
        Assert.Equal(original, runtime.ActivePath!.Value.Identity);
        Assert.Single(turn.Effects.OfType<QuicConnectionPromoteActivePathEffect>());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0583")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Response()
    {
        using var runtime = Moved(out var original, out var peer);
        var data = Paths.CreateChallengeData(15);
        var turn = Receive(runtime, original, Make(runtime, peer, [0x1A, .. data]), 60);
        Paths.AssertSinglePathResponseDatagram(runtime, turn, original, data);
        AssertStayed(runtime, turn);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0584")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Permute()
    {
        Random random = new(578);
        for (int trial = 0; trial < 32; trial++)
        {
            using var runtime = Moved(out var original, out var peer);
            var packets = new byte[16][];
            for (int i = 0; i < packets.Length; i++)
            {
                packets[i] = Make(runtime, peer, i % 3 == 0 ? [0, 0, 0] : [1, 0, 0]);
            }

            int[] order = [.. Enumerable.Range(0, packets.Length), .. Enumerable.Range(0, packets.Length)];
            random.Shuffle(order);
            var expected = Next;
            int highest = -1;
            long ticks = 60;
            foreach (int i in order)
            {
                var path = (i & 1) == 0 ? original : Next;
                var before = expected;
                if (i % 3 != 0 && i > highest)
                {
                    highest = i;
                    expected = path;
                }

                var result = Receive(runtime, path, packets[i], ++ticks);
                Assert.Equal(expected, runtime.ActivePath!.Value.Identity);
                Assert.Equal(before != expected, result.Effects.Any(e => e is QuicConnectionPromoteActivePathEffect));
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0585")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task ActiveProbe()
    {
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath();
        var active = runtime.ActivePath!.Value.Identity;
        var peer = Peer(runtime);
        Paths.StartCandidatePath(runtime, Next, 30);
        Receive(runtime, Next, Make(runtime, peer, [1]), 40);
        Assert.True(runtime.CandidatePaths[Next].HasHighestNonProbingPacketNumber);
        Receive(runtime, active, Make(runtime, peer, [0, 0, 0]), 50);
        var send = await QuicPeerConnectionIdSelectionTestSupport.OpenOutboundStreamAndCaptureSingleSendAsync(runtime);
        Assert.Equal(Next, send.PathIdentity);
        Assert.Equal(active, runtime.ActivePath!.Value.Identity);
    }

    private static QuicConnectionRuntime Moved(out QuicConnectionPathIdentity original, out QuicHandshakeFlowCoordinator peer)
    {
        var runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath();
        original = runtime.ActivePath!.Value.Identity;
        Paths.StartCandidatePath(runtime, Next, 30);
        QuicPathMigrationRecoveryTestSupport.ValidatePath(runtime, Next, 40);
        Assert.Equal(Next, runtime.ActivePath!.Value.Identity);
        Assert.True(runtime.RecentlyValidatedPaths.ContainsKey(original));
        peer = Peer(runtime);
        return runtime;
    }

    private static QuicHandshakeFlowCoordinator Peer(QuicConnectionRuntime runtime)
    {
        QuicHandshakeFlowCoordinator peer = new(new byte[] { 0x0A, 0x0B, 0x0C });
        peer.ContinueApplicationSequence(runtime);
        return peer;
    }

    private static byte[] Make(QuicConnectionRuntime runtime, QuicHandshakeFlowCoordinator peer, byte[] frames)
    {
        Assert.True(peer.TryBuildProtectedApplicationDataPacket(frames,
            runtime.TlsState.OneRttOpenPacketProtectionMaterial!.Value, out var packet));
        return packet;
    }

    private static QuicConnectionTransitionResult Receive(
        QuicConnectionRuntime runtime, QuicConnectionPathIdentity path, byte[] bytes, long ticks)
    {
        var result = runtime.Transition(new QuicConnectionPacketReceivedEvent(ticks, path, bytes), ticks);
        Assert.Null(runtime.TerminalState);
        return result;
    }

    private static void AssertStayed(QuicConnectionRuntime runtime, QuicConnectionTransitionResult turn)
    {
        Assert.Equal(Next, runtime.ActivePath!.Value.Identity);
        Assert.DoesNotContain(turn.Effects, e => e is QuicConnectionPromoteActivePathEffect);
    }
}
