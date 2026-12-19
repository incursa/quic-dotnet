// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics;
using static Incursa.Quic.Tests.QuicPathMtuTestSupport;
using static Incursa.Quic.Tests.REQ_QUIC_RFC9000_S14P3_0001;
using Support = Incursa.Quic.Tests.QuicS8P2PathValidationTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0960
{
    private const QuicConnectionTimerKind Discovery = QuicConnectionTimerKind.PathMtuProbe;
    private static readonly long Interval = Stopwatch.Frequency * 600L;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0960")]
    [Requirement("REQ-QUIC-CRT-0964")]
    [Requirement("REQ-QUIC-CRT-0965")]
    [Requirement("REQ-QUIC-CRT-0967")]
    [Requirement("REQ-QUIC-CRT-0969")]
    [Requirement("REQ-QUIC-RFC9000-S14P3P2-0001")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void LocalRejectionStartsRaiseInterval()
    {
        using var runtime = CreateServer(out var peer);
        long reducedAt = ReduceConfirmedPath(runtime, peer);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        long next = reducedAt + Interval;
        Progress(runtime, peer, next - 1);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        Progress(runtime, peer, next);
        long sentAt = SendProbe(runtime);
        var reduced = runtime.ActivePath!.Value.MaximumDatagramSizeState;
        Assert.Equal(1200UL, reduced.MaximumDatagramSizeBytes);
        Assert.True(reduced.IsProvisional);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, sentAt + 1);
        var confirmed = runtime.ActivePath.Value.MaximumDatagramSizeState;
        Assert.Equal(1472UL, confirmed.MaximumDatagramSizeBytes);
        Assert.False(confirmed.IsProvisional);
        Progress(runtime, peer, sentAt + Interval + 1);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0961")]
    [Requirement("REQ-QUIC-CRT-0966")]
    [Requirement("REQ-QUIC-CRT-0967")]
    [Requirement("REQ-QUIC-CRT-0969")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void LostProbeCanBeRetried()
    {
        using var runtime = CreateServer(out var peer);
        StartDiscovery(runtime, peer);
        long sentAt = SendProbe(runtime);
        var probe = Assert.Single(runtime.SendRuntime.SentPackets.Values, p => p.IsPathProbe);
        ulong last = 0;
        for (int i = 0; i < 3; i++)
        {
            last = Reserve(runtime);
            runtime.TrackApplicationPacket(last, new byte[50], retransmittable: false);
        }

        Ack(runtime, peer, last, sentAt + 1);
        Assert.DoesNotContain(runtime.SendRuntime.SentPackets.Values, p => p.PacketNumber == probe.PacketNumber);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, sentAt + 2);
        Progress(runtime, peer, sentAt + Interval - 1);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        Progress(runtime, peer, sentAt + Interval);
        long retry = SendProbe(runtime);
        Ack(runtime, peer, probe.PacketNumber, retry + 1);
        Assert.Equal(1200UL, runtime.ActivePath!.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, retry + 2);
        Assert.Equal(1472UL, runtime.ActivePath.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0964")]
    [Requirement("REQ-QUIC-CRT-0965")]
    [Requirement("REQ-QUIC-RFC9000-S14P3P2-0001")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ControlAndDuplicateAcksDoNotStartSearch()
    {
        using var runtime = CreateServer(out var peer);
        long reduced = ReduceConfirmedPath(runtime, peer);
        ulong number = Progress(runtime, peer, reduced + 1);
        Ack(runtime, peer, number, reduced + Interval);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        runtime.TrackApplicationPacket(Reserve(runtime), new byte[50], retransmittable: false);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, reduced + Interval + 1);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        Progress(runtime, peer, reduced + Interval + 2);
        Assert.NotNull(runtime.TimerState.GetDueTicks(Discovery));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0972")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void RepeatProbeWaitsForFlightToDrain()
    {
        using var runtime = CreateServer(out var peer);
        long reduced = ReduceConfirmedPath(runtime, peer);
        Progress(runtime, peer, reduced + Interval);
        long attempted = DeferWhileBusy(runtime);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        AcknowledgeOutstandingApplicationPackets(runtime, peer, attempted + 1);
        Assert.True(SendProbe(runtime) > attempted);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0973")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void FeedbackCancelsPriorOpportunity()
    {
        using var runtime = CreateServer(out var peer);
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(1400));
        StartDiscovery(runtime, peer);
        long due = runtime.TimerState.GetDueTicks(Discovery)!.Value;
        ulong generation = runtime.TimerState.GetGeneration(Discovery);
        var rejection = new QuicConnectionLocalDatagramSizeRejectedEvent(
            due - 1, runtime.ActivePath!.Value.Identity, 1400);
        runtime.Transition(rejection, due - 1);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        var late = runtime.Transition(new QuicConnectionTimerExpiredEvent(due, Discovery, generation), due);
        Assert.Empty(late.Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.Equal(1200UL, runtime.ActivePath.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0974")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void NetworkReductionStartsRaiseInterval()
    {
        using var runtime = CreateServer(out var peer);
        StartDiscovery(runtime, peer);
        long sentAt = SendProbe(runtime);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, sentAt + 1);
        long reducedAt = sentAt + 10;
        NetworkReduction(runtime, reducedAt, 1300);
        Progress(runtime, peer, reducedAt + Interval - 1);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        Progress(runtime, peer, reducedAt + Interval);
        long retry = SendProbe(runtime);
        Assert.Equal(1300UL, runtime.ActivePath!.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, retry + 1);
        Assert.Equal(1472UL, runtime.ActivePath.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0973")]
    [Requirement("REQ-QUIC-CRT-0974")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ReductionDuringProbeIgnoresLateAck()
    {
        using var runtime = CreateServer(out var peer);
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(1400));
        StartDiscovery(runtime, peer);
        long sentAt = SendProbe(runtime);
        NetworkReduction(runtime, sentAt + 1, 1250);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, sentAt + 2);
        var state = runtime.ActivePath!.Value.MaximumDatagramSizeState;
        Assert.Equal(1250UL, state.MaximumDatagramSizeBytes);
        Assert.True(state.IsProvisional);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0960")]
    [Requirement("REQ-QUIC-CRT-0961")]
    [Requirement("REQ-QUIC-CRT-0962")]
    [Requirement("REQ-QUIC-CRT-0963")]
    [Requirement("REQ-QUIC-CRT-0971")]
    [Requirement("REQ-QUIC-RFC9000-S14P3P2-0001")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void RaiseDeadlineBoundaries()
    {
        var initial = QuicConnectionPathMaximumDatagramSizeState.CreateInitial();
        var random = new Random(963);
        long lastExact = long.MaxValue - Interval;
        var times = new[] { 0, 1, lastExact - 1, lastExact, lastExact + 1, long.MaxValue - 1, long.MaxValue }
            .Concat(Enumerable.Range(0, 256).Select(_ => random.NextInt64()));
        foreach (long now in times)
        {
            long expected = (long)Int128.Min((Int128)now + Interval, long.MaxValue);
            var attempted = initial.WithDiscoveryProbeSent(now);
            var reduced = initial.WithProvisionalMaximumDatagramSize(1200).DeferDiscovery(now);
            foreach (var path in new[] { attempted, reduced })
            {
                Assert.Equal(expected, path.NextDiscoveryTicks);
                Assert.False(path.IsDiscoveryDue(expected - 1));
                Assert.True(path.IsDiscoveryDue(expected));
                Assert.True(path.IsDiscoveryDue(long.MaxValue));
                Assert.True(initial.IsDiscoveryDue(now));
                Assert.Null(initial.NextDiscoveryTicks);
                foreach (ulong limit in new ulong[] { 1199, 1200, 1201, 1452, 1472, 65527 })
                {
                    var address = new QuicConnectionPathIdentity(now % 2 == 0 ? "192.0.2.1" : "2001:db8::1");
                    ulong target = QuicConnectionRuntime.GetPathMtuProbeSize(address, limit);
                    Assert.Equal(Math.Min(limit, now % 2 == 0 ? 1472UL : 1452UL), target);
                    Assert.Equal(limit > 1200, path.CanSend(target, isProbePacket: true));
                }
            }

            var confirmed = attempted.WithMaximumDatagramSize(1472);
            Assert.Null(confirmed.NextDiscoveryTicks);
            Assert.False(confirmed.IsDiscoveryDue(long.MaxValue));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0966")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void OutstandingDiscoveryBlocksAnotherAttempt()
    {
        using var runtime = CreateServer(out var peer);
        StartDiscovery(runtime, peer);
        long at = SendProbe(runtime);
        Assert.True(runtime.HasOutstandingPathMtuProbe);
        Progress(runtime, peer, at + Interval);
        Assert.True(runtime.HasOutstandingPathMtuProbe);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        AcknowledgeOutstandingApplicationPackets(runtime, peer, at + Interval + 1);
        Assert.False(runtime.HasOutstandingPathMtuProbe);
        Assert.Equal(1472UL, runtime.ActivePath!.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0962")]
    [Requirement("REQ-QUIC-CRT-0968")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void MigrationRetiresOldProbe()
    {
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath();
        var previous = runtime.ActivePath!.Value.Identity;
        ulong number = Reserve(runtime);
        runtime.TrackApplicationPacket(number, new byte[100], streamId: 0);
        QuicStreamLifecycleTestSupport.Receive(runtime, QuicS13AckPiggybackTestSupport.CreateAckFramePayload(number), 50);
        long at = SendProbe(runtime);
        var probe = Assert.Single(runtime.SendRuntime.SentPackets.Values, p => p.IsPathProbe);
        Assert.True(runtime.HasOutstandingPathMtuProbe);
        var candidate = new QuicConnectionPathIdentity("203.0.113.119", RemotePort: 443);
        Support.StartCandidatePath(runtime, candidate, at + 1);
        var response = runtime.CandidatePaths[candidate].Validation.ChallengePayload.ToArray();
        Support.ReceiveProtectedPathResponse(runtime, candidate, response, 0x61, at + 2);
        Assert.Equal(candidate, runtime.ActivePath.Value.Identity);
        Assert.False(runtime.HasOutstandingPathMtuProbe);
        Assert.Null(runtime.ActivePath.Value.MaximumDatagramSizeState.NextDiscoveryTicks);
        Assert.Equal(at + Interval, runtime.RecentlyValidatedPaths[previous].MaximumDatagramSizeState.NextDiscoveryTicks);
        QuicStreamLifecycleTestSupport.Receive(
            runtime, QuicS13AckPiggybackTestSupport.CreateAckFramePayload(probe.PacketNumber), at + 3);
        Assert.Equal(1200UL, runtime.ActivePath.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
        Assert.Equal(1200UL, runtime.RecentlyValidatedPaths[previous].MaximumDatagramSizeState.MaximumDatagramSizeBytes);
        Assert.Null(runtime.TerminalState);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-0975")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void TerminalTransitionRetiresProbe(bool dispose)
    {
        using var runtime = CreateServer(out var peer);
        StartDiscovery(runtime, peer);
        long at = SendProbe(runtime);
        Assert.True(runtime.HasOutstandingPathMtuProbe);
        if (dispose)
        {
            runtime.Dispose();
        }
        else
        {
            var close = new QuicConnectionCloseMetadata(QuicTransportErrorCode.ProtocolViolation, null, 0x1c, null);
            runtime.Transition(new QuicConnectionLocalCloseRequestedEvent(at + 1, close), at + 1);
            Assert.NotNull(runtime.TerminalState);
        }

        Assert.False(runtime.HasOutstandingPathMtuProbe);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
    }

    private static long ReduceConfirmedPath(QuicConnectionRuntime runtime, QuicHandshakeFlowCoordinator peer)
    {
        StartDiscovery(runtime, peer);
        long sentAt = SendProbe(runtime);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, sentAt + 1);
        Assert.Equal(1472UL, runtime.ActivePath!.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
        long at = sentAt + 10;
        runtime.Transition(new QuicConnectionLocalDatagramSizeRejectedEvent(at, runtime.ActivePath.Value.Identity, 1472), at);
        Assert.Equal(1200UL, runtime.ActivePath.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
        return at;
    }

    private static void NetworkReduction(QuicConnectionRuntime runtime, long at, ulong ceiling)
    {
        byte[] quote = QuicS14P2P1TestSupport.BuildQuotedInitialPacket(runtime);
        var feedback = new QuicConnectionIcmpMaximumDatagramSizeReductionEvent(at, runtime.ActivePath!.Value.Identity, quote, ceiling);
        Assert.True(runtime.Transition(feedback, at).StateChanged);
        Assert.Equal(ceiling, runtime.ActivePath.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
    }

    private static ulong Progress(QuicConnectionRuntime runtime, QuicHandshakeFlowCoordinator peer, long at)
    {
        ulong number = Reserve(runtime);
        runtime.TrackApplicationPacket(number, new byte[100], streamId: 0);
        Ack(runtime, peer, number, at);
        return number;
    }

    private static void Ack(QuicConnectionRuntime runtime, QuicHandshakeFlowCoordinator peer, ulong number, long at)
    {
        var frame = QuicFrameTestData.BuildAckFrame(QuicS19P3AckFrameTestSupport.CreateSinglePacketAckFrame(number));
        var packet = CreateProtectedPeerPacket(runtime, peer, frame);
        runtime.Transition(new QuicConnectionPacketReceivedEvent(at, runtime.ActivePath!.Value.Identity, packet), at);
        Assert.Null(runtime.TerminalState);
    }

    private static long SendProbe(QuicConnectionRuntime runtime)
    {
        long? due = runtime.TimerState.GetDueTicks(Discovery);
        Assert.NotNull(due);
        var sent = Fire(runtime, Discovery, due.Value);
        Assert.Single(sent.Effects.OfType<QuicConnectionSendDatagramEffect>(), e => e.Datagram.Length == 1472);
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        return due.Value;
    }
}
