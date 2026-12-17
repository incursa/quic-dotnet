// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics;
using Application = Incursa.Quic.Tests.QuicS13AckPiggybackTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0648
{
    private const QuicConnectionTimerKind Timer = QuicConnectionTimerKind.KeepAlive;
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;
    private static readonly TimeSpan Interval = TimeSpan.FromMilliseconds(50);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0648")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Disabled()
    {
        Assert.Equal(Timeout.InfiniteTimeSpan, new QuicClientConnectionOptions().KeepAliveInterval);
        Assert.Equal(Timeout.InfiniteTimeSpan, new QuicServerConnectionOptions().KeepAliveInterval);
        foreach (var value in new[] { TimeSpan.Zero, Timeout.InfiniteTimeSpan })
        {
            using var runtime = Active(value);
            Assert.Null(runtime.TimerState.GetDueTicks(Timer));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0649")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Invalid()
    {
        QuicConnectionOptions[] settings = [new QuicClientConnectionOptions(), new QuicServerConnectionOptions()];
        foreach (var options in settings)
        {
            options.KeepAliveInterval = Interval;
            foreach (var invalid in new[] { TimeSpan.MinValue, TimeSpan.FromTicks(-1), TimeSpan.FromSeconds(-1) })
            {
                Assert.Throws<ArgumentOutOfRangeException>(() => options.KeepAliveInterval = invalid);
                Assert.Equal(Interval, options.KeepAliveInterval);
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0650")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Confirmed()
    {
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath();
        runtime.ConfigureKeepAlive(TimeSpan.FromTicks(1));
        runtime.RecomputeLifecycleTimerEffects();
        Assert.Null(runtime.TimerState.GetDueTicks(Timer));
        QuicPostHandshakeTicketTestSupport.ReceiveProtectedHandshakeDonePacket(runtime, observedAtTicks: 9);
        Assert.True(runtime.HandshakeConfirmed);
        Assert.Equal(9 + ((Stopwatch.Frequency + 999) / 1000), Due(runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0651")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Roles()
    {
        var selected = new QuicServerConnectionOptions();
        var returned = new QuicServerConnectionOptions { KeepAliveInterval = Interval };
        QuicListenerHost.ApplyReturnedOptions(selected, returned);
        returned.KeepAliveInterval = TimeSpan.Zero;
        using var first = Active(selected.KeepAliveInterval);
        using var other = Active(TimeSpan.FromMilliseconds(100));
        selected.KeepAliveInterval = TimeSpan.Zero;
        Assert.Equal(Stopwatch.Frequency / 20, Due(other) - Due(first));
        Assert.Single(Sends(Fire(first, Due(first))));
        Assert.Empty(Sends(Fire(other, Due(first) - (Stopwatch.Frequency / 20))));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0652")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Activity()
    {
        using var runtime = Active();
        long original = Due(runtime);
        long activity = original - 1;
        Receive(runtime, activity);
        Assert.Empty(Sends(Fire(runtime, original)));
        Assert.Equal(activity + (Stopwatch.Frequency / 20), Due(runtime));
        long second = Due(runtime);
        Assert.Single(Sends(Fire(runtime, second)));
        Assert.Equal(second + (Stopwatch.Frequency / 20), Due(runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0653")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Protected()
    {
        using var runtime = Active();
        var send = Assert.Single(Sends(Fire(runtime, Due(runtime))));
        Assert.Equal(runtime.ActivePath!.Value.Identity, send.PathIdentity);
        var payload = Application.OpenOutgoingApplicationPayload(runtime, send);
        if (QuicFrameCodec.TryParseAckFrame(payload, out QuicAckFrame ack, out int ackLength))
        {
            ack.Dispose();
            payload = payload[ackLength..];
        }

        Assert.True(QuicFrameCodec.TryParsePingFrame(payload, out int length));
        Assert.All(payload.Skip(length), b => Assert.Equal((byte)0, b));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0654")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Flight()
    {
        using var runtime = Active();
        var send = Assert.Single(Sends(Fire(runtime, Due(runtime))));
        var tracked = Application.FindTrackedPacket(runtime, send.Datagram);
        Assert.Equal(App, tracked.Key.PacketNumberSpace);
        Assert.True(tracked.Value.AckEliciting);
        Assert.False(tracked.Value.ProbePacket);
        Assert.False(tracked.Value.IsPathProbe);
        Assert.False(tracked.Value.Retransmittable);
        Assert.True(tracked.Value.PlaintextPayload.IsEmpty);
        Assert.NotNull(runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.Recovery));
        Assert.True(runtime.SendRuntime.TryRegisterLoss(App, tracked.Key.PacketNumber));
        Assert.Equal(0, runtime.SendRuntime.PendingRetransmissionCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0655")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Blocked()
    {
        using var runtime = Active();
        var sender = runtime.SendRuntime;
        sender.TrackSentPacket(new(App, 41, sender.FlowController.CongestionControlState.CongestionWindowBytes,
            10, Retransmittable: false));
        long due = Due(runtime);
        ulong number = runtime.HandshakeFlowCoordinator.NextApplicationPacketNumber;
        Assert.Empty(Sends(Fire(runtime, due)));
        Assert.Equal(number, runtime.HandshakeFlowCoordinator.NextApplicationPacketNumber);
        Assert.True(Due(runtime) > due);
        Assert.True(sender.TryRegisterLoss(App, 41));
        Assert.Single(Sends(Fire(runtime, Due(runtime))));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0656")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Stale()
    {
        using var runtime = Active();
        long due = Due(runtime);
        ulong generation = runtime.TimerState.GetGeneration(Timer);
        Assert.Empty(Sends(Fire(runtime, due - 1)));
        Assert.Equal(generation, runtime.TimerState.GetGeneration(Timer));
        Assert.Single(Sends(Fire(runtime, due)));
        long next = Due(runtime);
        Assert.Empty(Sends(Fire(runtime, due, generation)));
        Assert.Empty(Sends(Fire(runtime, next, generation)));
        Assert.Equal(next, Due(runtime));
        Assert.Single(Sends(Fire(runtime, next)));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0657")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Idle()
    {
        using var runtime = Active();
        ConfigureIdle(runtime);
        var expiry = Fire(runtime, runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.IdleTimeout)!.Value);
        Assert.Empty(Sends(expiry));
        Assert.Equal(QuicConnectionCloseOrigin.IdleTimeout, runtime.TerminalState?.Origin);
        Assert.Null(runtime.TimerState.GetDueTicks(Timer));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0658")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Unanswered()
    {
        using var runtime = Active();
        ConfigureIdle(runtime);
        Receive(runtime, 200);
        Assert.Empty(Sends(Fire(runtime, Due(runtime))));
        Assert.Single(Sends(Fire(runtime, Due(runtime))));
        var idle = runtime.IdleTimeoutState!;
        long due = runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.IdleTimeout)!.Value;
        ulong restart = idle.IdleTimerRestartAtMicros;
        Assert.True(idle.HasAckElicitingPacketBeenSentSinceLastPeerPacket);
        Assert.Single(Sends(Fire(runtime, Due(runtime))));
        Assert.Equal(restart, idle.IdleTimerRestartAtMicros);
        Assert.Equal(due, runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.IdleTimeout));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0659")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Terminal()
    {
        using var runtime = Active();
        long due = Due(runtime);
        ulong generation = runtime.TimerState.GetGeneration(Timer);
        runtime.Transition(new QuicConnectionLocalCloseRequestedEvent(30,
            QuicCrtLifecycleRequirementTestSupport.CreateLocalClose()), 30);
        Assert.Null(runtime.TimerState.GetDueTicks(Timer));
        Assert.Empty(Sends(Fire(runtime, due, generation)));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0660")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void TimeBounds()
    {
        using var runtime = Active();
        ConfigureIdle(runtime);
        var random = new Random(660);
        for (int i = 0; i < 64; i++)
        {
            long due = Due(runtime);
            var ticks = due + random.NextInt64(1, Stopwatch.Frequency / 4);
            var send = Assert.Single(Sends(Fire(runtime, ticks)));
            Assert.True(Due(runtime) > ticks);
            var sent = Application.FindTrackedPacket(runtime, send.Datagram);
            Assert.True(runtime.SendRuntime.TryAcknowledgePacket(App, sent.Key.PacketNumber, handshakeConfirmed: true));
        }

        using var distant = Active(TimeSpan.MaxValue);
        Assert.Equal(long.MaxValue, Due(distant));
        Assert.Empty(Sends(Fire(distant, long.MaxValue - 1)));
    }

    private static QuicConnectionRuntime Active(TimeSpan? interval = null)
    {
        var runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath();
        runtime.ConfigureKeepAlive(interval ?? Interval);
        runtime.RecomputeLifecycleTimerEffects();
        return runtime;
    }

    private static void ConfigureIdle(QuicConnectionRuntime runtime)
        => runtime.Transition(new QuicConnectionTransportParametersCommittedEvent(
            100, runtime.TransportFlags, 30_000_000, 30_000_000), 100);

    private static void Receive(QuicConnectionRuntime runtime, long ticks)
    {
        QuicHandshakeFlowCoordinator peer = new(new byte[] { 0x0A, 0x0B, 0x0C });
        peer.ContinueApplicationSequence(runtime);
        Assert.True(peer.TryBuildProtectedApplicationDataPacket(
            new byte[24], runtime.TlsState.OneRttOpenPacketProtectionMaterial!.Value, out var packet));
        runtime.Transition(new QuicConnectionPacketReceivedEvent(ticks, runtime.ActivePath!.Value.Identity, packet), ticks);
    }

    private static long Due(QuicConnectionRuntime runtime) => runtime.TimerState.GetDueTicks(Timer)!.Value;

    private static QuicConnectionTransitionResult Fire(QuicConnectionRuntime runtime, long ticks, ulong? generation = null)
        => runtime.Transition(new QuicConnectionTimerExpiredEvent(
            ticks, Timer, generation ?? runtime.TimerState.GetGeneration(Timer)), ticks);

    private static IEnumerable<QuicConnectionSendDatagramEffect> Sends(QuicConnectionTransitionResult turn)
        => turn.Effects.OfType<QuicConnectionSendDatagramEffect>();
}
