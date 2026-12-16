// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0485
{
    private const QuicConnectionTimerKind Idle = QuicConnectionTimerKind.IdleTimeout;
    private static readonly QuicConnectionPathIdentity Path = new("192.0.2.31", RemotePort: 443);

    private static QuicConnectionRuntime Active()
    {
        var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(
            new FakeMonotonicClock(0));
        Arm(runtime);
        return runtime;
    }

    private static void Arm(QuicConnectionRuntime runtime)
    {
        runtime.Transition(new QuicConnectionTransportParametersCommittedEvent(
            100, runtime.TransportFlags, 30_000_000, 30_000_000), 100);
        Assert.NotNull(runtime.TimerState.GetDueTicks(Idle));
    }

    private static byte[] Packet(QuicConnectionRuntime runtime)
    {
        QuicHandshakeFlowCoordinator peer = new(new byte[] { 0x0A, 0x0B, 0x0C });
        peer.ContinueApplicationSequence(runtime);
        Assert.True(peer.TryBuildProtectedApplicationDataPacket(
            new byte[24], runtime.TlsState.OneRttOpenPacketProtectionMaterial!.Value, out var bytes));
        return bytes;
    }

    private static QuicConnectionTransitionResult Receive(QuicConnectionRuntime runtime, byte[] packet, long now)
        => runtime.Transition(new QuicConnectionPacketReceivedEvent(10, runtime.ActivePath?.Identity ?? Path, packet), now);

    private static (ulong Restart, long? Due, ulong Generation) Snapshot(QuicConnectionRuntime runtime)
        => (runtime.IdleTimeoutState!.IdleTimerRestartAtMicros,
            runtime.TimerState.GetDueTicks(Idle), runtime.TimerState.GetGeneration(Idle));

    [Fact]
    [Requirement("REQ-QUIC-CRT-0485")]
    [Requirement("REQ-QUIC-CRT-0056")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Discarded()
    {
        using var runtime = Active();
        var before = Snapshot(runtime);
        var packet = Packet(runtime);
        foreach (int length in new[] { 0, 1, 2, 4, 7, 12, 19, packet.Length - 1 })
        {
            Receive(runtime, packet[..length], 10_000 + length * 100);
            Assert.Equal(before, Snapshot(runtime));
        }

        for (int bit = 0; bit < 8; bit++)
        {
            byte[] invalid = packet.ToArray();
            invalid[^1] ^= (byte)(1 << bit);
            var result = Receive(runtime, invalid, 20_000 + bit * 100);
            Assert.DoesNotContain(result.Effects, e => e is QuicConnectionArmTimerEffect { TimerKind: Idle });
            Assert.Equal(before, Snapshot(runtime));
        }

        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0486")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Duplicates()
    {
        using var runtime = Active();
        var packet = Packet(runtime);
        Receive(runtime, packet, 20_000);
        var accepted = Snapshot(runtime);
        Assert.Equal(runtime.GetElapsedMicros(20_000), accepted.Restart);
        Receive(runtime, packet, 40_000);
        Assert.Equal(accepted, Snapshot(runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0487")]
    [Requirement("RFC9000-S10-1-P3-S1-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Accepted()
    {
        using var runtime = Active();
        var before = Snapshot(runtime);
        var result = Receive(runtime, Packet(runtime), 80_000);
        var after = Snapshot(runtime);
        Assert.Equal(runtime.GetElapsedMicros(80_000), after.Restart);
        Assert.True(after.Due > before.Due);
        var arm = Assert.Single(result.Effects.OfType<QuicConnectionArmTimerEffect>(), e => e.TimerKind == Idle);
        Assert.Equal(after.Due, arm.Priority.DueTicks);
        Assert.Equal(after.Generation, arm.Generation);
        Assert.True(after.Generation > before.Generation);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0488")]
    [Requirement("REQ-QUIC-CRT-0489")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Deferred()
    {
        using var runtime = new QuicConnectionRuntime(QuicConnectionStreamStateTestHelpers.CreateState(),
            new FakeMonotonicClock(0), tlsRole: QuicTlsRole.Client);
        byte[] local = [1, 2, 3, 4];
        byte[] remote = [11, 12, 13, 14, 15, 16, 17, 18];
        Assert.True(runtime.TryConfigureInitialPacketProtection(remote));
        Assert.True(runtime.TrySetHandshakeSourceConnectionId(local));
        Assert.True(runtime.TrySetHandshakeDestinationConnectionId(remote));
        Arm(runtime);
        var before = Snapshot(runtime);
        var keys = QuicS17P2P3TestSupport.CreatePacketProtectionMaterial(QuicTlsEncryptionLevel.OneRtt);
        QuicHandshakeFlowCoordinator sender = new(local, remote);
        Assert.True(sender.TryBuildProtectedApplicationDataPacket([1, 0, 0, 0], keys, false, out var packet));
        Receive(runtime, packet, 10_000);
        Assert.Equal(1, runtime.DeferredApplicationPacketCount);
        Assert.Equal(before, Snapshot(runtime));
        runtime.TlsState.SetPeerFinishedVerifiedForTests(true);
        runtime.Transition(new QuicConnectionTlsStateUpdatedEvent(20_000,
            new(QuicTlsUpdateKind.KeysAvailable, QuicTlsEncryptionLevel.OneRtt)), 20_000);
        var replay = runtime.Transition(new QuicConnectionTlsStateUpdatedEvent(40_000,
            new(QuicTlsUpdateKind.OneRttOpenPacketProtectionMaterialAvailable, PacketProtectionMaterial: keys)), 40_000);
        Assert.Equal(0, runtime.DeferredApplicationPacketCount);
        var after = Snapshot(runtime);
        Assert.Equal(runtime.GetElapsedMicros(40_000), after.Restart);
        Assert.True(after.Due > before.Due);
        Assert.Contains(replay.Effects, e => e is QuicConnectionArmTimerEffect arm
            && arm.TimerKind == Idle && arm.Generation == after.Generation && arm.Priority.DueTicks == after.Due);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0490")]
    [Requirement("RFC9000-S10-1-P3-S2-R01")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void SendAllowance()
    {
        using var runtime = Active();
        var idle = runtime.IdleTimeoutState!;
        Receive(runtime, Packet(runtime), 10_000);
        Assert.False(idle.HasAckElicitingPacketBeenSentSinceLastPeerPacket);
        idle.RecordAckElicitingPacketSent(runtime.GetElapsedMicros(20_000));
        byte[] damaged = Packet(runtime);
        damaged[^1] ^= 1;
        Receive(runtime, damaged, 30_000);
        idle.RecordAckElicitingPacketSent(runtime.GetElapsedMicros(40_000));
        Assert.Equal(runtime.GetElapsedMicros(20_000), idle.IdleTimerRestartAtMicros);
        Receive(runtime, Packet(runtime), 50_000);
        idle.RecordAckElicitingPacketSent(runtime.GetElapsedMicros(60_000));
        Assert.Equal(runtime.GetElapsedMicros(60_000), idle.IdleTimerRestartAtMicros);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0491")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Expires()
    {
        using var runtime = Active();
        var before = Snapshot(runtime);
        var deadline = before.Due!.Value;
        Receive(runtime, [], deadline - 100);
        var expired = runtime.Transition(new QuicConnectionTimerExpiredEvent(deadline, Idle, before.Generation), deadline);
        Assert.Equal(QuicConnectionPhase.Discarded, expired.CurrentPhase);
        Assert.Equal(QuicConnectionCloseOrigin.IdleTimeout, runtime.TerminalState?.Origin);
        Assert.Empty(expired.Effects.OfType<QuicConnectionSendDatagramEffect>());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0492")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Coalesced()
    {
        byte[] destination = QuicS17P2P3TestSupport.InitialDestinationConnectionId;
        byte[] source = QuicS17P2P3TestSupport.InitialSourceConnectionId;
        using var runtime = new QuicConnectionRuntime(QuicConnectionStreamStateTestHelpers.CreateState(),
            new FakeMonotonicClock(0), tlsRole: QuicTlsRole.Client);
        Assert.True(runtime.TryConfigureInitialPacketProtection(destination));
        Assert.True(runtime.TrySetHandshakeSourceConnectionId(destination));
        Arm(runtime);
        var sender = new QuicHandshakeFlowCoordinator(destination, source);
        Assert.True(QuicInitialPacketProtection.TryCreate(QuicTlsRole.Server, destination, out var keys));
        Assert.True(sender.TryBuildProtectedInitialControlPacket([1, 0, 0, 0], destination, [], keys, out _, out var packet));
        byte[] invalid = packet.ToArray();
        invalid[^1] ^= 1;
        Receive(runtime, [.. invalid, .. packet], 20_000);
        Assert.Equal(1UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Initial));
        var first = Snapshot(runtime);
        Assert.Equal(runtime.GetElapsedMicros(20_000), first.Restart);
        Receive(runtime, [.. packet, .. invalid], 40_000);
        Assert.Equal(first, Snapshot(runtime));
    }
}
