// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

/// <workbench-requirements generated="true" source="workbench quality sync">
///   <workbench-requirement requirementId="RFC9000-S10-2-2-P2-S2-R01">After receiving a CONNECTION_CLOSE frame, an endpoint MUST NOT send any packets beyond the optional single reply before Draining.</workbench-requirement>
/// </workbench-requirements>
[Requirement("RFC9000-S10-2-2-P2-S2-R01")]
public sealed class REQ_QUIC_RFC9000_S10P2P2_0003
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task HostedReplyPrecedesDrainingAndIsNotRedispatched(bool shardHosted)
    {
        using QuicConnectionRuntime runtime = QuicPathMigrationRecoveryTestSupport.CreateServerRuntimeWithConfirmedHandshakeAndActivePath(Path);
        using QuicConnectionRuntimeShard shard = new(0, new QuicCrtLifecycleClock(10), suppressHostedTimerEffectObjects: true);
        using CancellationTokenSource stop = new(TimeSpan.FromSeconds(10));
        List<QuicConnectionPhase> sendPhases = [];
        List<QuicConnectionTransitionResult> transitions = [];
        TaskCompletionSource completed = new(TaskCreationOptions.RunContinuationsAsynchronously);

        void OnEffect(QuicConnectionEffect effect)
        {
            if (effect is QuicConnectionSendDatagramEffect send)
            {
                sendPhases.Add(runtime.Phase);
                QuicPeerCloseTestSupport.AssertProtectedReply(runtime, send);
            }
        }

        void OnTransition(QuicConnectionTransitionResult result)
        {
            transitions.Add(result);
            if (transitions.Count == 2)
            {
                completed.TrySetResult();
            }
        }

        QuicConnectionPacketReceivedEvent packet = CreatePeerPacket(runtime, 1);
        Task consumer = shardHosted
            ? shard.RunAsync((_, result) => OnTransition(result), (_, effect) => OnEffect(effect), stop.Token)
            : runtime.RunAsync(OnTransition, OnEffect, stop.Token);
        try
        {
            for (int i = 0; i < 2; i++)
            {
                Assert.True(shardHosted
                    ? shard.TryPostPacketReceived(new QuicConnectionHandle(41), runtime,
                        new QuicConnectionPacketReceivedContext(packet), null, default)
                    : runtime.TryPostNetworkEvent(packet));
            }

            await Task.WhenAny(completed.Task, consumer).WaitAsync(stop.Token);
        }
        finally
        {
            stop.Cancel();
            await consumer;
        }

        Assert.Equal([QuicConnectionPhase.Active], sendPhases);
        Assert.Equal(2, transitions.Count);
        Assert.All(transitions, result =>
        {
            Assert.Equal(QuicConnectionPhase.Draining, result.CurrentPhase);
            Assert.DoesNotContain(result.Effects, effect => effect is QuicConnectionSendDatagramEffect);
        });
        Assert.NotNull(runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.DrainLifetime));
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void UnconfirmedPeerCloseDrainsWithoutAnyReply()
    {
        using QuicConnectionRuntime runtime = QuicPathMigrationRecoveryTestSupport.CreateRuntimeWithOneRttKeysAndCommittedPeerTransportParameters(
            Path, new QuicTransportParameters { InitialSourceConnectionId = [0x14, 0x15, 0x16, 0x17] });
        Assert.False(runtime.HandshakeConfirmed);
        Assert.True(runtime.TlsState.OneRttKeysAvailable);
        QuicConnectionTransitionResult result = runtime.Transition(
            new QuicConnectionConnectionCloseFrameReceivedEvent(10, QuicPathMigrationRecoveryTestSupport.CreateConnectionCloseMetadata()), 10);
        Assert.Equal(QuicConnectionPhase.Draining, runtime.Phase);
        Assert.DoesNotContain(result.Effects, effect => effect is QuicConnectionSendDatagramEffect);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task FailedReplyStillEntersDraining()
    {
        using QuicConnectionRuntime runtime = QuicPathMigrationRecoveryTestSupport.CreateServerRuntimeWithConfirmedHandshakeAndActivePath(Path);
        using QuicConnectionRuntimeShard shard = new(0, new QuicCrtLifecycleClock(10));
        using CancellationTokenSource stop = new(TimeSpan.FromSeconds(5));
        IOException failure = new("Test sender failed");
        Task consumer = shard.RunAsync(null, (_, effect) =>
        {
            if (effect is QuicConnectionSendDatagramEffect)
            {
                Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
                throw failure;
            }
        }, stop.Token);
        Assert.True(shard.TryPost(new QuicConnectionHandle(42), runtime, CreatePeerPacket(runtime, 0)));
        Assert.Same(failure, await Assert.ThrowsAsync<IOException>(() => consumer));
        Assert.Same(failure, await Assert.ThrowsAsync<IOException>(() => shard.DisposeAsync().AsTask()));
        Assert.Equal(QuicConnectionPhase.Draining, runtime.Phase);
        Assert.NotNull(runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.DrainLifetime));
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Fuzz_PeerCloseSuppressesQueuedResponsesAndLaterPackets()
    {
        Random random = new(1022);
        for (int i = 0; i < 24; i++)
        {
            // Give every queued path response its full padding budget so the
            // final reply stays eligible even when the inline list overflows.
            using QuicConnectionRuntime runtime = QuicPathMigrationRecoveryTestSupport.CreateServerRuntimeWithConfirmedHandshakeAndActivePath(
                Path, receivedBytes: 16 * 1024);
            QuicConnectionPacketReceivedEvent packet = CreatePeerPacket(runtime, i == 0 ? 0 : random.Next(1, 12));
            QuicConnectionTransitionResult first = runtime.Transition(packet, 10);
            Assert.Equal(QuicConnectionPhase.Draining, first.CurrentPhase);
            QuicConnectionSendDatagramEffect send = Assert.Single(first.Effects.OfType<QuicConnectionSendDatagramEffect>());
            QuicPeerCloseTestSupport.AssertProtectedReply(runtime, send);
            Assert.True(Array.IndexOf(first.Effects, send) < Array.FindIndex(first.Effects,
                effect => effect is QuicConnectionNotifyStreamsOfTerminalStateEffect));
            long? due = runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.DrainLifetime);
            int duplicates = random.Next(1, 9);
            for (int j = 0; j < duplicates; j++)
            {
                QuicConnectionTransitionResult later = runtime.Transition(packet, 11 + j);
                Assert.DoesNotContain(later.Effects, effect => effect is QuicConnectionSendDatagramEffect);
                Assert.Equal(due, runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.DrainLifetime));
            }
        }
    }

    private static readonly QuicConnectionPathIdentity Path = new("203.0.113.80", RemotePort: 443);

    private static QuicConnectionPacketReceivedEvent CreatePeerPacket(QuicConnectionRuntime runtime, int challenges)
    {
        // PATH_CHALLENGE ordinarily queues a response before the next frame is processed.
        List<byte> payload = [];
        for (int i = 0; i < challenges; i++)
        {
            payload.AddRange([0x1a, 0, 1, 2, 3, 4, 5, 6, (byte)i]);
        }

        payload.AddRange(QuicFrameTestData.BuildConnectionCloseFrame(
            new QuicConnectionCloseFrame(QuicTransportErrorCode.ProtocolViolation, triggeringFrameType: 0x1c, [])));
        QuicHandshakeFlowCoordinator peer = new(runtime.CurrentPeerDestinationConnectionId);
        Assert.True(peer.TryBuildProtectedApplicationDataPacket(
            payload.ToArray(), runtime.TlsState.OneRttOpenPacketProtectionMaterial!.Value,
            keyPhase: false, out byte[] packet));
        return new QuicConnectionPacketReceivedEvent(10, Path, packet);
    }
}
