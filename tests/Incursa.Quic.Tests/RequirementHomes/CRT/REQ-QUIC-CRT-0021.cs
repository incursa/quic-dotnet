// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-CRT-0021")]
public sealed class REQ_QUIC_CRT_0021
{
    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ConnectionMovesThroughAllFivePhases()
    {
        using QuicConnectionRuntime runtime = QuicCrtLifecycleRequirementTestSupport.CreateRuntime(new(0));
        Assert.Equal(QuicConnectionPhase.Establishing, runtime.Phase);
        runtime.Transition(new QuicConnectionPeerHandshakeTranscriptCompletedEvent(1), 1);
        Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
        QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(runtime);
        Assert.Equal(QuicConnectionPhase.Closing, runtime.Phase);
        long deadline = runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.CloseLifetime)!.Value;
        QuicCrtLifecycleRequirementTestSupport.ReceivePeerClose(runtime, 3);
        Assert.Equal(QuicConnectionPhase.Draining, runtime.Phase);
        Assert.Equal(deadline, runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.DrainLifetime));
        QuicCrtLifecycleRequirementTestSupport.ExpireDrainLifetime(runtime);
        Assert.Equal(QuicConnectionPhase.Discarded, runtime.Phase);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Fuzz_LateInputsCannotReviveTerminalPhases()
    {
        Random random = new(2101);
        QuicConnectionPathIdentity path = new("203.0.113.11", RemotePort: 443);
        for (int i = 0; i < 48; i++)
        {
            using QuicConnectionRuntime runtime = QuicCrtLifecycleRequirementTestSupport.CreateRuntime(new(0));
            QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(runtime);
            if (i % 3 == 1)
            {
                QuicCrtLifecycleRequirementTestSupport.ReceivePeerClose(runtime, 3);
            }
            else if (i % 3 == 2)
            {
                QuicCrtLifecycleRequirementTestSupport.ExpireCloseLifetime(runtime);
            }

            var terminal = runtime.TerminalState;
            var timers = runtime.TimerState;
            var flags = runtime.TransportFlags;
            long now = terminal!.Value.EnteredAtTicks + 1;
            QuicConnectionEvent[] late =
            [
                new QuicConnectionPeerHandshakeTranscriptCompletedEvent(now),
                new QuicConnectionPathValidationSucceededEvent(now, path),
                new QuicConnectionPathValidationFailedEvent(now, path, true),
                new QuicConnectionTransportParametersCommittedEvent(now, QuicConnectionTransportState.DisableActiveMigration),
                new QuicConnectionTlsStateUpdatedEvent(now, new QuicTlsStateUpdate(QuicTlsUpdateKind.PeerHandshakeTranscriptCompleted)),
                new QuicConnectionCryptoFrameReceivedEvent(now, QuicTlsEncryptionLevel.Handshake, 0, new byte[] { 1 }),
            ];
            random.Shuffle(late);
            foreach (QuicConnectionEvent input in late)
            {
                QuicConnectionTransitionResult result = runtime.Transition(input, now);
                Assert.False(result.StateChanged);
                Assert.Empty(result.Effects);
                Assert.Equal(terminal, runtime.TerminalState);
                Assert.Equal(terminal.Value.Phase, runtime.Phase);
                Assert.Equal(timers, runtime.TimerState);
                Assert.Equal(flags, runtime.TransportFlags);
                Assert.False(runtime.PeerHandshakeTranscriptCompleted);
            }
        }
    }
}
