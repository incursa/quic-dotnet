// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-CRT-0029")]
public sealed class REQ_QUIC_CRT_0029
{
    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void DrainingDropsDeferredHandshakePackets()
    {
        using QuicConnectionRuntime runtime = QuicCrtLifecycleRequirementTestSupport.CreateRuntime(new(0));
        QuicConnectionPathIdentity path = new("203.0.113.41", RemotePort: 443);
        byte[] handshake = QuicS5P2PacketAssociationTestSupport.BuildHandshakeDatagram([0x30, 0x31]);
        runtime.Transition(new QuicConnectionPacketReceivedEvent(1, path, handshake), 1);
        Assert.Equal(1, runtime.BufferedEstablishmentHandshakePacketCount);

        QuicCrtLifecycleRequirementTestSupport.ReceivePeerClose(runtime);

        Assert.Equal(QuicConnectionPhase.Draining, runtime.Phase);
        Assert.Equal(0, runtime.BufferedEstablishmentHandshakePacketCount);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void DrainingDropsPathStateAndIgnoresValidation()
    {
        using QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState(), tlsRole: QuicTlsRole.Server);
        QuicConnectionPathIdentity original = new("203.0.113.40", RemotePort: 443);
        QuicConnectionPathIdentity other = original with { RemotePort = 8443 };
        QuicCrtLifecycleRequirementTestSupport.ObservePath(runtime, original);
        QuicCrtLifecycleRequirementTestSupport.ObservePath(runtime, other, 2);
        Assert.True(runtime.CandidatePaths.ContainsKey(other));

        QuicCrtLifecycleRequirementTestSupport.ReceivePeerClose(runtime, 3);
        Assert.Empty(runtime.CandidatePaths);
        Assert.Empty(runtime.RecentlyValidatedPaths);
        Assert.Null(runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.PathValidation));
        Assert.Empty(runtime.Transition(new QuicConnectionPathValidationSucceededEvent(4, other), 4).Effects);
        Assert.Empty(runtime.Transition(new QuicConnectionPathValidationFailedEvent(5, other, true), 5).Effects);
        Assert.Equal(QuicConnectionPhase.Draining, runtime.Phase);
        Assert.Null(runtime.ActivePath);
    }
}
