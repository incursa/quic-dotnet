// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0259
{
    private static readonly QuicConnectionPathIdentity Path = new("203.0.113.73", RemotePort: 443);
    private static readonly byte[] Destination = QuicS17P2P3TestSupport.InitialDestinationConnectionId;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0259")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task HostedCloseWithoutKeysEmitsNothing()
    {
        HostedCloseTestSupport host = new();
        await using QuicConnectionRuntimeShard shard = host.Shard;
        await using QuicConnection connection = host.Connection;
        QuicCrtLifecycleRequirementTestSupport.ObservePath(host.Runtime, Path);
        ulong before = host.Runtime.ActivePath!.Value.AmplificationState.SentPayloadBytes;
        int sends = 0;
        _ = shard.RunAsync(effectObserver: (_, effect) =>
        {
            if (effect is QuicConnectionSendDatagramEffect)
            {
                Interlocked.Increment(ref sends);
            }
        });
        await connection.CloseAsync(42).AsTask().WaitAsync(HostedCloseTestSupport.Timeout);
        Assert.Equal(QuicConnectionPhase.Closing, host.Runtime.Phase);
        Assert.Equal(0, sends);
        Assert.Equal(before, host.Runtime.ActivePath!.Value.AmplificationState.SentPayloadBytes);
        Assert.NotNull(host.Runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.CloseLifetime));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("REQ-QUIC-CRT-0260")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ClientInitialCloseUsesCurrentAttempt(bool retry)
    {
        using QuicConnectionRuntime runtime = Create(QuicTlsRole.Client);
        byte[] destination = retry ? [1, 3, 5, 7, 9, 11, 13, 15] : Destination;
        byte[] token = retry ? [4, 2, 1] : [];
        if (retry)
        {
            Assert.True(runtime.Transition(new QuicConnectionRetryReceivedEvent(2, destination, token), 2).StateChanged);
        }

        var result = runtime.Transition(new QuicConnectionLocalCloseRequestedEvent(3, new(null, 42, null, "private")), 3);
        var datagram = Assert.Single(result.Effects.OfType<QuicConnectionSendDatagramEffect>()).Datagram;
        Assert.True(datagram.Length >= 1200);
        Assert.True(QuicPacketParser.TryParseLongHeader(datagram.Span, out QuicLongHeaderPacket header));
        Assert.True(header.DestinationConnectionId.SequenceEqual(destination));
        Assert.True(QuicVariableLengthInteger.TryParse(header.VersionSpecificData, out ulong length, out int offset));
        Assert.Equal((ulong)token.Length, length);
        Assert.True(header.VersionSpecificData.Slice(offset, token.Length).SequenceEqual(token));
        Assert.True(QuicInitialPacketProtection.TryCreate(QuicTlsRole.Client, destination, out var keys));
        Assert.True(runtime.HandshakeFlowCoordinator.TryOpenOutboundInitialPacket(datagram.Span, keys,
            out var packet, out int start, out int count));
        Assert.True(QuicFrameCodec.TryParseConnectionCloseFrame(packet.AsSpan(start, count), out var frame, out _));
        Assert.False(frame.IsApplicationError);
        Assert.Equal((ulong)QuicTransportErrorCode.ApplicationError, frame.ErrorCode);
        Assert.True(frame.ReasonPhrase.IsEmpty);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0263")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void DiscardedInitialProtectionCannotBeRestored()
    {
        using QuicConnectionRuntime runtime = Create(QuicTlsRole.Client);
        runtime.Transition(new QuicConnectionTlsStateUpdatedEvent(2,
            new QuicTlsStateUpdate(QuicTlsUpdateKind.KeysDiscarded, QuicTlsEncryptionLevel.Initial)), 2);
        Assert.Null(runtime.InitialPacketProtection);
        Assert.False(runtime.TryConfigureInitialPacketProtection(Destination));
        Assert.False(runtime.Transition(new QuicConnectionRetryReceivedEvent(3, Destination, new byte[] { 1 }), 3).StateChanged);
        Assert.Empty(QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(runtime, 4).Effects.OfType<QuicConnectionSendDatagramEffect>());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("REQ-QUIC-CRT-0263")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void DelayedInitialCannotCloseServerAfterRetirement(bool retired)
    {
        using QuicConnectionRuntime server = Create(QuicTlsRole.Server);
        Assert.True(QuicInitialPacketProtection.TryCreate(QuicTlsRole.Client, Destination, out var keys));
        QuicHandshakeFlowCoordinator sender = new(Destination, QuicS17P2P3TestSupport.InitialSourceConnectionId);
        // Transport CONNECTION_CLOSE with NO_ERROR, no triggering frame and an empty reason.
        Assert.True(sender.TryBuildProtectedInitialControlPacket([0x1c, 0, 0, 0], Destination, [], keys, out _, out var packet));
        if (retired)
        {
            server.Transition(new QuicConnectionTlsStateUpdatedEvent(2,
                new QuicTlsStateUpdate(QuicTlsUpdateKind.KeysDiscarded, QuicTlsEncryptionLevel.Initial)), 2);
        }

        var previous = server.Phase;
        Assert.NotEqual(QuicConnectionPhase.Draining, previous);
        server.Transition(new QuicConnectionPacketReceivedEvent(3, Path, packet), 3);
        Assert.Equal(retired ? previous : QuicConnectionPhase.Draining, server.Phase);
        Assert.Equal(!retired, server.TryGetIncomingInitialPacketProtection(QuicVersionNegotiation.Version1, out _));
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(1200, true)]
    [Requirement("REQ-QUIC-CRT-0261")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ClientRetiresInitialOnHandshakeSend(int bytesReceived, bool canSend)
    {
        using QuicConnectionRuntime client = Create(QuicTlsRole.Client, bytesReceived);
        InstallHandshakeKeys(client, sending: true);
        var result = QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(client, 5);
        Assert.Equal(canSend, result.Effects.OfType<QuicConnectionSendDatagramEffect>().Any());
        Assert.Equal(canSend, client.InitialPacketProtection is null);
        if (canSend)
        {
            var send = Assert.Single(result.Effects.OfType<QuicConnectionSendDatagramEffect>());
            Assert.True(QuicPacketParser.TryGetPacketNumberSpace(send.Datagram.Span, out var space));
            Assert.Equal(QuicPacketNumberSpace.Handshake, space);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("REQ-QUIC-CRT-0261")]
    [Requirement("REQ-QUIC-CRT-0262")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ServerRetiresInitialOnSuccessfulHandshakeProcessing(bool server)
    {
        using QuicConnectionRuntime runtime = Create(server ? QuicTlsRole.Server : QuicTlsRole.Client);
        if (server)
        {
            Assert.True(runtime.TryConfigurePeerInitialPacketProtection(QuicVersionNegotiation.Version1, Destination));
        }

        var material = InstallHandshakeKeys(runtime, sending: false);
        QuicHandshakeFlowCoordinator sender = new(Destination, QuicS17P2P3TestSupport.InitialSourceConnectionId);
        Assert.True(sender.TryBuildProtectedHandshakeControlPacket([1, 0, 0, 0], material, out _, out var ping));
        byte[] corrupt = ping.ToArray();
        corrupt[^1] ^= 1;
        runtime.Transition(new QuicConnectionPacketReceivedEvent(4, Path, corrupt), 4);
        Assert.NotNull(runtime.InitialPacketProtection);
        Assert.Equal(server, runtime.PeerInitialPacketProtection is not null);
        runtime.Transition(new QuicConnectionPacketReceivedEvent(5, Path, ping), 5);
        Assert.Equal(server, runtime.InitialPacketProtection is null);
        Assert.Null(runtime.PeerInitialPacketProtection);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0262")]
    [Requirement("REQ-QUIC-CRT-0263")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ServerRetiresBothInitialVersionsTogether()
    {
        const uint original = QuicVersionNegotiation.Version1;
        const uint selected = QuicVersionNegotiation.Version2;
        using QuicConnectionRuntime server = new(QuicConnectionStreamStateTestHelpers.CreateState(),
            tlsRole: QuicTlsRole.Server, supportedVersions: new uint[] { selected, original });
        Assert.True(server.TryConfigurePeerInitialPacketProtection(original, Destination));
        Assert.True(server.TryConfigureInitialPacketProtection(selected, Destination));
        Assert.True(server.TryGetIncomingInitialPacketProtection(original, out var first));
        Assert.True(server.TryGetIncomingInitialPacketProtection(selected, out var second));
        Assert.Equal(original, first.Version);
        Assert.Equal(selected, second.Version);

        server.Transition(new QuicConnectionTlsStateUpdatedEvent(2,
            new QuicTlsStateUpdate(QuicTlsUpdateKind.KeysDiscarded, QuicTlsEncryptionLevel.Initial)), 2);
        Assert.False(server.TryGetIncomingInitialPacketProtection(original, out _));
        Assert.False(server.TryGetIncomingInitialPacketProtection(selected, out _));
        Assert.False(server.TryConfigurePeerInitialPacketProtection(original, Destination));
        Assert.False(server.TryConfigureInitialPacketProtection(selected, Destination));
    }

    [Fact]
    [Requirement("REQ-QUIC-RFC9000-S10P2P3-0003")]
    [Requirement("REQ-QUIC-RFC9000-S10P2P3-0005")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ServerCanStillSendHandshakeWhenPaddedInitialExceedsBudget()
    {
        using QuicConnectionRuntime server = Create(QuicTlsRole.Server, 100);
        Assert.True(server.TrySetHandshakeDestinationConnectionId(Destination));
        InstallHandshakeKeys(server, sending: true);
        var result = QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(server, 5);
        var send = Assert.Single(result.Effects.OfType<QuicConnectionSendDatagramEffect>());
        QuicProtectedCloseTestSupport.OpenFrame(server, send.Datagram);
        Assert.True(send.Datagram.Length <= 300);
        Assert.Equal((ulong)send.Datagram.Length, server.ActivePath!.Value.AmplificationState.SentPayloadBytes);
        Assert.NotNull(server.InitialPacketProtection);
    }

    private static QuicTlsPacketProtectionMaterial InstallHandshakeKeys(QuicConnectionRuntime runtime, bool sending)
    {
        Assert.True(QuicS12P3TestSupport.TryCreatePacketProtectionMaterial(
            QuicTlsEncryptionLevel.Handshake, out var keys));
        runtime.Transition(new QuicConnectionTlsStateUpdatedEvent(2,
            new QuicTlsStateUpdate(QuicTlsUpdateKind.KeysAvailable, QuicTlsEncryptionLevel.Handshake)), 2);
        var kind = sending ? QuicTlsUpdateKind.HandshakeProtectPacketProtectionMaterialAvailable
            : QuicTlsUpdateKind.HandshakeOpenPacketProtectionMaterialAvailable;
        Assert.True(runtime.Transition(new QuicConnectionTlsStateUpdatedEvent(3,
            new QuicTlsStateUpdate(kind, PacketProtectionMaterial: keys)), 3).StateChanged);
        return keys;
    }

    private static QuicConnectionRuntime Create(QuicTlsRole role, int size = 1200)
    {
        QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState(), tlsRole: role);
        Assert.True(runtime.TryConfigureInitialPacketProtection(Destination));
        Assert.True(runtime.TrySetHandshakeSourceConnectionId(QuicS17P2P3TestSupport.InitialSourceConnectionId));
        runtime.Transition(new QuicConnectionPacketReceivedEvent(1, Path, new byte[size]), 1);
        return runtime;
    }
}
