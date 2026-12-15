// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicS7P2ServerConnectionIdTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0270
{
    private const uint V1 = QuicVersionNegotiation.Version1;
    private const uint V2 = QuicVersionNegotiation.Version2;
    private static readonly byte[] Original = [1, 2, 3, 4, 5, 6, 7, 8];
    private static readonly byte[] Client = [11, 12, 13, 14];
    private static readonly byte[] Server = [21, 22, 23, 24];
    private static readonly byte[] Other = [31, 32, 33, 34];
    private static readonly byte[] Token = [41, 42, 43];
    private static readonly byte[] Ping = [1, 0, 0, 0];

    [Fact]
    [Requirement("REQ-QUIC-CRT-0270")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void MalformedTailPreservesEarlierReceipt()
    {
        using var runtime = NewClient();
        byte[] malformed = QuicHeaderTestData.BuildLongHeader(0x60, V1, Client, Server, [0xff, 255, 255, 255, 255, 255, 255, 255]);
        Receive(runtime, [.. Initial(), .. malformed, .. Initial(number: 1)]);
        Assert.Equal(1UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Initial));
        Receive(runtime, Initial(number: 1), 2);
        Assert.Equal(2UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Initial));
    }

    [Theory]
    [InlineData(V1, 0x60)]
    [InlineData(V2, 0x70)]
    [Requirement("REQ-QUIC-CRT-0271")]
    [Requirement("REQ-QUIC-RFC9000-0682")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void BoundedInvalidMemberDoesNotHideNextPacket(uint version, int handshakeBits)
    {
        using var runtime = NewClient(version);
        for (int mask = 0; mask < 4; mask++)
        {
            byte[] invalid = QuicHeaderTestData.BuildLongHeader((byte)(handshakeBits | mask), version, Client, Server, [1, 0]);
            Receive(runtime, [.. Initial(version, (ulong)(2 * mask)), .. invalid, .. Initial(version, (ulong)((2 * mask) + 1))], mask + 1);
            Assert.Equal((ulong)((2 * mask) + 2), runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Initial));
        }

        Assert.Equal(0, runtime.BufferedEstablishmentHandshakePacketCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0271")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void LeadingMemberRequiresAnExistingRoute()
    {
        using var runtime = NewClient();
        using var endpoint = new QuicConnectionRuntimeEndpoint(1);
        byte[] bad = QuicHeaderTestData.BuildLongHeader(0x63, V1, Client, Server, [1, 0]);
        byte[] datagram = [.. bad, .. Handshake(V1, Server)];
        Assert.Equal(QuicConnectionIngressDisposition.Malformed, endpoint.ReceiveDatagram(datagram, BootstrapPath).Disposition);
        var handle = endpoint.AllocateConnectionHandle();
        Assert.True(endpoint.TryRegisterConnection(handle, runtime));
        Assert.True(endpoint.TryRegisterConnectionId(handle, Client));
        Assert.Equal(QuicConnectionIngressDisposition.Malformed, endpoint.ReceiveDatagram(bad, BootstrapPath).Disposition);
        Assert.Equal(QuicConnectionIngressDisposition.RoutedToConnection, endpoint.ReceiveDatagram(datagram, BootstrapPath).Disposition);
        Receive(runtime, datagram);
        Assert.Equal(1, runtime.BufferedEstablishmentHandshakePacketCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0271")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void FuzzDatagramBoundsAndShortHeaderTails()
    {
        var random = new Random(270);
        foreach (uint version in new[] { V1, V2 })
        {
            byte[] packet = Initial(version);
            for (int length = 0; length < packet.Length; length++)
            {
                Assert.False(QuicPacketParser.TryGetPacketLength(packet.AsSpan(0, length), out int size));
                Assert.Equal(0, size);
                Assert.False(QuicPacketParser.TryGetDatagramMemberLength(packet.AsSpan(0, length), out size));
                Assert.Equal(0, size);
            }

            for (int i = 0; i < 256; i++)
            {
                byte[] tail = new byte[random.Next(1, 260)];
                random.NextBytes(tail);
                tail[0] = (byte)((tail[0] & 0x3f) | 0x40);
                byte[] datagram = [.. packet, .. tail, .. packet];
                Assert.True(QuicPacketParser.TryGetPacketLength(datagram, out int first));
                Assert.Equal(packet.Length, first);
                Assert.True(QuicPacketParser.TryGetPacketLength(datagram.AsSpan(first), out int last));
                Assert.Equal(datagram.Length - first, last);
                Assert.True(QuicPacketParser.TryGetDatagramMemberLength(datagram, out int member));
                Assert.Equal(first, member);
                Assert.True(QuicPacketParser.TryGetDatagramMemberLength(datagram.AsSpan(member), out member));
                Assert.Equal(last, member);
                tail[0] &= 0x3f;
                Assert.False(QuicPacketParser.TryGetDatagramMemberLength(tail, out _));
                Assert.True(QuicPacketParser.TryGetDatagramMemberLength(tail, out int greased, allowClearedFixedBit: true));
                Assert.Equal(tail.Length, greased);
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0272")]
    [Requirement("RFC9000-S6-2-P2-S2-R01")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void NegotiationRequiresBothEchoedIds()
    {
        using var runtime = NewClient();
        Assert.False(Negotiate(runtime, Other, Original).StateChanged);
        Assert.False(Negotiate(runtime, Client, Other).StateChanged);
        Assert.False(Negotiate(runtime, Client, Original, V1).StateChanged);
        Assert.Equal(QuicConnectionPhase.Establishing, runtime.Phase);
        Assert.True(Negotiate(runtime, Client, Original).StateChanged);
        Assert.Equal(QuicConnectionCloseOrigin.VersionNegotiation, runtime.TerminalState!.Value.Origin);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0273")]
    [Requirement("REQ-QUIC-RFC9000-S6P2-0001")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void FailedOpenDoesNotSuppressNegotiation()
    {
        using var runtime = NewClient();
        var packet = Initial();
        packet[^1] ^= 1;
        Receive(runtime, packet);
        Assert.Equal((ulong)packet.Length, runtime.ActivePath!.Value.AmplificationState.ReceivedPayloadBytes);
        Assert.True(Negotiate(runtime, Client, Original).StateChanged);
        Assert.Equal(QuicConnectionPhase.Discarded, runtime.Phase);
    }

    [Fact]
    [Requirement("RFC9000-S6-2-P2-S1-R01")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void NegotiationIgnoredAfterReceipt()
    {
        using var runtime = NewClient();
        Receive(runtime, Initial());
        Assert.False(Negotiate(runtime, Client, Original).StateChanged);
        Assert.Equal(QuicConnectionPhase.Establishing, runtime.Phase);
    }

    [Theory]
    [InlineData(V1, V2)]
    [InlineData(V2, V1)]
    [Requirement("REQ-QUIC-CRT-0274")]
    [Requirement("REQ-QUIC-CRT-0282")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void RetryIsBoundToVersionAndDestination(uint original, uint alternate)
    {
        using var runtime = NewClient(original, alternate);
        Assert.True(QuicRetryIntegrity.TryBuildRetryPacket(original, Original, Client, Server, Token, out var damaged));
        damaged[^1] ^= 1;
        Assert.False(runtime.Transition(new QuicConnectionRetryReceivedEvent(1, default, default, damaged), 1).StateChanged);
        Assert.False(Retry(runtime, alternate, Client).StateChanged);
        Assert.False(Retry(runtime, original, Other).StateChanged);
        Assert.True(Retry(runtime, original, Client).StateChanged);
        Assert.Equal(Server, runtime.CurrentPeerDestinationConnectionId.ToArray());
    }

    [Fact]
    [Requirement("RFC9000-S17-2-5-1-P2-S2-R01")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void RetryCannotReuseTheOriginalDestination()
    {
        using var runtime = NewClient();
        Assert.False(runtime.Transition(new QuicConnectionRetryReceivedEvent(1, Original, Token), 1).StateChanged);
        Assert.True(Retry(runtime, V1, Client).StateChanged);
    }

    [Theory]
    [InlineData(V1)]
    [InlineData(V2)]
    [Requirement("REQ-QUIC-CRT-0275")]
    [Requirement("RFC9000-S17-2-5-2-P1-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void RetryReplayUsesOriginalVersion(uint version)
    {
        using var runtime = CreateClientRuntime(Original, Client, supportedVersions: [version]);
        _ = BootstrapClient(runtime, Client);
        Receive(runtime, Handshake(version, Server));
        Assert.Equal(1, runtime.BufferedEstablishmentHandshakePacketCount);
        var retry = Retry(runtime, version, Client);
        Assert.True(retry.StateChanged);
        Assert.Equal(0, runtime.BufferedEstablishmentHandshakePacketCount);
        var replay = Assert.Single(retry.Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.True(QuicPacketParser.TryParseLongHeader(replay.Datagram.Span, out var header));
        Assert.Equal(version, header.Version);
        Assert.True(header.DestinationConnectionId.SequenceEqual(Server));
        Assert.True(header.SourceConnectionId.SequenceEqual(Client));
        Assert.True(header.VersionSpecificData.StartsWith([(byte)Token.Length, .. Token]));
        Assert.False(Retry(runtime, version, Client).StateChanged);
        Assert.False(Negotiate(runtime, Client, Original).StateChanged);
    }

    [Fact]
    [Requirement("RFC9000-S17-2-5-2-P1-S1-R01")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void LateRetryDoesNotResetHistory()
    {
        using var runtime = NewClient();
        Receive(runtime, Initial());
        Assert.False(Retry(runtime, V1, Client).StateChanged);
        Assert.Equal(1UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Initial));
    }

    [Theory]
    [InlineData(V1, V2)]
    [InlineData(V2, V1)]
    [Requirement("REQ-QUIC-CRT-0276")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void CompatibleSelectionRequiresAnAcceptedPacket(uint original, uint alternate)
    {
        using var runtime = NewClient(original, alternate);
        var initialProtection = runtime.InitialPacketProtection;
        byte[] damaged = Initial(alternate);
        damaged[^1] ^= 1;
        Receive(runtime, damaged);
        Assert.Same(initialProtection, runtime.InitialPacketProtection);
        Assert.Equal(original, runtime.VersionProfile.SelectedVersion);
        Receive(runtime, Initial(original), 2);
        Receive(runtime, Initial(alternate, 1, source: Other), 3);
        Assert.Equal(original, runtime.VersionProfile.SelectedVersion);
        Receive(runtime, Initial(alternate, 1), 4);
        Assert.Equal(alternate, runtime.VersionProfile.SelectedVersion);
        Assert.Equal(2UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Initial));
        Receive(runtime, Initial(original, 2), 5);
        Assert.Equal(alternate, runtime.VersionProfile.SelectedVersion);
        Assert.Equal(2UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Initial));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0277")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void OriginalCryptoPinsVersion()
    {
        using var runtime = NewClient(V1, V2);
        byte[] fragment = QuicFrameTestData.BuildCryptoFrame(new QuicCryptoFrame(1, new byte[] { 0x02 }));
        Receive(runtime, Initial(payload: fragment));
        Assert.Equal(1UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Initial));
        Receive(runtime, Initial(V2, 1), 2);
        Assert.Equal(V1, runtime.VersionProfile.SelectedVersion);
        Assert.Equal(1UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Initial));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0278")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void WrongVersionHandshakeDoesNotAdvanceHistory()
    {
        using var runtime = NewClient(V1, V2);
        Receive(runtime, Initial(V2));
        InstallKeys(runtime);
        Receive(runtime, Handshake(V1, Server), 4);
        Assert.Equal(V2, runtime.VersionProfile.SelectedVersion);
        Assert.Equal(0UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Handshake));
        Receive(runtime, Handshake(V2, Server), 5);
        Assert.Equal(1UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Handshake));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0279")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void CompatibleSelectionAfterRetryUsesRetryKeys()
    {
        using var runtime = NewClient(V1, V2);
        Assert.True(Retry(runtime, V1, Client).StateChanged);
        Receive(runtime, Initial(V2, source: Other), 3);
        Assert.Equal(V1, runtime.VersionProfile.SelectedVersion);
        Receive(runtime, Initial(V2, source: Other, derivationId: Server), 4);
        Assert.Equal(V2, runtime.VersionProfile.SelectedVersion);
        Assert.Equal(1UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Initial));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-0280")]
    [Requirement("REQ-QUIC-RFC9000-0317")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ForeignAttemptCannotConsumeCurrentKeys(bool replacement)
    {
        using var runtime = CreateClientRuntime(Original, Client, replacement);
        Receive(runtime, Initial());
        InstallKeys(runtime);
        Receive(runtime, Initial(number: 1, source: Other), 4);
        Assert.Equal(1UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Initial));
        Receive(runtime, Handshake(V1, Other), 5);
        Assert.Equal(0UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Handshake));
        Assert.Equal(replacement ? 1 : 0, runtime.BufferedEstablishmentHandshakePacketCount);
        Receive(runtime, Handshake(V1, Server), 6);
        Assert.Equal(1UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Handshake));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0281")]
    [Requirement("REQ-QUIC-CRT-0146")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ReplacementReleasesUnrelatedDeferredPackets()
    {
        using var runtime = CreateClientRuntime(Original, Client, allowPeerInitialReplacement: true);
        var flight = BootstrapClient(runtime, Client);
        var first = CreateServerHandshakeFlight(Original, Client, Server, CreateScalar(0x21), flight);
        var replacement = CreateServerHandshakeFlight(Original, Client, Other, CreateScalar(0x22), flight);
        Receive(runtime, first.InitialPacket);
        Receive(runtime, Handshake(V1, [51, 52, 53, 54]), 2);
        Assert.Equal(1, runtime.BufferedEstablishmentHandshakePacketCount);
        Receive(runtime, replacement.InitialPacket, 3);
        Assert.Equal(Other, runtime.CurrentPeerDestinationConnectionId.ToArray());
        Assert.Equal(0, runtime.BufferedEstablishmentHandshakePacketCount);
        Receive(runtime, replacement.HandshakePacket, 4);
        Assert.True(runtime.PeerHandshakeTranscriptCompleted);
        ulong expected = runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Initial);
        Receive(runtime, Initial(number: expected, source: Server), 5);
        Assert.Equal(expected, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Initial));
        Assert.Equal(Other, runtime.CurrentPeerDestinationConnectionId.ToArray());
    }

    private static QuicConnectionRuntime NewClient(params uint[] versions)
    {
        var runtime = new QuicConnectionRuntime(QuicConnectionStreamStateTestHelpers.CreateState(),
            tlsRole: QuicTlsRole.Client, supportedVersions: versions.Length == 0 ? [V1] : versions);
        Assert.True(runtime.TryConfigureInitialPacketProtection(Original));
        Assert.True(runtime.TrySetHandshakeSourceConnectionId(Client));
        return runtime;
    }

    private static byte[] Initial(uint version = V1, ulong number = 0, byte[]? source = null, byte[]? derivationId = null, byte[]? payload = null)
    {
        var sender = new QuicHandshakeFlowCoordinator(Client, source ?? Server, initialPacketVersion: version);
        sender.SetNextPacketNumberForTests(number);
        Assert.True(QuicInitialPacketProtection.TryCreate(QuicTlsRole.Server, version, derivationId ?? Original, out var keys));
        Assert.True(sender.TryBuildProtectedInitialControlPacket(payload ?? Ping, Client, [], keys, out _, out var packet));
        return packet;
    }

    private static QuicTlsPacketProtectionMaterial Material()
    {
        Assert.True(QuicS12P3TestSupport.TryCreatePacketProtectionMaterial(QuicTlsEncryptionLevel.Handshake, out var keys));
        return keys;
    }

    private static byte[] Handshake(uint version, byte[] source)
    {
        var sender = new QuicHandshakeFlowCoordinator(Client, source, initialPacketVersion: version);
        Assert.True(sender.TryBuildProtectedHandshakeControlPacket(Ping, Material(), out _, out var packet));
        return packet;
    }

    private static void InstallKeys(QuicConnectionRuntime runtime)
    {
        runtime.Transition(new QuicConnectionTlsStateUpdatedEvent(2,
            new QuicTlsStateUpdate(QuicTlsUpdateKind.KeysAvailable, QuicTlsEncryptionLevel.Handshake)), 2);
        runtime.Transition(new QuicConnectionTlsStateUpdatedEvent(3,
            new QuicTlsStateUpdate(QuicTlsUpdateKind.HandshakeOpenPacketProtectionMaterialAvailable,
                PacketProtectionMaterial: Material())), 3);
    }

    private static void Receive(QuicConnectionRuntime runtime, byte[] datagram, long time = 1)
        => runtime.Transition(new QuicConnectionPacketReceivedEvent(time, BootstrapPath, datagram), time);

    private static QuicConnectionTransitionResult Negotiate(QuicConnectionRuntime runtime, byte[] destination, byte[] source, uint offered = V2)
        => runtime.Transition(new QuicConnectionVersionNegotiationReceivedEvent(10,
            QuicHeaderTestData.BuildVersionNegotiation(0x40, destination, source, offered)), 10);

    private static QuicConnectionTransitionResult Retry(QuicConnectionRuntime runtime, uint version, byte[] destination)
    {
        Assert.True(QuicRetryIntegrity.TryBuildRetryPacket(version, Original, destination, Server, Token, out var packet));
        return runtime.Transition(new QuicConnectionRetryReceivedEvent(2, default, default, packet), 2);
    }
}
