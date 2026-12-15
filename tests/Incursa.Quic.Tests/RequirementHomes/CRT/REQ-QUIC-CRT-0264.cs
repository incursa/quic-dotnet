// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0264
{
    private static readonly byte[] Destination = QuicS17P2P3TestSupport.InitialDestinationConnectionId;
    private static readonly byte[] Source = QuicS17P2P3TestSupport.InitialSourceConnectionId;
    private static readonly QuicConnectionPathIdentity Path = new("203.0.113.12", RemotePort: 443);
    private static readonly byte[] Ping = [1, 0, 0, 0];
    private static readonly byte[] Close = [0x1c, 0, 0, 0];

    [Fact]
    [Requirement("REQ-QUIC-RFC9000-0712")]
    [Requirement("REQ-QUIC-RFC9000-S12P3-0012")]
    [Requirement("RFC9000-S13-2-3-P6-S1-R01")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void DuplicateHandshakeDoesNotRepeatEffects()
    {
        using var client = CreateClient();
        InstallKeys(client);
        var sender = new QuicHandshakeFlowCoordinator(Destination, Source);
        byte[] first = Handshake(sender, Ping);
        Receive(client, first, 1);
        Receive(client, first, 2);
        AssertReceipt(client, QuicPacketNumberSpace.Handshake, 0, 1);

        const QuicPacketNumberSpace space = QuicPacketNumberSpace.Handshake;
        var acknowledgments = client.SendRuntime.FlowController.AckGenerationState;
        Assert.True(acknowledgments.TryBuildAckFrame(space, 30, out var ack));
        using (ack)
        {
            acknowledgments.MarkAckFrameSent(space, 17, ack, 30, ackOnlyPacket: true);
        }

        Assert.True(acknowledgments.TryRetireAcknowledgedAckRanges(space, 17));
        Assert.False(acknowledgments.TryBuildAckFrame(space, 31, out _));
        // Same authenticated number with distinguishable frame effects.
        Receive(client, Handshake(new(Destination, Source), Close), 3);
        Assert.Equal(QuicConnectionPhase.Establishing, client.Phase);
        Assert.False(acknowledgments.TryBuildAckFrame(space, 32, out _));
        Receive(client, Handshake(sender, Close), 4);
        Assert.Equal(QuicConnectionPhase.Draining, client.Phase);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0265")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void DuplicateApplicationPacketCannotCloseConnection()
    {
        using var client = QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime();
        QuicRfc9001KeyPhaseTestSupport.ConfigureKeyPhaseDestinationConnectionId(client);
        var keys = client.TlsState.OneRttOpenPacketProtectionMaterial!.Value;
        var sender = QuicRfc9001KeyPhaseTestSupport.CreatePacketCoordinator(client);
        var duplicate = QuicRfc9001KeyPhaseTestSupport.CreatePacketCoordinator(client);
        Assert.True(sender.TryBuildProtectedApplicationDataPacket(Ping, keys, false, out var ping));
        Assert.True(duplicate.TryBuildProtectedApplicationDataPacket(Close, keys, false, out var repeatedClose));
        Assert.True(sender.TryBuildProtectedApplicationDataPacket(Close, keys, false, out var freshClose));
        Receive(client, ping, 20);
        Receive(client, repeatedClose, 21);
        Assert.Equal(QuicConnectionPhase.Active, client.Phase);
        Receive(client, freshClose, 22);
        Assert.Equal(QuicConnectionPhase.Draining, client.Phase);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0267")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void DeferredPacketsReplayInArrivalOrder()
    {
        using var client = CreateClient();
        Receive(client, Handshake(new(Destination, Source), Ping), 1);
        Receive(client, Handshake(new(Destination, Source), Close), 2);
        Assert.Equal(2, client.BufferedEstablishmentHandshakePacketCount);
        Receive(client, Initial(), 3);
        InstallKeys(client);
        Assert.Equal(0, client.BufferedEstablishmentHandshakePacketCount);
        Assert.Equal(QuicConnectionPhase.Establishing, client.Phase);
        AssertReceipt(client, QuicPacketNumberSpace.Handshake, 0, 1);
    }

    [Fact]
    [Requirement("REQ-QUIC-RFC9000-0682")]
    [Requirement("RFC9000-S12-2-P4-S2-R01")]
    [Requirement("RFC9000-S12-2-P5-S1-R01")]
    [Requirement("RFC9000-S12-2-P5-S2-R02")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void CoalescedMembersAreIndependent()
    {
        using var client = CreateClient();
        InstallKeys(client);
        var sender = new QuicHandshakeFlowCoordinator(Destination, Source);
        var ping = Handshake(sender, Ping);
        var damaged = ping.ToArray();
        damaged[^1] ^= 1;
        var foreign = Handshake(new(new byte[] { 9, 9, 9, 9 }, Source), Close);
        Receive(client, [.. Initial(), .. foreign, .. damaged, .. ping, .. ping, .. Handshake(sender, Ping)], 1);
        Assert.Equal(QuicConnectionPhase.Establishing, client.Phase);
        AssertReceipt(client, QuicPacketNumberSpace.Initial, 0, 1);
        AssertReceipt(client, QuicPacketNumberSpace.Handshake, 1, 1);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-0266")]
    [Requirement("REQ-QUIC-CRT-0267")]
    [Requirement("REQ-QUIC-CRT-0268")]
    [Requirement("RFC9000-S12-2-P5-S2-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void DeferredHandshakeWaitsForBothInitialAndKeys(bool initialFirst)
    {
        using var client = CreateClient();
        var sender = new QuicHandshakeFlowCoordinator(Destination, Source);
        var first = Handshake(sender, Ping);
        var initial = Initial();
        if (initialFirst)
        {
            Receive(client, initial, 1);
        }

        Receive(client, first, 2);
        Receive(client, first, 3);
        Assert.Equal(1, client.BufferedEstablishmentHandshakePacketCount);
        Array.Clear(first);
        if (!initialFirst)
        {
            Receive(client, initial, 4);
        }

        AssertReceipt(client, QuicPacketNumberSpace.Initial, 0, initialFirst ? 1UL : 4UL);
        Assert.Equal(1, client.BufferedEstablishmentHandshakePacketCount);
        Array.Clear(initial);
        ulong before = client.ActivePath!.Value.AmplificationState.ReceivedPayloadBytes;
        InstallKeys(client);
        Assert.Equal(0, client.BufferedEstablishmentHandshakePacketCount);
        AssertReceipt(client, QuicPacketNumberSpace.Handshake, 0, 2);
        Assert.Equal(before, client.ActivePath!.Value.AmplificationState.ReceivedPayloadBytes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0269")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void DeferredQueueOwnsCopiesAndEvictsOldest()
    {
        using var client = CreateClient();
        var sender = new QuicHandshakeFlowCoordinator(Destination, Source);
        Receive(client, Handshake(sender, Close), 1);
        for (int i = 0; i < 8; i++)
        {
            var packet = Handshake(sender, Ping);
            Receive(client, packet, 2 + i);
            Array.Clear(packet);
        }

        Assert.Equal(8, client.BufferedEstablishmentHandshakePacketCount);
        InstallKeys(client);
        Assert.Equal(8, client.BufferedEstablishmentHandshakePacketCount);
        Receive(client, Initial(), 14);
        Assert.Equal(0, client.BufferedEstablishmentHandshakePacketCount);
        Assert.Equal(QuicConnectionPhase.Establishing, client.Phase);
        AssertReceipt(client, QuicPacketNumberSpace.Handshake, 8, 9);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0264")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void TruncatedNumbersUseTheExpectedWindow()
    {
        Assert.Equal(0xa82f9b32UL, QuicPacketNumberEncoding.Decode([0x9b, 0x32], 0xa82f30eb));
        Assert.Equal(256UL, QuicPacketNumberEncoding.Decode([0], 128));
        Assert.Equal(128UL, QuicPacketNumberEncoding.Decode([128], 0));
        Assert.Equal((1UL << 62) - 256, QuicPacketNumberEncoding.Decode([0], (1UL << 62) - 1));

        using var client = CreateClient();
        InstallKeys(client);
        Receive(client, SingleByteHandshake(255), 1);
        Receive(client, SingleByteHandshake(256), 2);
        Receive(client, SingleByteHandshake(254), 3);
        AssertReceipt(client, QuicPacketNumberSpace.Handshake, 256, 3);
    }

    private static byte[] SingleByteHandshake(ushort number)
    {
        // The fixture encoder XORs only the wire byte. Supply the high byte
        // independently so the receiver must recover the full number to open it.
        var iv = QuicS12P3TestSupport.CreateSequentialBytes(0x21, 12);
        iv[^2] ^= (byte)(number >> 8);
        Assert.True(QuicTlsPacketProtectionMaterial.TryCreate(
            QuicTlsEncryptionLevel.Handshake, QuicAeadAlgorithm.Aes128Gcm,
            QuicS12P3TestSupport.CreateSequentialBytes(0x11, 16), iv,
            QuicS12P3TestSupport.CreateSequentialBytes(0x31, 16), new QuicAeadUsageLimits(64, 128), out var keys));
        Assert.True(QuicHandshakePacketProtection.TryCreate(keys, out var protection));
        byte[] packet = [0xe0, 0, 0, 0, 1, (byte)Destination.Length, .. Destination, (byte)Source.Length, .. Source,
            37, (byte)number, 1, .. new byte[19]];
        byte[] result = new byte[packet.Length + 16];
        Assert.True(protection.TryProtect(packet, result, out int written));
        Assert.Equal(result.Length, written);
        return result;
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0265")]
    [Requirement("REQ-QUIC-RFC9000-0712")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Fuzz_ReceiveHistoryMatchesReferenceSet()
    {
        var random = new Random(712);
        var received = new HashSet<ulong>();
        QuicReceivedPacketHistory history = default;
        ulong expected = 0;
        for (int i = 0; i < 12000; i++)
        {
            int delta = (i % 13) switch
            {
                0 => -1,
                1 => -4096,
                2 => -4097,
                3 => random.Next(-4096, 0),
                4 => i % 17 == 0 ? 8500 : 64,
                _ => random.Next(-6, 4),
            };
            ulong number = (ulong)Math.Max(0, (long)expected + delta);
            bool accept = number + 4096 >= expected && received.Add(number);
            Assert.Equal(accept, history.IsNew(number));
            if (accept)
            {
                history.Record(number);
                expected = Math.Max(expected, number + 1);
            }

            Assert.Equal(expected, history.Expected);
            Assert.False(history.IsNew(number));
        }

        Assert.False(history.IsNew(1UL << 62));
        Assert.True(history.IsNew((1UL << 62) - 1));
    }

    private static QuicConnectionRuntime CreateClient()
    {
        QuicConnectionRuntime client = new(QuicConnectionStreamStateTestHelpers.CreateState(), tlsRole: QuicTlsRole.Client);
        Assert.True(client.TryConfigureInitialPacketProtection(Destination));
        Assert.True(client.TrySetHandshakeSourceConnectionId(Destination));
        return client;
    }

    private static void Receive(QuicConnectionRuntime client, byte[] packet, int value)
    {
        client.Transition(new QuicConnectionPacketReceivedEvent(value, Path, packet,
            EcnCounts: new QuicEcnCounts((ulong)value, 0, 0)), value);
    }

    private static void AssertReceipt(QuicConnectionRuntime client, QuicPacketNumberSpace space, ulong largest, ulong ecn)
    {
        Assert.True(client.SendRuntime.FlowController.TryBuildAckFrame(space, 30, out var frame));
        using (frame)
        {
            Assert.Equal(largest, frame.LargestAcknowledged);
            Assert.Equal(ecn, frame.EcnCounts!.Value.Ect0Count);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0267")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ReplayStopsAtPeerCloseWithEmptySourceId()
    {
        using var client = CreateClient();
        Assert.True(QuicHandshakePacketProtection.TryCreate(Material(), out var keys));
        byte[] Protect(byte number, byte[] payload)
        {
            byte[] plain = QuicHandshakePacketProtectionTestData.BuildHandshakePlaintextPacket(
                Destination, [], [0, 0, 0, number], [.. payload, .. new byte[16]]);
            var result = new byte[plain.Length + QuicInitialPacketProtection.AuthenticationTagLength];
            Assert.True(keys.TryProtect(plain, result, out int written));
            Assert.Equal(result.Length, written);
            return result;
        }

        Receive(client, Protect(0, Close), 1);
        Receive(client, Protect(1, Ping), 2);
        Assert.Equal(2, client.BufferedEstablishmentHandshakePacketCount);
        Assert.True(QuicInitialPacketProtection.TryCreate(QuicTlsRole.Server, Destination, out var initialKeys));
        byte[] initial = QuicInitialPacketProtectionTestData.BuildInitialPlaintextPacket(
            Destination, [], [], [0, 0, 0, 0], [.. Ping, .. new byte[16]]);
        var packet = new byte[initial.Length + QuicInitialPacketProtection.AuthenticationTagLength];
        Assert.True(initialKeys.TryProtect(initial, packet, out int written));
        Assert.Equal(packet.Length, written);
        Receive(client, packet, 3);
        InstallKeys(client);
        Assert.Equal(QuicConnectionPhase.Draining, client.Phase);
        Assert.Equal(0, client.BufferedEstablishmentHandshakePacketCount);
        Assert.Equal(1UL, client.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Handshake));
    }

    private static byte[] Initial()
    {
        var sender = new QuicHandshakeFlowCoordinator(Destination, Source);
        Assert.True(QuicInitialPacketProtection.TryCreate(QuicTlsRole.Server, Destination, out var keys));
        Assert.True(sender.TryBuildProtectedInitialControlPacket(Ping, Destination, [], keys, out _, out var packet));
        return packet;
    }

    private static byte[] Handshake(QuicHandshakeFlowCoordinator sender, byte[] payload)
    {
        Assert.True(sender.TryBuildProtectedHandshakeControlPacket(payload, Material(), out _, out var packet));
        return packet;
    }

    private static QuicTlsPacketProtectionMaterial Material()
    {
        Assert.True(QuicS12P3TestSupport.TryCreatePacketProtectionMaterial(QuicTlsEncryptionLevel.Handshake, out var keys));
        return keys;
    }

    private static void InstallKeys(QuicConnectionRuntime client)
    {
        client.Transition(new QuicConnectionTlsStateUpdatedEvent(11,
            new QuicTlsStateUpdate(QuicTlsUpdateKind.KeysAvailable, QuicTlsEncryptionLevel.Handshake)), 11);
        client.Transition(new QuicConnectionTlsStateUpdatedEvent(12,
            new QuicTlsStateUpdate(QuicTlsUpdateKind.HandshakeOpenPacketProtectionMaterialAvailable,
                PacketProtectionMaterial: Material())), 12);
    }
}
