// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using static Incursa.Quic.Tests.QuicLoopbackEstablishmentTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0283
{
    private const uint V1 = QuicVersionNegotiation.Version1;
    private const uint V2 = QuicVersionNegotiation.Version2;
    private static readonly byte[] Local = [1, 2, 3, 4];
    private static readonly byte[] Peer = [11, 12, 13, 14, 15, 16, 17, 18];
    private static readonly byte[] Ping = [1, 0, 0, 0];
    private static readonly QuicConnectionPathIdentity Path = new("203.0.113.25", RemotePort: 443);

    [Theory]
    [InlineData(V1, V2)]
    [InlineData(V2, V1)]
    [Requirement("REQ-QUIC-CRT-0286")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task RestartAuthenticatesAgainstSingleVersionListener(uint original, uint selected)
    {
        using var certificate = CreateServerCertificate();
        var options = CreateSupportedServerOptions(certificate);
        var address = GetUnusedLoopbackEndPoint();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        await using var host = new QuicListenerHost(address, [SslApplicationProtocol.Http3],
            (_, _, _) => ValueTask.FromResult(options), 1, onlySupportedVersion: selected);
        _ = host.RunAsync(timeout.Token);
        var accept = host.AcceptConnectionAsync(timeout.Token).AsTask();
        await using var client = await QuicConnection.ConnectAsync(CreateSupportedClientOptions(address),
            null, timeout.Token, supportedVersions: [original, selected]);
        await using var server = await accept;
        Assert.Equal(selected, client.Runtime.VersionProfile.SelectedVersion);
        Assert.Equal(selected, server.Runtime.VersionProfile.SelectedVersion);
        Assert.Equal(selected, client.Runtime.TlsState.PeerTransportParameters!.VersionInformation!.ChosenVersion);
        Assert.Single(client.Runtime.VersionProfile.SupportedVersions.ToArray());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0286")]
    [Requirement("REQ-QUIC-CRT-0288")]
    [Requirement("REQ-QUIC-CRT-0295")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task RestartSendsFreshFlightOnce()
    {
        using var peer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var options = CreateSupportedClientOptions((IPEndPoint)peer.Client.LocalEndPoint!);
        var connect = QuicConnection.ConnectAsync(options, null, timeout.Token, supportedVersions: [V1, V2]).AsTask();
        var first = await peer.ReceiveAsync(timeout.Token);
        var initial = ReadInitial(first.Buffer);
        Assert.Equal(V1, initial.Version);
        await Respond(peer, first, initial, V2);
        UdpReceiveResult next;
        (uint Version, byte[] Destination, byte[] Source) restarted;
        do
        {
            next = await peer.ReceiveAsync(timeout.Token);
            restarted = ReadInitial(next.Buffer);
        }
        while (restarted.Version == V1 && restarted.Source.SequenceEqual(initial.Source));

        Assert.Equal(V2, restarted.Version);
        Assert.NotEqual(initial.Destination, restarted.Destination);
        Assert.NotEqual(initial.Source, restarted.Source);
        await Respond(peer, next, restarted, V1);
        await timeout.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connect);
    }

    private static async Task Respond(UdpClient peer, UdpReceiveResult received,
        (uint Version, byte[] Destination, byte[] Source) packet, uint offered)
    {
        byte[] response = QuicHeaderTestData.BuildVersionNegotiation(0x40, packet.Source, packet.Destination, offered);
        _ = await peer.SendAsync(response, received.RemoteEndPoint);
    }

    private static (uint Version, byte[] Destination, byte[] Source) ReadInitial(byte[] datagram)
    {
        Assert.True(QuicPacketParser.TryParseLongHeader(datagram, out var header));
        Assert.True(QuicVersionNegotiation.IsLongHeaderPacketType(header.Version, header.LongPacketTypeBits, QuicLongPacketType.Initial));
        return (header.Version, header.DestinationConnectionId.ToArray(), header.SourceConnectionId.ToArray());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0284")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void NoCommonVersionTerminates()
    {
        using var client = Create();
        Assert.True(Negotiate(client, 0x1a1a1a1a).StateChanged);
        Assert.Null(client.RestartVersion);
        Assert.Equal(QuicConnectionPhase.Discarded, client.Phase);
        Assert.Equal(QuicError.VersionNegotiationError,
            Assert.IsType<QuicException>(QuicClientConnectionHost.MapTerminalState(client.TerminalState!.Value)).QuicError);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0287")]
    [Requirement("REQ-QUIC-CRT-0288")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void OriginalVersionIsIgnored()
    {
        using var client = Create();
        Assert.False(Negotiate(client, V2, V1).StateChanged);
        Assert.True(Negotiate(client, V2).StateChanged);
        Assert.Equal(V2, client.RestartVersion);
        using var restarted = Create(restart: true);
        Assert.False(Negotiate(restarted, V1).StateChanged);
        Assert.Null(restarted.RestartVersion);
        Assert.Equal(QuicConnectionPhase.Establishing, restarted.Phase);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0283")]
    [Requirement("REQ-QUIC-CRT-0285")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void SelectionFollowsOriginalPreference()
    {
        var random = new Random(283);
        uint[] choices = [V1, V2, 0x1a1a1a1a, 7];
        for (int i = 0; i < 512; i++)
        {
            uint[] offered = Enumerable.Range(0, random.Next(1, 12)).Select(_ => choices[random.Next(choices.Length)]).ToArray();
            uint[] preferred = i % 2 == 0 ? [V1, V2] : [V2, V1];
            byte[] wire = QuicHeaderTestData.BuildVersionNegotiation(0x40, Local, Peer, offered);
            Assert.True(QuicPacketParser.TryParseVersionNegotiation(wire, out var response));
            uint? expected = preferred.Where(offered.Contains).Select(v => (uint?)v).FirstOrDefault();
            Assert.Equal(expected, QuicVersionNegotiation.SelectRestartVersion(preferred, response));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0289")]
    [Requirement("REQ-QUIC-CRT-0290")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void RestartRequiresAuthentication()
    {
        using var client = Create(restart: true);
        client.Transition(new QuicConnectionPeerHandshakeTranscriptCompletedEvent(1), 1);
        Assert.NotEqual(QuicConnectionPhase.Active, client.Phase);
        Assert.False(client.PeerHandshakeTranscriptCompleted);
        Assert.Equal(0x11UL, (ulong)client.TerminalState!.Value.Close.TransportErrorCode!.Value);
    }

    [Theory]
    [InlineData(V2, true, V2)]
    [InlineData(V2, true, 7u)]
    [InlineData(V2, false, V1, V2)]
    [InlineData(V2, false)]
    [InlineData(V1, false, V2)]
    [Requirement("REQ-QUIC-CRT-0291")]
    [Requirement("REQ-QUIC-CRT-0292")]
    [Requirement("REQ-QUIC-CRT-0293")]
    [Requirement("REQ-QUIC-CRT-0300")]
    [Requirement("REQ-QUIC-CRT-0301")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ReconstructSelection(uint chosen, bool valid, params uint[] available)
    {
        var info = new QuicVersionInformation { ChosenVersion = chosen, AvailableVersions = available };
        Assert.Equal(valid, QuicVersionNegotiation.IsAuthenticatedRestart([V1, V2], V2, info));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0295")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void DeadlineDoesNotRenew()
    {
        var second = TimeSpan.FromSeconds(1);
        Assert.Equal(second, QuicClientConnectionHost.RemainingTimeout(3 * second, 2 * second));
        Assert.Equal(Timeout.InfiniteTimeSpan, QuicClientConnectionHost.RemainingTimeout(TimeSpan.Zero, second));
        Assert.Equal(Timeout.InfiniteTimeSpan, QuicClientConnectionHost.RemainingTimeout(Timeout.InfiniteTimeSpan, second));
        Assert.Equal(QuicError.ConnectionTimeout,
            Assert.Throws<QuicException>(() => QuicClientConnectionHost.RemainingTimeout(second, second)).QuicError);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0296")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void RestartDropsAttemptState()
    {
        var options = CreateSupportedClientOptions(new IPEndPoint(IPAddress.Loopback, 443));
        var settings = QuicClientConnectionOptionsValidator.Capture(options, nameof(options), supportedVersions: [V1, V2])
            with { LocalHandshakePrivateKey = Peer, InitialAddressValidationToken = Peer, ResumptionTicketProvided = true };
        var next = settings.Restart(V2);
        Assert.Equal(new[] { V1, V2 }, next.OriginalVersionPreferences);
        Assert.Equal(new[] { V2 }, next.SupportedVersions);
        Assert.True(next.LocalHandshakePrivateKey.IsEmpty);
        Assert.True(next.InitialAddressValidationToken.IsEmpty);
        Assert.False(next.ResumptionTicketProvided);
        Assert.Null(next.DetachedResumptionTicketSnapshot);
    }

    private static QuicConnectionTransitionResult Negotiate(QuicConnectionRuntime runtime, params uint[] offered)
        => runtime.Transition(new QuicConnectionVersionNegotiationReceivedEvent(1,
            QuicHeaderTestData.BuildVersionNegotiation(0x40, Local, Peer, offered)), 1);

    private static QuicConnectionRuntime Create(bool server = false, bool restart = false, bool early = false)
    {
        var runtime = new QuicConnectionRuntime(QuicConnectionStreamStateTestHelpers.CreateState(isServer: server),
            tlsRole: server ? QuicTlsRole.Server : QuicTlsRole.Client, supportedVersions: restart ? [V2] : [V1, V2],
            enableServerEarlyData: early, originalVersionPreferences: restart ? [V1, V2] : null);
        Assert.True(runtime.TryConfigureInitialPacketProtection(runtime.VersionProfile.SelectedVersion, Peer));
        Assert.True(runtime.TrySetHandshakeSourceConnectionId(Local));
        Assert.True(runtime.TrySetHandshakeDestinationConnectionId(Peer));
        return runtime;
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0292")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task AuthenticatedOriginalVersionClosesRestart()
    {
        using var certificate = CreateServerCertificate();
        var options = CreateSupportedServerOptions(certificate);
        var address = GetUnusedLoopbackEndPoint();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        await using var listener = new QuicListenerHost(address, [SslApplicationProtocol.Http3],
            (_, _, _) => ValueTask.FromResult(options), 1);
        _ = listener.RunAsync(timeout.Token);
        var settings = QuicClientConnectionOptionsValidator.Capture(
            CreateSupportedClientOptions(address), "options", supportedVersions: [V1, V2]);
        await using var host = new QuicClientConnectionHost(settings.Restart(V2));
        var error = await Assert.ThrowsAsync<QuicException>(() => host.ConnectAsync(timeout.Token).AsTask());
        Assert.Equal(QuicError.VersionNegotiationError, error.QuicError);
        Assert.Equal(0x11L, error.TransportErrorCode);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0297")]
    [Requirement("REQ-QUIC-CRT-0298")]
    [Requirement("REQ-QUIC-CRT-0299")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void OneRttReplayStopsOnCloseAndReleasesTheRest()
    {
        using var client = Create();
        var sender = new QuicHandshakeFlowCoordinator(Local, Peer);
        Receive(client, Short(sender, Ping));
        byte[] damaged = Short(sender, Ping);
        damaged[^1] ^= 1;
        Receive(client, damaged);
        Receive(client, Short(sender, [0x1c, 0, 0, 0]));
        Receive(client, Short(sender, Ping));
        Assert.Equal(4, client.DeferredApplicationPacketCount);
        InstallApplicationKeys(client);
        Assert.Equal(QuicConnectionPhase.Draining, client.Phase);
        Assert.Equal(0, client.DeferredApplicationPacketCount);
        // Only the first PING contributes to ACK history. The close ends replay.
        Assert.Equal(1UL, client.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.ApplicationData));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("REQ-QUIC-CRT-0294")]
    [Requirement("REQ-QUIC-CRT-0298")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void OneRttWaitsForReadKeys(bool server)
    {
        using var runtime = Create(server);
        var sender = new QuicHandshakeFlowCoordinator(Local, Peer);
        byte[] packet = Short(sender, Ping);
        Receive(runtime, packet);
        Receive(runtime, packet);
        Assert.Equal(1, runtime.DeferredApplicationPacketCount);
        Array.Clear(packet);
        ulong bytes = runtime.ActivePath!.Value.AmplificationState.ReceivedPayloadBytes;
        Assert.Equal(0UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.ApplicationData));
        InstallApplicationKeys(runtime);
        Assert.Equal(0, runtime.DeferredApplicationPacketCount);
        Assert.Equal(1UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.ApplicationData));
        Assert.Equal(bytes, runtime.ActivePath!.Value.AmplificationState.ReceivedPayloadBytes);
        Receive(runtime, Short(sender, Ping));
        Assert.Equal(2UL, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.ApplicationData));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0294")]
    [Requirement("REQ-QUIC-CRT-0298")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ServerHandshakeWaitsForKeys()
    {
        using var server = Create(server: true);
        var sender = new QuicHandshakeFlowCoordinator(Local, Peer);
        var packet = Handshake(sender);
        Receive(server, packet);
        Receive(server, packet);
        Array.Clear(packet);
        Assert.Equal(1, server.BufferedEstablishmentHandshakePacketCount);
        var bytes = server.ActivePath!.Value.AmplificationState.ReceivedPayloadBytes;
        InstallHandshakeKeys(server);
        Assert.Equal(0, server.BufferedEstablishmentHandshakePacketCount);
        Assert.Equal(1UL, server.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.Handshake));
        Assert.Equal(bytes, server.ActivePath!.Value.AmplificationState.ReceivedPayloadBytes);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-0294")]
    [Requirement("REQ-QUIC-CRT-0299")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ServerEarlyDataWaitsForAdmission(bool accept)
    {
        using var server = Create(server: true, early: true);
        using var disabled = Create(server: true);
        using var client = Create();
        var sender = new QuicHandshakeFlowCoordinator(Local, Peer);
        var early = Keys(QuicTlsEncryptionLevel.ZeroRtt);
        Assert.True(sender.TryBuildProtectedZeroRttApplicationPacket(Ping, early, out var packet));
        Receive(server, packet);
        Receive(client, packet);
        Receive(disabled, packet);
        Assert.Equal(0, disabled.DeferredApplicationPacketCount);
        Assert.Equal(0, client.DeferredApplicationPacketCount);
        Assert.Equal(1, server.DeferredApplicationPacketCount);
        if (accept)
        {
            Update(server, new(QuicTlsUpdateKind.PacketProtectionMaterialAvailable, PacketProtectionMaterial: early));
        }
        else
        {
            Update(server, new(QuicTlsUpdateKind.ResumptionAttemptDispositionAvailable,
                ResumptionAttemptDisposition: QuicTlsResumptionAttemptDisposition.Rejected));
            Receive(server, packet);
        }

        Assert.Equal(0, server.DeferredApplicationPacketCount);
        Assert.Equal(accept ? 1UL : 0UL, server.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.ApplicationData));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0268")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ClientEmitsHandshakeAckWhileApplicationKeysArePending()
    {
        using var client = Create();
        var sender = new QuicHandshakeFlowCoordinator(Local, Peer);
        Receive(client, Short(sender, Ping));
        InstallHandshakeKeys(client);
        Update(client, new(QuicTlsUpdateKind.HandshakeProtectPacketProtectionMaterialAvailable,
            PacketProtectionMaterial: Keys(QuicTlsEncryptionLevel.Handshake)));
        var result = client.Transition(new QuicConnectionPacketReceivedEvent(4, Path, Handshake(sender)), 4);
        Assert.Equal(1, client.DeferredApplicationPacketCount);
        var reply = Assert.Single(result.Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.True(QuicPacketParser.TryGetPacketNumberSpace(reply.Datagram.Span, out var space));
        Assert.Equal(QuicPacketNumberSpace.Handshake, space);
        Assert.Equal(Path, reply.PathIdentity);
        Assert.True(sender.TryOpenHandshakePacket(reply.Datagram.Span, Keys(QuicTlsEncryptionLevel.Handshake),
            out byte[] opened, out int offset, out int length));
        Assert.True(QuicFrameCodec.TryParseAckFrame(opened.AsSpan(offset, length), out var ack, out _));
        using (ack)
        {
            Assert.Equal(0UL, ack.LargestAcknowledged);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0268")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ReadyHandshakeStillAcknowledged()
    {
        using var server = Create(server: true);
        var sender = new QuicHandshakeFlowCoordinator(Local, Peer);
        Receive(server, Short(sender, Ping));
        InstallHandshakeKeys(server);
        Receive(server, Handshake(sender));
        Assert.Equal(1, server.DeferredApplicationPacketCount);
        Assert.True(server.SendRuntime.FlowController.TryBuildAckFrame(QuicPacketNumberSpace.Handshake, 30, out var ack));
        using (ack)
        {
            Assert.Equal(0UL, ack.LargestAcknowledged);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0299")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void DiscardAndFailedOpenDoNotRequeue()
    {
        using var client = Create();
        var sender = new QuicHandshakeFlowCoordinator(Local, Peer);
        InstallHandshakeKeys(client);
        byte[] damaged = Handshake(sender);
        damaged[^1] ^= 1;
        Receive(client, damaged);
        Assert.Equal(0, client.BufferedEstablishmentHandshakePacketCount);
        Update(client, new(QuicTlsUpdateKind.KeysDiscarded, QuicTlsEncryptionLevel.Handshake));
        Receive(client, Handshake(sender));
        Assert.Equal(0, client.BufferedEstablishmentHandshakePacketCount);
        Receive(client, Short(sender, Ping));
        Assert.Equal(1, client.DeferredApplicationPacketCount);
        Update(client, new(QuicTlsUpdateKind.KeysDiscarded, QuicTlsEncryptionLevel.OneRtt));
        Receive(client, Short(sender, Ping));
        Assert.Equal(0, client.DeferredApplicationPacketCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0297")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void BoundedDeferral()
    {
        var random = new Random(297);
        for (int i = 0; i < 32; i++)
        {
            using var runtime = Create();
            var sender = new QuicHandshakeFlowCoordinator(Local, Peer);
            Receive(runtime, Short(sender, [0x1c, 0, 0, 0]));
            int count = random.Next(8, 27);
            for (int n = 0; n < count; n++)
            {
                byte[] packet = Short(sender, Ping);
                Receive(runtime, packet);
                if (random.Next(2) == 0)
                {
                    Receive(runtime, packet);
                }

                Assert.Equal(Math.Min(8, n + 2), runtime.DeferredApplicationPacketCount);
            }

            if (i % 2 == 0)
            {
                InstallApplicationKeys(runtime);
                Assert.Equal(QuicConnectionPhase.Establishing, runtime.Phase);
                Assert.Equal((ulong)count + 1, runtime.GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.ApplicationData));
            }
            else
            {
                QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(runtime);
            }

            Assert.Equal(0, runtime.DeferredApplicationPacketCount);
        }
    }

    private static void Receive(QuicConnectionRuntime runtime, byte[] packet)
        => runtime.Transition(new QuicConnectionPacketReceivedEvent(2, Path, packet), 2);

    private static void Update(QuicConnectionRuntime runtime, QuicTlsStateUpdate update)
        => runtime.Transition(new QuicConnectionTlsStateUpdatedEvent(3, update), 3);

    private static QuicTlsPacketProtectionMaterial Keys(QuicTlsEncryptionLevel level)
        => QuicS17P2P3TestSupport.CreatePacketProtectionMaterial(level);

    private static byte[] Short(QuicHandshakeFlowCoordinator sender, ReadOnlySpan<byte> payload)
    {
        Assert.True(sender.TryBuildProtectedApplicationDataPacket(payload, Keys(QuicTlsEncryptionLevel.OneRtt), false, out var packet));
        return packet;
    }

    private static byte[] Handshake(QuicHandshakeFlowCoordinator sender)
    {
        Assert.True(sender.TryBuildProtectedHandshakeControlPacket(Ping, Keys(QuicTlsEncryptionLevel.Handshake), out _, out var packet));
        return packet;
    }

    private static void InstallHandshakeKeys(QuicConnectionRuntime runtime)
    {
        Update(runtime, new(QuicTlsUpdateKind.KeysAvailable, QuicTlsEncryptionLevel.Handshake));
        Update(runtime, new(QuicTlsUpdateKind.HandshakeOpenPacketProtectionMaterialAvailable,
            PacketProtectionMaterial: Keys(QuicTlsEncryptionLevel.Handshake)));
    }

    private static void InstallApplicationKeys(QuicConnectionRuntime runtime)
    {
        runtime.TlsState.SetPeerFinishedVerifiedForTests(true);
        Update(runtime, new(QuicTlsUpdateKind.KeysAvailable, QuicTlsEncryptionLevel.OneRtt));
        Update(runtime, new(QuicTlsUpdateKind.OneRttOpenPacketProtectionMaterialAvailable,
            PacketProtectionMaterial: Keys(QuicTlsEncryptionLevel.OneRtt)));
        Assert.True(runtime.TlsState.OneRttReceiveAuthorized);
    }
}
