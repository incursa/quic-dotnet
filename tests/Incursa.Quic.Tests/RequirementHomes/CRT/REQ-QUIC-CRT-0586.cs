// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net.Security;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0586
{
    private const uint Original = QuicVersionNegotiation.Version1;
    private const uint Selected = QuicVersionNegotiation.Version2;
    private static readonly byte[] Destination = [1, 2, 3, 4, 5, 6, 7, 8];
    private static readonly byte[] Source = [9, 10, 11, 12];

    [Fact]
    [Requirement("REQ-QUIC-CRT-0586")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Retire()
    {
        using var runtime = Server();
        RetireInitial(runtime);
        Commit(runtime, Original);
        Assert.Null(runtime.TerminalState);
        Assert.True(runtime.TlsState.PeerTransportParametersCommitted);
        Assert.Equal(Selected, runtime.VersionProfile.SelectedVersion);
        Assert.False(runtime.TryGetIncomingInitialPacketProtection(Original, out _));
        Assert.False(runtime.TryGetIncomingInitialPacketProtection(Selected, out _));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0587")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Mismatch()
    {
        using var runtime = Server();
        RetireInitial(runtime);
        Commit(runtime, Selected);
        Assert.Equal(QuicConnectionPhase.Discarded, runtime.Phase);
        Assert.Equal(QuicConnectionCloseOrigin.VersionNegotiation, runtime.TerminalState!.Value.Origin);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0588")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Stable()
    {
        using var runtime = Server();
        Assert.True(runtime.TryConfigurePeerInitialPacketProtection(Original, Destination));
        Assert.False(runtime.TryConfigurePeerInitialPacketProtection(Selected, Destination));
        RetireInitial(runtime);
        Assert.False(runtime.TryConfigurePeerInitialPacketProtection(Selected, Destination));
        Assert.False(runtime.TryConfigurePeerInitialPacketProtection(Original, Destination));
        Commit(runtime, Original);
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0589")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Permutations()
    {
        Random random = new(589);
        for (int i = 0; i < 64; i++)
        {
            using var runtime = Server();
            uint claimed = (i % 3) switch
            {
                0 => Original,
                1 => Selected,
                _ => QuicVersionNegotiation.CreateReservedVersion((uint)random.Next()),
            };
            if ((i & 1) == 0)
            {
                RetireInitial(runtime);
            }

            Commit(runtime, claimed);
            if (claimed == Original)
            {
                Assert.Null(runtime.TerminalState);
                if ((i & 1) != 0)
                {
                    RetireInitial(runtime);
                }
            }
            else
            {
                Assert.Equal(QuicConnectionCloseOrigin.VersionNegotiation, runtime.TerminalState!.Value.Origin);
            }
        }
    }

    [Fact]
    [Requirement("RFC9368-S4-P2-S1-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Delayed()
    {
        using var serverCertificate = QuicLoopbackEstablishmentTestSupport.CreateServerCertificate();
        var endpoint = QuicLoopbackEstablishmentTestSupport.GetUnusedLoopbackEndPoint();
        var server = QuicLoopbackEstablishmentTestSupport.CreateSupportedServerOptions(serverCertificate);
        await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
        {
            ListenEndPoint = endpoint,
            ApplicationProtocols = [SslApplicationProtocol.Http3],
            ListenBacklog = 1,
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(server),
        });
        using var resume = new ManualResetEventSlim();
        var held = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var options = QuicLoopbackEstablishmentTestSupport.CreateSupportedClientOptions(endpoint);
        var timeout = TimeSpan.FromSeconds(8);
        options.ClientAuthenticationOptions.RemoteCertificateValidationCallback = (_, _, _, _) =>
        {
            held.TrySetResult();
            return resume.Wait(timeout);
        };
        var accepted = listener.AcceptConnectionAsync().AsTask();
        var connected = QuicConnection.ConnectAsync(options, detachedResumptionTicketSnapshot: null,
            supportedVersions: [Original, Selected]).AsTask();
        try
        {
            await held.Task.WaitAsync(timeout);
            Assert.False(connected.IsCompleted);
            Assert.False(accepted.IsCompleted);
        }
        finally
        {
            resume.Set();
        }

        await using var clientConnection = await connected.WaitAsync(timeout);
        await using var serverConnection = await accepted.WaitAsync(timeout);
        foreach (var connection in new[] { serverConnection, clientConnection })
        {
            var runtime = REQ_QUIC_RFC9368_S4_0001.GetRuntime(connection);
            Assert.Equal(Selected, runtime.VersionProfile.SelectedVersion);
            Assert.Null(runtime.InitialPacketProtection);
            Assert.Null(runtime.PeerInitialPacketProtection);
        }
    }

    private static QuicConnectionRuntime Server()
    {
        QuicConnectionRuntime runtime = new(QuicConnectionStreamStateTestHelpers.CreateState(),
            tlsRole: QuicTlsRole.Server, supportedVersions: [Selected, Original]);
        Assert.True(runtime.TryConfigurePeerInitialPacketProtection(Original, Destination));
        Assert.True(runtime.TryConfigureInitialPacketProtection(Selected, Destination));
        Assert.True(runtime.TrySetHandshakeDestinationConnectionId(Source));
        Assert.True(runtime.TlsState.TryApply(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.LocalTransportParametersReady,
            TransportParameters: QuicLoopbackEstablishmentTestSupport.CreateSupportedTransportParameters(Destination))));
        Assert.True(runtime.TlsState.TryApply(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.KeysAvailable, QuicTlsEncryptionLevel.Initial)));
        return runtime;
    }

    private static void RetireInitial(QuicConnectionRuntime runtime)
    {
        Assert.True(runtime.Transition(new QuicConnectionTlsStateUpdatedEvent(10,
            new QuicTlsStateUpdate(QuicTlsUpdateKind.KeysDiscarded, QuicTlsEncryptionLevel.Initial)), 10).StateChanged);
        Assert.Null(runtime.PeerInitialPacketProtection);
        Assert.Null(runtime.InitialPacketProtection);
    }

    private static void Commit(QuicConnectionRuntime runtime, uint claimed)
    {
        var peer = QuicLoopbackEstablishmentTestSupport.CreateSupportedTransportParameters(Source);
        peer.VersionInformation = new QuicVersionInformation
        {
            ChosenVersion = claimed,
            AvailableVersions = [Original, Selected],
        };
        var state = runtime.TlsState;
        Assert.True(state.TryApply(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.TranscriptProgressed,
            HandshakeMessageType: QuicTlsHandshakeMessageType.ClientHello,
            HandshakeMessageLength: 96,
            SelectedCipherSuite: QuicTlsCipherSuite.TlsAes128GcmSha256,
            TranscriptHashAlgorithm: QuicTlsTranscriptHashAlgorithm.Sha256,
            TransportParameters: peer,
            TranscriptPhase: QuicTlsTranscriptPhase.PeerTransportParametersStaged)));
        Assert.True(state.TryApply(new QuicTlsStateUpdate(QuicTlsUpdateKind.KeysAvailable, QuicTlsEncryptionLevel.Handshake)));
        Assert.True(state.TryApply(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.TranscriptProgressed,
            HandshakeMessageType: QuicTlsHandshakeMessageType.Finished,
            HandshakeMessageLength: 32,
            TranscriptPhase: QuicTlsTranscriptPhase.Completed)));
        Assert.True(state.TryApply(new QuicTlsStateUpdate(QuicTlsUpdateKind.PeerFinishedVerified)));
        Assert.True(runtime.Transition(new QuicConnectionTlsStateUpdatedEvent(20,
            new QuicTlsStateUpdate(QuicTlsUpdateKind.PeerTransportParametersCommitted, TransportParameters: peer)), 20).StateChanged);
    }
}
