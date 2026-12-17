// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers.Binary;
using static Incursa.Quic.Tests.QuicTlsServerFlightTestSupport;
using Flight = Incursa.Quic.Tests.QuicClientAuthenticationTestFlight;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0661
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0661")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Offer()
    {
        var flight = new Flight(rsa: true);
        Assert.Equal(new byte[] { 0, 6, 4, 3, 8, 4, 4, 1 }, Flight.GetSignatureOffer(flight.Hello));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0662")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Encoding()
    {
        for (int n = 1; n <= 32; n++)
        {
            var schedule = new QuicTlsKeySchedule();
            Assert.True(schedule.TryCreateClientHello(CreateBootstrapLocalTransportParameters(),
                new string('s', n) + ".test", out var hello));
            var offer = Flight.GetSignatureOffer(hello);
            Assert.Equal(offer.Length - 2, BinaryPrimitives.ReadUInt16BigEndian(offer));
            Assert.Equal(0, offer.Length % 2);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0663")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Proof()
    {
        var flight = new Flight(rsa: true);
        Assert.Equal(36, flight.Complete().Length);
        Assert.True(flight.Driver.State.PeerCertificateVerifyVerified);
        Assert.True(flight.Driver.State.PeerCertificatePolicyAccepted);
        Assert.True(flight.Driver.State.PeerFinishedVerified);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0664")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Context()
    {
        var flight = new Flight(rsa: true, wrongContext: true);
        Assert.Contains(flight.Authenticate(), u => u.Kind == QuicTlsUpdateKind.FatalAlert);
        Assert.False(flight.Driver.State.PeerCertificateVerifyVerified);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0665")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Scheme()
    {
        foreach (ushort scheme in new ushort[] { 0x0401, 0x0805, 0x0809, 0xffff })
        {
            RejectScheme(true, scheme);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0666")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Key()
    {
        RejectScheme(true, 0x0403);
        RejectScheme(false, 0x0804);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0667")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Policy()
    {
        var flight = new Flight(rsa: true, trust: null);
        Assert.Contains(flight.Authenticate(), x => x.Kind == QuicTlsUpdateKind.PeerCertificateVerifyVerified);
        Assert.False(flight.Driver.State.PeerCertificatePolicyAccepted);
        Assert.False(flight.Driver.State.CanCommitPeerTransportParameters(CreatePeerTransportParameters()));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0668")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Refusal()
    {
        var flight = new Flight(rsa: true, trust: false);
        var updates = flight.Authenticate();
        Assert.Contains(updates, x => x.Kind == QuicTlsUpdateKind.PeerCertificateVerifyVerified);
        Assert.Contains(updates, x => x.Kind == QuicTlsUpdateKind.FatalAlert && x.AlertDescription == 49);
        Assert.Empty(flight.Send(flight.Finished));
        Assert.False(flight.Driver.State.PeerCertificatePolicyAccepted);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0669")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Role()
    {
        var flight = new Flight(rsa: true);
        var server = new QuicTlsKeySchedule(QuicTlsRole.Server);
        server.ConfigureServerClientAuthentication(true);
        var failure = Assert.Single(server.ProcessTranscriptStep(CreateCertificateStep(flight.Leaf)));
        Assert.Equal(QuicTlsUpdateKind.FatalAlert, failure.Kind);
        Assert.False(server.PeerCertificateVerifyVerified);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0670")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Ecdsa()
    {
        var flight = new Flight();
        Assert.Equal(36, flight.Complete().Length);
        Assert.True(flight.Driver.State.PeerCertificateVerifyVerified);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0671")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Framing()
    {
        var flight = new Flight(rsa: true);
        var random = new Random(671);
        for (int i = 0; i < 48; i++)
        {
            var schedule = new QuicTlsKeySchedule();
            Assert.Empty(schedule.ProcessTranscriptStep(CreateCertificateStep(flight.Leaf)));
            var proof = flight.Proof.ToArray();
            if (i % 3 == 0)
            {
                proof = proof[..random.Next(4, proof.Length)];
            }
            else if (i % 3 == 1)
            {
                proof[7] ^= 1;
            }
            else
            {
                proof[random.Next(8, proof.Length)] ^= 1;
            }

            var update = Assert.Single(schedule.ProcessTranscriptStep(CreateCertificateVerifyStep(proof)));
            Assert.Equal(QuicTlsUpdateKind.FatalAlert, update.Kind);
            Assert.False(schedule.PeerCertificateVerifyVerified);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0672")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Replay()
    {
        var flight = new Flight(rsa: true);
        flight.Authenticate();
        Assert.True(flight.Driver.State.PeerCertificateVerifyVerified);
        flight.RequireFailure(flight.Proof);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0694")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void CapturedOffer()
    {
        Assert.False(new QuicTlsKeySchedule().TryConfigureEcdsaOnlyReplay());
        var server = new QuicTlsKeySchedule(QuicTlsRole.Server, CreateScalar(0x11));
        Assert.False(server.TryConfigureEcdsaOnlyReplay());
        var replay = new QuicTlsKeySchedule(CreateScalar(0x11));
        Assert.True(replay.TryConfigureEcdsaOnlyReplay());
        Assert.True(replay.TryCreateClientHello(CreateBootstrapLocalTransportParameters(), out var hello));
        Assert.Equal(new byte[] { 0, 2, 4, 3 }, Flight.GetSignatureOffer(hello));
        Assert.False(replay.TryConfigureEcdsaOnlyReplay());
        var ordinary = new Flight(rsa: true);
        Assert.Equal(8, Flight.GetSignatureOffer(ordinary.Hello).Length);
        var refused = Assert.Single(replay.ProcessTranscriptStep(CreateCertificateStep(ordinary.Leaf)));
        Assert.Equal(QuicTlsUpdateKind.FatalAlert, refused.Kind);
        using var historical = QuicCapturedInteropReplayTestSupport.CreateDeterministicQuicGoClientHandshakeScenario();
        Assert.Equal(historical.CapturedClientInitialPlaintextPacket, historical.BootstrapClientInitialPlaintextPacket);
    }

    private static void RejectScheme(bool rsa, ushort scheme)
    {
        var flight = new Flight(rsa);
        byte[] proof = flight.Proof.ToArray();
        BinaryPrimitives.WriteUInt16BigEndian(proof.AsSpan(4), scheme);
        Assert.Contains(flight.Authenticate(proof), x => x.Kind == QuicTlsUpdateKind.FatalAlert);
        Assert.False(flight.Driver.State.PeerCertificateVerifyVerified);
    }
}
