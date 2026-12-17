// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Security.Cryptography;
using static Incursa.Quic.Tests.QuicTlsServerFlightTestSupport;
using Flight = Incursa.Quic.Tests.QuicClientAuthenticationTestFlight;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0673
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0673")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Ordered()
    {
        var flight = new Flight(request: Request());
        flight.Begin();
        var update = Assert.Single(flight.Send(flight.Request));
        Assert.Equal(QuicTlsHandshakeMessageType.CertificateRequest, update.HandshakeMessageType);
        Assert.Single(flight.Send(flight.Certificate));
        Assert.False(flight.Driver.State.IsTerminal);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0674")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Duplicate()
    {
        var before = new Flight();
        before.RequireFailure(Request());
        var repeated = new Flight();
        repeated.Begin();
        Assert.Single(repeated.Send(Request()));
        repeated.RequireFailure(Request());
        var late = new Flight();
        late.Begin();
        late.Send(late.Certificate);
        late.RequireFailure(Request());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0675")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Context()
    {
        byte[] request = Request();
        byte[] body = [1, 0x41, .. request.AsSpan(5)];
        Reject(WrapHandshakeMessage(QuicTlsHandshakeMessageType.CertificateRequest, body));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0676")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Algorithms()
    {
        Reject(WithExtensions([]));
        Reject(WithExtensions([0, 13, 0, 2, 0, 0]));
        Reject(WithExtensions([0, 13, 0, 3, 0, 1, 0]));
        Reject(WithExtensions([0, 13, 0, 4, 0, 4, 4, 3]));
        Reject(WithExtensions([0, 50, 0, 4, 0, 2, 4, 3]));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0677")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Framing()
    {
        var ext = Request()[7..];
        Reject(WithExtensions([.. ext, .. ext]));
        Reject(WithExtensions([.. ext, 0, 47, 0, 4, 0, 2, 0, 3]));
        Reject(WithExtensions([.. ext, 0, 48, 0, 3, 0, 1, 1]));
        Reject(WithExtensions([.. ext, 0, 5, 0, 1, 0]));
        Reject(WithExtensions([.. ext, 0xfe, 0, 0, 0, 0xfe, 0, 0, 0]));
        for (int index = 5; index < 13; index++)
        {
            if (index is 7 or 8)
            {
                continue;
            }

            byte[] request = Request();
            request[index] ^= 0x80;
            Reject(request);
        }

        for (int length = 0; length < ext.Length; length++)
        {
            Reject(WithExtensions(ext[..length]));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0678")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Extensions()
    {
        byte[] request = WithExtensions([0xfa, 0xfa, 0, 2, 42, 1, .. Request().AsSpan(7), 0, 47, 0, 5, 0, 3, 0, 1, 1]);
        var flight = new Flight(request: request);
        flight.Begin();
        var parameters = flight.Driver.State.StagedPeerTransportParameters;
        Assert.Single(flight.Send(request));
        Assert.Same(parameters, flight.Driver.State.StagedPeerTransportParameters);
        Assert.False(flight.Driver.State.PeerCertificatePolicyAccepted);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0679")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Fragments()
    {
        byte[] request = Request();
        for (int split = 1; split < request.Length; split++)
        {
            var flight = new Flight();
            flight.Begin();
            Assert.Empty(flight.Send(request[..split]));
            var update = Assert.Single(flight.Send(request[split..]));
            Assert.Equal(QuicTlsHandshakeMessageType.CertificateRequest, update.HandshakeMessageType);
            Assert.Single(flight.Send(flight.Certificate));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0680")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Signed()
    {
        var flight = new Flight(request: Request(), omitRequest: true);
        Assert.Contains(flight.Authenticate(), x => x.Kind == QuicTlsUpdateKind.FatalAlert);
        Assert.False(flight.Driver.State.PeerCertificateVerifyVerified);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0681")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Empty()
    {
        var flight = new Flight(rsa: true, request: Request());
        var data = flight.Complete();
        Assert.Equal(44, data.Length);
        Assert.Equal(new byte[] { 11, 0, 0, 4, 0, 0, 0, 0, 20, 0, 0, 32 }, data[..12]);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0682")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Finished()
    {
        var flight = new Flight(request: Request());
        var data = flight.Complete();
        byte[] hash = SHA256.HashData([.. flight.ServerTranscript, .. data.AsSpan(0, 8)]);
        byte[] key = HKDF.Expand(HashAlgorithmName.SHA256, flight.ClientSecret, 32,
            [0, 32, 14, .. "tls13 finished"u8, 0]);
        Assert.Equal(HMACSHA256.HashData(key, hash), data[12..]);
        Assert.NotEqual(HMACSHA256.HashData(key, SHA256.HashData(flight.ServerTranscript)), data[12..]);
        Assert.True(flight.Driver.State.OneRttKeysAvailable);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0683")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Unrequested()
    {
        var flight = new Flight();
        byte[] data = flight.Complete();
        Assert.Equal(36, data.Length);
        Assert.Equal(new byte[] { 20, 0, 0, 32 }, data[..4]);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0684")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Reset()
    {
        var flight = new Flight();
        flight.Begin();
        Assert.Single(flight.Send(Request()));
        Assert.True(flight.Driver.TryResetClientPeerHandshakeAttempt());
        Assert.Equal(36, flight.Complete().Length);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0685")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Refused()
    {
        var flight = new Flight(request: Request(), trust: false);
        Assert.Contains(flight.Authenticate(), x => x.Kind == QuicTlsUpdateKind.FatalAlert);
        Assert.Empty(flight.Send(flight.Finished));
        Assert.False(flight.Driver.State.PeerCertificatePolicyAccepted);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0686")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Forbidden()
    {
        foreach (byte type in new byte[] { 0, 10, 16, 41, 42, 43, 44, 45, 49, 51, 57 })
        {
            Reject(WithExtensions([.. Request().AsSpan(7), 0, type, 0, 0]));
        }
    }

    private static byte[] Request() => QuicTlsCertificateVerifyTestSupport.CreateCertificateRequestTranscript();

    private static void Reject(byte[] request)
    {
        var flight = new Flight();
        flight.Begin();
        flight.RequireFailure(request);
    }

    private static byte[] WithExtensions(byte[] extensions) => WrapHandshakeMessage(
        QuicTlsHandshakeMessageType.CertificateRequest, [0, 0, checked((byte)extensions.Length), .. extensions]);
}
