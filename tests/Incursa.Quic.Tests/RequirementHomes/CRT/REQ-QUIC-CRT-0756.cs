// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using static Incursa.Quic.Tests.QuicIdentityTestSupport;
using static Incursa.Quic.Tests.QuicLoopbackEstablishmentTestSupport;
using Flight = Incursa.Quic.Tests.QuicClientAuthenticationTestFlight;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0756
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0756")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Selection()
    {
        using var server = Identity();
        await WithPair(server, null, null, (client, accepted, _) =>
        {
            Assert.Equal(Entry, client.NegotiatedApplicationProtocol);
            Assert.Equal(Entry, accepted.NegotiatedApplicationProtocol);
            return Task.CompletedTask;
        });
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0757")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Unadvertised()
    {
        var flight = NewClient();
        flight.RequireFailure(WithProtocols(flight.Extensions, [0, 16, 0, 7, 0, 5, 4, 101, 120, 105, 116]));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0758")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void ProtocolVector()
    {
        byte[] entry = [0, 16, 0, 8, 0, 6, 5, 101, 110, 116, 114, 121];
        var positive = NewClient();
        Assert.DoesNotContain(positive.Send(WithProtocols(positive.Extensions, entry)), u => u.Kind == QuicTlsUpdateKind.FatalAlert);
        Assert.Equal(Entry.Protocol.ToArray(), positive.Driver.NegotiatedApplicationProtocol.ToArray());

        List<byte[]> invalid = [[], [.. entry, .. entry], [0, 16, 0, 3, 0, 1, 0], [0, 16, 0, 6, 0, 4, 1, 97, 1, 98]];
        for (int length = 1; length < entry.Length; length++)
        {
            invalid.Add(entry[..length]);
        }

        foreach (byte[] extension in invalid)
        {
            var flight = NewClient();
            flight.RequireFailure(WithProtocols(flight.Extensions, extension));
            Assert.True(flight.Driver.NegotiatedApplicationProtocol.IsEmpty);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0759")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Endpoint()
    {
        var runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath(
            connectionSendLimit: 200, localBidirectionalSendLimit: 100);
        await using var connection = new QuicConnection(runtime, CreateSupportedClientOptions(GetUnusedLoopbackEndPoint()));
        var first = connection.RemoteEndPoint;
        var candidate = new QuicConnectionPathIdentity("203.0.113.123", RemotePort: 443);
        QuicS8P2PathValidationTestSupport.StartCandidatePath(runtime, candidate, 30);
        Assert.True(runtime.CandidatePaths.ContainsKey(candidate));
        Assert.Equal(first, connection.RemoteEndPoint);
        QuicPathMigrationRecoveryTestSupport.ValidatePath(runtime, candidate, 40);
        Assert.Equal(IPAddress.Parse(candidate.RemoteAddress), connection.RemoteEndPoint.Address);
        Assert.Equal(candidate.RemotePort, connection.RemoteEndPoint.Port);
        Assert.NotEqual(first, connection.RemoteEndPoint);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0760")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task DetachedEndpoint()
    {
        using var server = Identity();
        await WithPair(server, null, null, (dialed, accepted, address) =>
        {
            var saved = accepted.RemoteEndPoint;
            Assert.True(IPAddress.IsLoopback(saved.Address));
            Assert.InRange(saved.Port, 1, IPEndPoint.MaxPort);
            var changed = accepted.RemoteEndPoint;
            changed.Port = 0;
            changed.Address = IPAddress.Any;
            Assert.Equal(saved, accepted.RemoteEndPoint);
            return Exchange(dialed, accepted, address);
        });
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0761")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task PeerLeaf()
    {
        using var server = Identity();
        using var client = Identity();
        X509Certificate? observed = null;
        await WithPair(server, client, (_, presented, _, _) =>
        {
            observed = presented;
            return presented?.GetCertHashString() == client.Thumbprint;
        }, (dialed, accepted, _) =>
        {
            Assert.NotNull(observed);
            Assert.NotSame(observed, accepted.RemoteCertificate);
            Assert.NotNull(accepted.RemoteCertificate);
            Assert.NotNull(dialed.RemoteCertificate);
            Assert.Equal(client.RawData, accepted.RemoteCertificate.RawData);
            Assert.Equal(server.RawData, dialed.RemoteCertificate.RawData);
            Assert.False(accepted.RemoteCertificate.HasPrivateKey);
            Assert.False(dialed.RemoteCertificate.HasPrivateKey);
            return Task.CompletedTask;
        });
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0762")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Anonymous()
    {
        using var server = Identity();
        await WithPair(server, null, null, (_, accepted, _) =>
        {
            Assert.Null(accepted.RemoteCertificate);
            return Task.CompletedTask;
        });
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0763")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Lifetime()
    {
        using var server = Identity();
        QuicConnection? closed = null;
        X509Certificate2? leaf = null;
        await WithPair(server, null, null, (dialed, _, _) =>
        {
            closed = dialed;
            leaf = dialed.RemoteCertificate;
            Assert.NotNull(leaf);
            Assert.NotEqual(IntPtr.Zero, leaf.Handle);
            Parallel.For(0, 32, i => Assert.Same(leaf, dialed.RemoteCertificate));
            return Task.CompletedTask;
        });
        Assert.NotNull(leaf);
        Assert.NotNull(closed);
        Assert.Equal(IntPtr.Zero, leaf.Handle);
        Assert.Throws<ObjectDisposedException>(() => closed.RemoteCertificate);
        Assert.Throws<ObjectDisposedException>(() => closed.NegotiatedApplicationProtocol);
        Assert.Throws<ObjectDisposedException>(() => closed.RemoteEndPoint);
    }

    private static Flight NewClient()
    {
        var flight = new Flight(clientOptions: new SslClientAuthenticationOptions { ApplicationProtocols = [Entry] });
        var updates = flight.Send(flight.ServerHello);
        Assert.DoesNotContain(updates, u => u.Kind == QuicTlsUpdateKind.FatalAlert);
        return flight;
    }

    private static byte[] WithProtocols(byte[] original, byte[] extra)
    {
        byte[] message = [.. original, .. extra];
        BinaryPrimitives.WriteUInt16BigEndian(message.AsSpan(2), checked((ushort)(message.Length - 4)));
        BinaryPrimitives.WriteUInt16BigEndian(message.AsSpan(4), checked((ushort)(message.Length - 6)));
        return message;
    }
}
