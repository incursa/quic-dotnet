// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static Incursa.Quic.Tests.QuicIdentityTestSupport;
using static Incursa.Quic.Tests.QuicLoopbackEstablishmentTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0775
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0775")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Provider()
    {
        foreach (bool rsa in new[] { false, true })
        {
            using var source = Identity(rsa);
            byte[] pfx = source.Export(X509ContentType.Pfx);
            using var certificate = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.DefaultKeySet);
            CryptographicOperations.ZeroMemory(pfx);
            if (OperatingSystem.IsWindows())
            {
                using AsymmetricAlgorithm? key = rsa ? certificate.GetRSAPrivateKey() : certificate.GetECDsaPrivateKey();
                if (key is ECDsaCng ecdsa)
                {
                    Assert.Equal(CngExportPolicies.None, ecdsa.Key.ExportPolicy);
                }
                else if (key is RSACng rsaCng)
                {
                    Assert.Equal(CngExportPolicies.None, rsaCng.Key.ExportPolicy);
                }
            }

            await WithPair(certificate, certificate, (_, peer, _, _) =>
                peer?.GetCertHashString() == certificate.Thumbprint, Exchange);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0776")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task RsaServer()
    {
        using var server = Identity(rsa: true);
        await WithPair(server, null, null, (dialed, accepted, endpoint) =>
        {
            Assert.True(dialed.Runtime.TlsBridgeDriver.State.PeerCertificateVerifyVerified);
            Assert.Equal(server.Thumbprint, dialed.RemoteCertificate?.Thumbprint);
            return Exchange(dialed, accepted, endpoint);
        });
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0777")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task RsaClient()
    {
        using var server = Identity();
        using var client = Identity(rsa: true);
        await WithPair(server, client, (_, peer, _, _) => peer?.GetCertHashString() == client.Thumbprint,
            (dialed, accepted, endpoint) =>
            {
                Assert.True(accepted.Runtime.TlsBridgeDriver.State.PeerCertificateVerifyVerified);
                Assert.True(accepted.Runtime.TlsBridgeDriver.State.PeerCertificatePolicyAccepted);
                Assert.Equal(client.Thumbprint, accepted.RemoteCertificate?.Thumbprint);
                return Exchange(dialed, accepted, endpoint);
            });
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0778")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ServerOffer()
    {
        using var certificate = Identity(rsa: true);
        var credential = new QuicTlsSigningCredential(certificate);
        var server = new QuicTlsTransportBridgeDriver(QuicTlsRole.Server);
        Assert.True(server.TryConfigureServerAuthenticationMaterial(credential.Leaf, default, credential: credential));
        Assert.Single(server.StartHandshake(new QuicTransportParameters
        {
            DisableActiveMigration = true,
            InitialSourceConnectionId = [1, 2, 3],
        }));
        byte[] hello = new QuicClientAuthenticationTestFlight().Hello;
        byte[] offer = QuicClientAuthenticationTestFlight.GetSignatureOffer(hello);
        int index = hello.AsSpan().IndexOf(offer);
        Assert.True(index >= 0);
        Assert.Equal(new byte[] { 0, 6, 4, 3, 8, 4, 4, 1 }, offer);
        hello[index + 5] = 5;
        var updates = server.ProcessCryptoFrame(QuicTlsEncryptionLevel.Handshake, hello);
        Assert.Contains(updates, u => u.Kind == QuicTlsUpdateKind.FatalAlert);
        Assert.DoesNotContain(updates, u => u.Kind == QuicTlsUpdateKind.CryptoDataAvailable);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0779")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Context()
    {
        using var rsa = RSA.Create(2048);
        var hash = SHA256.HashData("test message"u8);
        byte[] client = [.. Enumerable.Repeat((byte)32, 64), .. "TLS 1.3, client CertificateVerify"u8, 0, .. hash];
        byte[] server = [.. Enumerable.Repeat((byte)32, 64), .. "TLS 1.3, server CertificateVerify"u8, 0, .. hash];
        foreach (var role in new[] { QuicTlsRole.Client, QuicTlsRole.Server })
        {
            Assert.True(QuicTlsKeySchedule.TryCreateCertificateVerify(rsa, role, hash, out byte[] proof));
            Assert.Equal(new byte[] { 15, 0, 1, 4, 8, 4, 1, 0 }, proof[..8]);
            Assert.Equal(role == QuicTlsRole.Client, rsa.VerifyData(client, proof[8..], HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
            Assert.Equal(role == QuicTlsRole.Server, rsa.VerifyData(server, proof[8..], HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0780")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Keyless()
    {
        using var server = Identity();
        using var keyless = X509CertificateLoader.LoadCertificate(server.RawData);
        var options = Client(GetUnusedLoopbackEndPoint(), server, keyless);
        Assert.Throws<NotSupportedException>(() => QuicClientConnectionOptionsValidator.Capture(options, "options"));
        Assert.Throws<NotSupportedException>(() => QuicServerConnectionOptionsValidator.Capture(
            CreateSupportedServerOptions(keyless), "options", [SslApplicationProtocol.Http3]));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0781")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Curve()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA384);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1));
        Assert.Throws<NotSupportedException>(() => new QuicTlsSigningCredential(certificate));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0782")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Borrowed()
    {
        using var server = Identity();
        using var client = Identity();
        await WithPair(server, client, (_, peer, _, _) => peer?.GetCertHashString() == client.Thumbprint, Exchange);
        foreach (var certificate in new[] { server, client })
        {
            using var key = certificate.GetECDsaPrivateKey();
            Assert.NotNull(key);
            byte[] proof = key.SignData("still owned"u8, HashAlgorithmName.SHA256);
            Assert.True(key.VerifyData("still owned"u8, proof, HashAlgorithmName.SHA256));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0783")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Concurrent()
    {
        using var server = Identity(rsa: true);
        using var client = Identity();
        using var timeout = new CancellationTokenSource(QuicIdentityTestSupport.Timeout);
        var address = GetUnusedLoopbackEndPoint();
        await using var listener = await Listen(address, server, (_, peer, _, _) => peer?.GetCertHashString() == client.Thumbprint);
        var a = QuicConnection.ConnectAsync(Client(address, server, client), timeout.Token).AsTask();
        var b = QuicConnection.ConnectAsync(Client(address, server, client, exit: true), timeout.Token).AsTask();
        await using var first = await listener.AcceptConnectionAsync(timeout.Token);
        await using var second = await listener.AcceptConnectionAsync(timeout.Token);
        await using var entry = await a;
        await using var exit = await b;
        Assert.NotSame(first.RemoteCertificate, second.RemoteCertificate);
        Assert.NotEqual(first.NegotiatedApplicationProtocol, second.NegotiatedApplicationProtocol);
        await Task.WhenAll(
            Exchange(entry, first.NegotiatedApplicationProtocol == Entry ? first : second, address),
            Exchange(exit, first.NegotiatedApplicationProtocol == Exit ? first : second, address));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0784")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Offered()
    {
        for (int i = 0; i < 8; i++)
        {
            Assert.True(QuicTlsKeySchedule.TryCreateCertificateRequest(out byte[] request));
            Assert.Equal(QuicTlsCertificateVerifyTestSupport.ManagedCertificateRequest(), request);
        }
    }
}
