// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static Incursa.Quic.Tests.QuicTlsServerFlightTestSupport;

namespace Incursa.Quic.Tests;

internal sealed class QuicClientAuthenticationTestFlight
{
    internal readonly QuicTlsTransportBridgeDriver Driver;
    internal readonly byte[] Hello;
    internal readonly byte[] ServerHello = CreateServerHelloTranscript();
    internal readonly byte[] Extensions = CreateEncryptedExtensionsTranscript(CreatePeerTransportParameters());
    internal readonly byte[] Leaf;
    internal readonly byte[] Certificate;
    internal readonly byte[] Proof;
    internal readonly byte[] Request;
    internal readonly byte[] Finished = [];
    internal byte[] ClientSecret { get; private set; } = [];
    internal readonly byte[] ServerTranscript = [];

    internal QuicClientAuthenticationTestFlight(
        bool rsa = false, byte[]? request = null, bool? trust = true, bool wrongContext = false, bool omitRequest = false,
        System.Net.Security.SslClientAuthenticationOptions? clientOptions = null)
    {
        Request = request ?? [];
        using RSA? key = rsa ? RSA.Create(2048) : null;
        using ECDsa? ec = rsa ? null : ECDsa.Create(ECCurve.NamedCurves.nistP256);
        if (key is not null)
        {
            var csr = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var certificate = csr.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1));
            Leaf = certificate.RawData;
        }
        else
        {
            Leaf = QuicTlsCertificateVerifyTestSupport.CreateLeafCertificateDer(ec!);
        }

        byte[] pin = SHA256.HashData(Leaf);
        if (trust == false)
        {
            pin[0] ^= 1;
        }

        var scalar = CreateScalar(0x11);
        Driver = new(QuicTlsRole.Client, localHandshakePrivateKey: scalar,
            pinnedPeerLeafCertificateSha256: trust.HasValue ? pin : null, emitKeyLogSecrets: true,
            clientAuthenticationOptions: clientOptions,
            remoteCertificateValidationCallback: clientOptions is null ? null :
                (_, peer, _, _) => peer is X509Certificate2 presented && presented.RawData.AsSpan().SequenceEqual(Leaf));
        Hello = Driver.StartHandshake(CreateBootstrapLocalTransportParameters())[1].CryptoData.ToArray();
        Certificate = QuicTlsCertificateVerifyTestSupport.CreateCertificateTranscript(Leaf);
        byte[] signedRequest = omitRequest ? [] : Request;
        byte[] hash = SHA256.HashData([.. Hello, .. ServerHello, .. Extensions, .. signedRequest, .. Certificate]);
        if (key is null)
        {
            Proof = QuicTlsCertificateVerifyTestSupport.CreateCertificateVerifyTranscript(ec!, hash);
        }
        else
        {
            byte[] context = wrongContext ? "TLS 1.3, client CertificateVerify"u8.ToArray() : "TLS 1.3, server CertificateVerify"u8.ToArray();
            byte[] signed = [.. Enumerable.Repeat((byte)0x20, 64), .. context, 0, .. hash];
            byte[] signature = key.SignData(signed, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            Proof = WrapHandshakeMessage(QuicTlsHandshakeMessageType.CertificateVerify, [8, 4, 1, 0, .. signature]);
        }

        if (wrongContext || omitRequest)
        {
            return;
        }

        // Construct a peer Finished independently from the receiving bridge.
        QuicTlsKeySchedule schedule = new(scalar);
        schedule.AppendLocalHandshakeMessage(Hello);
        schedule.ProcessTranscriptStep(CreateServerHelloStep(ServerHello));
        schedule.ProcessTranscriptStep(CreateEncryptedExtensionsStep(CreatePeerTransportParameters()));
        if (Request.Length != 0)
        {
            schedule.AppendLocalHandshakeMessage(Request);
        }

        schedule.ProcessTranscriptStep(CreateCertificateStep(Leaf));
        schedule.ProcessTranscriptStep(CreateCertificateVerifyStep(Proof));
        Assert.True(schedule.TryGetExpectedPeerFinishedVerifyData(out var data));
        Finished = CreateFinishedTranscript(data);
        ServerTranscript = [.. Hello, .. ServerHello, .. Extensions, .. Request, .. Certificate, .. Proof, .. Finished];
    }

    internal QuicTlsStateUpdateBatch Send(byte[] message) => Driver.ProcessCryptoFrame(QuicTlsEncryptionLevel.Handshake, message);

    internal void Begin()
    {
        var updates = Send(ServerHello);
        ClientSecret = updates.Single(x => x.KeyLogSecret?.Label == QuicTlsKeyLogSecret.ClientHandshakeTrafficSecretLabel)
            .KeyLogSecret!.Value.Secret.ToArray();
        Assert.Single(Send(Extensions));
    }

    internal QuicTlsStateUpdateBatch Authenticate(byte[]? proof = null)
    {
        Begin();
        if (Request.Length != 0)
        {
            Assert.Single(Send(Request));
        }

        Assert.Single(Send(Certificate));
        return Send(proof ?? Proof);
    }

    internal byte[] Complete()
    {
        Authenticate();
        Assert.True(Driver.State.PeerCertificatePolicyAccepted);
        return Send(Finished).Single(x => x.Kind == QuicTlsUpdateKind.CryptoDataAvailable).CryptoData.ToArray();
    }

    internal void RequireFailure(byte[] message)
    {
        Assert.Contains(Send(message), x => x.Kind == QuicTlsUpdateKind.FatalAlert);
        Assert.True(Driver.State.IsTerminal);
        Assert.False(Driver.State.PeerFinishedVerified);
    }

    internal static byte[] GetSignatureOffer(byte[] hello)
    {
        Assert.Equal(hello.Length - 4, BinaryPrimitives.ReadInt32BigEndian(hello) & 0xffffff);
        int p = 4 + 2 + 32;
        p += hello[p] + 1;
        p += BinaryPrimitives.ReadUInt16BigEndian(hello.AsSpan(p)) + 2;
        p += hello[p] + 1;
        Assert.Equal(hello.Length - p - 2, BinaryPrimitives.ReadUInt16BigEndian(hello.AsSpan(p)));
        p += 2;
        byte[]? result = null;
        while (p < hello.Length)
        {
            int type = BinaryPrimitives.ReadUInt16BigEndian(hello.AsSpan(p));
            int length = BinaryPrimitives.ReadUInt16BigEndian(hello.AsSpan(p + 2));
            p += 4;
            if (type == 13)
            {
                Assert.Null(result);
                result = hello.AsSpan(p, length).ToArray();
            }

            p += length;
        }

        Assert.Equal(hello.Length, p);
        Assert.NotNull(result);
        return result;
    }
}
