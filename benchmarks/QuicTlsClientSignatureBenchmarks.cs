// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using BenchmarkDotNet.Attributes;
using static Incursa.Quic.Benchmarks.QuicTlsClientFinishedPublicationBenchmarks;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measures the managed client authentication path with an RSA server.</summary>
[MemoryDiagnoser]
public class QuicTlsClientSignatureBenchmarks
{
    private readonly byte[] scalar = CreateScalar(0x11);
    private readonly QuicTransportParameters local = CreateBootstrapLocalTransportParameters();
    private byte[] serverHello = [];
    private byte[] extensions = [];
    private byte[] request = [];
    private byte[] certificate = [];
    private byte[] proof = [];
    private byte[] pin = [];
    private QuicTlsTransportBridgeDriver driver = null!;

    /// <summary>Includes an initial request for client credentials when set.</summary>
    [Params(false, true)]
    public bool RequestCertificate { get; set; }

    /// <summary>Creates a matching certificate and signature outside the measured operation.</summary>
    [GlobalSetup]
    public void Setup()
    {
        using var key = RSA.Create(2048);
        var csr = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var leaf = csr.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        pin = SHA256.HashData(leaf.RawData);
        certificate = CreateCertificateTranscript(leaf.RawData);
        serverHello = CreateServerHelloTranscript();
        extensions = CreateEncryptedExtensionsTranscript(CreateServerTransportParameters());
        if (RequestCertificate)
        {
            request = [13, 0, 0, 11, 0, 0, 8, 0, 13, 0, 4, 0, 2, 8, 4];
        }

        var hello = Start();
        byte[] hash = SHA256.HashData([.. hello, .. serverHello, .. extensions, .. request, .. certificate]);
        byte[] input = [.. Enumerable.Repeat((byte)0x20, 64), .. "TLS 1.3, server CertificateVerify"u8, 0, .. hash];
        byte[] signature = key.SignData(input, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        proof = WrapHandshakeMessage(QuicTlsHandshakeMessageType.CertificateVerify, [8, 4, 1, 0, .. signature]);
    }

    private byte[] Start()
    {
        driver = new(QuicTlsRole.Client, localHandshakePrivateKey: scalar, pinnedPeerLeafCertificateSha256: pin);
        return driver.StartHandshake(local)[1].CryptoData.ToArray();
    }

    /// <summary>Rebuilds a client with its own matching handshake transcript.</summary>
    [IterationSetup]
    public void Prepare() => Start();

    /// <summary>Encodes the signature offer in an initial ClientHello.</summary>
    [Benchmark]
    public int ClientHello() => Start().Length;

    /// <summary>Processes the authentication flight through the certificate policy decision.</summary>
    [Benchmark]
    public int Verify()
    {
        const QuicTlsEncryptionLevel level = QuicTlsEncryptionLevel.Handshake;
        driver.ProcessCryptoFrame(level, serverHello);
        driver.ProcessCryptoFrame(level, extensions);
        if (RequestCertificate)
        {
            driver.ProcessCryptoFrame(level, request);
        }

        driver.ProcessCryptoFrame(level, certificate);
        var results = driver.ProcessCryptoFrame(level, proof);
        if (!driver.State.PeerCertificatePolicyAccepted)
        {
            throw new InvalidOperationException("The RSA server proof did not reach policy acceptance.");
        }

        return results.Count;
    }
}
