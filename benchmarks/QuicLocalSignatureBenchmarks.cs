// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Exercise TLS signing through a certificate's provider without extracting private key bytes.</summary>
[MemoryDiagnoser]
public class QuicLocalSignatureBenchmarks
{
    private readonly byte[] hash = SHA256.HashData("TLS transcript"u8);
    private X509Certificate2 certificate = null!;
    private QuicTlsSigningCredential credential = null!;

    /// <summary>Select the RSA-PSS provider or ECDSA P-256.</summary>
    [Params(false, true)]
    public bool UseRsa { get; set; }

    /// <summary>Prepare the certificate outside the signature path.</summary>
    [GlobalSetup]
    public void Setup()
    {
        using AsymmetricAlgorithm key = UseRsa ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = key is RSA rsa
            ? new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=localhost", (ECDsa)key, HashAlgorithmName.SHA256);
        certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1));
        credential = new QuicTlsSigningCredential(certificate);
    }

    /// <summary>Generate an initial client authentication proof.</summary>
    [Benchmark]
    public byte[] ClientProof() => Sign(QuicTlsRole.Client);

    /// <summary>Generate an initial server authentication proof.</summary>
    [Benchmark]
    public byte[] ServerProof() => Sign(QuicTlsRole.Server);

    /// <summary>Release the benchmark certificate.</summary>
    [GlobalCleanup]
    public void Cleanup() => certificate.Dispose();

    private byte[] Sign(QuicTlsRole role)
    {
        using var key = credential.OpenKey(credential.Scheme);
        if (key is null || !QuicTlsKeySchedule.TryCreateCertificateVerify(key, role, hash, out var proof))
        {
            throw new InvalidOperationException("TLS signing failed.");
        }

        return proof;
    }
}
