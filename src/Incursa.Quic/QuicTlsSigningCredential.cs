// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Incursa.Quic;

/// <summary>Borrow a user-selected certificate. Each signature opens and releases its own provider handle.</summary>
internal sealed class QuicTlsSigningCredential
{
    private const string RsaEncryptionOid = "1.2.840.113549.1.1.1";
    private const int MinimumRsaKeySize = 2048;
    private readonly X509Certificate2 certificate;

    internal QuicTlsSigningCredential(X509Certificate2 certificate)
    {
        this.certificate = certificate;
        if (!certificate.HasPrivateKey || !CanSign(certificate))
        {
            throw new NotSupportedException("TLS requires a certificate with a signing private key and digital signature usage.");
        }

        if (certificate.PublicKey.Oid.Value == RsaEncryptionOid)
        {
            using RSA? rsa = certificate.GetRSAPrivateKey();
            if (rsa is null || rsa.KeySize < MinimumRsaKeySize)
            {
                throw new NotSupportedException("TLS requires an RSA encryption key of at least 2048 bits.");
            }

            Scheme = QuicTlsSignatureOffers.RsaPss;
        }
        else
        {
            using ECDsa? key = certificate.GetECDsaPrivateKey();
            using ECDsa? publicKey = certificate.GetECDsaPublicKey();
            if (key is null || publicKey is null || !QuicTlsKeySchedule.TryValidateEcdsaP256PublicKey(publicKey))
            {
                throw new NotSupportedException("TLS requires a P-256 ECDSA or RSA encryption signing certificate.");
            }

            Scheme = QuicTlsSignatureOffers.EcdsaP256;
        }

        Leaf = certificate.RawData;
    }

    internal byte[] Leaf { get; }

    internal QuicTlsSignatureOffers Scheme { get; }

    internal static bool CanSign(X509Certificate2 certificate)
    {
        foreach (X509Extension extension in certificate.Extensions)
        {
            if (extension is X509KeyUsageExtension usage && (usage.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0)
            {
                return false;
            }
        }

        return true;
    }

    internal AsymmetricAlgorithm? OpenKey(QuicTlsSignatureOffers offers)
    {
        if ((offers & Scheme) == 0)
        {
            return null;
        }

        try
        {
            return Scheme == QuicTlsSignatureOffers.RsaPss
                ? certificate.GetRSAPrivateKey()
                : certificate.GetECDsaPrivateKey();
        }
        catch (Exception ex) when (ex is CryptographicException or ObjectDisposedException)
        {
            return null;
        }
    }
}
