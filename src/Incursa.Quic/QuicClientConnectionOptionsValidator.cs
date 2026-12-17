// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

#pragma warning disable CA1416

namespace Incursa.Quic;

internal static class QuicClientConnectionOptionsValidator
{
    public static QuicClientConnectionSettings Capture(
        QuicClientConnectionOptions options,
        string parameterName,
        QuicClientCertificatePolicySnapshot? clientCertificatePolicySnapshot = null,
        QuicDetachedResumptionTicketSnapshot? detachedResumptionTicketSnapshot = null,
        ReadOnlyMemory<byte> localHandshakePrivateKey = default,
        QuicClientAddressValidationToken? addressValidationToken = null,
        uint[]? supportedVersions = null)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (options.RemoteEndPoint is null)
        {
            throw new ArgumentNullException($"{parameterName}.{nameof(QuicClientConnectionOptions.RemoteEndPoint)}");
        }

        if (options.RemoteEndPoint is not IPEndPoint remoteEndPoint)
        {
            throw new NotSupportedException("Only IPEndPoint remote endpoints are supported by this client-entry slice.");
        }

        SslClientAuthenticationOptions authenticationOptions = options.ClientAuthenticationOptions
            ?? throw new ArgumentNullException($"{parameterName}.{nameof(QuicClientConnectionOptions.ClientAuthenticationOptions)}");
        QuicClientCertificatePolicySnapshot? capturedCertificatePolicySnapshot =
            clientCertificatePolicySnapshot ?? CapturePeerCertificatePolicySnapshot(options.PeerCertificatePolicy);
        CipherSuitesPolicy? capturedCipherSuitesPolicy = CaptureCipherSuitesPolicy(authenticationOptions.CipherSuitesPolicy);

        if (authenticationOptions.ApplicationProtocols is null)
        {
            throw new ArgumentNullException($"{parameterName}.{nameof(QuicClientConnectionOptions.ClientAuthenticationOptions)}.{nameof(SslClientAuthenticationOptions.ApplicationProtocols)}");
        }

        if (authenticationOptions.ApplicationProtocols.Count == 0)
        {
            throw new ArgumentException("At least one application protocol is required.", $"{parameterName}.{nameof(QuicClientConnectionOptions.ClientAuthenticationOptions)}.{nameof(SslClientAuthenticationOptions.ApplicationProtocols)}");
        }

        if (capturedCertificatePolicySnapshot is not null)
        {
            // CONTEXT: The exact-pinning client floor does not use hostname validation, callback-driven
            // chain validation, or revocation checks, so those knobs are rejected together instead of
            // being silently ignored.
            // SEE: code:src/Incursa.Quic/QuicClientConnectionOptionsValidator.cs#Capture
            // SEE: code:src/Incursa.Quic/QuicClientConnectionOptionsValidator.cs#CapturePeerCertificatePolicySnapshot
            if (!string.IsNullOrEmpty(authenticationOptions.TargetHost))
            {
                throw new NotSupportedException("ClientAuthenticationOptions.TargetHost is not supported when PeerCertificatePolicy is supplied because the exact-pinning path does not use hostname validation.");
            }

            if (authenticationOptions.CertificateChainPolicy is not null)
            {
                throw new NotSupportedException("CertificateChainPolicy is not supported when PeerCertificatePolicy is supplied because the exact-pinning path does not use chain validation.");
            }

            if (authenticationOptions.CertificateRevocationCheckMode != X509RevocationMode.NoCheck)
            {
                throw new NotSupportedException("Certificate revocation checking is not supported when PeerCertificatePolicy is supplied because the exact-pinning path does not use chain validation.");
            }

            if (authenticationOptions.RemoteCertificateValidationCallback is not null)
            {
                throw new NotSupportedException("RemoteCertificateValidationCallback is not supported when PeerCertificatePolicy is supplied because the exact-pinning path does not use the standard callback-driven validation flow.");
            }
        }

        if (authenticationOptions.ClientCertificates is { Count: > 0 } certificates)
        {
            if (certificates.Count != 1 || certificates[0] is not X509Certificate2 leaf)
            {
                throw new NotSupportedException("Specify a single X509Certificate2 client signing certificate.");
            }

            _ = new QuicTlsSigningCredential(leaf);
        }

        if (authenticationOptions.ClientCertificateContext is not null)
        {
            throw new NotSupportedException("Client certificate contexts are not supported by this slice.");
        }

        if (authenticationOptions.LocalCertificateSelectionCallback is not null)
        {
            throw new NotSupportedException("Local certificate selection callbacks are not supported by this slice.");
        }

        if (authenticationOptions.EncryptionPolicy != EncryptionPolicy.RequireEncryption)
        {
            throw new NotSupportedException("Only EncryptionPolicy.RequireEncryption is supported by this slice.");
        }

        if (authenticationOptions.EnabledSslProtocols != SslProtocols.None
            && authenticationOptions.EnabledSslProtocols != SslProtocols.Tls13)
        {
            throw new NotSupportedException("Only TLS 1.3 is supported by this slice.");
        }

        if (authenticationOptions.AllowRenegotiation)
        {
            throw new NotSupportedException("Renegotiation settings are not supported by this slice.");
        }

        if (!authenticationOptions.AllowTlsResume)
        {
            throw new NotSupportedException("TLS resumption settings are not supported by this slice.");
        }

        if (!authenticationOptions.AllowRsaPkcs1Padding || !authenticationOptions.AllowRsaPssPadding)
        {
            throw new NotSupportedException("RSA padding overrides are not supported by this slice.");
        }

        bool resumptionTicketProvided = detachedResumptionTicketSnapshot is not null;
        ReadOnlyMemory<byte> initialAddressValidationToken = default;
        if (addressValidationToken is not null)
        {
            _ = addressValidationToken.TryConsume(
                remoteEndPoint,
                supportedVersions is { Length: > 0 } ? supportedVersions[0] : QuicVersionNegotiation.Version1,
                out initialAddressValidationToken);
        }

        if (!resumptionTicketProvided && options.ResumptionTicket is not null)
        {
            resumptionTicketProvided = true;
            _ = options.ResumptionTicket.TryGetDetachedResumptionTicketSnapshot(out detachedResumptionTicketSnapshot);
        }

        return new QuicClientConnectionSettings(
            CaptureOptions(options, authenticationOptions, capturedCipherSuitesPolicy),
            CloneEndPoint(remoteEndPoint),
            options.LocalEndPoint is null ? null : CloneEndPoint(options.LocalEndPoint),
            capturedCertificatePolicySnapshot,
            detachedResumptionTicketSnapshot,
            resumptionTicketProvided,
            localHandshakePrivateKey,
            initialAddressValidationToken,
            options.SelectedCipherSuite,
            supportedVersions is { Length: > 0 } ? (uint[])supportedVersions.Clone() : null);
    }

    private static QuicClientConnectionOptions CaptureOptions(
        QuicClientConnectionOptions source,
        SslClientAuthenticationOptions authenticationOptions,
        CipherSuitesPolicy? cipherSuitesPolicy)
    {
        QuicReceiveWindowSizes windows = source.InitialReceiveWindowSizes;
        List<SslApplicationProtocol> applicationProtocols = authenticationOptions.ApplicationProtocols is { Count: > 0 } protocols
            ? [.. protocols]
            : throw new ArgumentNullException($"{nameof(source)}.{nameof(QuicClientConnectionOptions.ClientAuthenticationOptions)}.{nameof(SslClientAuthenticationOptions.ApplicationProtocols)}");

        return new QuicClientConnectionOptions
        {
            DefaultCloseErrorCode = source.DefaultCloseErrorCode,
            DefaultStreamErrorCode = source.DefaultStreamErrorCode,
            HandshakeTimeout = source.HandshakeTimeout,
            IdleTimeout = source.IdleTimeout,
            KeepAliveInterval = source.KeepAliveInterval,
            MaxDatagramFrameSize = source.MaxDatagramFrameSize,
            MaxInboundDatagramQueueSize = source.MaxInboundDatagramQueueSize,
            MaxInboundBidirectionalStreams = source.MaxInboundBidirectionalStreams,
            MaxInboundUnidirectionalStreams = source.MaxInboundUnidirectionalStreams,
            StreamCapacityCallback = source.StreamCapacityCallback,
            ConnectionShardPlacementObservationMode =
                source.ConnectionShardPlacementObservationMode,
            ForcedConnectionShardPlacementPolicyValue =
                source.ForcedConnectionShardPlacementPolicyValue,
            ConnectionShardPlacementEvidenceSink =
                source.ConnectionShardPlacementEvidenceSink,
            ApplicationDatagramBatchTransportObservationMode =
                source.ApplicationDatagramBatchTransportObservationMode,
            ForcedApplicationDatagramBatchTransportPolicyValue =
                source.ForcedApplicationDatagramBatchTransportPolicyValue,
            ApplicationDatagramBatchTransportEvidenceSink =
                source.ApplicationDatagramBatchTransportEvidenceSink,
            CongestionPacingProfileObservationMode =
                source.CongestionPacingProfileObservationMode,
            ForcedCongestionPacingProfilePolicyValue =
                source.ForcedCongestionPacingProfilePolicyValue,
            CongestionPacingProfileEvidenceSink =
                source.CongestionPacingProfileEvidenceSink,
            ResumptionTicket = source.ResumptionTicket,
            InitialReceiveWindowSizes = new QuicReceiveWindowSizes
            {
                Connection = windows.Connection,
                LocallyInitiatedBidirectionalStream = windows.LocallyInitiatedBidirectionalStream,
                RemotelyInitiatedBidirectionalStream = windows.RemotelyInitiatedBidirectionalStream,
                UnidirectionalStream = windows.UnidirectionalStream,
            },
            LocalEndPoint = source.LocalEndPoint is null ? null : CloneEndPoint(source.LocalEndPoint),
            PeerCertificatePolicy = ClonePeerCertificatePolicy(source.PeerCertificatePolicy),
            RemoteEndPoint = CloneEndPoint((IPEndPoint)source.RemoteEndPoint),
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                AllowRenegotiation = authenticationOptions.AllowRenegotiation,
                AllowTlsResume = authenticationOptions.AllowTlsResume,
                ApplicationProtocols = applicationProtocols,
                ClientCertificates = authenticationOptions.ClientCertificates is { Count: > 0 } certificates
                    ? new X509CertificateCollection(certificates)
                    : null,
                CipherSuitesPolicy = cipherSuitesPolicy,
                CertificateChainPolicy = authenticationOptions.CertificateChainPolicy?.Clone(),
                CertificateRevocationCheckMode = authenticationOptions.CertificateRevocationCheckMode,
                EnabledSslProtocols = authenticationOptions.EnabledSslProtocols,
                EncryptionPolicy = authenticationOptions.EncryptionPolicy,
                TargetHost = authenticationOptions.TargetHost,
                RemoteCertificateValidationCallback = authenticationOptions.RemoteCertificateValidationCallback,
            },
            };
    }

    private static CipherSuitesPolicy? CaptureCipherSuitesPolicy(CipherSuitesPolicy? source)
    {
        if (source is null)
        {
            return null;
        }

        // CONTEXT: The managed client slice only supports the single cipher suite it can actually
        // negotiate and protect with, so a policy is accepted only when it pins that exact suite.
        // SEE: code:src/Incursa.Quic/QuicClientConnectionOptionsValidator.cs#Capture
        List<TlsCipherSuite> allowedCipherSuites = [];
        foreach (TlsCipherSuite allowedCipherSuite in source.AllowedCipherSuites)
        {
            allowedCipherSuites.Add(allowedCipherSuite);
        }

        if (allowedCipherSuites.Count != 1
            || allowedCipherSuites[0] != TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256)
        {
            throw new NotSupportedException("Cipher suite policies are only supported when they pin TLS_CHACHA20_POLY1305_SHA256 on this slice.");
        }

        return new CipherSuitesPolicy(allowedCipherSuites);
    }

    private static QuicClientCertificatePolicySnapshot? CapturePeerCertificatePolicySnapshot(QuicPeerCertificatePolicy? source)
    {
        return source is null
            ? null
            : new QuicClientCertificatePolicySnapshot(
                source.ExactPeerLeafCertificateDer,
                source.ExplicitTrustMaterialSha256);
    }

    private static QuicPeerCertificatePolicy? ClonePeerCertificatePolicy(QuicPeerCertificatePolicy? source)
    {
        return source is null
            ? null
            : new QuicPeerCertificatePolicy
            {
                ExactPeerLeafCertificateDer = source.ExactPeerLeafCertificateDer,
                ExplicitTrustMaterialSha256 = source.ExplicitTrustMaterialSha256,
            };
    }

    private static IPEndPoint CloneEndPoint(IPEndPoint endPoint)
    {
        ArgumentNullException.ThrowIfNull(endPoint);
        return new IPEndPoint(endPoint.Address, endPoint.Port);
    }
}

internal sealed record QuicClientConnectionSettings(
    QuicClientConnectionOptions Options,
    IPEndPoint RemoteEndPoint,
    IPEndPoint? LocalEndPoint,
    QuicClientCertificatePolicySnapshot? ClientCertificatePolicySnapshot = null,
    QuicDetachedResumptionTicketSnapshot? DetachedResumptionTicketSnapshot = null,
    bool ResumptionTicketProvided = false,
    ReadOnlyMemory<byte> LocalHandshakePrivateKey = default,
    ReadOnlyMemory<byte> InitialAddressValidationToken = default,
    QuicTlsCipherSuite? SelectedCipherSuite = null,
    uint[]? SupportedVersions = null,
    bool AllowClientPeerInitialReplacementBeforeTranscript = false,
    uint[]? OriginalVersionPreferences = null)
{
    internal QuicClientConnectionSettings Restart(uint version) => this with
    {
        OriginalVersionPreferences = SupportedVersions,
        SupportedVersions = [version],
        DetachedResumptionTicketSnapshot = null,
        ResumptionTicketProvided = false,
        LocalHandshakePrivateKey = default,
        InitialAddressValidationToken = default,
    };
}

#pragma warning restore CA1416
