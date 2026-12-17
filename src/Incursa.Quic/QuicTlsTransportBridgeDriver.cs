// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

#pragma warning disable CA1416

namespace Incursa.Quic;

/// <summary>
/// Deterministic internal driver around the transport-facing TLS bridge state.
/// </summary>
internal sealed class QuicTlsTransportBridgeDriver : IQuicTlsTransportBridge
{
    // CONTEXT: handshake ingress drain chunking
    // SEE: code:src/Incursa.Quic/QuicTlsTransportBridgeDriver.cs#DrainBufferedCryptoIntoTranscript
    // The transcript drain uses a fixed 512-byte stack buffer so handshake
    // ingress can be copied in bounded chunks without heap allocation. The size
    // is a throughput/stack-footprint tradeoff and should not be "simplified"
    // into a larger pooled buffer without rechecking the hot path.
    private const int HandshakeIngressDrainChunkBytes = 512;
    private const int Sha256FingerprintLength = 32;
    private const ushort PeerCertificatePolicyMismatchAlertDescription = 0x0031;
    private const string ServerAuthenticationOid = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuthenticationOid = "1.3.6.1.5.5.7.3.2";
    private static readonly IdnMapping s_idnMapping = new();
    private static readonly SearchValues<char> s_safeDnsChars =
        SearchValues.Create("-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz");

    private readonly QuicTransportTlsBridgeState bridgeState;
    private readonly QuicTlsTranscriptProgress handshakeTranscriptProgress;
    private readonly QuicTlsKeySchedule? keySchedule;

    internal ReadOnlyMemory<byte> NegotiatedApplicationProtocol => keySchedule?.NegotiatedApplicationProtocol ?? default;

    internal byte[]? AuthenticatedPeerLeaf { get; private set; }
    private readonly QuicClientCertificatePolicySnapshot? clientCertificatePolicySnapshot;
    private readonly SslClientAuthenticationOptions? clientAuthenticationOptions;
    private readonly byte[]? pinnedPeerLeafCertificateSha256;
    private readonly RemoteCertificateValidationCallback? remoteCertificateValidationCallback;
    private QuicCertificatePolicyRequest? pendingCertificatePolicy;
    private readonly bool emitKeyLogSecrets;
    private X509ChainPolicy? serverClientCertificateChainPolicy;
    private X509RevocationMode serverClientCertificateRevocationCheckMode = X509RevocationMode.NoCheck;
    private RemoteCertificateValidationCallback? serverRemoteCertificateValidationCallback;
    private ReadOnlyMemory<byte> localServerLeafCertificateDer;
    private ReadOnlyMemory<byte> localServerLeafSigningPrivateKey;
    private bool serverClientCertificateRequired;
    private readonly Dictionary<QuicTlsEncryptionLevel, ulong> nextIngressOffsets = [];
    private readonly Dictionary<QuicTlsEncryptionLevel, ulong> transcriptIngressBaseOffsets = [];

    public QuicTlsTransportBridgeDriver(
        QuicTlsRole role = QuicTlsRole.Client,
        QuicTransportTlsBridgeState? bridgeState = null,
        ReadOnlyMemory<byte> localHandshakePrivateKey = default,
        ReadOnlyMemory<byte> pinnedPeerLeafCertificateSha256 = default,
        ReadOnlyMemory<byte> localServerLeafCertificateDer = default,
        ReadOnlyMemory<byte> localServerLeafSigningPrivateKey = default,
        QuicClientCertificatePolicySnapshot? clientCertificatePolicySnapshot = null,
        RemoteCertificateValidationCallback? remoteCertificateValidationCallback = null,
        SslClientAuthenticationOptions? clientAuthenticationOptions = null,
        QuicTlsCipherSuite? selectedCipherSuite = null,
        bool enableServerResumptionTickets = false,
        bool enableServerEarlyData = false,
        QuicServerResumptionTicketStore? serverResumptionTicketStore = null,
        bool emitKeyLogSecrets = false,
        uint transportVersion = QuicVersionNegotiation.Version1)
    {
        Role = role;
        this.bridgeState = bridgeState ?? new QuicTransportTlsBridgeState(role);
        handshakeTranscriptProgress = new QuicTlsTranscriptProgress(Role);
        QuicTlsCipherSuiteProfile? clientCipherSuiteProfile = ResolveClientCipherSuiteProfile(Role, clientAuthenticationOptions);
        keySchedule = new QuicTlsKeySchedule(
            Role,
            localHandshakePrivateKey,
            clientCipherSuiteProfile,
            clientAuthenticationOptions?.ApplicationProtocols,
            enableServerResumptionTickets,
            enableServerEarlyData,
            serverResumptionTicketStore,
            emitKeyLogSecrets,
            transportVersion);
        if (Role == QuicTlsRole.Client && clientAuthenticationOptions?.ClientCertificates is { Count: 1 } clientCertificates
            && clientCertificates[0] is X509Certificate2 clientCertificate)
        {
            keySchedule.ConfigureSigningCredential(new QuicTlsSigningCredential(clientCertificate));
        }

        this.clientCertificatePolicySnapshot = clientCertificatePolicySnapshot;
        this.clientAuthenticationOptions = clientAuthenticationOptions;
        this.emitKeyLogSecrets = emitKeyLogSecrets;

        if (!pinnedPeerLeafCertificateSha256.IsEmpty)
        {
            if (Role != QuicTlsRole.Client)
            {
                throw new ArgumentException("The pinned peer leaf certificate fingerprint is only supported for the client role.", nameof(pinnedPeerLeafCertificateSha256));
            }

            if (pinnedPeerLeafCertificateSha256.Length != Sha256FingerprintLength)
            {
                throw new ArgumentException("The pinned peer leaf certificate fingerprint must be exactly 32 bytes.", nameof(pinnedPeerLeafCertificateSha256));
            }
        }

        if (clientCertificatePolicySnapshot is not null && Role != QuicTlsRole.Client)
        {
            throw new ArgumentException("The client certificate-policy snapshot is only supported for the client role.", nameof(clientCertificatePolicySnapshot));
        }

        this.pinnedPeerLeafCertificateSha256 = pinnedPeerLeafCertificateSha256.ToArray();
        this.remoteCertificateValidationCallback = remoteCertificateValidationCallback;
        this.localServerLeafCertificateDer = localServerLeafCertificateDer;
        this.localServerLeafSigningPrivateKey = localServerLeafSigningPrivateKey;
    }

    private static QuicTlsCipherSuiteProfile? ResolveClientCipherSuiteProfile(
        QuicTlsRole role,
        SslClientAuthenticationOptions? clientAuthenticationOptions)
    {
        if (role != QuicTlsRole.Client
            || clientAuthenticationOptions?.CipherSuitesPolicy is null)
        {
            return null;
        }

        List<TlsCipherSuite> allowedCipherSuites = [];
        foreach (TlsCipherSuite cipherSuite in clientAuthenticationOptions.CipherSuitesPolicy.AllowedCipherSuites)
        {
            allowedCipherSuites.Add(cipherSuite);
        }

        if (allowedCipherSuites.Count != 1
            || allowedCipherSuites[0] != TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256)
        {
            throw new NotSupportedException("Cipher suite policies are only supported when they pin TLS_CHACHA20_POLY1305_SHA256 on this slice.");
        }

        if (!QuicTlsCipherSuiteProfile.TryGet(QuicTlsCipherSuite.TlsChacha20Poly1305Sha256, out QuicTlsCipherSuiteProfile profile))
        {
            throw new InvalidOperationException("The supported ChaCha20 profile is unavailable.");
        }

        return profile;
    }

    /// <summary>
    /// Gets the endpoint role owned by the driver.
    /// </summary>
    public QuicTlsRole Role { get; }

    internal bool DeferCertificatePolicy { get; init; }

    internal bool ReceivedEmptyClientCertificate => keySchedule?.ReceivedEmptyClientCertificate == true;

    internal QuicCertificatePolicyRequest? PendingCertificatePolicy => Volatile.Read(ref pendingCertificatePolicy);

    /// <summary>
    /// Gets the underlying bridge state owned by the runtime.
    /// </summary>
    public QuicTransportTlsBridgeState State => bridgeState;

    /// <summary>
    /// Gets the local ephemeral handshake key share used by the managed key schedule slice.
    /// </summary>
    internal ReadOnlyMemory<byte> LocalHandshakeKeyShare => keySchedule?.LocalKeyShare ?? ReadOnlyMemory<byte>.Empty;

    /// <summary>
    /// Gets the client-role resumption master secret derived during the handshake, if available.
    /// </summary>
    internal ReadOnlyMemory<byte> ResumptionMasterSecret => keySchedule?.ResumptionMasterSecret ?? ReadOnlyMemory<byte>.Empty;

    internal bool TryUpdateTransportVersion(uint version)
    {
        return keySchedule?.TryUpdateTransportVersion(version) == true;
    }

    internal QuicClientCertificatePolicySnapshot? ClientCertificatePolicySnapshot => clientCertificatePolicySnapshot;

    internal bool TryGetExpectedPeerFinishedVerifyData(out byte[] verifyData)
    {
        verifyData = [];
        return keySchedule?.TryGetExpectedPeerFinishedVerifyData(out verifyData) == true;
    }

    internal bool TryGetApplicationTrafficSecrets(
        out ReadOnlyMemory<byte> clientApplicationTrafficSecret,
        out ReadOnlyMemory<byte> serverApplicationTrafficSecret)
    {
        clientApplicationTrafficSecret = keySchedule?.ClientApplicationTrafficSecret ?? ReadOnlyMemory<byte>.Empty;
        serverApplicationTrafficSecret = keySchedule?.ServerApplicationTrafficSecret ?? ReadOnlyMemory<byte>.Empty;
        return !clientApplicationTrafficSecret.IsEmpty
            && !serverApplicationTrafficSecret.IsEmpty;
    }

    /// <inheritdoc />
    public QuicTlsStateUpdateBatch StartHandshake(QuicTransportParameters localTransportParameters)
        => StartHandshake(localTransportParameters, detachedResumptionTicketSnapshot: null, nowTicks: 0);

    internal QuicTlsStateUpdateBatch StartHandshake(
        QuicTransportParameters localTransportParameters,
        QuicDetachedResumptionTicketSnapshot? detachedResumptionTicketSnapshot,
        long nowTicks)
    {
        QuicTlsStateUpdateBatch.Builder updates = default;

        AppendPublishedUpdates(ref updates, PublishLocalTransportParameters(localTransportParameters));

        if (Role == QuicTlsRole.Client
            && keySchedule is not null
            && keySchedule.TryCreateClientHello(
                localTransportParameters,
                clientAuthenticationOptions?.TargetHost,
                detachedResumptionTicketSnapshot,
                nowTicks,
                out byte[] clientHelloBytes))
        {
            keySchedule.AppendLocalHandshakeMessage(clientHelloBytes);
            updates.Add(new QuicTlsStateUpdate(
                QuicTlsUpdateKind.CryptoDataAvailable,
                QuicTlsEncryptionLevel.Initial,
                CryptoDataOffset: 0,
                CryptoData: clientHelloBytes));

            if (detachedResumptionTicketSnapshot is not null
                && detachedResumptionTicketSnapshot.HasEarlyDataPrerequisiteMaterial
                && keySchedule.ResumptionAttemptPending
                && keySchedule.TryDeriveClientEarlyTrafficPacketProtectionMaterial(
                    detachedResumptionTicketSnapshot,
                    clientHelloBytes,
                    out QuicTlsPacketProtectionMaterial zeroRttProtectMaterial))
            {
                updates.Add(new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.PacketProtectionMaterialAvailable,
                    PacketProtectionMaterial: zeroRttProtectMaterial));
            }
        }

        return updates.ToBatch();
    }

    internal bool TryConfigureServerAuthenticationMaterial(
        ReadOnlyMemory<byte> certificateDer,
        ReadOnlyMemory<byte> signingPrivateKey,
        bool clientCertificateRequired = false,
        X509ChainPolicy? serverClientCertificateChainPolicy = null,
        X509RevocationMode serverClientCertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        RemoteCertificateValidationCallback? serverRemoteCertificateValidationCallback = null,
        QuicTlsSigningCredential? credential = null)
    {
        if (Role != QuicTlsRole.Server
            || certificateDer.IsEmpty
            || (credential is null && signingPrivateKey.IsEmpty)
            || (credential is not null && (!signingPrivateKey.IsEmpty || !certificateDer.Span.SequenceEqual(credential.Leaf))))
        {
            return false;
        }

        if (clientCertificateRequired && serverRemoteCertificateValidationCallback is null)
        {
            return false;
        }

        if (clientCertificateRequired
            && serverClientCertificateChainPolicy is not null
            && serverClientCertificateRevocationCheckMode != X509RevocationMode.NoCheck)
        {
            return false;
        }

        if (!clientCertificateRequired
            && serverClientCertificateChainPolicy is not null)
        {
            return false;
        }

        if (!clientCertificateRequired
            && serverClientCertificateRevocationCheckMode != X509RevocationMode.NoCheck)
        {
            return false;
        }

        if (!localServerLeafCertificateDer.IsEmpty
            && !localServerLeafCertificateDer.Span.SequenceEqual(certificateDer.Span))
        {
            return false;
        }

        if (!localServerLeafSigningPrivateKey.IsEmpty
            && !localServerLeafSigningPrivateKey.Span.SequenceEqual(signingPrivateKey.Span))
        {
            return false;
        }

        localServerLeafCertificateDer = certificateDer.ToArray();
        localServerLeafSigningPrivateKey = signingPrivateKey.ToArray();
        serverClientCertificateRequired = clientCertificateRequired;
        this.serverClientCertificateChainPolicy = serverClientCertificateChainPolicy?.Clone();
        this.serverClientCertificateRevocationCheckMode = serverClientCertificateRevocationCheckMode;
        this.serverRemoteCertificateValidationCallback = serverRemoteCertificateValidationCallback;
        handshakeTranscriptProgress.ConfigureServerClientAuthentication(clientCertificateRequired);
        keySchedule?.ConfigureServerClientAuthentication(clientCertificateRequired);
        if (credential is not null)
        {
            keySchedule?.ConfigureSigningCredential(credential);
        }
        return true;
    }

    internal bool TryConfigureEcdsaOnlyReplay() => keySchedule?.TryConfigureEcdsaOnlyReplay() == true;

    internal bool TryConfigureLocalApplicationProtocols(IReadOnlyList<SslApplicationProtocol> applicationProtocols)
    {
        if (Role != QuicTlsRole.Server || keySchedule is null)
        {
            return false;
        }

        if (!keySchedule.TryConfigureLocalApplicationProtocols(applicationProtocols))
        {
            return false;
        }

        handshakeTranscriptProgress.ConfigureServerApplicationProtocols(applicationProtocolsConfigured: true);
        return true;
    }

    internal bool TryConfigureServerResumptionTicketIssuance(bool enabled)
    {
        return keySchedule?.TryConfigureServerResumptionTicketIssuance(enabled) == true;
    }

    internal bool TryConfigureServerEarlyData(bool enabled)
    {
        return keySchedule?.TryConfigureServerEarlyData(enabled) == true;
    }

    /// <inheritdoc />
    public QuicTlsStateUpdateBatch ProcessCryptoFrame(
        QuicTlsEncryptionLevel encryptionLevel,
        ReadOnlyMemory<byte> cryptoFramePayload)
    {
        ulong offset = GetNextIngressOffset(encryptionLevel);
        if (TryBufferIncomingCryptoData(encryptionLevel, offset, cryptoFramePayload, out _))
        {
            nextIngressOffsets[encryptionLevel] = SaturatingAdd(offset, (ulong)cryptoFramePayload.Length);
        }

        return AdvanceHandshakeTranscript(encryptionLevel);
    }

    /// <summary>
    /// Returns a committed peer-parameter update only when the bridge gate admits it.
    /// </summary>
    public QuicTlsStateUpdateBatch CommitPeerTransportParameters(
        QuicTransportParameters peerTransportParameters)
    {
        return bridgeState.CanCommitPeerTransportParameters(peerTransportParameters)
            ? PublishCommittedPeerTransportParameters(peerTransportParameters)
            : QuicTlsStateUpdateBatch.Empty;
    }

    /// <summary>
    /// Advances the deterministic handshake transcript from the buffered inbound CRYPTO bytes.
    /// </summary>
    /// <param name="encryptionLevel">The encryption level to advance.</param>
    /// <returns>The state updates produced by the transcript step.</returns>
    public QuicTlsStateUpdateBatch AdvanceHandshakeTranscript(QuicTlsEncryptionLevel encryptionLevel)
    {
        if (encryptionLevel is not (QuicTlsEncryptionLevel.Initial or QuicTlsEncryptionLevel.Handshake or QuicTlsEncryptionLevel.OneRtt))
        {
            return QuicTlsStateUpdateBatch.Empty;
        }

        if (bridgeState.IsTerminal)
        {
            return QuicTlsStateUpdateBatch.Empty;
        }

        if (PendingCertificatePolicy is not null)
        {
            return QuicTlsStateUpdateBatch.Empty;
        }

        if (bridgeState.InitialIngressCryptoBuffer.BufferedBytes <= 0
            && bridgeState.HandshakeIngressCryptoBuffer.BufferedBytes <= 0
            && bridgeState.OneRttIngressCryptoBuffer.BufferedBytes <= 0)
        {
            return QuicTlsStateUpdateBatch.Empty;
        }

        if (encryptionLevel == QuicTlsEncryptionLevel.OneRtt)
        {
            if (bridgeState.OneRttIngressCryptoBuffer.BufferedBytes == 0)
            {
                return QuicTlsStateUpdateBatch.Empty;
            }

            QuicTlsStateUpdateBatch.Builder oneRttUpdates = default;
            if (DrainBufferedCryptoIntoTranscript(QuicTlsEncryptionLevel.OneRtt))
            {
                DriveTranscriptProgress(ref oneRttUpdates);
            }

            return oneRttUpdates.ToBatch();
        }

        if (bridgeState.LocalTransportParameters is null)
        {
            return QuicTlsStateUpdateBatch.Empty;
        }

        QuicTlsStateUpdateBatch.Builder updates = default;
        if (DrainBufferedCryptoIntoTranscript(QuicTlsEncryptionLevel.Initial))
        {
            DriveTranscriptProgress(ref updates);
            if (bridgeState.IsTerminal)
            {
                return updates.ToBatch();
            }
        }

        if (bridgeState.InitialIngressCryptoBuffer.BufferedBytes == 0
            && bridgeState.HandshakeIngressCryptoBuffer.BufferedBytes > 0)
        {
            if (DrainBufferedCryptoIntoTranscript(QuicTlsEncryptionLevel.Handshake))
            {
                DriveTranscriptProgress(ref updates);
            }
        }

        return updates.ToBatch();
    }

    /// <summary>
    /// Applies a bridge update to the underlying state.
    /// </summary>
    public bool TryApply(QuicTlsStateUpdate update)
    {
        return bridgeState.TryApply(update);
    }

    /// <summary>
    /// Publishes the local transport parameters to the bridge state.
    /// </summary>
    public QuicTlsStateUpdateBatch PublishLocalTransportParameters(
        QuicTransportParameters localTransportParameters)
    {
        return PublishUpdate(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.LocalTransportParametersReady,
            TransportParameters: localTransportParameters));
    }

    /// <summary>
    /// Publishes committed peer transport parameters to the bridge state.
    /// </summary>
    private QuicTlsStateUpdateBatch PublishCommittedPeerTransportParameters(
        QuicTransportParameters peerTransportParameters)
    {
        return PublishUpdate(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.PeerTransportParametersCommitted,
            TransportParameters: peerTransportParameters));
    }

    /// <summary>
    /// Publishes that keys are available for the specified encryption level.
    /// </summary>
    public QuicTlsStateUpdateBatch PublishKeysAvailable(QuicTlsEncryptionLevel encryptionLevel)
    {
        return PublishUpdate(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.KeysAvailable,
            encryptionLevel));
    }

    /// <summary>
    /// Publishes a key-discard update for the specified encryption level.
    /// </summary>
    public QuicTlsStateUpdateBatch PublishKeyDiscard(QuicTlsEncryptionLevel encryptionLevel)
    {
        return PublishUpdate(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.KeysDiscarded,
            encryptionLevel));
    }

    /// <summary>
    /// Publishes a fatal TLS alert into the bridge state.
    /// </summary>
    public QuicTlsStateUpdateBatch PublishFatalAlert(ushort alertDescription)
    {
        return PublishUpdate(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.FatalAlert,
            AlertDescription: alertDescription));
    }

    internal bool TryResetClientPeerHandshakeAttempt()
    {
        if (Role != QuicTlsRole.Client)
        {
            return false;
        }

        bool stateChanged = false;
        CancelCertificatePolicy();
        AuthenticatedPeerLeaf = null;
        stateChanged |= handshakeTranscriptProgress.TryResetClientPeerHandshakeAttempt();
        stateChanged |= keySchedule?.TryResetClientPeerHandshakeAttempt() ?? false;
        stateChanged |= bridgeState.TryResetClientPeerHandshakeAttempt();
        nextIngressOffsets.Clear();
        transcriptIngressBaseOffsets.Clear();
        return stateChanged;
    }

    /// <summary>
    /// Publishes the QUIC-specific TLS KeyUpdate violation into the bridge state.
    /// </summary>
    public QuicTlsStateUpdateBatch PublishProhibitedKeyUpdateViolation()
    {
        return PublishUpdate(new QuicTlsStateUpdate(QuicTlsUpdateKind.ProhibitedKeyUpdateViolation));
    }

    /// <summary>
    /// Derives, installs, and commits the successor 1-RTT packet-protection pair.
    /// </summary>
    internal bool TryInstallOneRttKeyUpdate()
    {
        if (!TryCreateOneRttSuccessorPacketProtectionUpdate(
                out QuicTlsKeySchedule activeKeySchedule,
                out QuicOneRttTrafficSecretUpdate update))
        {
            return false;
        }

        using (update)
        {
            if (!bridgeState.TryInstallOneRttKeyUpdate(
                    update.OpenPacketProtectionMaterial,
                    update.ProtectPacketProtectionMaterial))
            {
                return false;
            }

            return activeKeySchedule.TryCommitOneRttSuccessorTrafficSecrets(update);
        }
    }

    /// <summary>
    /// Installs and commits already authenticated successor 1-RTT packet-protection material.
    /// </summary>
    internal bool TryInstallOneRttKeyUpdate(
        QuicTlsPacketProtectionMaterial openMaterial,
        QuicTlsPacketProtectionMaterial protectMaterial)
    {
        if (!TryCreateOneRttSuccessorPacketProtectionUpdate(
                out QuicTlsKeySchedule activeKeySchedule,
                out QuicOneRttTrafficSecretUpdate update))
        {
            return false;
        }

        using (update)
        {
            if (!update.OpenPacketProtectionMaterial.Matches(openMaterial)
                || !update.ProtectPacketProtectionMaterial.Matches(protectMaterial)
                || !bridgeState.TryInstallOneRttKeyUpdate(openMaterial, protectMaterial))
            {
                return false;
            }

            return activeKeySchedule.TryCommitOneRttSuccessorTrafficSecrets(update);
        }
    }

    /// <summary>
    /// Derives, installs, and commits a repeated local 1-RTT key update after the cooldown gate permits it.
    /// </summary>
    internal bool TryInstallRepeatedOneRttKeyUpdate(ulong nowMicros)
    {
        if (!TryCreateOneRttSuccessorPacketProtectionUpdate(
                out QuicTlsKeySchedule activeKeySchedule,
                out QuicOneRttTrafficSecretUpdate update))
        {
            return false;
        }

        using (update)
        {
            if (!bridgeState.TryInstallRepeatedOneRttKeyUpdate(
                    update.OpenPacketProtectionMaterial,
                    update.ProtectPacketProtectionMaterial,
                    nowMicros))
            {
                return false;
            }

            return activeKeySchedule.TryCommitOneRttSuccessorTrafficSecrets(update);
        }
    }

    /// <summary>
    /// Installs and commits an authenticated repeated peer-initiated 1-RTT key update.
    /// </summary>
    internal bool TryInstallRepeatedPeerOneRttKeyUpdate(
        QuicTlsPacketProtectionMaterial openMaterial,
        QuicTlsPacketProtectionMaterial protectMaterial)
    {
        if (!TryCreateOneRttSuccessorPacketProtectionUpdate(
                out QuicTlsKeySchedule activeKeySchedule,
                out QuicOneRttTrafficSecretUpdate update))
        {
            return false;
        }

        using (update)
        {
            if (!update.OpenPacketProtectionMaterial.Matches(openMaterial)
                || !update.ProtectPacketProtectionMaterial.Matches(protectMaterial)
                || !bridgeState.TryInstallRepeatedPeerOneRttKeyUpdate(openMaterial, protectMaterial))
            {
                return false;
            }

            return activeKeySchedule.TryCommitOneRttSuccessorTrafficSecrets(update);
        }
    }

    /// <summary>
    /// Derives the successor 1-RTT packet-protection pair from the currently stored traffic secrets.
    /// The supported key-update slice retains the installed header-protection keys and advances only
    /// the 1-RTT AEAD key/IV material for the successor Key Phase.
    /// </summary>
    internal bool TryDeriveOneRttSuccessorPacketProtectionMaterial(
        out QuicTlsPacketProtectionMaterial openMaterial,
        out QuicTlsPacketProtectionMaterial protectMaterial)
    {
        openMaterial = default;
        protectMaterial = default;

        if (!TryCreateOneRttSuccessorPacketProtectionUpdate(
                out _,
                out QuicOneRttTrafficSecretUpdate update))
        {
            return false;
        }

        using (update)
        {
            openMaterial = update.OpenPacketProtectionMaterial;
            protectMaterial = update.ProtectPacketProtectionMaterial;
            return true;
        }
    }

    private bool TryCreateOneRttSuccessorPacketProtectionUpdate(
        out QuicTlsKeySchedule activeKeySchedule,
        out QuicOneRttTrafficSecretUpdate update)
    {
        activeKeySchedule = null!;
        update = null!;

        if (keySchedule is not { } localKeySchedule
            || !bridgeState.PeerHandshakeTranscriptCompleted
            || !bridgeState.OneRttKeysAvailable
            || !bridgeState.OneRttOpenPacketProtectionMaterial.HasValue
            || !bridgeState.OneRttProtectPacketProtectionMaterial.HasValue)
        {
            return false;
        }

        if (!localKeySchedule.TryCreateOneRttSuccessorPacketProtectionUpdate(
            bridgeState.OneRttOpenPacketProtectionMaterial.Value.HeaderProtectionKey,
            bridgeState.OneRttProtectPacketProtectionMaterial.Value.HeaderProtectionKey,
            out update))
        {
            return false;
        }

        activeKeySchedule = localKeySchedule;
        return true;
    }

    /// <summary>
    /// Ensures the first successor 1-RTT receive material is retained alongside the current receive material.
    /// </summary>
    internal bool TryEnsureNextOneRttOpenPacketProtectionMaterial(
        out QuicTlsPacketProtectionMaterial openMaterial,
        out bool retainedNewMaterial)
    {
        retainedNewMaterial = false;
        if (bridgeState.RetainedNextOneRttOpenPacketProtectionMaterial.HasValue)
        {
            openMaterial = bridgeState.RetainedNextOneRttOpenPacketProtectionMaterial.Value;
            return true;
        }

        if (!TryDeriveOneRttSuccessorPacketProtectionMaterial(
                out openMaterial,
                out _))
        {
            openMaterial = default;
            return false;
        }

        if (!bridgeState.TryRetainNextOneRttOpenPacketProtectionMaterial(openMaterial))
        {
            openMaterial = default;
            return false;
        }

        retainedNewMaterial = true;
        return true;
    }

    /// <summary>
    /// Discards retained 1-RTT application traffic secrets after a key update has been committed.
    /// </summary>
    internal bool TryDiscardOneRttApplicationTrafficSecrets()
    {
        return keySchedule?.TryDiscardOneRttApplicationTrafficSecrets() == true;
    }

    /// <summary>
    /// Publishes handshake transcript progression to the bridge state.
    /// </summary>
    public QuicTlsStateUpdateBatch PublishTranscriptProgressed(
        QuicTlsTranscriptPhase transcriptPhase,
        QuicTlsHandshakeMessageType? handshakeMessageType = null,
        uint? handshakeMessageLength = null,
        QuicTlsCipherSuite? selectedCipherSuite = null,
        QuicTlsTranscriptHashAlgorithm? transcriptHashAlgorithm = null,
        QuicTransportParameters? transportParameters = null,
        QuicTlsEarlyDataDisposition? earlyDataDisposition = null)
    {
        QuicTlsStateUpdateBatch.Builder updates = default;

        AppendPublishedUpdates(ref updates, PublishUpdate(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.TranscriptProgressed,
            TransportParameters: transportParameters,
            HandshakeMessageType: handshakeMessageType,
            HandshakeMessageLength: handshakeMessageLength,
            SelectedCipherSuite: selectedCipherSuite,
            TranscriptHashAlgorithm: transcriptHashAlgorithm,
            TranscriptPhase: transcriptPhase)));

        if (earlyDataDisposition.HasValue)
        {
            AppendPublishedUpdates(ref updates, PublishUpdate(new QuicTlsStateUpdate(
                QuicTlsUpdateKind.PeerEarlyDataDispositionAvailable,
                PeerEarlyDataDisposition: earlyDataDisposition)));
        }

        return updates.ToBatch();
    }

    /// <summary>
    /// Buffers inbound CRYPTO bytes into the runtime-owned bridge state.
    /// </summary>
    public bool TryBufferIncomingCryptoData(
        QuicTlsEncryptionLevel encryptionLevel,
        ulong offset,
        ReadOnlyMemory<byte> cryptoData,
        out QuicCryptoBufferResult result)
    {
        return bridgeState.TryBufferIncomingCryptoData(encryptionLevel, offset, cryptoData, out result);
    }

    /// <summary>
    /// Dequeues buffered inbound CRYPTO bytes from the bridge state.
    /// </summary>
    public bool TryDequeueIncomingCryptoData(
        QuicTlsEncryptionLevel encryptionLevel,
        Span<byte> destination,
        out int bytesWritten)
    {
        return bridgeState.TryDequeueIncomingCryptoData(encryptionLevel, destination, out bytesWritten);
    }

    /// <summary>
    /// Dequeues buffered inbound CRYPTO bytes from the bridge state together with their starting offset.
    /// </summary>
    public bool TryDequeueIncomingCryptoData(
        QuicTlsEncryptionLevel encryptionLevel,
        Span<byte> destination,
        out ulong offset,
        out int bytesWritten)
    {
        return bridgeState.TryDequeueIncomingCryptoData(encryptionLevel, destination, out offset, out bytesWritten);
    }

    /// <summary>
    /// Buffers outbound CRYPTO bytes into the runtime-owned bridge state.
    /// </summary>
    public bool TryBufferOutgoingCryptoData(
        QuicTlsEncryptionLevel encryptionLevel,
        ulong offset,
        ReadOnlyMemory<byte> cryptoData,
        out QuicCryptoBufferResult result)
    {
        return bridgeState.TryBufferOutgoingCryptoData(encryptionLevel, offset, cryptoData, out result);
    }

    /// <summary>
    /// Dequeues buffered outbound CRYPTO bytes from the bridge state.
    /// </summary>
    public bool TryDequeueOutgoingCryptoData(
        QuicTlsEncryptionLevel encryptionLevel,
        Span<byte> destination,
        out int bytesWritten)
    {
        return bridgeState.TryDequeueOutgoingCryptoData(encryptionLevel, destination, out bytesWritten);
    }

    /// <summary>
    /// Dequeues buffered outbound CRYPTO bytes from the bridge state together with their starting offset.
    /// </summary>
    public bool TryDequeueOutgoingCryptoData(
        QuicTlsEncryptionLevel encryptionLevel,
        Span<byte> destination,
        out ulong offset,
        out int bytesWritten)
    {
        return bridgeState.TryDequeueOutgoingCryptoData(encryptionLevel, destination, out offset, out bytesWritten);
    }

    /// <summary>
    /// Peeks buffered outbound CRYPTO bytes from the bridge state without consuming them.
    /// </summary>
    public bool TryPeekOutgoingCryptoData(
        QuicTlsEncryptionLevel encryptionLevel,
        Span<byte> destination,
        out ulong offset,
        out int bytesWritten)
    {
        return bridgeState.TryPeekOutgoingCryptoData(encryptionLevel, destination, out offset, out bytesWritten);
    }

    private QuicTlsStateUpdateBatch PublishUpdate(QuicTlsStateUpdate update)
    {
        return bridgeState.TryApply(update) ? QuicTlsStateUpdateBatch.One(update) : QuicTlsStateUpdateBatch.Empty;
    }

    private static void AppendPublishedUpdates(
        ref QuicTlsStateUpdateBatch.Builder updates,
        QuicTlsStateUpdateBatch publishedUpdates)
    {
        if (publishedUpdates.Count > 0)
        {
            updates.AddRange(publishedUpdates);
        }
    }

    private bool DrainBufferedCryptoIntoTranscript(QuicTlsEncryptionLevel encryptionLevel)
    {
        Span<byte> cryptoBytes = stackalloc byte[HandshakeIngressDrainChunkBytes];
        bool drainedAny = false;

        while (true)
        {
            int bufferedBytes = encryptionLevel switch
            {
                QuicTlsEncryptionLevel.Initial => bridgeState.InitialIngressCryptoBuffer.BufferedBytes,
                QuicTlsEncryptionLevel.Handshake => bridgeState.HandshakeIngressCryptoBuffer.BufferedBytes,
                QuicTlsEncryptionLevel.OneRtt => bridgeState.OneRttIngressCryptoBuffer.BufferedBytes,
                _ => 0,
            };

            if (bufferedBytes <= 0)
            {
                break;
            }

            int bytesToRead = Math.Min(
                cryptoBytes.Length,
                bufferedBytes);

            if (!bridgeState.TryDequeueIncomingCryptoData(
                encryptionLevel,
                cryptoBytes[..bytesToRead],
                out ulong offset,
                out int bytesWritten)
                || bytesWritten <= 0)
            {
                break;
            }

            if (encryptionLevel == QuicTlsEncryptionLevel.OneRtt)
            {
                handshakeTranscriptProgress.AppendPostHandshakeCryptoBytes(
                    offset,
                    cryptoBytes[..bytesWritten]);
            }
            else
            {
                handshakeTranscriptProgress.AppendCryptoBytes(
                    TranslateIngressOffset(encryptionLevel, offset),
                    cryptoBytes[..bytesWritten]);
            }

            drainedAny = true;
            if (handshakeTranscriptProgress.TerminalAlertDescription.HasValue)
            {
                break;
            }
        }

        return drainedAny;
    }

    private QuicTlsStateUpdateBatch PublishPeerHandshakeTranscriptCompleted()
    {
        return PublishUpdate(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.PeerHandshakeTranscriptCompleted,
            HandshakeMessageType: bridgeState.HandshakeMessageType,
            HandshakeMessageLength: bridgeState.HandshakeMessageLength,
            SelectedCipherSuite: bridgeState.SelectedCipherSuite,
            TranscriptHashAlgorithm: bridgeState.TranscriptHashAlgorithm,
            TranscriptPhase: QuicTlsTranscriptPhase.Completed));
    }

    private QuicTlsStateUpdateBatch PublishKeyScheduleUpdates(QuicTlsTranscriptStep step)
    {
        if (keySchedule is null)
        {
            return QuicTlsStateUpdateBatch.Empty;
        }

        IReadOnlyList<QuicTlsStateUpdate> keyScheduleUpdates = keySchedule.ProcessTranscriptStep(
            step,
            bridgeState.LocalTransportParameters,
            localServerLeafCertificateDer,
            localServerLeafSigningPrivateKey);
        if (step.HandshakeMessageType == QuicTlsHandshakeMessageType.Certificate
            && keySchedule.ReceivedEmptyClientCertificate && keyScheduleUpdates.Count == 0)
        {
            return BeginPeerCertificatePolicy(server: true);
        }

        if (keyScheduleUpdates.Count == 0)
        {
            return QuicTlsStateUpdateBatch.Empty;
        }

        QuicTlsStateUpdateBatch.Builder publishedUpdates = default;
        foreach (QuicTlsStateUpdate update in keyScheduleUpdates)
        {
            if (update.Kind == QuicTlsUpdateKind.KeyLogSecretAvailable && !emitKeyLogSecrets)
            {
                continue;
            }

            QuicTlsStateUpdateBatch publishedUpdate = PublishUpdate(update);
            AppendPublishedUpdates(ref publishedUpdates, publishedUpdate);

            if (publishedUpdate.Count > 0
                && update.Kind == QuicTlsUpdateKind.PeerCertificateVerifyVerified)
            {
                AppendPublishedUpdates(ref publishedUpdates, PublishPeerCertificatePolicyAcceptance());
                if (bridgeState.IsTerminal)
                {
                    return publishedUpdates.ToBatch();
                }
            }
        }

        if (step.HandshakeMessageType == QuicTlsHandshakeMessageType.Finished)
        {
            if (!bridgeState.IsTerminal && bridgeState.PeerCertificatePolicyAccepted)
            {
                AuthenticatedPeerLeaf = keySchedule.CopyPeerLeafCertificate();
            }

            keySchedule.TryDiscardCompletedHandshakeMaterial();
        }

        return publishedUpdates.ToBatch();
    }

    private QuicTlsStateUpdateBatch PublishPeerCertificatePolicyAcceptance()
    {
        if (keySchedule is null || !bridgeState.CanEmitPeerCertificatePolicyAccepted())
        {
            return QuicTlsStateUpdateBatch.Empty;
        }

        if (Role == QuicTlsRole.Server && serverClientCertificateRequired)
        {
            return BeginPeerCertificatePolicy(server: true);
        }

        if (clientCertificatePolicySnapshot is not null)
        {
            return PublishSnapshotAcceptedPeerCertificatePolicy();
        }

        if (clientAuthenticationOptions is not null || remoteCertificateValidationCallback is not null)
        {
            return BeginPeerCertificatePolicy(server: false);
        }

        if (pinnedPeerLeafCertificateSha256 is null || pinnedPeerLeafCertificateSha256.Length == 0)
        {
            return QuicTlsStateUpdateBatch.Empty;
        }

        if (!keySchedule.TryGetPeerLeafCertificateSha256Fingerprint(out byte[] peerLeafCertificateSha256))
        {
            return QuicTlsStateUpdateBatch.Empty;
        }

        try
        {
            if (!CryptographicOperations.FixedTimeEquals(pinnedPeerLeafCertificateSha256, peerLeafCertificateSha256))
            {
                return PublishFatalAlert(PeerCertificatePolicyMismatchAlertDescription);
            }

            return PublishUpdate(new QuicTlsStateUpdate(QuicTlsUpdateKind.PeerCertificatePolicyAccepted));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(peerLeafCertificateSha256);
        }
    }

    private QuicTlsStateUpdateBatch PublishSnapshotAcceptedPeerCertificatePolicy()
    {
        if (keySchedule is null
            || clientCertificatePolicySnapshot is null
            || !bridgeState.CanEmitPeerCertificatePolicyAccepted())
        {
            return QuicTlsStateUpdateBatch.Empty;
        }

        if (!clientCertificatePolicySnapshot.IsComplete)
        {
            return PublishFatalAlert(PeerCertificatePolicyMismatchAlertDescription);
        }

        if (!keySchedule.TryCreatePeerLeafCertificate(out X509Certificate2? peerCertificate)
            || peerCertificate is null)
        {
            return PublishFatalAlert(PeerCertificatePolicyMismatchAlertDescription);
        }

        using (peerCertificate)
        {
            byte[] computedTrustMaterial = [];
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(
                    clientCertificatePolicySnapshot.ExactPeerLeafCertificateDer.Span,
                    peerCertificate.RawData))
                {
                    return PublishFatalAlert(PeerCertificatePolicyMismatchAlertDescription);
                }

                computedTrustMaterial = SHA256.HashData(peerCertificate.RawData);
                if (!CryptographicOperations.FixedTimeEquals(
                    clientCertificatePolicySnapshot.ExplicitTrustMaterialSha256.Span,
                    computedTrustMaterial))
                {
                    return PublishFatalAlert(PeerCertificatePolicyMismatchAlertDescription);
                }

                return PublishUpdate(new QuicTlsStateUpdate(QuicTlsUpdateKind.PeerCertificatePolicyAccepted));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(computedTrustMaterial);
            }
        }
    }

    private QuicTlsStateUpdateBatch BeginPeerCertificatePolicy(bool server)
    {
        byte[]? leaf = keySchedule?.CopyPeerLeafCertificate();
        RemoteCertificateValidationCallback? callback = server
            ? serverRemoteCertificateValidationCallback
            : remoteCertificateValidationCallback;
        bool missingClient = server && serverClientCertificateRequired && keySchedule?.ReceivedEmptyClientCertificate == true;
        if ((leaf is null && !missingClient) || (server && callback is null))
        {
            return PublishFatalAlert(PeerCertificatePolicyMismatchAlertDescription);
        }

        // The worker must not read handshake state. Capture the options it needs
        // before yielding and use this driver only as the callback sender.
        SslClientAuthenticationOptions? client = !server && clientAuthenticationOptions is { } options
            ? new SslClientAuthenticationOptions
            {
                TargetHost = options.TargetHost,
                CertificateChainPolicy = options.CertificateChainPolicy?.Clone(),
                CertificateRevocationCheckMode = options.CertificateRevocationCheckMode,
            }
            : null;
        X509ChainPolicy? policy = server ? serverClientCertificateChainPolicy?.Clone() : null;
        X509RevocationMode revocation = server ? serverClientCertificateRevocationCheckMode : X509RevocationMode.NoCheck;
        var request = new QuicCertificatePolicyRequest(
            () => EvaluatePeerCertificate(this, leaf, client, policy, revocation, callback));
        if (DeferCertificatePolicy)
        {
            pendingCertificatePolicy = request;
            return QuicTlsStateUpdateBatch.Empty;
        }

        // The standalone TLS driver has no connection event loop.
        var decision = request.Evaluate()!;
        if (decision.CallbackError is not null)
        {
            throw decision.CallbackError;
        }

        return PublishCertificateDecision(decision);
    }

    private static bool EvaluatePeerCertificate(
        object sender,
        byte[]? leaf,
        SslClientAuthenticationOptions? client,
        X509ChainPolicy? serverPolicy,
        X509RevocationMode revocation,
        RemoteCertificateValidationCallback? callback)
    {
        if (leaf is null)
        {
            return callback is not null && InvokeCertificateCallback(
                callback, sender, null, null, SslPolicyErrors.RemoteCertificateNotAvailable);
        }

        using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(leaf);
        using X509Chain? chain = client is not null || serverPolicy is not null || revocation != X509RevocationMode.NoCheck
            ? new X509Chain()
            : null;
        SslPolicyErrors errors = SslPolicyErrors.RemoteCertificateChainErrors;
        if (client is not null)
        {
            ConfigureClientCertificateChainPolicy(chain!, client);
            errors = ValidateStandardPeerCertificate(chain!, certificate, client);
        }
        else if (chain is not null)
        {
            if (serverPolicy is not null)
            {
                ConfigureServerClientCertificateChainPolicy(chain, serverPolicy);
            }
            else
            {
                ConfigureServerClientCertificateRevocationCheckMode(chain, revocation);
            }

            if (chain.Build(certificate))
            {
                errors = SslPolicyErrors.None;
            }
        }

        if (callback is null)
        {
            return errors == SslPolicyErrors.None;
        }

        return InvokeCertificateCallback(callback, sender, certificate, chain, errors);
    }

    private static bool InvokeCertificateCallback(
        RemoteCertificateValidationCallback callback,
        object sender,
        X509Certificate2? certificate,
        X509Chain? chain,
        SslPolicyErrors errors)
    {
        try
        {
            return callback(sender, certificate, chain, errors);
        }
        catch (Exception ex)
        {
            throw new QuicException(
                QuicError.CallbackError,
                null,
                "The remote certificate validation callback failed.",
                ex);
        }
    }

    private QuicTlsStateUpdateBatch PublishCertificateDecision(QuicCertificatePolicyRequest.Decision decision)
    {
        if (!decision.Accepted)
        {
            return PublishFatalAlert(PeerCertificatePolicyMismatchAlertDescription);
        }

        // An explicit anonymous admission permits Finished, but authenticates no certificate.
        return keySchedule?.ReceivedEmptyClientCertificate == true
            ? QuicTlsStateUpdateBatch.Empty
            : PublishUpdate(new QuicTlsStateUpdate(QuicTlsUpdateKind.PeerCertificatePolicyAccepted));
    }

    internal void CancelCertificatePolicy()
        => Interlocked.Exchange(ref pendingCertificatePolicy, null)?.Cancel();

    internal bool TryResumeCertificatePolicy(
        QuicCertificatePolicyRequest.Decision decision,
        out QuicTlsStateUpdateBatch updates)
    {
        updates = QuicTlsStateUpdateBatch.Empty;
        if (bridgeState.IsTerminal
            || !ReferenceEquals(
                Interlocked.CompareExchange(ref pendingCertificatePolicy, null, decision.Request),
                decision.Request))
        {
            return false;
        }

        updates = PublishCertificateDecision(decision);
        if (!decision.Accepted
            || (!bridgeState.PeerCertificatePolicyAccepted && keySchedule?.ReceivedEmptyClientCertificate != true))
        {
            return true;
        }

        QuicTlsStateUpdateBatch.Builder resumed = default;
        AppendPublishedUpdates(ref resumed, updates);
        // Finished may already be in the transcript, or queued at the CRYPTO
        // boundary in a later packet. Drain both without waiting for a new arrival.
        DriveTranscriptProgress(ref resumed);
        AppendPublishedUpdates(ref resumed, AdvanceHandshakeTranscript(QuicTlsEncryptionLevel.Handshake));
        AppendPublishedUpdates(ref resumed, AdvanceHandshakeTranscript(QuicTlsEncryptionLevel.OneRtt));
        updates = resumed.ToBatch();
        return true;
    }

    private static void ConfigureServerClientCertificateChainPolicy(
        X509Chain chain,
        X509ChainPolicy serverClientCertificateChainPolicy)
    {
        ArgumentNullException.ThrowIfNull(chain);
        ArgumentNullException.ThrowIfNull(serverClientCertificateChainPolicy);

        chain.ChainPolicy = serverClientCertificateChainPolicy.Clone();

        if (chain.ChainPolicy.ApplicationPolicy.Count == 0)
        {
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ClientAuthenticationOid));
        }
    }

    private static void ConfigureServerClientCertificateRevocationCheckMode(
        X509Chain chain,
        X509RevocationMode serverClientCertificateRevocationCheckMode)
    {
        ArgumentNullException.ThrowIfNull(chain);

        chain.ChainPolicy.RevocationMode = serverClientCertificateRevocationCheckMode;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;

        if (chain.ChainPolicy.ApplicationPolicy.Count == 0)
        {
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ClientAuthenticationOid));
        }
    }

    private static void ConfigureClientCertificateChainPolicy(
        X509Chain chain,
        SslClientAuthenticationOptions clientAuthenticationOptions)
    {
        ArgumentNullException.ThrowIfNull(chain);
        ArgumentNullException.ThrowIfNull(clientAuthenticationOptions);

        if (clientAuthenticationOptions.CertificateChainPolicy is not null)
        {
            chain.ChainPolicy = clientAuthenticationOptions.CertificateChainPolicy.Clone();
        }
        else
        {
            chain.ChainPolicy.RevocationMode = clientAuthenticationOptions.CertificateRevocationCheckMode;
            chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        }

        if (chain.ChainPolicy.ApplicationPolicy.Count == 0)
        {
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthenticationOid));
        }
    }

    private static SslPolicyErrors ValidateStandardPeerCertificate(
        X509Chain chain,
        X509Certificate2 peerCertificate,
        SslClientAuthenticationOptions clientAuthenticationOptions)
    {
        ArgumentNullException.ThrowIfNull(chain);
        ArgumentNullException.ThrowIfNull(peerCertificate);
        ArgumentNullException.ThrowIfNull(clientAuthenticationOptions);

        SslPolicyErrors sslPolicyErrors = chain.Build(peerCertificate)
            ? SslPolicyErrors.None
            : SslPolicyErrors.RemoteCertificateChainErrors;

        if (!string.IsNullOrEmpty(clientAuthenticationOptions.TargetHost)
            && clientAuthenticationOptions.CertificateChainPolicy?.VerificationFlags.HasFlag(X509VerificationFlags.IgnoreInvalidName) != true)
        {
            string normalizedHostName = NormalizeHostName(clientAuthenticationOptions.TargetHost);
            if (!peerCertificate.MatchesHostname(normalizedHostName, allowWildcards: true, allowCommonName: true))
            {
                sslPolicyErrors |= SslPolicyErrors.RemoteCertificateNameMismatch;
            }
        }

        return sslPolicyErrors;
    }

    private static string NormalizeHostName(string? targetHost)
    {
        if (string.IsNullOrEmpty(targetHost))
        {
            return string.Empty;
        }

        targetHost = targetHost.TrimEnd('.');

        try
        {
            return s_idnMapping.GetAscii(targetHost);
        }
        catch (ArgumentException) when (IsSafeDnsString(targetHost))
        {
            // The input looks like a safe DNS string even though IDN conversion rejected it.
        }

        return targetHost;
    }

    private static bool IsSafeDnsString(ReadOnlySpan<char> name)
    {
        return !name.ContainsAnyExcept(s_safeDnsChars);
    }

    private void DriveTranscriptProgress(ref QuicTlsStateUpdateBatch.Builder updates)
    {
        while (PendingCertificatePolicy is null)
        {
            QuicTlsTranscriptStep step = handshakeTranscriptProgress.Advance(Role);

            switch (step.Kind)
            {
                case QuicTlsTranscriptStepKind.None:
                    return;

                case QuicTlsTranscriptStepKind.Progressed:
                case QuicTlsTranscriptStepKind.PeerTransportParametersStaged:
                case QuicTlsTranscriptStepKind.HelloRetryRequestRequested:
                {
                    QuicTlsEarlyDataDisposition? earlyDataDisposition = null;
                    if (step.EarlyDataAccepted.HasValue)
                    {
                        earlyDataDisposition = step.EarlyDataAccepted.Value
                            ? QuicTlsEarlyDataDisposition.Accepted
                            : QuicTlsEarlyDataDisposition.Rejected;
                    }
                    QuicTlsStateUpdateBatch progressedUpdates = PublishTranscriptProgressed(
                    step.TranscriptPhase ?? QuicTlsTranscriptPhase.AwaitingPeerHandshakeMessage,
                    step.HandshakeMessageType,
                    step.HandshakeMessageLength,
                    step.SelectedCipherSuite,
                    step.TranscriptHashAlgorithm,
                    step.TransportParameters,
                    earlyDataDisposition);
                    AppendPublishedUpdates(ref updates, progressedUpdates);
                    if (progressedUpdates.Count == 0)
                    {
                        return;
                    }

                    AppendPublishedUpdates(ref updates, PublishKeyScheduleUpdates(step));
                    if (bridgeState.IsTerminal || PendingCertificatePolicy is not null)
                    {
                        return;
                    }

                    if (bridgeState.CanEmitPeerHandshakeTranscriptCompleted())
                    {
                        AppendPublishedUpdates(ref updates, PublishPeerHandshakeTranscriptCompleted());
                    }

                    break;
                }

                case QuicTlsTranscriptStepKind.PostHandshakeTicketAvailable:
                    AppendPublishedUpdates(ref updates, PublishPostHandshakeTicketUpdate(step));
                    return;

                case QuicTlsTranscriptStepKind.ProhibitedCertificateRequest:
                    AppendPublishedUpdates(ref updates, PublishUpdate(new QuicTlsStateUpdate(QuicTlsUpdateKind.ProhibitedCertificateRequest)));
                    return;

                case QuicTlsTranscriptStepKind.ProhibitedKeyUpdateViolation:
                    AppendPublishedUpdates(ref updates, PublishProhibitedKeyUpdateViolation());
                    return;

                case QuicTlsTranscriptStepKind.Fatal:
                    if (step.AlertDescription.HasValue)
                    {
                        AppendPublishedUpdates(ref updates, PublishFatalAlert(step.AlertDescription.Value));
                    }

                    return;
            }
        }
    }

    private QuicTlsStateUpdateBatch PublishPostHandshakeTicketUpdate(QuicTlsTranscriptStep step)
    {
        if (step.TicketBytes.IsEmpty)
        {
            return QuicTlsStateUpdateBatch.Empty;
        }

        return PublishUpdate(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.PostHandshakeTicketAvailable,
            TranscriptPhase: step.TranscriptPhase,
            TicketNonce: step.TicketNonce,
            TicketLifetimeSeconds: step.TicketLifetimeSeconds,
            TicketAgeAdd: step.TicketAgeAdd,
            TicketMaxEarlyDataSize: step.TicketMaxEarlyDataSize,
            TicketBytes: step.TicketBytes));
    }

    private ulong GetNextIngressOffset(QuicTlsEncryptionLevel encryptionLevel)
    {
        return nextIngressOffsets.TryGetValue(encryptionLevel, out ulong offset)
            ? offset
            : 0;
    }

    private ulong TranslateIngressOffset(QuicTlsEncryptionLevel encryptionLevel, ulong cryptoOffset)
    {
        if (!transcriptIngressBaseOffsets.TryGetValue(encryptionLevel, out ulong transcriptOffsetBase))
        {
            transcriptOffsetBase = handshakeTranscriptProgress.IngressCursor >= cryptoOffset
                ? handshakeTranscriptProgress.IngressCursor - cryptoOffset
                : 0;
            transcriptIngressBaseOffsets[encryptionLevel] = transcriptOffsetBase;
        }

        return SaturatingAdd(transcriptOffsetBase, cryptoOffset);
    }

    private static ulong SaturatingAdd(ulong left, ulong right)
    {
        ulong sum = left + right;
        return sum < left ? ulong.MaxValue : sum;
    }
}

#pragma warning restore CA1416
