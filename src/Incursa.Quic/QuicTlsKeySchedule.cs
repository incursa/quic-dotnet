// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Incursa.Quic;

/// <summary>
/// Owns the narrow managed TLS 1.3 key schedule slice for the current endpoint role.
/// </summary>
internal sealed class QuicTlsKeySchedule
{
    private const int HandshakeHeaderLength = 4;
    private const uint ServerResumptionTicketLifetimeSeconds = 6 * 60 * 60;
    private const uint QuicEarlyDataMaxEarlyDataSizeSentinel = uint.MaxValue;
    private const int ServerResumptionTicketNonceLength = 8;
    private const int ServerResumptionTicketBytesLength = 32;
    private const int HkdfLengthFieldLength = sizeof(ushort);
    private const int HkdfLabelLengthFieldLength = 1;
    private const int HkdfContextLengthFieldLength = 1;
    private const int HkdfExpandCounterLength = 1;
    private const byte HkdfExpandCounterValue = 1;
    private const int HashLength = 32;
    private const int Secp256r1CoordinateLength = 32;
    private const int UncompressedPointLength = 1 + (Secp256r1CoordinateLength * 2);
    private const byte UncompressedPointFormat = 0x04;
    private const ushort HandshakeTranscriptVerificationFailureAlertDescription = 0x0033;
    private const ushort HandshakeTranscriptParseFailureAlertDescription = 0x0032;
    private const ushort NoApplicationProtocolAlertDescription = 0x0078;
    private const int UInt16Length = sizeof(ushort);
    private const int UInt24Length = 3;
    private const int CertificateRequestContextLength = 0;
    private const ushort CertificateRequestExtensionsLength = UInt16Length + UInt16Length + CertificateRequestSignatureAlgorithmsExtensionLength;
    private const ushort CertificateRequestSignatureAlgorithmsExtensionType = 0x000D;
    private const ushort CertificateRequestSignatureAlgorithmsExtensionLength = UInt16Length + CertificateRequestSignatureSchemeListLength;
    private const ushort CertificateRequestSignatureSchemeListLength = UInt16Length + UInt16Length;
    private const int UInt24HighByteShift = 16;
    private const int UInt24MidByteShift = 8;
    private const int UInt24HighByteIndex = 0;
    private const int UInt24MidByteIndex = 1;
    private const int UInt24LowByteIndex = 2;
    private const int TlsRandomLength = 32;
    private const byte NullCompressionMethod = 0x00;
    private const int MaximumSessionIdLength = 32;
    private const ushort TlsLegacyVersion = 0x0303;
    private const ushort Tls13Version = 0x0304;
    private const ushort ServerNameExtensionType = 0x0000;
    private const ushort ApplicationLayerProtocolNegotiationExtensionType = 0x0010;
    private const ushort SignatureAlgorithmsExtensionType = 0x000d;
    private const ushort SupportedGroupsExtensionType = 0x000a;
    private const ushort SupportedVersionsExtensionType = 0x002b;
    private const ushort KeyShareExtensionType = 0x0033;
    private const ushort PreSharedKeyExtensionType = 0x0029;
    private const ushort PskKeyExchangeModesExtensionType = 0x002d;
    private const ushort EarlyDataExtensionType = 0x002a;
    private const ushort Secp256r1NamedGroup = (ushort)QuicTlsNamedGroup.Secp256r1;
    private const ushort X25519NamedGroup = (ushort)QuicTlsNamedGroup.X25519;
    private const int X25519KeyShareLength = 32;
    private const ushort TlsCipherSuitesListLength = UInt16Length;
    private const ushort FullSignatureAlgorithmsVectorLength = 3 * UInt16Length;
    private const ushort SupportedGroupsVectorLength = UInt16Length;
    private const byte SupportedVersionsVectorLength = (byte)UInt16Length;
    private const ushort SupportedGroupsExtensionBodyLength = UInt16Length + UInt16Length;
    private const ushort SupportedVersionsExtensionBodyLength = 1 + UInt16Length;
    private const ushort KeyShareEntryFixedLength = UInt16Length + UInt16Length;
    private const byte PskKeyExchangeModesVectorLength = 1;
    private const byte PskDheKeMode = 0x01;
    // CONTEXT: TLS 1.3 CertificateVerify layout
    // SEE: spec:REQ-QUIC-RFC9001-S8-0002
    // SEE: code:src/Incursa.Quic/QuicTlsKeySchedule.cs#TryVerifyCertificateVerifySignature
    // TLS 1.3 signs 64 bytes of 0x20, then the role-specific context string,
    // then a NUL separator, then the transcript hash. Keep the DER ECDSA
    // signature format here because it matches the peer's on-wire signature
    // encoding.
    private const string RsaEncryptionOid = "1.2.840.113549.1.1.1";
    private const int CertificateVerifyContextPrefixLength = 64;
    private const int EcdsaP256KeySizeBits = 256;
    private const byte CertificateVerifySignedDataPrefixByte = 0x20;
    private const DSASignatureFormat CertificateVerifySignatureFormat = DSASignatureFormat.Rfc3279DerSequence;
    private const byte MessageHashHandshakeType = 0xFE;

    // CONTEXT: TLS 1.3 label families
    // SEE: code:src/Incursa.Quic/QuicTlsKeySchedule.cs#HkdfExpandLabel
    // SEE: code:src/Incursa.Quic/QuicTlsKeySchedule.cs#GetPacketProtectionKeyLabel
    // These byte literals are protocol-fixed HKDF and packet-protection labels.
    // Keep the v1/v2 QUIC labels separate because the negotiated transport
    // version selects a different label family, and keep the deterministic
    // ClientHello seed label separate so tests can reproduce ClientHello.random
    // without colliding with TLS labels.
    private static readonly byte[] HkdfLabelPrefix = Encoding.ASCII.GetBytes("tls13 ");
    private static readonly byte[] DerivedLabel = Encoding.ASCII.GetBytes("derived");
    private static readonly byte[] ClientHandshakeTrafficLabel = Encoding.ASCII.GetBytes("c hs traffic");
    private static readonly byte[] ServerHandshakeTrafficLabel = Encoding.ASCII.GetBytes("s hs traffic");
    private static readonly byte[] ClientEarlyTrafficLabel = Encoding.ASCII.GetBytes("c e traffic");
    private static readonly byte[] ClientApplicationTrafficLabel = Encoding.ASCII.GetBytes("c ap traffic");
    private static readonly byte[] ServerApplicationTrafficLabel = Encoding.ASCII.GetBytes("s ap traffic");
    private static readonly byte[] QuicKeyUpdateLabel = Encoding.ASCII.GetBytes("quic ku");
    private static readonly byte[] QuicV2KeyUpdateLabel = Encoding.ASCII.GetBytes("quicv2 ku");
    private static readonly byte[] FinishedLabel = Encoding.ASCII.GetBytes("finished");
    private static readonly byte[] ResumptionMasterLabel = Encoding.ASCII.GetBytes("res master");
    private static readonly byte[] ResumptionLabel = Encoding.ASCII.GetBytes("resumption");
    private static readonly byte[] ResumptionBinderLabel = Encoding.ASCII.GetBytes("res binder");
    private static readonly byte[] DeterministicClientHelloRandomLabel = Encoding.ASCII.GetBytes("incursa.quic.client-random");
    private static readonly byte[] ServerCertificateVerifyContext = Encoding.ASCII.GetBytes("TLS 1.3, server CertificateVerify");
    private static readonly byte[] ClientCertificateVerifyContext = Encoding.ASCII.GetBytes("TLS 1.3, client CertificateVerify");
    private static readonly byte[] QuicKeyLabel = Encoding.ASCII.GetBytes("quic key");
    private static readonly byte[] QuicIvLabel = Encoding.ASCII.GetBytes("quic iv");
    private static readonly byte[] QuicHpLabel = Encoding.ASCII.GetBytes("quic hp");
    private static readonly byte[] QuicV2KeyLabel = Encoding.ASCII.GetBytes("quicv2 key");
    private static readonly byte[] QuicV2IvLabel = Encoding.ASCII.GetBytes("quicv2 iv");
    private static readonly byte[] QuicV2HpLabel = Encoding.ASCII.GetBytes("quicv2 hp");
    private static readonly byte[] HelloRetryRequestRandom = Convert.FromHexString("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");
    private static readonly byte[] ZeroHashInput = new byte[HashLength];
    private static readonly byte[] EmptyTranscriptHash = SHA256.HashData(Array.Empty<byte>());
    private static readonly IdnMapping s_idnMapping = new();
    /// <summary>
    /// Gets the RFC 9001 Appendix B usage limits used for supported packet-protection materials.
    /// </summary>
    private static readonly QuicAeadUsageLimits PacketProtectionUsageLimits = CreatePacketProtectionUsageLimits();

    private readonly QuicTlsRole role;
    private ECDiffieHellman? _localKeyPair;
    private byte[]? _localX25519PrivateKey;
    private byte[]? _localX25519KeyShare;
    private QuicTlsCipherSuiteProfile profile;
    private readonly ArrayBufferWriter<byte> transcriptBytes = new();
    private byte[]? _LocalKeyShareBytes;
    private readonly QuicServerResumptionTicketStore? serverResumptionTicketStore;
    private readonly byte[]? deterministicClientHelloRandom;
    private readonly bool emitKeyLogSecrets;
    private readonly ReadOnlyMemory<byte>? deterministicLocalPrivateKey;
    private uint transportVersion;
    private byte[][] applicationProtocols;

    internal ReadOnlyMemory<byte> NegotiatedApplicationProtocol { get; private set; }
    private byte[]? localHandshakeTranscriptPrefix;

    private ECDiffieHellman LocalKeyPair
    {
        get
        {
            if (_localKeyPair is not null)
            {
                return _localKeyPair;
            }

#pragma warning disable S2372
            var kp = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            if (deterministicLocalPrivateKey is { IsEmpty: false } privKey)
            {
                try
                {
                    kp.ImportParameters(new ECParameters
                    {
                        Curve = ECCurve.NamedCurves.nistP256,
                        D = privKey.ToArray(),
                    });
                }
                catch (CryptographicException ex)
                {
                    throw new ArgumentException("The local private key must be a valid P-256 scalar.", innerException: ex);
                }
            }
#pragma warning restore S2372

            _localKeyPair = kp;
            return kp;
        }
    }

    internal byte[] LocalKeyShareBytes
        => _LocalKeyShareBytes ??= ExportUncompressedPoint(LocalKeyPair.ExportParameters(false));

    internal bool HasX25519KeyShare
    {
        get
        {
            if (role != QuicTlsRole.Server)
            {
                return false;
            }

            EnsureX25519KeyPair();
            return _localX25519KeyShare is not null;
        }
    }

    internal byte[]? LocalX25519KeyShareBytes
    {
        get
        {
            if (role != QuicTlsRole.Server)
            {
                return null;
            }

            EnsureX25519KeyPair();
            return _localX25519KeyShare;
        }
    }

    internal byte[]? LocalX25519PrivateKeyBytes
    {
        get
        {
            if (role != QuicTlsRole.Server)
            {
                return null;
            }

            EnsureX25519KeyPair();
            return _localX25519PrivateKey;
        }
    }

    private void EnsureX25519KeyPair()
    {
        if (_localX25519PrivateKey is not null)
        {
            return;
        }

        if (QuicTlsX25519.TryCreateKeyPair(out byte[] x25519PrivateKey, out byte[] x25519KeyShare))
        {
            _localX25519PrivateKey = x25519PrivateKey;
            _localX25519KeyShare = x25519KeyShare;
        }
    }

    private byte[]? handshakeSecret;
    private byte[]? clientHandshakeTrafficSecret;
    private byte[]? serverHandshakeTrafficSecret;
    private byte[]? resumptionMasterSecret;
    private byte[]? pendingResumptionPsk;
    private byte[]? clientApplicationTrafficSecret;
    private byte[]? serverApplicationTrafficSecret;
    private byte[]? clientHelloRandom;
    private byte[]? peerLeafCertificateDer;
    private bool handshakeSecretsDerived;
    private bool localServerFlightCompleted;
    private bool serverClientCertificateRequired;
    private bool receivedInitialCertificateRequest;
    private QuicTlsSignatureOffers requestedClientSignatures;
    private QuicTlsSigningCredential? localSigningCredential;
    private byte[]? serverFinishedHash;

    internal bool ReceivedEmptyClientCertificate { get; private set; }

    internal void ConfigureSigningCredential(QuicTlsSigningCredential credential)
        => localSigningCredential = credential;

    private bool CanVerifyRsa => !replayEcdsaOffer
        && (role == QuicTlsRole.Client || (serverClientCertificateRequired && localServerFlightCompleted));
    private bool replayEcdsaOffer;
    private bool peerCertificateVerifyVerified;
    private bool peerFinishedVerified;
    private bool resumptionAttemptPending;
    private bool serverHelloRetryRequestPending;
    private bool serverResumptionTicketsEnabled;
    private bool serverEarlyDataEnabled;
    private bool isTerminal;
    private ulong nextServerInitialCryptoOffset;
    private ulong nextServerOneRttCryptoOffset;

    /// <summary>
    /// Creates the client-role TLS key schedule, optionally seeded with a deterministic local private key for tests.
    /// </summary>
    /// <param name="localPrivateKey">An optional P-256 private scalar to import for deterministic tests.</param>
    /// <param name="clientCipherSuiteProfile">An optional client cipher-suite profile to bind to the client role.</param>
    /// <param name="applicationProtocols">The configured ALPN protocols to advertise for the client role.</param>
    internal QuicTlsKeySchedule(
        ReadOnlyMemory<byte> localPrivateKey = default,
        QuicTlsCipherSuiteProfile? clientCipherSuiteProfile = null,
        IReadOnlyList<SslApplicationProtocol>? applicationProtocols = null)
        : this(QuicTlsRole.Client, localPrivateKey, clientCipherSuiteProfile, applicationProtocols)
    {
    }

    /// <summary>
    /// Creates the managed TLS key schedule for the current role, optionally seeded with a deterministic local private key for tests.
    /// </summary>
    /// <param name="role">The endpoint role that owns the key schedule.</param>
    /// <param name="localPrivateKey">An optional P-256 private scalar to import for deterministic tests.</param>
    /// <param name="selectedCipherSuite">An optional selected cipher suite to bind when the schedule is created for the client role.</param>
    /// <param name="applicationProtocols">The configured ALPN protocols owned by this role.</param>
    internal QuicTlsKeySchedule(
        QuicTlsRole role,
        ReadOnlyMemory<byte> localPrivateKey,
        QuicTlsCipherSuite selectedCipherSuite,
        IReadOnlyList<SslApplicationProtocol>? applicationProtocols = null)
        : this(role, localPrivateKey, ResolveSelectedCipherSuiteProfile(selectedCipherSuite), applicationProtocols)
    {
    }

    /// <summary>
    /// Creates the managed TLS key schedule for the current role, optionally seeded with a deterministic local private key for tests.
    /// </summary>
    /// <param name="role">The endpoint role that owns the key schedule.</param>
    /// <param name="localPrivateKey">An optional P-256 private scalar to import for deterministic tests.</param>
    /// <param name="clientCipherSuiteProfile">An optional client cipher-suite profile to bind when the schedule is created for the client role.</param>
    /// <param name="applicationProtocols">The configured ALPN protocols owned by this role.</param>
    /// <param name="enableServerResumptionTickets">Whether the server role may emit and accept post-handshake resumption tickets.</param>
    /// <param name="enableServerEarlyData">Whether the server role may advertise and accept QUIC early data.</param>
    /// <param name="serverResumptionTicketStore">The server-owned ticket store used to validate managed resumption PSK offers.</param>
    /// <param name="emitKeyLogSecrets">Whether traffic-secret updates should be published for opt-in SSLKEYLOGFILE export.</param>
    /// <param name="transportVersion">The negotiated QUIC transport version that owns the key schedule labels.</param>
    internal QuicTlsKeySchedule(
        QuicTlsRole role,
        ReadOnlyMemory<byte> localPrivateKey = default,
        QuicTlsCipherSuiteProfile? clientCipherSuiteProfile = null,
        IReadOnlyList<SslApplicationProtocol>? applicationProtocols = null,
        bool enableServerResumptionTickets = false,
        bool enableServerEarlyData = false,
        QuicServerResumptionTicketStore? serverResumptionTicketStore = null,
        bool emitKeyLogSecrets = false,
        uint transportVersion = QuicVersionNegotiation.Version1)
    {
        this.role = role;
        serverResumptionTicketsEnabled = role == QuicTlsRole.Server && enableServerResumptionTickets;
        serverEarlyDataEnabled = role == QuicTlsRole.Server && enableServerResumptionTickets && enableServerEarlyData;
        this.serverResumptionTicketStore = role == QuicTlsRole.Server ? serverResumptionTicketStore : null;
        this.emitKeyLogSecrets = emitKeyLogSecrets;
        this.transportVersion = transportVersion;

        if (clientCipherSuiteProfile.HasValue)
        {
            profile = clientCipherSuiteProfile.Value;
        }
        else if (!QuicTlsCipherSuiteProfile.TryGet(QuicTlsCipherSuite.TlsAes128GcmSha256, out profile))
        {
            throw new InvalidOperationException("The supported TLS 1.3 profile is unavailable.");
        }

        deterministicLocalPrivateKey = localPrivateKey.IsEmpty ? null : localPrivateKey;
        if (!localPrivateKey.IsEmpty)
        {
            deterministicClientHelloRandom = DeriveDeterministicClientHelloRandom(localPrivateKey.Span);
        }

        this.applicationProtocols = NormalizeApplicationProtocols(applicationProtocols);
    }

    internal bool TryUpdateTransportVersion(uint version)
    {
        if (!QuicVersionNegotiation.IsSupportedTransportVersion(version))
        {
            return false;
        }

        transportVersion = version;
        return true;
    }

    private static QuicTlsCipherSuiteProfile? ResolveSelectedCipherSuiteProfile(QuicTlsCipherSuite selectedCipherSuite)
    {
        if (!QuicTlsCipherSuiteProfile.TryGet(selectedCipherSuite, out QuicTlsCipherSuiteProfile profile))
        {
            throw new NotSupportedException("The selected cipher suite is not supported by this slice.");
        }

        return profile;
    }

    private static bool IsSupportedServerClientHelloNamedGroup(QuicTlsNamedGroup namedGroup)
        => namedGroup is QuicTlsNamedGroup.Secp256r1 or QuicTlsNamedGroup.X25519;

    /// <summary>
    /// Gets the public local ephemeral key share associated with the current role's key pair.
    /// </summary>
    public ReadOnlyMemory<byte> LocalKeyShare => LocalKeyShareBytes;

    /// <summary>
    /// Gets the derived resumption master secret, if the handshake has reached the point where it is available.
    /// </summary>
    internal ReadOnlyMemory<byte> ResumptionMasterSecret => resumptionMasterSecret ?? ReadOnlyMemory<byte>.Empty;

    internal ReadOnlyMemory<byte> ClientApplicationTrafficSecret => clientApplicationTrafficSecret ?? ReadOnlyMemory<byte>.Empty;

    internal ReadOnlyMemory<byte> ServerApplicationTrafficSecret => serverApplicationTrafficSecret ?? ReadOnlyMemory<byte>.Empty;

    /// <summary>
    /// Gets whether the current client ClientHello attempted PSK resumption and may surface 0-RTT material.
    /// </summary>
    internal bool ResumptionAttemptPending => resumptionAttemptPending;

    /// <summary>
    /// Configures whether the server role should emit a CertificateRequest and accept a client certificate response.
    /// </summary>
    internal void ConfigureServerClientAuthentication(bool clientCertificateRequired)
    {
        if (role == QuicTlsRole.Server)
        {
            serverClientCertificateRequired = clientCertificateRequired;
        }
    }

    private ushort SignatureAlgorithmsVectorLength => replayEcdsaOffer ? (ushort)UInt16Length : FullSignatureAlgorithmsVectorLength;

    private ushort SignatureAlgorithmsExtensionBodyLength => checked((ushort)(UInt16Length + SignatureAlgorithmsVectorLength));

    // The archived server flight authenticates the exact original ClientHello bytes.
    // Normal handshakes, including deterministic clients, use the full offer by default.
    internal bool TryConfigureEcdsaOnlyReplay()
    {
        if (role != QuicTlsRole.Client || deterministicClientHelloRandom is null || clientHelloRandom is not null)
        {
            return false;
        }

        replayEcdsaOffer = true;
        return true;
    }

    internal bool TryConfigureLocalApplicationProtocols(IReadOnlyList<SslApplicationProtocol> applicationProtocols)
    {
        if (role != QuicTlsRole.Server)
        {
            return false;
        }

        byte[][] normalizedProtocols = NormalizeApplicationProtocols(applicationProtocols);
        if (normalizedProtocols.Length == 0)
        {
            return false;
        }

        if (this.applicationProtocols.Length == 0)
        {
            this.applicationProtocols = normalizedProtocols;
            return true;
        }

        return HaveSameApplicationProtocols(this.applicationProtocols, normalizedProtocols);
    }

    internal bool TryConfigureServerResumptionTicketIssuance(bool enabled)
    {
        if (role != QuicTlsRole.Server)
        {
            return !enabled;
        }

        if (handshakeSecretsDerived && serverResumptionTicketsEnabled != enabled)
        {
            return false;
        }

        serverResumptionTicketsEnabled = enabled;
        if (!enabled)
        {
            serverEarlyDataEnabled = false;
        }

        return true;
    }

    // CONTEXT: Server early data coupling
    // SEE: code:src/Incursa.Quic/QuicTlsKeySchedule.cs#TryConfigureServerResumptionTicketIssuance
    // SEE: code:src/Incursa.Quic/QuicZeroRttTransportParameterPolicy.cs#CreateRememberedTransportParametersForClientZeroRtt
    // Early data is only meaningful when the server can also issue and later
    // validate resumption tickets, so the flag stays coupled to the ticket path
    // and is forced off when ticket issuance is disabled.
    internal bool TryConfigureServerEarlyData(bool enabled)
    {
        if (role != QuicTlsRole.Server)
        {
            return !enabled;
        }

        if (enabled && !serverResumptionTicketsEnabled)
        {
            return false;
        }

        if (handshakeSecretsDerived && serverEarlyDataEnabled != enabled)
        {
            return false;
        }

        serverEarlyDataEnabled = enabled;
        return true;
    }

    /// <summary>
    /// Creates the supported client Initial ClientHello transcript bytes for the current key share and transport parameters.
    /// </summary>
    internal bool TryCreateClientHello(QuicTransportParameters localTransportParameters, out byte[] clientHelloBytes)
        => TryCreateClientHello(localTransportParameters, targetHost: null, out clientHelloBytes);

    /// <summary>
    /// Creates the supported client Initial ClientHello transcript bytes for the current key share, target host, and transport parameters.
    /// </summary>
    internal bool TryCreateClientHello(
        QuicTransportParameters localTransportParameters,
        string? targetHost,
        out byte[] clientHelloBytes)
        => TryCreateClientHello(localTransportParameters, targetHost, detachedResumptionTicketSnapshot: null, nowTicks: 0, out clientHelloBytes);

    /// <summary>
    /// Creates the supported client Initial ClientHello transcript bytes for the current key share and transport parameters.
    /// </summary>
    internal bool TryCreateClientHello(
        QuicTransportParameters localTransportParameters,
        QuicDetachedResumptionTicketSnapshot? detachedResumptionTicketSnapshot,
        long nowTicks,
        out byte[] clientHelloBytes)
        => TryCreateClientHello(localTransportParameters, targetHost: null, detachedResumptionTicketSnapshot, nowTicks, out clientHelloBytes);

    /// <summary>
    /// Creates the supported client Initial ClientHello transcript bytes for the current key share, target host, and transport parameters.
    /// </summary>
    internal bool TryCreateClientHello(
        QuicTransportParameters localTransportParameters,
        string? targetHost,
        QuicDetachedResumptionTicketSnapshot? detachedResumptionTicketSnapshot,
        long nowTicks,
        out byte[] clientHelloBytes)
    {
        clientHelloBytes = Array.Empty<byte>();

        if (role != QuicTlsRole.Client)
        {
            return false;
        }

        byte[] transportParametersEncoded = ArrayPool<byte>.Shared.Rent(512);
        try
        {
            if (!QuicTransportParametersCodec.TryFormatTransportParameters(
                localTransportParameters,
                QuicTransportParameterRole.Client,
                transportParametersEncoded,
                out int transportParametersEncodedBytes))
            {
                return false;
            }

            if (!TryCreateClientHelloServerNameBytes(targetHost, out byte[] serverNameBytes))
            {
                return false;
            }

            int serverNameExtensionLength = GetClientHelloServerNameExtensionLength(serverNameBytes);
            int supportedVersionsExtensionLength = 2 + 2 + 1 + 2;
            int applicationProtocolsExtensionLength = GetApplicationLayerProtocolNegotiationExtensionLength(applicationProtocols);
            int signatureAlgorithmsExtensionLength = UInt16Length + UInt16Length + SignatureAlgorithmsExtensionBodyLength;
            int supportedGroupsExtensionLength = 2 + 2 + 2 + 2;
            int keyShareExtensionLength = 2 + 2 + 2 + 2 + 2 + LocalKeyShareBytes.Length;
            int transportParametersExtensionLength = 2 + 2 + transportParametersEncodedBytes;
            int baseExtensionsLength = serverNameExtensionLength
                + supportedVersionsExtensionLength
                + applicationProtocolsExtensionLength
                + signatureAlgorithmsExtensionLength
                + supportedGroupsExtensionLength
                + keyShareExtensionLength
                + transportParametersExtensionLength;

            DiscardPendingResumptionPsk();

            if (CanAttemptResumption(detachedResumptionTicketSnapshot)
                && TryCreateResumptionClientHello(
                    transportParametersEncoded.AsSpan(0, transportParametersEncodedBytes),
                    serverNameBytes,
                    baseExtensionsLength,
                    detachedResumptionTicketSnapshot!,
                    nowTicks,
                    out clientHelloBytes))
            {
                resumptionAttemptPending = true;
                return true;
            }

            resumptionAttemptPending = false;
            return TryCreateInitialClientHello(
                transportParametersEncoded.AsSpan(0, transportParametersEncodedBytes),
                serverNameBytes,
                baseExtensionsLength,
                out clientHelloBytes);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(transportParametersEncoded);
        }
    }

    /// <summary>
    /// Appends a local handshake message to the managed transcript without advancing peer state.
    /// </summary>
    internal void AppendLocalHandshakeMessage(ReadOnlySpan<byte> handshakeMessageBytes)
    {
        if (role == QuicTlsRole.Client
            && localHandshakeTranscriptPrefix is null
            && transcriptBytes.WrittenCount == 0
            && !handshakeMessageBytes.IsEmpty)
        {
            localHandshakeTranscriptPrefix = handshakeMessageBytes.ToArray();
        }

        AppendTranscriptMessage(handshakeMessageBytes);
    }

    // CONTEXT: Client retry transcript replay
    // SEE: code:src/Incursa.Quic/QuicTlsKeySchedule.cs#AppendLocalHandshakeMessage
    // SEE: code:src/Incursa.Quic/QuicTlsKeySchedule.cs#ReplaceTranscriptWithHelloRetryRequestPrefix
    // Cache only the first local handshake message so the client can replay the
    // exact transcript prefix after a retry without retaining the abandoned
    // peer attempt.
    internal bool TryResetClientPeerHandshakeAttempt()
    {
        if (role != QuicTlsRole.Client
            || localHandshakeTranscriptPrefix is null)
        {
            return false;
        }

        bool stateChanged = transcriptBytes.WrittenCount != localHandshakeTranscriptPrefix.Length
            || handshakeSecret is not null
            || clientHandshakeTrafficSecret is not null
            || serverHandshakeTrafficSecret is not null
            || resumptionMasterSecret is not null
            || clientApplicationTrafficSecret is not null
            || serverApplicationTrafficSecret is not null
            || peerLeafCertificateDer is not null
            || handshakeSecretsDerived
            || localServerFlightCompleted
            || peerCertificateVerifyVerified
            || peerFinishedVerified
            || isTerminal;

        transcriptBytes.Clear();
        transcriptBytes.Write(localHandshakeTranscriptPrefix);
        handshakeSecret = null;
        clientHandshakeTrafficSecret = null;
        serverHandshakeTrafficSecret = null;
        resumptionMasterSecret = null;
        DiscardPendingResumptionPsk();
        clientApplicationTrafficSecret = null;
        serverApplicationTrafficSecret = null;
        NegotiatedApplicationProtocol = default;
        peerLeafCertificateDer = null;
        receivedInitialCertificateRequest = false;
        requestedClientSignatures = default;
        ReceivedEmptyClientCertificate = false;
        serverFinishedHash = null;
        handshakeSecretsDerived = false;
        localServerFlightCompleted = false;
        peerCertificateVerifyVerified = false;
        peerFinishedVerified = false;
        isTerminal = false;
        return stateChanged;
    }

    /// <summary>
    /// Gets whether the key schedule has already published handshake traffic secrets.
    /// </summary>
    public bool HandshakeSecretsDerived => handshakeSecretsDerived;

    /// <summary>
    /// Gets whether the peer Finished has been verified with the managed key schedule.
    /// </summary>
    public bool PeerFinishedVerified => peerFinishedVerified;

    /// <summary>
    /// Gets whether the peer CertificateVerify signature has been verified with the managed key schedule.
    /// </summary>
    public bool PeerCertificateVerifyVerified => peerCertificateVerifyVerified;

    /// <summary>
    /// Copies the current managed handshake transcript bytes for focused tests.
    /// </summary>
    internal bool TryCopyHandshakeTranscriptBytes(Span<byte> destination, out int bytesWritten)
    {
        bytesWritten = transcriptBytes.WrittenCount;
        if (destination.Length < bytesWritten)
        {
            bytesWritten = 0;
            return false;
        }

        transcriptBytes.WrittenSpan.CopyTo(destination);
        return true;
    }

    /// <summary>
    /// Gets the peer Finished verify data for the current handshake transcript, if the handshake secret has been derived.
    /// </summary>
    internal bool TryGetExpectedPeerFinishedVerifyData(out byte[] verifyData)
    {
        verifyData = Array.Empty<byte>();

        ReadOnlySpan<byte> peerFinishedTrafficSecret = role == QuicTlsRole.Server
            ? clientHandshakeTrafficSecret ?? []
            : serverHandshakeTrafficSecret ?? [];

        if (peerFinishedTrafficSecret.IsEmpty
            || (role == QuicTlsRole.Server && !localServerFlightCompleted))
        {
            return false;
        }

        verifyData = DeriveFinishedVerifyData(peerFinishedTrafficSecret, HashTranscript());
        return true;
    }

    /// <summary>
    /// Gets the SHA-256 fingerprint of the parsed peer leaf certificate, if one has already been staged.
    /// </summary>
    internal bool TryGetPeerLeafCertificateSha256Fingerprint(out byte[] fingerprint)
    {
        fingerprint = Array.Empty<byte>();

        if (peerLeafCertificateDer is null)
        {
            return false;
        }

        fingerprint = SHA256.HashData(peerLeafCertificateDer);
        return true;
    }

    internal byte[]? CopyPeerLeafCertificate() => peerLeafCertificateDer?.ToArray();

    internal bool TryCreatePeerLeafCertificate(out X509Certificate2? certificate)
    {
        certificate = null;

        if (peerLeafCertificateDer is null)
        {
            return false;
        }

        try
        {
            certificate = X509CertificateLoader.LoadCertificate(peerLeafCertificateDer);
            return true;
        }
        catch (CryptographicException)
        {
            certificate = null;
            return false;
        }
    }

    /// <summary>
    /// Processes one handshake transcript step and returns any bridge-visible updates produced by the key schedule.
    /// </summary>
    internal IReadOnlyList<QuicTlsStateUpdate> ProcessTranscriptStep(QuicTlsTranscriptStep step)
    {
        return ProcessTranscriptStep(step, localTransportParameters: null);
    }

    /// <summary>
    /// Processes one handshake transcript step and returns any bridge-visible updates produced by the key schedule.
    /// </summary>
    internal IReadOnlyList<QuicTlsStateUpdate> ProcessTranscriptStep(
        QuicTlsTranscriptStep step,
        QuicTransportParameters? localTransportParameters,
        ReadOnlyMemory<byte> localServerLeafCertificateDer = default,
        ReadOnlyMemory<byte> localServerLeafSigningPrivateKey = default)
    {
        if (isTerminal || step.HandshakeMessageType is null || step.HandshakeMessageBytes.IsEmpty)
        {
            return Array.Empty<QuicTlsStateUpdate>();
        }

        if (role == QuicTlsRole.Server)
        {
            return step.HandshakeMessageType.Value switch
            {
                QuicTlsHandshakeMessageType.ClientHello => ProcessClientHello(
                    step,
                    localTransportParameters,
                    localServerLeafCertificateDer,
                    localServerLeafSigningPrivateKey),
                QuicTlsHandshakeMessageType.Certificate => ProcessCertificate(step),
                QuicTlsHandshakeMessageType.CertificateVerify => ProcessCertificateVerify(step),
                QuicTlsHandshakeMessageType.Finished => ProcessFinished(step, localTransportParameters),
                _ => BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription),
            };
        }

        return step.HandshakeMessageType.Value switch
        {
            QuicTlsHandshakeMessageType.ServerHello => ProcessServerHello(step),
            QuicTlsHandshakeMessageType.EncryptedExtensions => ProcessEncryptedExtensions(step),
            QuicTlsHandshakeMessageType.CertificateRequest => ProcessInitialCertificateRequest(step),
            QuicTlsHandshakeMessageType.Certificate => ProcessCertificate(step),
            QuicTlsHandshakeMessageType.CertificateVerify => ProcessCertificateVerify(step),
            QuicTlsHandshakeMessageType.Finished => ProcessFinished(step, localTransportParameters),
            _ => AppendTranscriptMessage(step.HandshakeMessageBytes.Span),
        };
    }

    private IReadOnlyList<QuicTlsStateUpdate> ProcessEncryptedExtensions(QuicTlsTranscriptStep step)
    {
        if (applicationProtocols.Length != 0)
        {
            foreach (byte[] offered in applicationProtocols)
            {
                if (step.SelectedApplicationProtocol.Span.SequenceEqual(offered))
                {
                    NegotiatedApplicationProtocol = offered;
                    return AppendTranscriptMessage(step.HandshakeMessageBytes.Span);
                }
            }

            return BuildFatalAlert(NoApplicationProtocolAlertDescription);
        }

        return AppendTranscriptMessage(step.HandshakeMessageBytes.Span);
    }

    private IReadOnlyList<QuicTlsStateUpdate> ProcessClientHello(
        QuicTlsTranscriptStep step,
        QuicTransportParameters? localTransportParameters,
        ReadOnlyMemory<byte> localServerLeafCertificateDer,
        ReadOnlyMemory<byte> localServerLeafSigningPrivateKey)
    {
        byte[]? certificateBytes = null;
        byte[]? certificateRequestBytes = null;
        byte[]? acceptedServerResumptionPsk = null;
        AsymmetricAlgorithm? localServerLeafSigningKey = null;

        try
        {
            if (step.Kind == QuicTlsTranscriptStepKind.HelloRetryRequestRequested)
            {
                if (handshakeSecretsDerived
                    || serverHelloRetryRequestPending
                    || step.TranscriptPhase != QuicTlsTranscriptPhase.AwaitingPeerHandshakeMessage
                    || step.HandshakeMessageType != QuicTlsHandshakeMessageType.ClientHello
                    || step.HandshakeMessageLength is null
                    || step.TransportParameters is not null
                    || !step.SelectedCipherSuite.HasValue
                    || !QuicTlsCipherSuiteProfile.TryGet(step.SelectedCipherSuite.Value, out QuicTlsCipherSuiteProfile helloRetryRequestProfile)
                    || step.TranscriptHashAlgorithm != helloRetryRequestProfile.TranscriptHashAlgorithm
                    || step.NamedGroup != helloRetryRequestProfile.NamedGroup
                    || !step.KeyShare.IsEmpty
                    || localTransportParameters is null)
                {
                    return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
                }

                profile = helloRetryRequestProfile;

                if (applicationProtocols.Length > 0
                    && !TryValidatePeerApplicationProtocolOffer(
                        step.HandshakeMessageBytes.Span,
                        out bool parseFailed))
                {
                    return BuildFatalAlert(
                        parseFailed
                            ? HandshakeTranscriptParseFailureAlertDescription
                            : NoApplicationProtocolAlertDescription);
                }

                if (!TryCaptureClientHelloRandom(step.HandshakeMessageBytes.Span)
                    || !TryCreateHelloRetryRequest(step.HandshakeMessageBytes.Span, out byte[] helloRetryRequestBytes))
                {
                    return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
                }

                ReplaceTranscriptWithHelloRetryRequestPrefix(
                    step.HandshakeMessageBytes.Span,
                    helloRetryRequestBytes);
                serverHelloRetryRequestPending = true;

                ulong helloRetryRequestOffset = nextServerInitialCryptoOffset;
                nextServerInitialCryptoOffset = SaturatingAdd(
                    nextServerInitialCryptoOffset,
                    (ulong)helloRetryRequestBytes.Length);

                return
                [
                    new QuicTlsStateUpdate(
                        QuicTlsUpdateKind.CryptoDataAvailable,
                        QuicTlsEncryptionLevel.Initial,
                        CryptoDataOffset: helloRetryRequestOffset,
                        CryptoData: helloRetryRequestBytes),
                ];
            }

            if (handshakeSecretsDerived
                || step.Kind != QuicTlsTranscriptStepKind.PeerTransportParametersStaged
                || step.TranscriptPhase != QuicTlsTranscriptPhase.PeerTransportParametersStaged
                || step.HandshakeMessageType != QuicTlsHandshakeMessageType.ClientHello
                || step.HandshakeMessageLength is null
                || step.TransportParameters is null
                || !step.SelectedCipherSuite.HasValue
                || !QuicTlsCipherSuiteProfile.TryGet(step.SelectedCipherSuite.Value, out QuicTlsCipherSuiteProfile clientHelloProfile)
                || step.TranscriptHashAlgorithm != clientHelloProfile.TranscriptHashAlgorithm
                || !step.NamedGroup.HasValue
                || !IsSupportedServerClientHelloNamedGroup(step.NamedGroup.Value)
                || step.KeyShare.IsEmpty
                || localTransportParameters is null)
            {
                return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
            }

            profile = clientHelloProfile;

            ReadOnlySpan<byte> selectedApplicationProtocol = default;
            if (applicationProtocols.Length > 0)
            {
                if (!TrySelectPeerApplicationProtocol(
                    step.HandshakeMessageBytes.Span,
                    out byte[] selectedApplicationProtocolBytes,
                    out bool parseFailed))
                {
                    return BuildFatalAlert(
                        parseFailed
                            ? HandshakeTranscriptParseFailureAlertDescription
                            : NoApplicationProtocolAlertDescription);
                }

                NegotiatedApplicationProtocol = selectedApplicationProtocolBytes;
                selectedApplicationProtocol = selectedApplicationProtocolBytes;
            }

            if (!localServerLeafCertificateDer.IsEmpty
                && !TryCreateCertificate(localServerLeafCertificateDer.Span, out certificateBytes))
            {
                return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
            }

            if (localSigningCredential is not null)
            {
                localServerLeafSigningKey = localSigningCredential.OpenKey(step.SignatureOffers);
                if (localServerLeafSigningKey is null)
                {
                    return BuildFatalAlert(HandshakeTranscriptVerificationFailureAlertDescription);
                }
            }
            else
            {
                if (!TryCreateServerLeafSigningKey(localServerLeafSigningPrivateKey.Span, out ECDsa? signingKey))
                {
                    return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
                }

                localServerLeafSigningKey = signingKey;
                if (signingKey is not null && !localServerLeafCertificateDer.IsEmpty
                    && !TryValidateServerLeafSigningCompatibility(localServerLeafCertificateDer.Span, signingKey))
                {
                    return BuildFatalAlert(HandshakeTranscriptVerificationFailureAlertDescription);
                }
            }

            if (!TryCaptureClientHelloRandom(step.HandshakeMessageBytes.Span))
            {
                return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
            }

            AppendTranscriptMessage(step.HandshakeMessageBytes.Span);
            bool acceptedServerResumption = TryAcceptServerResumptionPsk(
                step.HandshakeMessageBytes.Span,
                out acceptedServerResumptionPsk,
                out QuicServerResumptionTicketRecord? acceptedServerResumptionTicket,
                out ParsedClientHelloPreSharedKeyOffer acceptedServerResumptionOffer);
            if (!TryCreateServerHello(
                step.HandshakeMessageBytes.Span,
                step.NamedGroup.Value,
                acceptedServerResumption,
                out byte[] serverHelloBytes))
            {
                return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
            }

            AppendTranscriptMessage(serverHelloBytes);
            ReadOnlySpan<byte> transcriptHash = HashTranscript();
            if (!TryDeriveHandshakeTrafficSecrets(
                    step.KeyShare.Span,
                    transcriptHash,
                    protectWithClientTrafficSecret: false,
                    step.NamedGroup.Value,
                    acceptedServerResumption ? acceptedServerResumptionPsk : ZeroHashInput,
                    out QuicTlsPacketProtectionMaterial openMaterial,
                    out QuicTlsPacketProtectionMaterial protectMaterial))
            {
                return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
            }

            bool acceptedServerEarlyData = false;
            QuicTlsPacketProtectionMaterial zeroRttOpenMaterial = default;
            if (acceptedServerResumption
                && serverEarlyDataEnabled
                && acceptedServerResumptionPsk is not null
                && acceptedServerResumptionTicket?.ZeroRttTransportParameters is not null
                && acceptedServerResumptionOffer.EarlyDataOffered
                && TryDeriveServerZeroRttOpenPacketProtectionMaterial(
                    acceptedServerResumptionPsk,
                    step.HandshakeMessageBytes.Span,
                    out zeroRttOpenMaterial))
            {
                QuicServerZeroRttAdmissionGate admissionGate = new(serverResumptionTicketStore!);
                QuicServerZeroRttAdmissionDecision admissionDecision = admissionGate.TryAdmit(
                    pskBinderValidated: true,
                    acceptedServerResumptionOffer.Identity,
                    acceptedServerResumptionTicket.ZeroRttTransportParameters,
                    localTransportParameters,
                    Stopwatch.GetTimestamp(),
                    out _);
                acceptedServerEarlyData = admissionDecision.CanAdmit;
            }

            if (!TryCreateEncryptedExtensions(
                localTransportParameters,
                selectedApplicationProtocol,
                acceptedServerEarlyData,
                out byte[] encryptedExtensionsBytes))
            {
                return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
            }

            AppendTranscriptMessage(encryptedExtensionsBytes);
            ulong serverHelloOffset = nextServerInitialCryptoOffset;
            nextServerInitialCryptoOffset = SaturatingAdd(
                nextServerInitialCryptoOffset,
                (ulong)serverHelloBytes.Length);
            List<QuicTlsStateUpdate> updates =
            [
                new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.CryptoDataAvailable,
                    // After an optional HelloRetryRequest, ServerHello resumes at the next Initial CRYPTO offset.
                    QuicTlsEncryptionLevel.Initial,
                    CryptoDataOffset: serverHelloOffset,
                    CryptoData: serverHelloBytes),
                new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.HandshakeOpenPacketProtectionMaterialAvailable,
                    PacketProtectionMaterial: openMaterial),
                new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.HandshakeProtectPacketProtectionMaterialAvailable,
                    PacketProtectionMaterial: protectMaterial),
                new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.KeysAvailable,
                    QuicTlsEncryptionLevel.Handshake),
                new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.CryptoDataAvailable,
                    QuicTlsEncryptionLevel.Handshake,
                    CryptoDataOffset: 0,
                    CryptoData: encryptedExtensionsBytes),
            ];
            AddHandshakeKeyLogSecretUpdates(updates);

            if (acceptedServerEarlyData)
            {
                updates.Add(new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.PacketProtectionMaterialAvailable,
                    PacketProtectionMaterial: zeroRttOpenMaterial));
            }

            if (acceptedServerResumption)
            {
                updates.Add(new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.ResumptionAttemptDispositionAvailable,
                    ResumptionAttemptDisposition: QuicTlsResumptionAttemptDisposition.Accepted));
            }

            ulong certificateOffset = (ulong)encryptedExtensionsBytes.Length;
            if (!acceptedServerResumption && serverClientCertificateRequired)
            {
                if (!TryCreateCertificateRequest(out certificateRequestBytes))
                {
                    return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
                }

                AppendTranscriptMessage(certificateRequestBytes);
                updates.Add(new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.CryptoDataAvailable,
                    QuicTlsEncryptionLevel.Handshake,
                    CryptoDataOffset: certificateOffset,
                    CryptoData: certificateRequestBytes));

                certificateOffset += (ulong)certificateRequestBytes.Length;
            }

            if (!acceptedServerResumption && certificateBytes is not null)
            {
                AppendTranscriptMessage(certificateBytes);
                updates.Add(new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.CryptoDataAvailable,
                    QuicTlsEncryptionLevel.Handshake,
                    CryptoDataOffset: certificateOffset,
                    CryptoData: certificateBytes));
            }

            if (acceptedServerResumption)
            {
                if (!TryCreateFinished(serverHandshakeTrafficSecret ?? [], HashTranscript(), out byte[] finishedBytes))
                {
                    return BuildFatalAlert(HandshakeTranscriptVerificationFailureAlertDescription);
                }

                AppendTranscriptMessage(finishedBytes);
                updates.Add(new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.CryptoDataAvailable,
                    QuicTlsEncryptionLevel.Handshake,
                    CryptoDataOffset: certificateOffset,
                    CryptoData: finishedBytes));

                localServerFlightCompleted = true;
            }
            else if (localServerLeafSigningKey is not null && certificateBytes is not null)
            {
                ReadOnlySpan<byte> transcriptHashAfterCertificate = HashTranscript();
                if (!TryCreateCertificateVerify(
                        localServerLeafSigningKey,
                        QuicTlsRole.Server,
                        transcriptHashAfterCertificate,
                        out byte[] certificateVerifyBytes))
                {
                    return BuildFatalAlert(HandshakeTranscriptVerificationFailureAlertDescription);
                }

                ulong certificateVerifyOffset = certificateOffset + (ulong)certificateBytes.Length;
                AppendTranscriptMessage(certificateVerifyBytes);
                updates.Add(new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.CryptoDataAvailable,
                    QuicTlsEncryptionLevel.Handshake,
                    CryptoDataOffset: certificateVerifyOffset,
                    CryptoData: certificateVerifyBytes));

                if (!TryCreateFinished(serverHandshakeTrafficSecret ?? [], HashTranscript(), out byte[] finishedBytes))
                {
                    return BuildFatalAlert(HandshakeTranscriptVerificationFailureAlertDescription);
                }

                ulong finishedOffset = certificateVerifyOffset + (ulong)certificateVerifyBytes.Length;
                AppendTranscriptMessage(finishedBytes);
                updates.Add(new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.CryptoDataAvailable,
                    QuicTlsEncryptionLevel.Handshake,
                    CryptoDataOffset: finishedOffset,
                    CryptoData: finishedBytes));

                localServerFlightCompleted = true;
            }

            if (localServerFlightCompleted && serverClientCertificateRequired)
            {
                // Client authentication extends the transcript used by Finished, but not by 1-RTT keys.
                serverFinishedHash = HashTranscript();
            }

            handshakeSecretsDerived = true;
            serverHelloRetryRequestPending = false;
            return updates;
        }
        finally
        {
            if (acceptedServerResumptionPsk is not null)
            {
                CryptographicOperations.ZeroMemory(acceptedServerResumptionPsk);
            }

            localServerLeafSigningKey?.Dispose();
        }
    }

    private IReadOnlyList<QuicTlsStateUpdate> ProcessServerHello(QuicTlsTranscriptStep step)
    {
        if (handshakeSecretsDerived)
        {
            return Array.Empty<QuicTlsStateUpdate>();
        }

        if (!step.SelectedCipherSuite.HasValue
            || !QuicTlsCipherSuiteProfile.TryGet(step.SelectedCipherSuite.Value, out QuicTlsCipherSuiteProfile serverHelloProfile)
            || step.TranscriptHashAlgorithm != serverHelloProfile.TranscriptHashAlgorithm
            || step.NamedGroup != serverHelloProfile.NamedGroup
            || step.KeyShare.IsEmpty)
        {
            return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
        }

        profile = serverHelloProfile;

        AppendTranscriptMessage(step.HandshakeMessageBytes.Span);

        if (resumptionAttemptPending)
        {
            resumptionAttemptPending = false;

            if (step.PreSharedKeySelected)
            {
                if (pendingResumptionPsk is null)
                {
                    return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
                }

                List<QuicTlsStateUpdate> acceptedUpdates =
                [
                    new QuicTlsStateUpdate(
                        QuicTlsUpdateKind.ResumptionAttemptDispositionAvailable,
                        ResumptionAttemptDisposition: QuicTlsResumptionAttemptDisposition.Accepted),
                ];

                ReadOnlySpan<byte> acceptedTranscriptHash = HashTranscript();
                if (!TryDeriveHandshakeTrafficSecrets(
                        step.KeyShare.Span,
                        acceptedTranscriptHash,
                        protectWithClientTrafficSecret: true,
                        serverHelloProfile.NamedGroup,
                        pendingResumptionPsk,
                        out QuicTlsPacketProtectionMaterial acceptedOpenMaterial,
                        out QuicTlsPacketProtectionMaterial acceptedProtectMaterial))
                {
                    DiscardPendingResumptionPsk();
                    acceptedUpdates.AddRange(BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription));
                    return acceptedUpdates;
                }

                DiscardPendingResumptionPsk();
                handshakeSecretsDerived = true;
                AddHandshakeKeyLogSecretUpdates(acceptedUpdates);
                acceptedUpdates.Add(new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.HandshakeOpenPacketProtectionMaterialAvailable,
                    PacketProtectionMaterial: acceptedOpenMaterial));
                acceptedUpdates.Add(new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.HandshakeProtectPacketProtectionMaterialAvailable,
                    PacketProtectionMaterial: acceptedProtectMaterial));
                acceptedUpdates.Add(new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.KeysAvailable,
                    QuicTlsEncryptionLevel.Handshake));
                return acceptedUpdates;
            }

            List<QuicTlsStateUpdate> rejectedUpdates =
            [
                new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.ResumptionAttemptDispositionAvailable,
                    ResumptionAttemptDisposition: QuicTlsResumptionAttemptDisposition.Rejected),
            ];
            DiscardPendingResumptionPsk();

            ReadOnlySpan<byte> transcriptHash = HashTranscript();
            if (!TryDeriveHandshakeTrafficSecrets(
                    step.KeyShare.Span,
                    transcriptHash,
                    protectWithClientTrafficSecret: true,
                    serverHelloProfile.NamedGroup,
                    out QuicTlsPacketProtectionMaterial openMaterial,
                    out QuicTlsPacketProtectionMaterial protectMaterial))
            {
                rejectedUpdates.AddRange(BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription));
                return rejectedUpdates;
            }

            handshakeSecretsDerived = true;
            AddHandshakeKeyLogSecretUpdates(rejectedUpdates);
            rejectedUpdates.Add(new QuicTlsStateUpdate(
                QuicTlsUpdateKind.HandshakeOpenPacketProtectionMaterialAvailable,
                PacketProtectionMaterial: openMaterial));
            rejectedUpdates.Add(new QuicTlsStateUpdate(
                QuicTlsUpdateKind.HandshakeProtectPacketProtectionMaterialAvailable,
                PacketProtectionMaterial: protectMaterial));
            rejectedUpdates.Add(new QuicTlsStateUpdate(
                QuicTlsUpdateKind.KeysAvailable,
                QuicTlsEncryptionLevel.Handshake));
            return rejectedUpdates;
        }

        if (step.PreSharedKeySelected)
        {
            return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
        }

        ReadOnlySpan<byte> nonResumptionTranscriptHash = HashTranscript();
        if (!TryDeriveHandshakeTrafficSecrets(
                step.KeyShare.Span,
                nonResumptionTranscriptHash,
                protectWithClientTrafficSecret: true,
                serverHelloProfile.NamedGroup,
                out QuicTlsPacketProtectionMaterial nonResumptionOpenMaterial,
                out QuicTlsPacketProtectionMaterial nonResumptionProtectMaterial))
        {
            return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
        }

        handshakeSecretsDerived = true;
        List<QuicTlsStateUpdate> updates =
        [
            new QuicTlsStateUpdate(
                QuicTlsUpdateKind.HandshakeOpenPacketProtectionMaterialAvailable,
                PacketProtectionMaterial: nonResumptionOpenMaterial),
            new QuicTlsStateUpdate(
                QuicTlsUpdateKind.HandshakeProtectPacketProtectionMaterialAvailable,
                PacketProtectionMaterial: nonResumptionProtectMaterial),
            new QuicTlsStateUpdate(
                QuicTlsUpdateKind.KeysAvailable,
                QuicTlsEncryptionLevel.Handshake),
        ];
        AddHandshakeKeyLogSecretUpdates(updates);
        return updates;
    }

    private IReadOnlyList<QuicTlsStateUpdate> ProcessInitialCertificateRequest(QuicTlsTranscriptStep step)
    {
        if (!handshakeSecretsDerived || receivedInitialCertificateRequest || peerLeafCertificateDer is not null || peerFinishedVerified)
        {
            return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
        }

        receivedInitialCertificateRequest = true;
        requestedClientSignatures = step.SignatureOffers;
        return AppendTranscriptMessage(step.HandshakeMessageBytes.Span);
    }

    private IReadOnlyList<QuicTlsStateUpdate> ProcessCertificate(QuicTlsTranscriptStep step)
    {
        if (role == QuicTlsRole.Server && !serverClientCertificateRequired)
        {
            return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
        }

        if (peerLeafCertificateDer is not null || ReceivedEmptyClientCertificate)
        {
            return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
        }

        if (role == QuicTlsRole.Server && localServerFlightCompleted
            && step.HandshakeMessageBytes.Span.SequenceEqual(EmptyClientCertificate))
        {
            ReceivedEmptyClientCertificate = true;
            return AppendTranscriptMessage(step.HandshakeMessageBytes.Span);
        }

        if (!TryParsePeerLeafCertificate(step.HandshakeMessageBytes.Span, out byte[] leafCertificateDer))
        {
            return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
        }

        peerLeafCertificateDer = leafCertificateDer;
        AppendTranscriptMessage(step.HandshakeMessageBytes.Span);
        return Array.Empty<QuicTlsStateUpdate>();
    }

    private IReadOnlyList<QuicTlsStateUpdate> ProcessCertificateVerify(QuicTlsTranscriptStep step)
    {
        if (role == QuicTlsRole.Server && !serverClientCertificateRequired)
        {
            return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
        }

        if (peerLeafCertificateDer is null || peerCertificateVerifyVerified)
        {
            return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
        }

        if (!TryParseCertificateVerify(
            step.HandshakeMessageBytes.Span,
            out QuicTlsSignatureScheme signatureScheme,
            out byte[] signature))
        {
            return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
        }

        if (!TryVerifyCertificateVerifySignature(signatureScheme, signature))
        {
            return BuildFatalAlert(HandshakeTranscriptVerificationFailureAlertDescription);
        }

        AppendTranscriptMessage(step.HandshakeMessageBytes.Span);
        peerCertificateVerifyVerified = true;
        return [new QuicTlsStateUpdate(QuicTlsUpdateKind.PeerCertificateVerifyVerified)];
    }

    private static ReadOnlySpan<byte> EmptyClientCertificate =>
        [(byte)QuicTlsHandshakeMessageType.Certificate, 0, 0, 1 + UInt24Length, 0, 0, 0, 0];

    private bool TryCreateClientAuthentication(out byte[] response)
    {
        response = [];
        if (!receivedInitialCertificateRequest)
        {
            return true;
        }

        if (localSigningCredential is null || (localSigningCredential.Scheme & requestedClientSignatures) == 0)
        {
            response = EmptyClientCertificate.ToArray();
            return true;
        }

        using AsymmetricAlgorithm? signingKey = localSigningCredential.OpenKey(requestedClientSignatures);
        if (signingKey is null || !TryCreateCertificate(localSigningCredential.Leaf, out byte[] certificate)
            || !TryCreateCertificateVerify(signingKey, QuicTlsRole.Client, HashTranscriptWithAppended(certificate), out byte[] proof))
        {
            return false;
        }

        response = [.. certificate, .. proof];
        return true;
    }

    private IReadOnlyList<QuicTlsStateUpdate> ProcessFinished(
        QuicTlsTranscriptStep step,
        QuicTransportParameters? localTransportParameters)
    {
        ReadOnlySpan<byte> peerFinishedTrafficSecret = role == QuicTlsRole.Server
            ? clientHandshakeTrafficSecret ?? []
            : serverHandshakeTrafficSecret ?? [];

        if (!handshakeSecretsDerived
            || peerFinishedTrafficSecret.IsEmpty
            || step.HandshakeMessageBytes.Length != HandshakeHeaderLength + HashLength
            || (role == QuicTlsRole.Server && !localServerFlightCompleted))
        {
            return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
        }

        ReadOnlySpan<byte> expectedFinished = step.HandshakeMessageBytes.Span.Slice(HandshakeHeaderLength, HashLength);
        ReadOnlySpan<byte> transcriptHash = HashTranscript();
        byte[] expectedVerifyData = DeriveFinishedVerifyData(peerFinishedTrafficSecret, transcriptHash);
        if (!expectedFinished.SequenceEqual(expectedVerifyData))
        {
            return BuildFatalAlert(HandshakeTranscriptVerificationFailureAlertDescription);
        }

        List<QuicTlsStateUpdate> updates = [];

        AppendTranscriptMessage(step.HandshakeMessageBytes.Span);

        peerFinishedVerified = true;
        updates.Add(new QuicTlsStateUpdate(QuicTlsUpdateKind.PeerFinishedVerified));

        if (role == QuicTlsRole.Client)
        {
            byte[] applicationTrafficTranscriptHash = HashTranscript();
            if (!TryCreateClientAuthentication(out byte[] authentication))
            {
                return BuildFatalAlert(HandshakeTranscriptVerificationFailureAlertDescription);
            }

            byte[] finishedHash = authentication.Length == 0
                ? applicationTrafficTranscriptHash
                : HashTranscriptWithAppended(authentication);
            if (!TryCreateFinished(clientHandshakeTrafficSecret ?? [], finishedHash, out byte[] finishedBytes))
            {
                return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
            }

            byte[] flight = authentication.Length == 0 ? finishedBytes : [.. authentication, .. finishedBytes];
            updates.Add(new QuicTlsStateUpdate(
                QuicTlsUpdateKind.CryptoDataAvailable,
                QuicTlsEncryptionLevel.Handshake,
                CryptoDataOffset: 0,
                CryptoData: flight));

            QuicTlsPacketProtectionMaterial oneRttOpenMaterial = default;
            QuicTlsPacketProtectionMaterial oneRttProtectMaterial = default;
            byte[] resumptionTranscriptHash = HashTranscriptWithAppended(flight);
            if (!TryDeriveApplicationPacketProtectionMaterial(
                    applicationTrafficTranscriptHash,
                    resumptionTranscriptHash,
                    out oneRttOpenMaterial,
                    out oneRttProtectMaterial,
                    out byte[] derivedResumptionMasterSecret))
            {
                return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
            }

            this.resumptionMasterSecret = derivedResumptionMasterSecret;

            AddApplicationKeyLogSecretUpdates(updates);
            updates.Add(new QuicTlsStateUpdate(
                QuicTlsUpdateKind.KeysAvailable,
                QuicTlsEncryptionLevel.OneRtt));
            updates.Add(new QuicTlsStateUpdate(
                QuicTlsUpdateKind.OneRttOpenPacketProtectionMaterialAvailable,
                PacketProtectionMaterial: oneRttOpenMaterial));
            updates.Add(new QuicTlsStateUpdate(
                QuicTlsUpdateKind.OneRttProtectPacketProtectionMaterialAvailable,
                PacketProtectionMaterial: oneRttProtectMaterial));
            updates.Add(new QuicTlsStateUpdate(
                QuicTlsUpdateKind.ResumptionMasterSecretAvailable,
                ResumptionMasterSecret: derivedResumptionMasterSecret));
        }

        if (role == QuicTlsRole.Server)
        {
            byte[] applicationTrafficTranscriptHash = serverFinishedHash ?? transcriptHash.ToArray();
            serverFinishedHash = null;
            byte[] resumptionTranscriptHash = HashTranscript();
            QuicTlsPacketProtectionMaterial oneRttOpenMaterial = default;
            QuicTlsPacketProtectionMaterial oneRttProtectMaterial = default;
            if (!TryDeriveApplicationPacketProtectionMaterial(
                applicationTrafficTranscriptHash,
                resumptionTranscriptHash,
                out oneRttOpenMaterial,
                out oneRttProtectMaterial,
                out byte[] derivedResumptionMasterSecret))
            {
                return BuildFatalAlert(HandshakeTranscriptParseFailureAlertDescription);
            }

            AddApplicationKeyLogSecretUpdates(updates);
            updates.Add(new QuicTlsStateUpdate(
                QuicTlsUpdateKind.KeysAvailable,
                QuicTlsEncryptionLevel.OneRtt));
            updates.Add(new QuicTlsStateUpdate(
                QuicTlsUpdateKind.OneRttOpenPacketProtectionMaterialAvailable,
                PacketProtectionMaterial: oneRttOpenMaterial));
            updates.Add(new QuicTlsStateUpdate(
                QuicTlsUpdateKind.OneRttProtectPacketProtectionMaterialAvailable,
                PacketProtectionMaterial: oneRttProtectMaterial));

            QuicTransportParameters? zeroRttTransportParameters = serverEarlyDataEnabled
                ? QuicZeroRttTransportParameterPolicy.CreateRememberedTransportParametersForClientZeroRtt(localTransportParameters)
                : null;
            bool advertiseEarlyData = zeroRttTransportParameters is not null;
            if (serverResumptionTicketsEnabled
                && TryCreateNewSessionTicket(
                    derivedResumptionMasterSecret,
                    advertiseEarlyData,
                    out byte[] newSessionTicketBytes,
                    out byte[] ticketBytes,
                    out byte[] ticketNonce,
                    out uint ticketAgeAdd,
                    out uint ticketLifetimeSeconds))
            {
                _ = serverResumptionTicketStore?.TryStoreIssuedTicket(
                    ticketBytes,
                    ticketNonce,
                    ticketAgeAdd,
                    ticketLifetimeSeconds,
                    derivedResumptionMasterSecret,
                    zeroRttTransportParameters);

                ulong ticketOffset = nextServerOneRttCryptoOffset;
                nextServerOneRttCryptoOffset = SaturatingAdd(
                    nextServerOneRttCryptoOffset,
                    (ulong)newSessionTicketBytes.Length);
                updates.Add(new QuicTlsStateUpdate(
                    QuicTlsUpdateKind.CryptoDataAvailable,
                    QuicTlsEncryptionLevel.OneRtt,
                    CryptoDataOffset: ticketOffset,
                    CryptoData: newSessionTicketBytes));
            }
        }

        if (role == QuicTlsRole.Client)
        {
            handshakeSecret = null;
        }

        return updates;
    }

    private bool TryDeriveHandshakeTrafficSecrets(
        ReadOnlySpan<byte> peerKeyShareBytes,
        ReadOnlySpan<byte> transcriptHash,
        bool protectWithClientTrafficSecret,
        QuicTlsNamedGroup namedGroup,
        out QuicTlsPacketProtectionMaterial openMaterial,
        out QuicTlsPacketProtectionMaterial protectMaterial)
        => TryDeriveHandshakeTrafficSecrets(
            peerKeyShareBytes,
            transcriptHash,
            protectWithClientTrafficSecret,
            namedGroup,
            ZeroHashInput,
            out openMaterial,
            out protectMaterial);

    private bool TryDeriveHandshakeTrafficSecrets(
        ReadOnlySpan<byte> peerKeyShareBytes,
        ReadOnlySpan<byte> transcriptHash,
        bool protectWithClientTrafficSecret,
        QuicTlsNamedGroup namedGroup,
        ReadOnlySpan<byte> resumptionPsk,
        out QuicTlsPacketProtectionMaterial openMaterial,
        out QuicTlsPacketProtectionMaterial protectMaterial)
    {
        openMaterial = default;
        protectMaterial = default;

        if (!TryDeriveRawSharedSecret(namedGroup, peerKeyShareBytes, out byte[] sharedSecret))
        {
            return false;
        }

        byte[] earlySecret = HkdfExtract(ZeroHashInput, resumptionPsk);
        byte[] derivedSecret = HkdfExpandLabel(earlySecret, DerivedLabel, EmptyTranscriptHash, HashLength);
        byte[] derivedHandshakeSecret = HkdfExtract(derivedSecret, sharedSecret);
        handshakeSecret = derivedHandshakeSecret;
        clientHandshakeTrafficSecret = HkdfExpandLabel(derivedHandshakeSecret, ClientHandshakeTrafficLabel, transcriptHash, HashLength);
        serverHandshakeTrafficSecret = HkdfExpandLabel(derivedHandshakeSecret, ServerHandshakeTrafficLabel, transcriptHash, HashLength);

        ReadOnlySpan<byte> openTrafficSecret = protectWithClientTrafficSecret
            ? serverHandshakeTrafficSecret
            : clientHandshakeTrafficSecret;
            ReadOnlySpan<byte> protectTrafficSecret = protectWithClientTrafficSecret
                ? clientHandshakeTrafficSecret
                : serverHandshakeTrafficSecret;

            if (!TryCreatePacketProtectionMaterial(
                QuicTlsEncryptionLevel.Handshake,
                openTrafficSecret,
                out openMaterial)
                || !TryCreatePacketProtectionMaterial(
                    QuicTlsEncryptionLevel.Handshake,
                    protectTrafficSecret,
                    out protectMaterial))
            {
                return false;
            }

        return true;
    }

    private bool TryDeriveRawSharedSecret(
        QuicTlsNamedGroup namedGroup,
        ReadOnlySpan<byte> peerKeyShareBytes,
        out byte[] sharedSecret)
    {
        sharedSecret = Array.Empty<byte>();

        try
        {
            if (namedGroup == QuicTlsNamedGroup.Secp256r1)
            {
                if (peerKeyShareBytes.Length != UncompressedPointLength || peerKeyShareBytes[0] != UncompressedPointFormat)
                {
                    return false;
                }

                using ECDiffieHellman peer = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
                peer.ImportParameters(new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP256,
                    Q = new ECPoint
                    {
                        X = peerKeyShareBytes.Slice(1, Secp256r1CoordinateLength).ToArray(),
                        Y = peerKeyShareBytes.Slice(1 + Secp256r1CoordinateLength, Secp256r1CoordinateLength).ToArray(),
                    },
                });

                sharedSecret = LocalKeyPair.DeriveRawSecretAgreement(peer.PublicKey);
                return !IsAllZero(sharedSecret);
            }

            if (namedGroup == QuicTlsNamedGroup.X25519)
            {
                byte[]? x25519Priv = LocalX25519PrivateKeyBytes;
                if (x25519Priv is null
                    || peerKeyShareBytes.Length != X25519KeyShareLength)
                {
                    return false;
                }

                sharedSecret = new byte[X25519KeyShareLength];
                return QuicTlsX25519.TryDeriveSharedSecret(
                    x25519Priv,
                    peerKeyShareBytes,
                    sharedSecret);
            }
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (PlatformNotSupportedException)
        {
            return false;
        }

        return false;
    }

    private bool TryDeriveApplicationPacketProtectionMaterial(
        ReadOnlySpan<byte> applicationTrafficTranscriptHash,
        ReadOnlySpan<byte> resumptionTranscriptHash,
        out QuicTlsPacketProtectionMaterial openMaterial,
        out QuicTlsPacketProtectionMaterial protectMaterial,
        out byte[] resumptionMasterSecret)
    {
        openMaterial = default;
        protectMaterial = default;
        resumptionMasterSecret = Array.Empty<byte>();

        if (handshakeSecret is null)
        {
            return false;
        }

        byte[] localHandshakeSecret = handshakeSecret;
        byte[]? derivedSecret = null;
        byte[]? masterSecret = null;
        byte[]? localResumptionMasterSecret = null;
        byte[]? localClientApplicationTrafficSecret = null;
        byte[]? localServerApplicationTrafficSecret = null;
        try
        {
            derivedSecret = HkdfExpandLabel(localHandshakeSecret, DerivedLabel, EmptyTranscriptHash, HashLength);
            masterSecret = HkdfExtract(derivedSecret, ZeroHashInput);
            localResumptionMasterSecret = HkdfExpandLabel(masterSecret, ResumptionMasterLabel, resumptionTranscriptHash, HashLength);
            localClientApplicationTrafficSecret = HkdfExpandLabel(
                masterSecret,
                ClientApplicationTrafficLabel,
                applicationTrafficTranscriptHash,
                HashLength);
            localServerApplicationTrafficSecret = HkdfExpandLabel(
                masterSecret,
                ServerApplicationTrafficLabel,
                applicationTrafficTranscriptHash,
                HashLength);

            ReadOnlySpan<byte> openTrafficSecret = role == QuicTlsRole.Client
                ? localServerApplicationTrafficSecret
                : localClientApplicationTrafficSecret;
            ReadOnlySpan<byte> protectTrafficSecret = role == QuicTlsRole.Client
                ? localClientApplicationTrafficSecret
                : localServerApplicationTrafficSecret;

            if (!TryCreatePacketProtectionMaterial(
                QuicTlsEncryptionLevel.OneRtt,
                openTrafficSecret,
                out openMaterial)
                || !TryCreatePacketProtectionMaterial(
                    QuicTlsEncryptionLevel.OneRtt,
                    protectTrafficSecret,
                    out protectMaterial))
            {
                return false;
            }

            this.resumptionMasterSecret = localResumptionMasterSecret;
            resumptionMasterSecret = localResumptionMasterSecret;
            clientApplicationTrafficSecret = localClientApplicationTrafficSecret;
            serverApplicationTrafficSecret = localServerApplicationTrafficSecret;
            localResumptionMasterSecret = null;
            localClientApplicationTrafficSecret = null;
            localServerApplicationTrafficSecret = null;
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(localHandshakeSecret);
            if (derivedSecret is not null)
            {
                CryptographicOperations.ZeroMemory(derivedSecret);
            }

            if (masterSecret is not null)
            {
                CryptographicOperations.ZeroMemory(masterSecret);
            }

            if (localResumptionMasterSecret is not null)
            {
                CryptographicOperations.ZeroMemory(localResumptionMasterSecret);
            }

            if (localClientApplicationTrafficSecret is not null)
            {
                CryptographicOperations.ZeroMemory(localClientApplicationTrafficSecret);
            }

            if (localServerApplicationTrafficSecret is not null)
            {
                CryptographicOperations.ZeroMemory(localServerApplicationTrafficSecret);
            }

            handshakeSecret = null;
        }
    }

    private void AddHandshakeKeyLogSecretUpdates(List<QuicTlsStateUpdate> updates)
    {
        ArgumentNullException.ThrowIfNull(updates);
        AddKeyLogSecretUpdate(
            updates,
            QuicTlsKeyLogSecret.ClientHandshakeTrafficSecretLabel,
            clientHandshakeTrafficSecret);
        AddKeyLogSecretUpdate(
            updates,
            QuicTlsKeyLogSecret.ServerHandshakeTrafficSecretLabel,
            serverHandshakeTrafficSecret);
    }

    private void AddApplicationKeyLogSecretUpdates(List<QuicTlsStateUpdate> updates)
    {
        ArgumentNullException.ThrowIfNull(updates);
        AddKeyLogSecretUpdate(
            updates,
            QuicTlsKeyLogSecret.ClientApplicationTrafficSecretLabel,
            clientApplicationTrafficSecret);
        AddKeyLogSecretUpdate(
            updates,
            QuicTlsKeyLogSecret.ServerApplicationTrafficSecretLabel,
            serverApplicationTrafficSecret);
    }

    private void AddKeyLogSecretUpdate(
        List<QuicTlsStateUpdate> updates,
        string label,
        ReadOnlySpan<byte> secret)
    {
        if (!emitKeyLogSecrets
            || clientHelloRandom is not { Length: TlsRandomLength } random
            || secret.IsEmpty)
        {
            return;
        }

        updates.Add(new QuicTlsStateUpdate(
            QuicTlsUpdateKind.KeyLogSecretAvailable,
            KeyLogSecret: new QuicTlsKeyLogSecret(label, random, secret)));
    }

    private bool TryCaptureClientHelloRandom(ReadOnlySpan<byte> clientHelloBytes)
    {
        if (clientHelloBytes.Length < HandshakeHeaderLength + UInt16Length + TlsRandomLength
            || clientHelloBytes[0] != (byte)QuicTlsHandshakeMessageType.ClientHello)
        {
            return false;
        }

        clientHelloRandom = clientHelloBytes.Slice(
            HandshakeHeaderLength + UInt16Length,
            TlsRandomLength).ToArray();
        return true;
    }

    internal bool TryDeriveOneRttSuccessorPacketProtectionMaterial(
        ReadOnlySpan<byte> currentOpenHeaderProtectionKey,
        ReadOnlySpan<byte> currentProtectHeaderProtectionKey,
        out QuicTlsPacketProtectionMaterial openMaterial,
        out QuicTlsPacketProtectionMaterial protectMaterial)
    {
        openMaterial = default;
        protectMaterial = default;

        if (!TryCreateOneRttSuccessorPacketProtectionUpdate(
                currentOpenHeaderProtectionKey,
                currentProtectHeaderProtectionKey,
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

    internal bool TryCreateOneRttSuccessorPacketProtectionUpdate(
            ReadOnlySpan<byte> currentOpenHeaderProtectionKey,
            ReadOnlySpan<byte> currentProtectHeaderProtectionKey,
            out QuicOneRttTrafficSecretUpdate update)
    {
        update = null!;

        if (clientApplicationTrafficSecret is null
            || serverApplicationTrafficSecret is null
            || currentOpenHeaderProtectionKey.Length == 0
            || currentProtectHeaderProtectionKey.Length == 0)
        {
            return false;
        }

        byte[] currentClientApplicationTrafficSecret = clientApplicationTrafficSecret;
        byte[] currentServerApplicationTrafficSecret = serverApplicationTrafficSecret;
        byte[]? nextClientApplicationTrafficSecret = null;
        byte[]? nextServerApplicationTrafficSecret = null;

        try
        {
            nextClientApplicationTrafficSecret = HkdfExpandLabel(
                currentClientApplicationTrafficSecret,
                GetKeyUpdateLabel(transportVersion),
                [],
                HashLength);
            nextServerApplicationTrafficSecret = HkdfExpandLabel(
                currentServerApplicationTrafficSecret,
                GetKeyUpdateLabel(transportVersion),
                [],
                HashLength);

            ReadOnlySpan<byte> openTrafficSecret = role == QuicTlsRole.Client
                ? nextServerApplicationTrafficSecret
                : nextClientApplicationTrafficSecret;
            ReadOnlySpan<byte> protectTrafficSecret = role == QuicTlsRole.Client
                ? nextClientApplicationTrafficSecret
                : nextServerApplicationTrafficSecret;

            if (!TryCreatePacketProtectionMaterial(
                QuicTlsEncryptionLevel.OneRtt,
                openTrafficSecret,
                currentOpenHeaderProtectionKey,
                out QuicTlsPacketProtectionMaterial openMaterial)
                || !TryCreatePacketProtectionMaterial(
                    QuicTlsEncryptionLevel.OneRtt,
                    protectTrafficSecret,
                    currentProtectHeaderProtectionKey,
                    out QuicTlsPacketProtectionMaterial protectMaterial))
            {
                return false;
            }

            update = new QuicOneRttTrafficSecretUpdate(
                nextClientApplicationTrafficSecret,
                nextServerApplicationTrafficSecret,
                openMaterial,
                protectMaterial);
            nextClientApplicationTrafficSecret = null;
            nextServerApplicationTrafficSecret = null;
            return true;
        }
        finally
        {
            if (nextClientApplicationTrafficSecret is not null)
            {
                CryptographicOperations.ZeroMemory(nextClientApplicationTrafficSecret);
            }

            if (nextServerApplicationTrafficSecret is not null)
            {
                CryptographicOperations.ZeroMemory(nextServerApplicationTrafficSecret);
            }
        }
    }

    internal bool TryCommitOneRttSuccessorTrafficSecrets(QuicOneRttTrafficSecretUpdate update)
    {
        if (clientApplicationTrafficSecret is null
            || serverApplicationTrafficSecret is null
            || !update.TryTakeApplicationTrafficSecrets(
                out byte[] nextClientApplicationTrafficSecret,
                out byte[] nextServerApplicationTrafficSecret))
        {
            return false;
        }

        CryptographicOperations.ZeroMemory(clientApplicationTrafficSecret);
        CryptographicOperations.ZeroMemory(serverApplicationTrafficSecret);
        clientApplicationTrafficSecret = nextClientApplicationTrafficSecret;
        serverApplicationTrafficSecret = nextServerApplicationTrafficSecret;
        return true;
    }

    internal bool TryDiscardOneRttApplicationTrafficSecrets()
    {
        if (clientApplicationTrafficSecret is null
            || serverApplicationTrafficSecret is null)
        {
            return false;
        }

        CryptographicOperations.ZeroMemory(clientApplicationTrafficSecret);
        CryptographicOperations.ZeroMemory(serverApplicationTrafficSecret);
        clientApplicationTrafficSecret = null;
        serverApplicationTrafficSecret = null;
        return true;
    }

    private void DiscardPendingResumptionPsk()
    {
        if (pendingResumptionPsk is null)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(pendingResumptionPsk);
        pendingResumptionPsk = null;
    }

    internal bool TryDeriveClientEarlyTrafficPacketProtectionMaterial(
        QuicDetachedResumptionTicketSnapshot detachedResumptionTicketSnapshot,
        ReadOnlySpan<byte> clientHelloBytes,
        out QuicTlsPacketProtectionMaterial material)
    {
        material = default;

        if (role != QuicTlsRole.Client
            || !resumptionAttemptPending
            || !detachedResumptionTicketSnapshot.HasResumptionCredentialMaterial
            || !detachedResumptionTicketSnapshot.HasEarlyDataPrerequisiteMaterial
            || detachedResumptionTicketSnapshot.ResumptionMasterSecret.Length != HashLength
            || clientHelloBytes.IsEmpty)
        {
            return false;
        }

        ReadOnlySpan<byte> detachedResumptionMasterSecret = detachedResumptionTicketSnapshot.ResumptionMasterSecret.Span;
        ReadOnlySpan<byte> ticketNonce = detachedResumptionTicketSnapshot.TicketNonce.Span;
        byte[]? resumptionPsk = null;
        byte[]? earlySecret = null;
        byte[]? clientEarlyTrafficSecret = null;

        try
        {
            resumptionPsk = HkdfExpandLabel(detachedResumptionMasterSecret, ResumptionLabel, ticketNonce, HashLength);
            earlySecret = HkdfExtract(ZeroHashInput, resumptionPsk);
            byte[] clientHelloTranscriptHash = SHA256.HashData(clientHelloBytes);
            clientEarlyTrafficSecret = HkdfExpandLabel(earlySecret, ClientEarlyTrafficLabel, clientHelloTranscriptHash, HashLength);

            return TryCreatePacketProtectionMaterial(
                QuicTlsEncryptionLevel.ZeroRtt,
                clientEarlyTrafficSecret,
                out material);
        }
        finally
        {
            if (resumptionPsk is not null)
            {
                CryptographicOperations.ZeroMemory(resumptionPsk);
            }

            if (earlySecret is not null)
            {
                CryptographicOperations.ZeroMemory(earlySecret);
            }

            if (clientEarlyTrafficSecret is not null)
            {
                CryptographicOperations.ZeroMemory(clientEarlyTrafficSecret);
            }
        }
    }

    private bool TryDeriveServerZeroRttOpenPacketProtectionMaterial(
        ReadOnlySpan<byte> acceptedResumptionPsk,
        ReadOnlySpan<byte> clientHelloBytes,
        out QuicTlsPacketProtectionMaterial material)
    {
        material = default;

        if (role != QuicTlsRole.Server
            || acceptedResumptionPsk.Length != HashLength
            || clientHelloBytes.IsEmpty)
        {
            return false;
        }

        byte[]? earlySecret = null;
        byte[]? clientEarlyTrafficSecret = null;
        try
        {
            earlySecret = HkdfExtract(ZeroHashInput, acceptedResumptionPsk);
            byte[] clientHelloTranscriptHash = SHA256.HashData(clientHelloBytes);
            clientEarlyTrafficSecret = HkdfExpandLabel(earlySecret, ClientEarlyTrafficLabel, clientHelloTranscriptHash, HashLength);

            return TryCreatePacketProtectionMaterial(
                QuicTlsEncryptionLevel.ZeroRtt,
                clientEarlyTrafficSecret,
                out material);
        }
        finally
        {
            if (earlySecret is not null)
            {
                CryptographicOperations.ZeroMemory(earlySecret);
            }

            if (clientEarlyTrafficSecret is not null)
            {
                CryptographicOperations.ZeroMemory(clientEarlyTrafficSecret);
            }
        }
    }

    private bool TryCreatePacketProtectionMaterial(
        QuicTlsEncryptionLevel encryptionLevel,
        ReadOnlySpan<byte> trafficSecret,
        out QuicTlsPacketProtectionMaterial material)
    {
        material = default;

        if (!QuicAeadAlgorithmMetadata.TryGetPacketProtectionLengths(
                profile.PacketProtectionAlgorithm,
                out int aeadKeyLength,
                out int aeadIvLength,
                out int headerProtectionKeyLength))
        {
            return false;
        }

        byte[] aeadKey = HkdfExpandLabel(trafficSecret, GetPacketProtectionKeyLabel(transportVersion), [], aeadKeyLength);
        byte[] aeadIv = HkdfExpandLabel(trafficSecret, GetPacketProtectionIvLabel(transportVersion), [], aeadIvLength);
        byte[] headerProtectionKey = HkdfExpandLabel(trafficSecret, GetPacketProtectionHeaderProtectionLabel(transportVersion), [], headerProtectionKeyLength);

        return QuicTlsPacketProtectionMaterial.TryCreate(
            encryptionLevel,
            profile.PacketProtectionAlgorithm,
            aeadKey,
            aeadIv,
            headerProtectionKey,
            PacketProtectionUsageLimits,
            out material);
    }

    private bool TryCreatePacketProtectionMaterial(
        QuicTlsEncryptionLevel encryptionLevel,
        ReadOnlySpan<byte> trafficSecret,
        ReadOnlySpan<byte> headerProtectionKey,
        out QuicTlsPacketProtectionMaterial material)
    {
        material = default;

        if (!QuicAeadAlgorithmMetadata.TryGetPacketProtectionLengths(
                profile.PacketProtectionAlgorithm,
                out int aeadKeyLength,
                out int aeadIvLength,
                out _))
        {
            return false;
        }

        byte[] aeadKey = HkdfExpandLabel(trafficSecret, GetPacketProtectionKeyLabel(transportVersion), [], aeadKeyLength);
        byte[] aeadIv = HkdfExpandLabel(trafficSecret, GetPacketProtectionIvLabel(transportVersion), [], aeadIvLength);

        return QuicTlsPacketProtectionMaterial.TryCreate(
            encryptionLevel,
            profile.PacketProtectionAlgorithm,
            aeadKey,
            aeadIv,
            headerProtectionKey,
            PacketProtectionUsageLimits,
            out material);
    }

    private static QuicAeadUsageLimits CreatePacketProtectionUsageLimits()
    {
        if (!QuicAeadUsageLimitCalculator.TryGetUsageLimits(
                QuicAeadAlgorithm.Chacha20Poly1305,
                QuicAeadPacketSizeProfile.StrictlyLimitedToTwoPow11Bytes,
                QuicAeadPacketSizeProfile.StrictlyLimitedToTwoPow11Bytes,
                out QuicAeadUsageLimits usageLimits))
        {
            throw new InvalidOperationException("The supported packet-protection usage limits are unavailable.");
        }

        return usageLimits;
    }

    private static ReadOnlySpan<byte> GetPacketProtectionKeyLabel(uint version)
    {
        return version switch
        {
            QuicVersionNegotiation.Version1 => QuicKeyLabel,
            QuicVersionNegotiation.Version2 => QuicV2KeyLabel,
            _ => throw new NotSupportedException($"Version 0x{version:X8} does not define a packet-protection key label."),
        };
    }

    private static ReadOnlySpan<byte> GetPacketProtectionIvLabel(uint version)
    {
        return version switch
        {
            QuicVersionNegotiation.Version1 => QuicIvLabel,
            QuicVersionNegotiation.Version2 => QuicV2IvLabel,
            _ => throw new NotSupportedException($"Version 0x{version:X8} does not define a packet-protection IV label."),
        };
    }

    private static ReadOnlySpan<byte> GetPacketProtectionHeaderProtectionLabel(uint version)
    {
        return version switch
        {
            QuicVersionNegotiation.Version1 => QuicHpLabel,
            QuicVersionNegotiation.Version2 => QuicV2HpLabel,
            _ => throw new NotSupportedException($"Version 0x{version:X8} does not define a packet-protection header-protection label."),
        };
    }

    private static ReadOnlySpan<byte> GetKeyUpdateLabel(uint version)
    {
        return version switch
        {
            QuicVersionNegotiation.Version1 => QuicKeyUpdateLabel,
            QuicVersionNegotiation.Version2 => QuicV2KeyUpdateLabel,
            _ => throw new NotSupportedException($"Version 0x{version:X8} does not define a key-update label."),
        };
    }

    private bool TryCreateInitialClientHello(
        ReadOnlySpan<byte> transportParametersEncoded,
        ReadOnlySpan<byte> serverNameBytes,
        int baseExtensionsLength,
        out byte[] clientHelloBytes)
    {
        int extensionsLength = baseExtensionsLength;
        int bodyLength = 43 + extensionsLength;
        byte[] body = ArrayPool<byte>.Shared.Rent(bodyLength);
        try
        {
            WriteClientHelloPrefix(body, extensionsLength, out int index);
            WriteClientHelloBaseExtensions(body, ref index, transportParametersEncoded, serverNameBytes);
            clientHelloBytes = WrapHandshakeMessage(QuicTlsHandshakeMessageType.ClientHello, body.AsSpan(0, bodyLength));
            return true;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(body);
        }
    }

    private bool TryCreateResumptionClientHello(
        ReadOnlySpan<byte> transportParametersEncoded,
        ReadOnlySpan<byte> serverNameBytes,
        int baseExtensionsLength,
        QuicDetachedResumptionTicketSnapshot detachedResumptionTicketSnapshot,
        long nowTicks,
        out byte[] clientHelloBytes)
    {
        clientHelloBytes = Array.Empty<byte>();

        ReadOnlySpan<byte> ticketBytes = detachedResumptionTicketSnapshot.TicketBytes.Span;
        ReadOnlySpan<byte> ticketNonce = detachedResumptionTicketSnapshot.TicketNonce.Span;
        ReadOnlySpan<byte> detachedResumptionMasterSecret = detachedResumptionTicketSnapshot.ResumptionMasterSecret.Span;
        if (ticketBytes.IsEmpty
            || detachedResumptionMasterSecret.Length != HashLength
            || ticketBytes.Length > ushort.MaxValue)
        {
            return false;
        }

        int pskIdentityLength = UInt16Length + ticketBytes.Length + sizeof(uint);
        int identitiesVectorLength = pskIdentityLength;
        int binderEntryLength = 1 + HashLength;
        int bindersVectorLength = binderEntryLength;
        int pskModesExtensionLength = UInt16Length + UInt16Length + 1 + PskKeyExchangeModesVectorLength;
        int earlyDataExtensionLength = detachedResumptionTicketSnapshot.HasEarlyDataPrerequisiteMaterial
            ? UInt16Length + UInt16Length
            : 0;
        int preSharedKeyExtensionLength = UInt16Length
            + identitiesVectorLength
            + UInt16Length
            + bindersVectorLength;
        int extensionsLength = baseExtensionsLength
            + pskModesExtensionLength
            + earlyDataExtensionLength
            + (UInt16Length + UInt16Length + preSharedKeyExtensionLength);

        byte[] body = new byte[43 + extensionsLength];
        WriteClientHelloPrefix(body, extensionsLength, out int index);
        WriteClientHelloBaseExtensions(body, ref index, transportParametersEncoded, serverNameBytes);

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), PskKeyExchangeModesExtensionType);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)(1 + PskKeyExchangeModesVectorLength)));
        index += UInt16Length;
        body[index++] = PskKeyExchangeModesVectorLength;
        body[index++] = PskDheKeMode;

        if (earlyDataExtensionLength != 0)
        {
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), EarlyDataExtensionType);
            index += UInt16Length;
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), 0);
            index += UInt16Length;
        }

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), PreSharedKeyExtensionType);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)preSharedKeyExtensionLength));
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)identitiesVectorLength));
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)ticketBytes.Length));
        index += UInt16Length;
        ticketBytes.CopyTo(body.AsSpan(index, ticketBytes.Length));
        index += ticketBytes.Length;
        BinaryPrimitives.WriteUInt32BigEndian(
            body.AsSpan(index, sizeof(uint)),
            ComputeObfuscatedTicketAge(detachedResumptionTicketSnapshot, nowTicks));
        index += sizeof(uint);

        int truncatedBodyLength = index;

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)bindersVectorLength));
        index += UInt16Length;
        body[index++] = HashLength;
        int binderOffset = index;

        byte[] partialClientHello = WrapHandshakeMessagePrefix(
            QuicTlsHandshakeMessageType.ClientHello,
            body.Length,
            body.AsSpan(0, truncatedBodyLength));

        byte[]? resumptionPsk = null;
        byte[]? earlySecret = null;
        byte[]? binderKey = null;

        try
        {
            resumptionPsk = HkdfExpandLabel(detachedResumptionMasterSecret, ResumptionLabel, ticketNonce, HashLength);
            earlySecret = HkdfExtract(ZeroHashInput, resumptionPsk);
            binderKey = HkdfExpandLabel(earlySecret, ResumptionBinderLabel, EmptyTranscriptHash, HashLength);
            byte[] partialTranscriptHash = SHA256.HashData(partialClientHello);
            byte[] binder = DeriveFinishedVerifyData(binderKey, partialTranscriptHash);
            binder.CopyTo(body.AsSpan(binderOffset, HashLength));
            pendingResumptionPsk = resumptionPsk.ToArray();
        }
        finally
        {
            if (resumptionPsk is not null)
            {
                CryptographicOperations.ZeroMemory(resumptionPsk);
            }

            if (earlySecret is not null)
            {
                CryptographicOperations.ZeroMemory(earlySecret);
            }

            if (binderKey is not null)
            {
                CryptographicOperations.ZeroMemory(binderKey);
            }
        }

        clientHelloBytes = WrapHandshakeMessage(QuicTlsHandshakeMessageType.ClientHello, body);
        return true;
    }

    private bool TryAcceptServerResumptionPsk(
        ReadOnlySpan<byte> clientHelloBytes,
        out byte[] acceptedResumptionPsk,
        out QuicServerResumptionTicketRecord? acceptedTicket,
        out ParsedClientHelloPreSharedKeyOffer acceptedOffer)
    {
        acceptedResumptionPsk = Array.Empty<byte>();
        acceptedTicket = null;
        acceptedOffer = default;
        if (role != QuicTlsRole.Server
            || !serverResumptionTicketsEnabled
            || serverResumptionTicketStore is null
            || serverClientCertificateRequired
            || !TryReadClientHelloPreSharedKeyOffer(clientHelloBytes, out ParsedClientHelloPreSharedKeyOffer offer)
            || !serverResumptionTicketStore.TryGetLiveTicket(offer.Identity.AsSpan(), out QuicServerResumptionTicketRecord ticket))
        {
            return false;
        }

        byte[]? resumptionPsk = null;
        byte[]? earlySecret = null;
        byte[]? binderKey = null;
        try
        {
            resumptionPsk = HkdfExpandLabel(ticket.ResumptionMasterSecret, ResumptionLabel, ticket.TicketNonce, HashLength);
            earlySecret = HkdfExtract(ZeroHashInput, resumptionPsk);
            binderKey = HkdfExpandLabel(earlySecret, ResumptionBinderLabel, EmptyTranscriptHash, HashLength);
            byte[] partialTranscriptHash = SHA256.HashData(clientHelloBytes[..offer.PartialTranscriptLength]);
            byte[] expectedBinder = DeriveFinishedVerifyData(binderKey, partialTranscriptHash);
            if (!CryptographicOperations.FixedTimeEquals(expectedBinder, offer.Binder))
            {
                return false;
            }

            acceptedResumptionPsk = resumptionPsk.ToArray();
            acceptedTicket = ticket;
            acceptedOffer = offer;
            return true;
        }
        finally
        {
            if (resumptionPsk is not null)
            {
                CryptographicOperations.ZeroMemory(resumptionPsk);
            }

            if (earlySecret is not null)
            {
                CryptographicOperations.ZeroMemory(earlySecret);
            }

            if (binderKey is not null)
            {
                CryptographicOperations.ZeroMemory(binderKey);
            }
        }
    }

    private static bool TryReadClientHelloPreSharedKeyOffer(
        ReadOnlySpan<byte> clientHelloBytes,
        out ParsedClientHelloPreSharedKeyOffer offer)
    {
        offer = default;
        if (clientHelloBytes.Length <= HandshakeHeaderLength
            || clientHelloBytes[0] != (byte)QuicTlsHandshakeMessageType.ClientHello)
        {
            return false;
        }

        int declaredBodyLength = checked((int)ReadUInt24(clientHelloBytes.Slice(1, UInt24Length)));
        if (declaredBodyLength != clientHelloBytes.Length - HandshakeHeaderLength)
        {
            return false;
        }

        ReadOnlySpan<byte> clientHelloBody = clientHelloBytes[HandshakeHeaderLength..];
        int index = 0;
        if (!TryReadUInt16(clientHelloBody, ref index, out ushort legacyVersion)
            || legacyVersion != TlsLegacyVersion
            || !TrySkipBytes(clientHelloBody, ref index, TlsRandomLength)
            || !TryReadUInt8(clientHelloBody, ref index, out int sessionIdLength)
            || sessionIdLength > MaximumSessionIdLength
            || !TrySkipBytes(clientHelloBody, ref index, sessionIdLength)
            || !TryReadUInt16(clientHelloBody, ref index, out ushort cipherSuitesLength)
            || cipherSuitesLength < TlsCipherSuitesListLength
            || (cipherSuitesLength & 1) != 0
            || !TrySkipBytes(clientHelloBody, ref index, cipherSuitesLength)
            || !TryReadUInt8(clientHelloBody, ref index, out int compressionMethodsLength)
            || compressionMethodsLength != 1
            || !TryReadUInt8(clientHelloBody, ref index, out int compressionMethod)
            || compressionMethod != NullCompressionMethod
            || !TryReadUInt16(clientHelloBody, ref index, out ushort extensionsLength)
            || !TrySkipBytes(clientHelloBody, ref index, extensionsLength)
            || index != clientHelloBody.Length)
        {
            return false;
        }

        int extensionsBodyOffset = clientHelloBody.Length - extensionsLength;
        ReadOnlySpan<byte> extensions = clientHelloBody.Slice(extensionsBodyOffset, extensionsLength);
        int extensionsIndex = 0;
        bool earlyDataOffered = false;
        while (extensionsIndex < extensions.Length)
        {
            int extensionStart = extensionsIndex;
            if (!TryReadUInt16(extensions, ref extensionsIndex, out ushort extensionType)
                || !TryReadUInt16(extensions, ref extensionsIndex, out ushort extensionLength)
                || !TrySkipBytes(extensions, ref extensionsIndex, extensionLength))
            {
                return false;
            }

            if (extensionType == EarlyDataExtensionType)
            {
                if (earlyDataOffered || extensionLength != 0)
                {
                    return false;
                }

                earlyDataOffered = true;
                continue;
            }

            if (extensionType != PreSharedKeyExtensionType)
            {
                continue;
            }

            if (extensionsIndex != extensions.Length)
            {
                return false;
            }

            ReadOnlySpan<byte> extensionValue = extensions.Slice(
                extensionStart + UInt16Length + UInt16Length,
                extensionLength);
            int valueIndex = 0;
            if (!TryReadUInt16(extensionValue, ref valueIndex, out ushort identitiesLength)
                || identitiesLength == 0
                || valueIndex + identitiesLength > extensionValue.Length)
            {
                return false;
            }

            int identitiesEnd = valueIndex + identitiesLength;
            if (!TryReadUInt16(extensionValue, ref valueIndex, out ushort identityLength)
                || identityLength == 0
                || !TrySkipBytes(extensionValue, ref valueIndex, identityLength)
                || !TryReadUInt32(extensionValue, ref valueIndex, out uint obfuscatedTicketAge)
                || valueIndex != identitiesEnd)
            {
                return false;
            }

            byte[] identity = extensionValue.Slice(
                valueIndex - sizeof(uint) - identityLength,
                identityLength).ToArray();
            int partialBodyLength = extensionsBodyOffset
                + extensionStart
                + UInt16Length
                + UInt16Length
                + valueIndex;

            if (!TryReadUInt16(extensionValue, ref valueIndex, out ushort bindersLength)
                || bindersLength != 1 + HashLength
                || valueIndex + bindersLength != extensionValue.Length
                || !TryReadUInt8(extensionValue, ref valueIndex, out int binderLength)
                || binderLength != HashLength
                || !TrySkipBytes(extensionValue, ref valueIndex, binderLength)
                || valueIndex != extensionValue.Length)
            {
                return false;
            }

            byte[] binder = extensionValue.Slice(valueIndex - binderLength, binderLength).ToArray();
            offer = new ParsedClientHelloPreSharedKeyOffer(
                identity,
                obfuscatedTicketAge,
                binder,
                HandshakeHeaderLength + partialBodyLength,
                earlyDataOffered);
            return true;
        }

        return false;
    }

    private bool TryCreateServerHello(
        ReadOnlySpan<byte> clientHelloBytes,
        QuicTlsNamedGroup selectedNamedGroup,
        bool selectPreSharedKey,
        out byte[] serverHelloBytes)
    {
        serverHelloBytes = Array.Empty<byte>();

        ReadOnlySpan<byte> selectedLocalKeyShare = default;
        ushort selectedNamedGroupValue = selectedNamedGroup switch
        {
            QuicTlsNamedGroup.Secp256r1 => Secp256r1NamedGroup,
            QuicTlsNamedGroup.X25519 when HasX25519KeyShare => X25519NamedGroup,
            _ => 0,
        };
        if (selectedNamedGroupValue == 0)
        {
            return false;
        }

        selectedLocalKeyShare = selectedNamedGroup == QuicTlsNamedGroup.Secp256r1
            ? LocalKeyShareBytes
            : LocalX25519KeyShareBytes!;

        if (!TryParseClientHelloSessionId(clientHelloBytes, out byte[] sessionId))
        {
            return false;
        }

        int serverRandomInputLength = selectedLocalKeyShare.Length + clientHelloBytes.Length;
        byte[] serverRandomInput = ArrayPool<byte>.Shared.Rent(serverRandomInputLength);
        selectedLocalKeyShare.CopyTo(serverRandomInput);
        clientHelloBytes.CopyTo(serverRandomInput.AsSpan(selectedLocalKeyShare.Length));
        byte[] serverRandom = SHA256.HashData(serverRandomInput.AsSpan(0, serverRandomInputLength));
        ArrayPool<byte>.Shared.Return(serverRandomInput);
        int sessionIdLength = sessionId.Length;
        int keyShareExtensionLength = UInt16Length + UInt16Length + selectedLocalKeyShare.Length;
        int preSharedKeyExtensionLength = selectPreSharedKey
            ? UInt16Length + UInt16Length + UInt16Length
            : 0;
        int extensionsLength =
            (UInt16Length + UInt16Length + UInt16Length)
            + (UInt16Length + UInt16Length + keyShareExtensionLength)
            + preSharedKeyExtensionLength;
        int bodyLength = UInt16Length
            + TlsRandomLength
            + 1
            + sessionIdLength
            + UInt16Length
            + 1
            + UInt16Length
            + extensionsLength;
        byte[] body = ArrayPool<byte>.Shared.Rent(bodyLength);
        try
        {
            int index = 0;
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), TlsLegacyVersion);
            index += UInt16Length;
            serverRandom.CopyTo(body, index);
            index += TlsRandomLength;

            body[index++] = checked((byte)sessionIdLength);
            if (sessionIdLength > 0)
            {
                sessionId.CopyTo(body, index);
                index += sessionIdLength;
            }

            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), (ushort)profile.CipherSuite);
            index += UInt16Length;
            body[index++] = NullCompressionMethod;
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)extensionsLength));
            index += UInt16Length;

            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), SupportedVersionsExtensionType);
            index += UInt16Length;
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), UInt16Length);
            index += UInt16Length;
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), Tls13Version);
            index += UInt16Length;

            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), KeyShareExtensionType);
            index += UInt16Length;
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)keyShareExtensionLength));
            index += UInt16Length;
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), selectedNamedGroupValue);
            index += UInt16Length;
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)selectedLocalKeyShare.Length));
            index += UInt16Length;
            selectedLocalKeyShare.CopyTo(body.AsSpan(index));
            index += selectedLocalKeyShare.Length;

            if (selectPreSharedKey)
            {
                BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), PreSharedKeyExtensionType);
                index += UInt16Length;
                BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), UInt16Length);
                index += UInt16Length;
                BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), 0);
            }

            serverHelloBytes = WrapHandshakeMessage(QuicTlsHandshakeMessageType.ServerHello, body.AsSpan(0, bodyLength));
            return true;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(body);
        }
    }

    private static bool TryCreateNewSessionTicket(
        ReadOnlySpan<byte> resumptionMasterSecret,
        bool advertiseEarlyData,
        out byte[] newSessionTicketBytes,
        out byte[] ticketBytes,
        out byte[] ticketNonceBytes,
        out uint ticketAgeAdd,
        out uint ticketLifetimeSeconds)
    {
        newSessionTicketBytes = Array.Empty<byte>();
        ticketBytes = Array.Empty<byte>();
        ticketNonceBytes = Array.Empty<byte>();
        ticketAgeAdd = 0;
        ticketLifetimeSeconds = ServerResumptionTicketLifetimeSeconds;
        if (resumptionMasterSecret.Length != HashLength)
        {
            return false;
        }

        Span<byte> ticketNonce = stackalloc byte[ServerResumptionTicketNonceLength];
        RandomNumberGenerator.Fill(ticketNonce);

        Span<byte> ageAddBytes = stackalloc byte[sizeof(uint)];
        RandomNumberGenerator.Fill(ageAddBytes);
        ticketAgeAdd = BinaryPrimitives.ReadUInt32BigEndian(ageAddBytes);

        byte[] ticketSeed = new byte[HashLength + ServerResumptionTicketNonceLength];
        try
        {
            resumptionMasterSecret.CopyTo(ticketSeed.AsSpan());
            ticketNonce.CopyTo(ticketSeed.AsSpan(HashLength, ServerResumptionTicketNonceLength));
            ticketBytes = SHA256.HashData(ticketSeed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ticketSeed);
        }

        int bodyLength = checked(
            sizeof(uint)
            + sizeof(uint)
            + 1
            + ServerResumptionTicketNonceLength
            + UInt16Length
            + ServerResumptionTicketBytesLength
            + UInt16Length
            + (advertiseEarlyData ? UInt16Length + UInt16Length + sizeof(uint) : 0));
        byte[] body = new byte[bodyLength];
        int index = 0;
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(index, sizeof(uint)), ticketLifetimeSeconds);
        index += sizeof(uint);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(index, sizeof(uint)), ticketAgeAdd);
        index += sizeof(uint);
        body[index++] = ServerResumptionTicketNonceLength;
        ticketNonce.CopyTo(body.AsSpan(index, ServerResumptionTicketNonceLength));
        index += ServerResumptionTicketNonceLength;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), (ushort)ServerResumptionTicketBytesLength);
        index += UInt16Length;
        ticketBytes.AsSpan(0, ServerResumptionTicketBytesLength).CopyTo(body.AsSpan(index, ServerResumptionTicketBytesLength));
        index += ServerResumptionTicketBytesLength;
        BinaryPrimitives.WriteUInt16BigEndian(
            body.AsSpan(index, UInt16Length),
            checked((ushort)(advertiseEarlyData ? UInt16Length + UInt16Length + sizeof(uint) : 0)));
        index += UInt16Length;

        if (advertiseEarlyData)
        {
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), EarlyDataExtensionType);
            index += UInt16Length;
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), sizeof(uint));
            index += UInt16Length;
            BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(index, sizeof(uint)), QuicEarlyDataMaxEarlyDataSizeSentinel);
        }

        newSessionTicketBytes = WrapHandshakeMessage(QuicTlsHandshakeMessageType.NewSessionTicket, body);
        ticketNonceBytes = ticketNonce.ToArray();
        return true;
    }

    private bool TryCreateHelloRetryRequest(
        ReadOnlySpan<byte> clientHelloBytes,
        out byte[] helloRetryRequestBytes)
    {
        helloRetryRequestBytes = Array.Empty<byte>();

        if (!TryParseClientHelloSessionId(clientHelloBytes, out byte[] sessionId))
        {
            return false;
        }

        int sessionIdLength = sessionId.Length;
        int selectedGroupExtensionLength = UInt16Length;
        int extensionsLength =
            (UInt16Length + UInt16Length + UInt16Length)
            + (UInt16Length + UInt16Length + selectedGroupExtensionLength);
        byte[] body = new byte[
            UInt16Length
            + TlsRandomLength
            + 1
            + sessionIdLength
            + UInt16Length
            + 1
            + UInt16Length
            + extensionsLength];

        int index = 0;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), TlsLegacyVersion);
        index += UInt16Length;
        HelloRetryRequestRandom.CopyTo(body, index);
        index += TlsRandomLength;

        body[index++] = checked((byte)sessionIdLength);
        if (sessionIdLength > 0)
        {
            sessionId.CopyTo(body, index);
            index += sessionIdLength;
        }

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), (ushort)profile.CipherSuite);
        index += UInt16Length;
        body[index++] = NullCompressionMethod;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)extensionsLength));
        index += UInt16Length;

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), SupportedVersionsExtensionType);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), UInt16Length);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), Tls13Version);
        index += UInt16Length;

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), KeyShareExtensionType);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)selectedGroupExtensionLength));
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), Secp256r1NamedGroup);

        helloRetryRequestBytes = WrapHandshakeMessage(QuicTlsHandshakeMessageType.ServerHello, body);
        return true;
    }

    private static bool TryCreateEncryptedExtensions(
        QuicTransportParameters localTransportParameters,
        ReadOnlySpan<byte> selectedApplicationProtocol,
        bool includeEarlyData,
        out byte[] encryptedExtensionsBytes)
    {
        encryptedExtensionsBytes = Array.Empty<byte>();

        Span<byte> encodedTransportParameters = stackalloc byte[512];
        if (!QuicTransportParametersCodec.TryFormatTransportParameters(
            localTransportParameters,
            QuicTransportParameterRole.Server,
            encodedTransportParameters,
            out int encodedTransportParametersBytes))
        {
            return false;
        }

        int transportParametersExtensionLength = checked(UInt16Length + UInt16Length + encodedTransportParametersBytes);
        int applicationProtocolExtensionLength = GetApplicationLayerProtocolNegotiationExtensionLength(selectedApplicationProtocol);
        int earlyDataExtensionLength = includeEarlyData ? UInt16Length + UInt16Length : 0;
        int extensionsLength = checked(transportParametersExtensionLength + applicationProtocolExtensionLength + earlyDataExtensionLength);
        int messageBodyLength = checked(UInt16Length + extensionsLength);

        byte[] body = new byte[messageBodyLength];
        int index = 0;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)extensionsLength));
        index += UInt16Length;

        BinaryPrimitives.WriteUInt16BigEndian(
            body.AsSpan(index, UInt16Length),
            QuicTransportParametersCodec.QuicTransportParametersExtensionType);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)encodedTransportParametersBytes));
        index += UInt16Length;
        encodedTransportParameters[..encodedTransportParametersBytes].CopyTo(body.AsSpan(index, encodedTransportParametersBytes));
        index += encodedTransportParametersBytes;

        WriteApplicationLayerProtocolNegotiationExtension(selectedApplicationProtocol, body, ref index);

        if (includeEarlyData)
        {
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), EarlyDataExtensionType);
            index += UInt16Length;
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), 0);
            index += UInt16Length;
        }

        if (index != body.Length)
        {
            return false;
        }

        encryptedExtensionsBytes = WrapHandshakeMessage(QuicTlsHandshakeMessageType.EncryptedExtensions, body);
        return true;
    }

    internal static bool TryCreateCertificateRequest(out byte[] certificateRequestBytes)
    {
        certificateRequestBytes = Array.Empty<byte>();

        Span<byte> body = stackalloc byte[1 + UInt16Length + CertificateRequestExtensionsLength];
        int index = 0;

        body[index++] = (byte)CertificateRequestContextLength;
        BinaryPrimitives.WriteUInt16BigEndian(body.Slice(index, UInt16Length), CertificateRequestExtensionsLength);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(
            body.Slice(index, UInt16Length),
            CertificateRequestSignatureAlgorithmsExtensionType);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(
            body.Slice(index, UInt16Length),
            CertificateRequestSignatureAlgorithmsExtensionLength);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(
            body.Slice(index, UInt16Length),
            CertificateRequestSignatureSchemeListLength);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(
            body.Slice(index, UInt16Length),
            (ushort)QuicTlsSignatureScheme.EcdsaSecp256r1Sha256);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(
            body.Slice(index, UInt16Length),
            (ushort)QuicTlsSignatureScheme.RsaPssRsaeSha256);

        certificateRequestBytes = WrapHandshakeMessage(QuicTlsHandshakeMessageType.CertificateRequest, body);
        return true;
    }

    private bool TryCreateCertificate(ReadOnlySpan<byte> leafCertificateDer, out byte[] certificateBytes)
    {
        certificateBytes = Array.Empty<byte>();

        if (leafCertificateDer.IsEmpty)
        {
            return false;
        }

        try
        {
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(leafCertificateDer.ToArray());
            if (!IsSigningCertificate(certificate, allowRsa: localSigningCredential?.Scheme == QuicTlsSignatureOffers.RsaPss))
            {
                return false;
            }
        }
        catch (CryptographicException)
        {
            return false;
        }

        int certificateEntryLength = checked(UInt24Length + leafCertificateDer.Length + UInt16Length);
        byte[] body = new byte[1 + UInt24Length + certificateEntryLength];
        int index = 0;

        body[index++] = 0x00;
        WriteUInt24(body.AsSpan(index, UInt24Length), certificateEntryLength);
        index += UInt24Length;

        WriteUInt24(body.AsSpan(index, UInt24Length), leafCertificateDer.Length);
        index += UInt24Length;
        leafCertificateDer.CopyTo(body.AsSpan(index, leafCertificateDer.Length));
        index += leafCertificateDer.Length;

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), 0);

        certificateBytes = WrapHandshakeMessage(QuicTlsHandshakeMessageType.Certificate, body);
        return true;
    }

    private static bool TryParseClientHelloSessionId(ReadOnlySpan<byte> clientHelloBytes, out byte[] sessionId)
    {
        sessionId = Array.Empty<byte>();

        if (clientHelloBytes.Length <= HandshakeHeaderLength
            || clientHelloBytes[0] != (byte)QuicTlsHandshakeMessageType.ClientHello)
        {
            return false;
        }

        ReadOnlySpan<byte> clientHelloBody = clientHelloBytes.Slice(HandshakeHeaderLength);
        int index = 0;
        if (!TryReadUInt16(clientHelloBody, ref index, out ushort legacyVersion)
            || legacyVersion != TlsLegacyVersion
            || !TrySkipBytes(clientHelloBody, ref index, TlsRandomLength)
            || !TryReadUInt8(clientHelloBody, ref index, out int sessionIdLength)
            || sessionIdLength > MaximumSessionIdLength
            || !TrySkipBytes(clientHelloBody, ref index, sessionIdLength))
        {
            return false;
        }

        sessionId = clientHelloBody.Slice(index - sessionIdLength, sessionIdLength).ToArray();
        return true;
    }

    private static byte[] WrapHandshakeMessage(QuicTlsHandshakeMessageType messageType, ReadOnlySpan<byte> body)
        => WrapHandshakeMessage((byte)messageType, body);

    private static byte[] WrapHandshakeMessage(byte messageType, ReadOnlySpan<byte> body)
    {
        byte[] transcript = new byte[HandshakeHeaderLength + body.Length];
        transcript[0] = messageType;
        WriteUInt24(transcript.AsSpan(1, UInt24Length), body.Length);
        body.CopyTo(transcript.AsSpan(HandshakeHeaderLength));
        return transcript;
    }

    private static byte[] WrapHandshakeMessagePrefix(
        QuicTlsHandshakeMessageType messageType,
        int fullBodyLength,
        ReadOnlySpan<byte> bodyPrefix)
    {
        byte[] transcript = new byte[HandshakeHeaderLength + bodyPrefix.Length];
        transcript[0] = (byte)messageType;
        WriteUInt24(transcript.AsSpan(1, UInt24Length), fullBodyLength);
        bodyPrefix.CopyTo(transcript.AsSpan(HandshakeHeaderLength));
        return transcript;
    }

    private bool TryParsePeerLeafCertificate(
        ReadOnlySpan<byte> handshakeMessageBytes,
        out byte[] leafCertificateDer)
    {
        leafCertificateDer = Array.Empty<byte>();

        if (handshakeMessageBytes.Length <= HandshakeHeaderLength)
        {
            return false;
        }

        ReadOnlySpan<byte> handshakeMessageBody = handshakeMessageBytes.Slice(HandshakeHeaderLength);
        int index = 0;
        if (!TryReadUInt8(handshakeMessageBody, ref index, out int certificateRequestContextLength)
            || certificateRequestContextLength != 0
            || !TrySkipBytes(handshakeMessageBody, ref index, certificateRequestContextLength)
            || !TryReadUInt24(handshakeMessageBody, ref index, out uint certificateListLength)
            || certificateListLength == 0
            || !TrySkipBytes(handshakeMessageBody, ref index, checked((int)certificateListLength))
            || index != handshakeMessageBody.Length)
        {
            return false;
        }

        ReadOnlySpan<byte> certificateList = handshakeMessageBody.Slice(
            handshakeMessageBody.Length - checked((int)certificateListLength),
            checked((int)certificateListLength));

        int certificateListIndex = 0;
        int leafCertificateOffset;
        int leafCertificateLength;
        if (!TryReadUInt24(certificateList, ref certificateListIndex, out uint certificateLength)
            || certificateLength == 0
            || certificateLength > int.MaxValue
            || certificateList.Length - certificateListIndex < checked((int)certificateLength) + UInt16Length)
        {
            return false;
        }

        leafCertificateOffset = certificateListIndex;
        leafCertificateLength = checked((int)certificateLength);
        if (!TrySkipBytes(certificateList, ref certificateListIndex, leafCertificateLength)
            || !TryReadUInt16(certificateList, ref certificateListIndex, out ushort certificateExtensionsLength)
            || !TrySkipBytes(certificateList, ref certificateListIndex, certificateExtensionsLength))
        {
            return false;
        }

        while (certificateListIndex < certificateList.Length)
        {
            if (!TryReadUInt24(certificateList, ref certificateListIndex, out uint chainCertificateLength)
                || chainCertificateLength == 0
                || chainCertificateLength > int.MaxValue
                || !TrySkipBytes(certificateList, ref certificateListIndex, checked((int)chainCertificateLength))
                || !TryReadUInt16(certificateList, ref certificateListIndex, out ushort chainCertificateExtensionsLength)
                || !TrySkipBytes(certificateList, ref certificateListIndex, chainCertificateExtensionsLength))
            {
                return false;
            }
        }

        ReadOnlySpan<byte> leafCertificateBytes = certificateList.Slice(leafCertificateOffset, leafCertificateLength);

        try
        {
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(leafCertificateBytes.ToArray());
            if (!IsSigningCertificate(certificate, CanVerifyRsa))
            {
                return false;
            }
        }
        catch (CryptographicException)
        {
            return false;
        }

        leafCertificateDer = leafCertificateBytes.ToArray();
        return true;
    }

    private static bool IsSigningCertificate(X509Certificate2 certificate, bool allowRsa)
    {
        if (!QuicTlsSigningCredential.CanSign(certificate))
        {
            return false;
        }

        if (allowRsa && certificate.PublicKey.Oid.Value == RsaEncryptionOid)
        {
            using RSA? rsa = certificate.GetRSAPublicKey();
            return rsa is not null;
        }

        using ECDsa? publicKey = certificate.GetECDsaPublicKey();
        return publicKey is not null && TryValidateEcdsaP256PublicKey(publicKey);
    }

    private static bool TryParseCertificateVerify(
        ReadOnlySpan<byte> handshakeMessageBytes,
        out QuicTlsSignatureScheme signatureScheme,
        out byte[] signature)
    {
        signatureScheme = default;
        signature = Array.Empty<byte>();

        if (handshakeMessageBytes.Length <= HandshakeHeaderLength + UInt16Length + UInt16Length)
        {
            return false;
        }

        ReadOnlySpan<byte> handshakeMessageBody = handshakeMessageBytes.Slice(HandshakeHeaderLength);
        int index = 0;
        if (!TryReadUInt16(handshakeMessageBody, ref index, out ushort signatureSchemeValue)
            || !TryMapSignatureScheme(signatureSchemeValue, out signatureScheme)
            || !TryReadUInt16(handshakeMessageBody, ref index, out ushort signatureLength)
            || signatureLength == 0
            || !TrySkipBytes(handshakeMessageBody, ref index, signatureLength)
            || index != handshakeMessageBody.Length)
        {
            return false;
        }

        signature = handshakeMessageBody.Slice(
            handshakeMessageBody.Length - signatureLength,
            signatureLength).ToArray();
        return true;
    }

    private bool TryVerifyCertificateVerifySignature(
        QuicTlsSignatureScheme signatureScheme,
        ReadOnlySpan<byte> signature)
    {
        if (peerLeafCertificateDer is null)
        {
            return false;
        }

        try
        {
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(peerLeafCertificateDer);
            byte[] transcriptHash = HashTranscript();
            ReadOnlySpan<byte> certificateVerifyContext = role == QuicTlsRole.Server
                ? ClientCertificateVerifyContext
                : ServerCertificateVerifyContext;
            Span<byte> signedData = stackalloc byte[CertificateVerifyContextPrefixLength
                + certificateVerifyContext.Length
                + 1
                + HashLength];
            signedData[..CertificateVerifyContextPrefixLength].Fill(CertificateVerifySignedDataPrefixByte);
            certificateVerifyContext.CopyTo(signedData.Slice(CertificateVerifyContextPrefixLength));
            signedData[CertificateVerifyContextPrefixLength + certificateVerifyContext.Length] = 0x00;
            transcriptHash.AsSpan().CopyTo(
                signedData.Slice(CertificateVerifyContextPrefixLength + certificateVerifyContext.Length + 1));

            if (CanVerifyRsa && signatureScheme == QuicTlsSignatureScheme.RsaPssRsaeSha256
                && certificate.PublicKey.Oid.Value == RsaEncryptionOid)
            {
                using RSA? rsa = certificate.GetRSAPublicKey();
                return rsa is not null
                    && signature.Length == rsa.GetMaxOutputSize()
                    && rsa.VerifyData(signedData, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            }

            using ECDsa? publicKey = certificate.GetECDsaPublicKey();
            return signatureScheme == QuicTlsSignatureScheme.EcdsaSecp256r1Sha256
                && publicKey is not null && TryValidateEcdsaP256PublicKey(publicKey)
                && publicKey.VerifyData(
                    signedData,
                    signature,
                    HashAlgorithmName.SHA256,
                    CertificateVerifySignatureFormat);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private bool TryValidatePeerApplicationProtocolOffer(
        ReadOnlySpan<byte> clientHelloBytes,
        out bool parseFailed)
    {
        parseFailed = false;

        if (!QuicTlsClientHelloExtensions.TryReadClientHelloApplicationProtocols(
            clientHelloBytes,
            out byte[][] peerApplicationProtocols,
            out ClientHelloApplicationProtocolOfferState offerState))
        {
            parseFailed = true;
            return false;
        }

        return offerState == ClientHelloApplicationProtocolOfferState.Present
            && TrySelectConfiguredApplicationProtocol(peerApplicationProtocols, out _);
    }

    private bool TrySelectPeerApplicationProtocol(
        ReadOnlySpan<byte> clientHelloBytes,
        out byte[] selectedApplicationProtocol,
        out bool parseFailed)
    {
        selectedApplicationProtocol = Array.Empty<byte>();
        parseFailed = false;

        if (!QuicTlsClientHelloExtensions.TryReadClientHelloApplicationProtocols(
            clientHelloBytes,
            out byte[][] peerApplicationProtocols,
            out ClientHelloApplicationProtocolOfferState offerState))
        {
            parseFailed = true;
            return false;
        }

        return offerState == ClientHelloApplicationProtocolOfferState.Present
            && TrySelectConfiguredApplicationProtocol(peerApplicationProtocols, out selectedApplicationProtocol);
    }

    private bool TrySelectConfiguredApplicationProtocol(
        IReadOnlyList<byte[]> peerApplicationProtocols,
        out byte[] selectedApplicationProtocol)
    {
        selectedApplicationProtocol = Array.Empty<byte>();

        foreach (byte[] localApplicationProtocol in applicationProtocols)
        {
            foreach (byte[] peerApplicationProtocol in peerApplicationProtocols)
            {
                if (localApplicationProtocol.AsSpan().SequenceEqual(peerApplicationProtocol))
                {
                    selectedApplicationProtocol = localApplicationProtocol;
                    return true;
                }
            }
        }

        return false;
    }

    internal static bool TryValidateEcdsaP256PublicKey(ECDsa publicKey)
    {
        return TryGetEcdsaP256PublicKeyParameters(publicKey, out _);
    }

    private static bool TryGetEcdsaP256PublicKeyParameters(
        ECDsa publicKey,
        out ECParameters parameters)
    {
        parameters = default;

        if (publicKey.KeySize != EcdsaP256KeySizeBits)
        {
            return false;
        }

        try
        {
            parameters = publicKey.ExportParameters(false);
            return parameters.Curve.IsNamed
                && parameters.Curve.Oid.Value == ECCurve.NamedCurves.nistP256.Oid.Value
                && parameters.Q.X is not null
                && parameters.Q.Y is not null;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool TryCreateServerLeafSigningKey(
        ReadOnlySpan<byte> localServerLeafSigningPrivateKey,
        out ECDsa? signingKey)
    {
        signingKey = null;

        if (localServerLeafSigningPrivateKey.IsEmpty)
        {
            return true;
        }

        try
        {
            ECDsa createdSigningKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            createdSigningKey.ImportParameters(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                D = localServerLeafSigningPrivateKey.ToArray(),
            });

            if (!TryValidateEcdsaP256PublicKey(createdSigningKey))
            {
                createdSigningKey.Dispose();
                return false;
            }

            signingKey = createdSigningKey;
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool TryValidateServerLeafSigningCompatibility(
        ReadOnlySpan<byte> localServerLeafCertificateDer,
        ECDsa serverLeafSigningKey)
    {
        try
        {
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(localServerLeafCertificateDer.ToArray());
            using ECDsa? certificatePublicKey = certificate.GetECDsaPublicKey();
            if (certificatePublicKey is null
                || !TryGetEcdsaP256PublicKeyParameters(certificatePublicKey, out ECParameters certificateParameters)
                || !TryGetEcdsaP256PublicKeyParameters(serverLeafSigningKey, out ECParameters signingParameters))
            {
                return false;
            }

            return CryptographicOperations.FixedTimeEquals(certificateParameters.Q.X!, signingParameters.Q.X!)
                && CryptographicOperations.FixedTimeEquals(certificateParameters.Q.Y!, signingParameters.Q.Y!);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    internal static bool TryCreateCertificateVerify(
        AsymmetricAlgorithm signingKey,
        QuicTlsRole signingRole,
        ReadOnlySpan<byte> transcriptHash,
        out byte[] certificateVerifyBytes)
    {
        certificateVerifyBytes = Array.Empty<byte>();
        ReadOnlySpan<byte> context = signingRole == QuicTlsRole.Client ? ClientCertificateVerifyContext : ServerCertificateVerifyContext;
        Span<byte> signedData = stackalloc byte[CertificateVerifyContextPrefixLength + context.Length + 1 + transcriptHash.Length];
        signedData[..CertificateVerifyContextPrefixLength].Fill(CertificateVerifySignedDataPrefixByte);
        context.CopyTo(signedData[CertificateVerifyContextPrefixLength..]);
        signedData[CertificateVerifyContextPrefixLength + context.Length] = 0;
        transcriptHash.CopyTo(signedData[(CertificateVerifyContextPrefixLength + context.Length + 1)..]);

        try
        {
            byte[] signature;
            QuicTlsSignatureScheme scheme;
            if (signingKey is RSA rsa)
            {
                scheme = QuicTlsSignatureScheme.RsaPssRsaeSha256;
                signature = rsa.SignData(signedData, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            }
            else if (signingKey is ECDsa ecdsa)
            {
                scheme = QuicTlsSignatureScheme.EcdsaSecp256r1Sha256;
                signature = ecdsa.SignData(signedData, HashAlgorithmName.SHA256, CertificateVerifySignatureFormat);
            }
            else
            {
                return false;
            }

            int bodyLength = checked(UInt16Length + UInt16Length + signature.Length);
            byte[] body = new byte[bodyLength];
            int index = 0;

            BinaryPrimitives.WriteUInt16BigEndian(
                body.AsSpan(index, UInt16Length),
                (ushort)scheme);
            index += UInt16Length;
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)signature.Length));
            index += UInt16Length;
            signature.CopyTo(body.AsSpan(index, signature.Length));

            certificateVerifyBytes = WrapHandshakeMessage(QuicTlsHandshakeMessageType.CertificateVerify, body);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private bool TryCreateFinished(ReadOnlySpan<byte> trafficSecret, ReadOnlySpan<byte> transcriptHash, out byte[] finishedBytes)
    {
        finishedBytes = Array.Empty<byte>();

        if (trafficSecret.IsEmpty)
        {
            return false;
        }

        finishedBytes = WrapHandshakeMessage(
            QuicTlsHandshakeMessageType.Finished,
            DeriveFinishedVerifyData(trafficSecret, transcriptHash));
        return true;
    }

    private static bool TryMapSignatureScheme(
        ushort signatureSchemeValue,
        out QuicTlsSignatureScheme signatureScheme)
    {
        signatureScheme = (QuicTlsSignatureScheme)signatureSchemeValue;
        return signatureScheme is QuicTlsSignatureScheme.EcdsaSecp256r1Sha256 or QuicTlsSignatureScheme.RsaPssRsaeSha256;
    }

    private IReadOnlyList<QuicTlsStateUpdate> AppendTranscriptMessage(ReadOnlySpan<byte> handshakeMessageBytes)
    {
        if (handshakeMessageBytes.IsEmpty)
        {
            return Array.Empty<QuicTlsStateUpdate>();
        }

        Span<byte> destination = transcriptBytes.GetSpan(handshakeMessageBytes.Length);
        handshakeMessageBytes.CopyTo(destination);
        transcriptBytes.Advance(handshakeMessageBytes.Length);
        return Array.Empty<QuicTlsStateUpdate>();
    }

    // CONTEXT: HelloRetryRequest transcript rewrite
    // SEE: code:src/Incursa.Quic/QuicTlsKeySchedule.cs#TryResetClientPeerHandshakeAttempt
    // SEE: code:src/Incursa.Quic/QuicTlsKeySchedule.cs#ProcessClientHello
    // This rewrite replaces the initial ClientHello with the TLS 1.3
    // message_hash handshake node before appending the fixed HelloRetryRequest
    // random so the retry transcript hashes exactly as the peer expects.
    private void ReplaceTranscriptWithHelloRetryRequestPrefix(
        ReadOnlySpan<byte> initialClientHelloBytes,
        ReadOnlySpan<byte> helloRetryRequestBytes)
    {
        byte[] initialClientHelloHash = SHA256.HashData(initialClientHelloBytes);
        byte[] messageHashBytes = WrapHandshakeMessage(MessageHashHandshakeType, initialClientHelloHash);

        transcriptBytes.Clear();
        transcriptBytes.Write(messageHashBytes);
        transcriptBytes.Write(helloRetryRequestBytes);
    }

    private byte[] HashTranscript()
    {
        return SHA256.HashData(transcriptBytes.WrittenSpan);
    }

    private byte[] HashTranscriptWithAppended(ReadOnlySpan<byte> handshakeMessageBytes)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(transcriptBytes.WrittenSpan);
        hash.AppendData(handshakeMessageBytes);
        return hash.GetHashAndReset();
    }

    private static byte[] DeriveFinishedVerifyData(ReadOnlySpan<byte> trafficSecret, ReadOnlySpan<byte> transcriptHash)
    {
        byte[] finishedKey = HkdfExpandLabel(trafficSecret, FinishedLabel, [], HashLength);
        return HMACSHA256.HashData(finishedKey, transcriptHash);
    }

    private static byte[] HkdfExtract(ReadOnlySpan<byte> salt, ReadOnlySpan<byte> inputKeyMaterial)
    {
        return HMACSHA256.HashData(salt, inputKeyMaterial);
    }

    private static byte[] HkdfExpandLabel(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, int length)
    {
        int hkdfLabelLength = HkdfLengthFieldLength
            + HkdfLabelLengthFieldLength
            + HkdfLabelPrefix.Length
            + label.Length
            + HkdfContextLengthFieldLength
            + context.Length;

        Span<byte> hkdfLabel = stackalloc byte[hkdfLabelLength];
        int index = 0;

        BinaryPrimitives.WriteUInt16BigEndian(hkdfLabel, checked((ushort)length));
        index += HkdfLengthFieldLength;

        hkdfLabel[index++] = checked((byte)(HkdfLabelPrefix.Length + label.Length));
        HkdfLabelPrefix.CopyTo(hkdfLabel[index..]);
        index += HkdfLabelPrefix.Length;

        label.CopyTo(hkdfLabel[index..]);
        index += label.Length;

        hkdfLabel[index++] = checked((byte)context.Length);
        if (!context.IsEmpty)
        {
            context.CopyTo(hkdfLabel[index..]);
        }

        Span<byte> expandInput = stackalloc byte[hkdfLabel.Length + HkdfExpandCounterLength];
        hkdfLabel.CopyTo(expandInput);
        expandInput[^1] = HkdfExpandCounterValue;

        byte[] output = new byte[length];
        if (length == HashLength)
        {
            HMACSHA256.HashData(secret, expandInput, output);
            return output;
        }

        Span<byte> fullOutput = stackalloc byte[HashLength];
        HMACSHA256.HashData(secret, expandInput, fullOutput);
        fullOutput[..length].CopyTo(output);
        CryptographicOperations.ZeroMemory(fullOutput);
        return output;
    }

    /// <summary>
    /// Discards completed-handshake material that is no longer needed
    /// after the peer Finished message has been verified and 1-RTT keys
    /// have been derived. Idempotent.
    /// </summary>
    internal void TryDiscardCompletedHandshakeMaterial()
    {
        if (clientHandshakeTrafficSecret is not null)
        {
            CryptographicOperations.ZeroMemory(clientHandshakeTrafficSecret);
            clientHandshakeTrafficSecret = null;
        }

        if (serverHandshakeTrafficSecret is not null)
        {
            CryptographicOperations.ZeroMemory(serverHandshakeTrafficSecret);
            serverHandshakeTrafficSecret = null;
        }

        if (transcriptBytes.WrittenCount > 0)
        {
            CryptographicOperations.ZeroMemory(
                MemoryMarshal.CreateSpan(
                    ref MemoryMarshal.GetReference(transcriptBytes.WrittenSpan),
                    transcriptBytes.WrittenCount));
            transcriptBytes.Clear();
        }

        peerLeafCertificateDer = null;
    }

    private IReadOnlyList<QuicTlsStateUpdate> BuildFatalAlert(ushort alertDescription)
    {
        isTerminal = true;
        serverHelloRetryRequestPending = false;
        nextServerInitialCryptoOffset = 0;
        if (handshakeSecret is not null)
        {
            CryptographicOperations.ZeroMemory(handshakeSecret);
            handshakeSecret = null;
        }
        if (resumptionMasterSecret is not null)
        {
            CryptographicOperations.ZeroMemory(resumptionMasterSecret);
            resumptionMasterSecret = null;
        }
        if (clientApplicationTrafficSecret is not null)
        {
            CryptographicOperations.ZeroMemory(clientApplicationTrafficSecret);
            clientApplicationTrafficSecret = null;
        }
        if (serverApplicationTrafficSecret is not null)
        {
            CryptographicOperations.ZeroMemory(serverApplicationTrafficSecret);
            serverApplicationTrafficSecret = null;
        }
        if (clientHandshakeTrafficSecret is not null)
        {
            CryptographicOperations.ZeroMemory(clientHandshakeTrafficSecret);
            clientHandshakeTrafficSecret = null;
        }

        if (serverHandshakeTrafficSecret is not null)
        {
            CryptographicOperations.ZeroMemory(serverHandshakeTrafficSecret);
            serverHandshakeTrafficSecret = null;
        }

        if (transcriptBytes.WrittenCount > 0)
        {
            CryptographicOperations.ZeroMemory(
                MemoryMarshal.CreateSpan(
                    ref MemoryMarshal.GetReference(transcriptBytes.WrittenSpan),
                    transcriptBytes.WrittenCount));
            transcriptBytes.Clear();
        }

        peerLeafCertificateDer = null;
        peerCertificateVerifyVerified = false;
        return [new QuicTlsStateUpdate(QuicTlsUpdateKind.FatalAlert, AlertDescription: alertDescription)];
    }

    private static ulong SaturatingAdd(ulong left, ulong right)
    {
        ulong sum = left + right;
        return sum < left ? ulong.MaxValue : sum;
    }

    private static bool TryReadUInt8(ReadOnlySpan<byte> source, ref int index, out int value)
    {
        if ((uint)index >= (uint)source.Length)
        {
            value = default;
            return false;
        }

        value = source[index++];
        return true;
    }

    private static bool TryReadUInt16(ReadOnlySpan<byte> source, ref int index, out ushort value)
    {
        if (index > source.Length - UInt16Length)
        {
            value = default;
            return false;
        }

        value = BinaryPrimitives.ReadUInt16BigEndian(source.Slice(index, UInt16Length));
        index += UInt16Length;
        return true;
    }

    private static bool TryReadUInt32(ReadOnlySpan<byte> source, ref int index, out uint value)
    {
        if (index > source.Length - sizeof(uint))
        {
            value = default;
            return false;
        }

        value = BinaryPrimitives.ReadUInt32BigEndian(source.Slice(index, sizeof(uint)));
        index += sizeof(uint);
        return true;
    }

    private static bool TryReadUInt24(ReadOnlySpan<byte> source, ref int index, out uint value)
    {
        if (index > source.Length - UInt24Length)
        {
            value = default;
            return false;
        }

        value = ReadUInt24(source.Slice(index, UInt24Length));
        index += UInt24Length;
        return true;
    }

    private static bool TrySkipBytes(ReadOnlySpan<byte> source, ref int index, int length)
    {
        if (length < 0 || index > source.Length - length)
        {
            return false;
        }

        index += length;
        return true;
    }

    private static uint ReadUInt24(ReadOnlySpan<byte> source)
    {
        return (uint)((source[UInt24HighByteIndex] << UInt24HighByteShift)
            | (source[UInt24MidByteIndex] << UInt24MidByteShift)
            | source[UInt24LowByteIndex]);
    }

    private static void WriteUInt24(Span<byte> destination, int value)
    {
        destination[UInt24HighByteIndex] = (byte)(value >> UInt24HighByteShift);
        destination[UInt24MidByteIndex] = (byte)(value >> UInt24MidByteShift);
        destination[UInt24LowByteIndex] = (byte)value;
    }

    private static byte[] ExportUncompressedPoint(ECParameters parameters)
    {
        if (parameters.Q.X is null || parameters.Q.Y is null)
        {
            throw new InvalidOperationException("The local key pair does not have an exportable public point.");
        }

        byte[] keyShare = new byte[UncompressedPointLength];
        keyShare[0] = UncompressedPointFormat;
        parameters.Q.X.CopyTo(keyShare, 1);
        parameters.Q.Y.CopyTo(keyShare, 1 + Secp256r1CoordinateLength);
        return keyShare;
    }

    private static bool IsAllZero(ReadOnlySpan<byte> value)
    {
        foreach (byte item in value)
        {
            if (item != 0)
            {
                return false;
            }
        }

        return !value.IsEmpty;
    }

    private static bool CanAttemptResumption(QuicDetachedResumptionTicketSnapshot? detachedResumptionTicketSnapshot)
        => detachedResumptionTicketSnapshot is not null
            && detachedResumptionTicketSnapshot.HasResumptionCredentialMaterial
            && detachedResumptionTicketSnapshot.TicketLifetimeSeconds > 0
            && !detachedResumptionTicketSnapshot.TicketBytes.IsEmpty
            && detachedResumptionTicketSnapshot.ResumptionMasterSecret.Length == HashLength;

    private void WriteClientHelloPrefix(byte[] body, int extensionsLength, out int index)
    {
        index = 0;

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), TlsLegacyVersion);
        index += UInt16Length;

        Span<byte> clientRandom = body.AsSpan(index, TlsRandomLength);
        if (deterministicClientHelloRandom is { Length: TlsRandomLength } deterministicRandom)
        {
            deterministicRandom.CopyTo(clientRandom);
        }
        else
        {
            RandomNumberGenerator.Fill(clientRandom);
        }

        clientHelloRandom = clientRandom.ToArray();
        index += TlsRandomLength;

        body[index++] = 0x00;

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), TlsCipherSuitesListLength);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), (ushort)profile.CipherSuite);
        index += UInt16Length;

        body[index++] = 1;
        body[index++] = NullCompressionMethod;

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)extensionsLength));
        index += UInt16Length;
    }

    private static byte[] DeriveDeterministicClientHelloRandom(ReadOnlySpan<byte> localPrivateKey)
    {
        byte[] seedMaterial = GC.AllocateUninitializedArray<byte>(
            DeterministicClientHelloRandomLabel.Length + localPrivateKey.Length);
        DeterministicClientHelloRandomLabel.CopyTo(seedMaterial, 0);
        localPrivateKey.CopyTo(seedMaterial.AsSpan(DeterministicClientHelloRandomLabel.Length));
        return SHA256.HashData(seedMaterial);
    }

    private void WriteClientHelloBaseExtensions(
        byte[] body,
        ref int index,
        ReadOnlySpan<byte> transportParametersEncoded,
        ReadOnlySpan<byte> serverNameBytes)
    {
        WriteClientHelloServerNameExtension(body, ref index, serverNameBytes);

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), SupportedVersionsExtensionType);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), SupportedVersionsExtensionBodyLength);
        index += UInt16Length;
        body[index++] = SupportedVersionsVectorLength;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), Tls13Version);
        index += UInt16Length;

        WriteClientHelloApplicationProtocolNegotiationExtension(body, ref index);

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), SignatureAlgorithmsExtensionType);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), SignatureAlgorithmsExtensionBodyLength);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), SignatureAlgorithmsVectorLength);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(
            body.AsSpan(index, UInt16Length),
            (ushort)QuicTlsSignatureScheme.EcdsaSecp256r1Sha256);
        index += UInt16Length;
        if (!replayEcdsaOffer)
        {
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), (ushort)QuicTlsSignatureScheme.RsaPssRsaeSha256);
            index += UInt16Length;
            // RSA PKCS#1 v1.5 is valid only for certificate signatures in TLS 1.3.
            BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), (ushort)QuicTlsSignatureScheme.RsaPkcs1Sha256);
            index += UInt16Length;
        }

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), SupportedGroupsExtensionType);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), SupportedGroupsExtensionBodyLength);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), SupportedGroupsVectorLength);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), Secp256r1NamedGroup);
        index += UInt16Length;

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), KeyShareExtensionType);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)(UInt16Length + KeyShareEntryFixedLength + LocalKeyShareBytes.Length)));
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)(KeyShareEntryFixedLength + LocalKeyShareBytes.Length)));
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), Secp256r1NamedGroup);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)LocalKeyShareBytes.Length));
        index += UInt16Length;
        LocalKeyShareBytes.CopyTo(body, index);
        index += LocalKeyShareBytes.Length;

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), QuicTransportParametersCodec.QuicTransportParametersExtensionType);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)transportParametersEncoded.Length));
        index += UInt16Length;
        transportParametersEncoded.CopyTo(body.AsSpan(index, transportParametersEncoded.Length));
        index += transportParametersEncoded.Length;
    }

    private static bool TryCreateClientHelloServerNameBytes(string? targetHost, out byte[] serverNameBytes)
    {
        serverNameBytes = [];
        if (string.IsNullOrWhiteSpace(targetHost))
        {
            return true;
        }

        string normalizedTargetHost = targetHost.TrimEnd('.');
        if (IPAddress.TryParse(normalizedTargetHost, out _))
        {
            return true;
        }

        try
        {
            normalizedTargetHost = s_idnMapping.GetAscii(normalizedTargetHost);
        }
        catch (ArgumentException)
        {
            return false;
        }

        serverNameBytes = Encoding.ASCII.GetBytes(normalizedTargetHost);
        return serverNameBytes.Length > 0
            && serverNameBytes.Length <= ushort.MaxValue;
    }

    private static int GetClientHelloServerNameExtensionLength(ReadOnlySpan<byte> serverNameBytes)
    {
        if (serverNameBytes.IsEmpty)
        {
            return 0;
        }

        return checked(UInt16Length + UInt16Length + UInt16Length + 1 + UInt16Length + serverNameBytes.Length);
    }

    private static void WriteClientHelloServerNameExtension(byte[] body, ref int index, ReadOnlySpan<byte> serverNameBytes)
    {
        if (serverNameBytes.IsEmpty)
        {
            return;
        }

        int serverNameEntryLength = 1 + UInt16Length + serverNameBytes.Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), ServerNameExtensionType);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)(UInt16Length + serverNameEntryLength)));
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)serverNameEntryLength));
        index += UInt16Length;
        body[index++] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)serverNameBytes.Length));
        index += UInt16Length;
        serverNameBytes.CopyTo(body.AsSpan(index, serverNameBytes.Length));
        index += serverNameBytes.Length;
    }

    private void WriteClientHelloApplicationProtocolNegotiationExtension(byte[] body, ref int index)
    {
        if (applicationProtocols.Length == 0)
        {
            return;
        }

        WriteApplicationLayerProtocolNegotiationExtension(applicationProtocols, body, ref index);
    }

    private static int GetApplicationLayerProtocolNegotiationExtensionLength(IReadOnlyList<byte[]> applicationProtocols)
    {
        if (applicationProtocols.Count == 0)
        {
            return 0;
        }

        int protocolListLength = 0;
        foreach (byte[] applicationProtocol in applicationProtocols)
        {
            protocolListLength = checked(protocolListLength + 1 + applicationProtocol.Length);
        }

        return checked(UInt16Length + UInt16Length + UInt16Length + protocolListLength);
    }

    private static int GetApplicationLayerProtocolNegotiationExtensionLength(ReadOnlySpan<byte> applicationProtocol)
    {
        if (applicationProtocol.IsEmpty)
        {
            return 0;
        }

        return checked(UInt16Length + UInt16Length + UInt16Length + 1 + applicationProtocol.Length);
    }

    private static void WriteApplicationLayerProtocolNegotiationExtension(
        IReadOnlyList<byte[]> applicationProtocols,
        byte[] body,
        ref int index)
    {
        int protocolListLength = 0;
        foreach (byte[] applicationProtocol in applicationProtocols)
        {
            protocolListLength = checked(protocolListLength + 1 + applicationProtocol.Length);
        }

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), ApplicationLayerProtocolNegotiationExtensionType);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)(UInt16Length + protocolListLength)));
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)protocolListLength));
        index += UInt16Length;

        foreach (byte[] applicationProtocol in applicationProtocols)
        {
            body[index++] = checked((byte)applicationProtocol.Length);
            applicationProtocol.CopyTo(body, index);
            index += applicationProtocol.Length;
        }
    }

    private static void WriteApplicationLayerProtocolNegotiationExtension(
        ReadOnlySpan<byte> applicationProtocol,
        byte[] body,
        ref int index)
    {
        if (applicationProtocol.IsEmpty)
        {
            return;
        }

        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), ApplicationLayerProtocolNegotiationExtensionType);
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)(UInt16Length + 1 + applicationProtocol.Length)));
        index += UInt16Length;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(index, UInt16Length), checked((ushort)(1 + applicationProtocol.Length)));
        index += UInt16Length;
        body[index++] = checked((byte)applicationProtocol.Length);
        applicationProtocol.CopyTo(body.AsSpan(index, applicationProtocol.Length));
        index += applicationProtocol.Length;
    }

    private static byte[][] NormalizeApplicationProtocols(IReadOnlyList<SslApplicationProtocol>? applicationProtocols)
    {
        if (applicationProtocols is null || applicationProtocols.Count == 0)
        {
            return [];
        }

        byte[][] normalizedProtocols = new byte[applicationProtocols.Count][];
        for (int index = 0; index < applicationProtocols.Count; index++)
        {
            normalizedProtocols[index] = applicationProtocols[index].Protocol.ToArray();
        }

        return normalizedProtocols;
    }

    private static bool HaveSameApplicationProtocols(
        IReadOnlyList<byte[]> left,
        IReadOnlyList<byte[]> right)
    {
        if (left.Count != right.Count)
        {
            return false;
        }

        for (int index = 0; index < left.Count; index++)
        {
            if (!left[index].AsSpan().SequenceEqual(right[index]))
            {
                return false;
            }
        }

        return true;
    }

    private static uint ComputeObfuscatedTicketAge(
        QuicDetachedResumptionTicketSnapshot detachedResumptionTicketSnapshot,
        long nowTicks)
    {
        long elapsedTicks = nowTicks > detachedResumptionTicketSnapshot.CapturedAtTicks
            ? nowTicks - detachedResumptionTicketSnapshot.CapturedAtTicks
            : 0;
        ulong ticketAgeMilliseconds = elapsedTicks <= 0
            ? 0
            : (unchecked((ulong)elapsedTicks) * 1_000UL) / (ulong)Stopwatch.Frequency;
        uint ticketAgeMilliseconds32 = unchecked((uint)ticketAgeMilliseconds);
        return unchecked(ticketAgeMilliseconds32 + detachedResumptionTicketSnapshot.TicketAgeAdd);
    }

    private readonly record struct ParsedClientHelloPreSharedKeyOffer(
        byte[] Identity,
        uint ObfuscatedTicketAge,
        byte[] Binder,
        int PartialTranscriptLength,
        bool EarlyDataOffered);
}
