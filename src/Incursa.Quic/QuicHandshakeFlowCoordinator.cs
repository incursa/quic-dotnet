// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers.Binary;

namespace Incursa.Quic;

// CONTEXT: These minimum handshake payload lengths are the smallest long-header layouts that still
// leave room for the header-protection sample; the open/parse path depends on these exact byte offsets.
// SEE: QuicInitialPacketProtection
/// <summary>
/// Owns the narrow Handshake packet assembly and open/parse glue used by the connection runtime.
/// </summary>
internal sealed class QuicHandshakeFlowCoordinator
{
    private const int HandshakePacketNumberLength = 4;
    private const int HandshakeMinimumProtectedPayloadLength =
        QuicInitialPacketProtection.HeaderProtectionSampleOffset + QuicInitialPacketProtection.HeaderProtectionSampleLength;
    private const int ApplicationPacketNumberLength = 4;
    private const int MaximumConnectionIdLength = 20;
    private const int ApplicationMinimumProtectedPayloadLength =
        QuicInitialPacketProtection.HeaderProtectionSampleOffset + QuicInitialPacketProtection.HeaderProtectionSampleLength;
    private const int LongHeaderConnectionIdLengthFieldsLength = 1 + 1;
    private const int HeaderProtectionMaskLength = QuicInitialPacketProtection.HeaderProtectionSampleLength;
    private const byte SpinBitSelectionMask = 0x0F;
    private const int BitsPerByte = 8;
    private const int LongHeaderFormLength = 1;
    private const int LongHeaderVersionLength = sizeof(uint);
    private const int LongHeaderFixedPrefixLength = LongHeaderFormLength + LongHeaderVersionLength;
    private const int DestinationConnectionIdLengthOffset = LongHeaderFixedPrefixLength;
    private const int DestinationConnectionIdOffset = DestinationConnectionIdLengthOffset + 1;
    private const int CryptoFramePayloadBufferOverhead = 32;

    private byte[] initialDestinationConnectionId;
    private byte[] destinationConnectionId;
    private byte[] sourceConnectionId;
    private static readonly bool ApplicationOpenDebugEnabled =
        string.Equals(
            Environment.GetEnvironmentVariable("INCURSA_QUIC_DEBUG_APP_RX"),
            "1",
            StringComparison.Ordinal);
    private uint initialPacketVersion;
    private readonly bool enableRandomizedSpinBitSelection;
    private ulong nextPacketNumber;
    private ulong nextApplicationPacketNumber;

    public QuicHandshakeFlowCoordinator(
        ReadOnlyMemory<byte> initialDestinationConnectionId = default,
        ReadOnlyMemory<byte> sourceConnectionId = default,
        bool enableRandomizedSpinBitSelection = false,
        uint initialPacketVersion = QuicVersionNegotiation.Version1)
    {
        this.initialDestinationConnectionId = initialDestinationConnectionId.ToArray();
        this.destinationConnectionId = initialDestinationConnectionId.ToArray();
        this.sourceConnectionId = sourceConnectionId.ToArray();
        this.initialPacketVersion = initialPacketVersion;
        this.enableRandomizedSpinBitSelection = enableRandomizedSpinBitSelection;
    }

    internal bool TrySetPacketVersion(uint version)
    {
        if (!QuicVersionNegotiation.IsSupportedTransportVersion(version))
        {
            return false;
        }

        initialPacketVersion = version;
        return true;
    }

    internal bool TrySetDestinationConnectionId(ReadOnlySpan<byte> connectionId)
    {
        return TrySetInitialDestinationConnectionId(connectionId);
    }

    internal bool TrySetInitialDestinationConnectionId(ReadOnlySpan<byte> connectionId)
    {
        return TrySetConnectionId(ref initialDestinationConnectionId, connectionId, allowOverwrite: false);
    }

    internal bool TrySetHandshakeDestinationConnectionId(ReadOnlySpan<byte> connectionId)
    {
        return TrySetConnectionId(ref destinationConnectionId, connectionId, allowOverwrite: true);
    }

    internal bool TrySetSourceConnectionId(ReadOnlySpan<byte> connectionId)
    {
        return TrySetConnectionId(ref sourceConnectionId, connectionId, allowOverwrite: false);
    }

    internal ReadOnlyMemory<byte> InitialDestinationConnectionId => initialDestinationConnectionId;

    internal ReadOnlyMemory<byte> DestinationConnectionId => destinationConnectionId;

    internal ReadOnlyMemory<byte> SourceConnectionId => sourceConnectionId;

    internal ulong NextPacketNumber => nextPacketNumber;

    internal ulong NextApplicationPacketNumber => nextApplicationPacketNumber;

    internal void SetNextPacketNumberForTests(ulong packetNumber)
    {
        nextPacketNumber = packetNumber;
    }

    internal void SetNextApplicationPacketNumberForTests(ulong packetNumber)
    {
        nextApplicationPacketNumber = packetNumber;
    }

    internal bool HasExhaustedPacketNumbers => nextPacketNumber >= QuicVariableLengthInteger.MaxValue;

    internal bool HasExhaustedApplicationPacketNumbers => nextApplicationPacketNumber >= QuicVariableLengthInteger.MaxValue;

    /// <summary>
    /// Opens a protected Handshake packet and returns the unprotected packet bytes plus payload layout.
    /// </summary>
    public bool TryOpenHandshakePacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength)
    {
        return TryOpenHandshakePacket(
            protectedPacket,
            material,
            allowClearedFixedBit: false,
            out openedPacket,
            out payloadOffset,
            out payloadLength);
    }

    /// <summary>
    /// Opens a protected Handshake packet and returns the unprotected packet bytes plus payload layout.
    /// </summary>
    public bool TryOpenHandshakePacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        bool allowClearedFixedBit,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength)
    {
        openedPacket = [];
        payloadOffset = default;
        payloadLength = default;

        if (!QuicHandshakePacketProtection.TryCreate(material, out QuicHandshakePacketProtection protection))
        {
            return false;
        }

        int openedPacketBufferLength = protectedPacket.Length - QuicInitialPacketProtection.AuthenticationTagLength;
        if (openedPacketBufferLength < 0)
        {
            return false;
        }

        byte[] openedPacketBuffer = new byte[openedPacketBufferLength];
        if (!protection.TryOpen(
                protectedPacket,
                openedPacketBuffer,
                allowClearedFixedBit,
                out int openedBytesWritten))
        {
            return false;
        }

        if (!TryParseHandshakePayloadLayout(
            openedPacketBuffer.AsSpan(0, openedBytesWritten),
            out payloadOffset,
            out payloadLength))
        {
            return false;
        }

        if (openedBytesWritten != openedPacketBuffer.Length)
        {
            Array.Resize(ref openedPacketBuffer, openedBytesWritten);
        }

        openedPacket = openedPacketBuffer;
        return true;
    }

    internal bool TryOpenHandshakePacketLease(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        out QuicBufferLease openedPacket,
        out int payloadOffset,
        out int payloadLength)
    {
        return TryOpenHandshakePacketLease(
            protectedPacket,
            material,
            allowClearedFixedBit: false,
            out openedPacket,
            out payloadOffset,
            out payloadLength);
    }

    internal bool TryOpenHandshakePacketLease(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        bool allowClearedFixedBit,
        out QuicBufferLease openedPacket,
        out int payloadOffset,
        out int payloadLength,
        ulong? expectedPacketNumber = null)
    {
        openedPacket = default;
        payloadOffset = default;
        payloadLength = default;

        if (!QuicHandshakePacketProtection.TryCreate(material, out QuicHandshakePacketProtection protection))
        {
            return false;
        }

        int openedPacketBufferLength = protectedPacket.Length - QuicInitialPacketProtection.AuthenticationTagLength;
        if (openedPacketBufferLength < 0)
        {
            return false;
        }

        openedPacket = QuicBufferPool.RentLease(
            openedPacketBufferLength,
            QuicBufferPoolOwner.Handshake);
        bool success = false;
        try
        {
            if (!protection.TryOpen(
                    protectedPacket,
                    openedPacket.Span,
                    allowClearedFixedBit,
                    out int openedBytesWritten,
                    expectedPacketNumber))
            {
                return false;
            }

            if (!TryParseHandshakePayloadLayout(
                    openedPacket.Span[..openedBytesWritten],
                    out payloadOffset,
                    out payloadLength))
            {
                return false;
            }

            openedPacket.SetLength(openedBytesWritten);
            success = true;
            return true;
        }
        finally
        {
            if (!success)
            {
                openedPacket.Dispose();
                openedPacket = default;
            }
        }
    }

    /// <summary>
    /// Formats and protects a Handshake packet from a CRYPTO payload and its stream offset.
    /// </summary>
    public bool TryBuildProtectedHandshakePacket(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        QuicTlsPacketProtectionMaterial material,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedHandshakePacket(
            cryptoPayload,
            cryptoPayloadOffset,
            material,
            out _,
            out protectedPacket);
    }

    /// <summary>
    /// Formats and protects a Handshake packet from prefix frame bytes plus a CRYPTO payload and its stream offset.
    /// </summary>
    public bool TryBuildProtectedHandshakePacket(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> prefixFramePayload,
        QuicTlsPacketProtectionMaterial material,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedHandshakePacket(
            cryptoPayload,
            cryptoPayloadOffset,
            prefixFramePayload,
            material,
            out _,
            out protectedPacket);
    }

    /// <summary>
    /// Formats and protects a Handshake packet from a CRYPTO payload and its stream offset.
    /// </summary>
    public bool TryBuildProtectedHandshakePacket(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        QuicTlsPacketProtectionMaterial material,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedHandshakePacket(
            cryptoPayload,
            cryptoPayloadOffset,
            ReadOnlySpan<byte>.Empty,
            material,
            out packetNumber,
            out protectedPacket);
    }

    /// <summary>
    /// Formats and protects a Handshake packet from prefix frame bytes plus a CRYPTO payload and its stream offset.
    /// </summary>
    public bool TryBuildProtectedHandshakePacket(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> prefixFramePayload,
        QuicTlsPacketProtectionMaterial material,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        protectedPacket = [];
        packetNumber = default;

        if (cryptoPayload.IsEmpty
            || !QuicHandshakePacketProtection.TryCreate(material, out QuicHandshakePacketProtection protection))
        {
            return false;
        }

        if (!TryBuildHandshakePlaintextPacket(
            cryptoPayload,
            cryptoPayloadOffset,
            prefixFramePayload,
            out packetNumber,
            out byte[] plaintextPacket))
        {
            packetNumber = default;
            return false;
        }

        byte[] protectedPacketBuffer = new byte[plaintextPacket.Length + QuicInitialPacketProtection.AuthenticationTagLength];
        if (!protection.TryProtect(plaintextPacket, protectedPacketBuffer, out int protectedBytesWritten))
        {
            packetNumber = default;
            return false;
        }

        if (protectedBytesWritten != protectedPacketBuffer.Length)
        {
            packetNumber = default;
            return false;
        }

        protectedPacket = protectedPacketBuffer;
        return true;
    }

    /// <summary>
    /// Formats and protects a Handshake packet that carries control frames without a CRYPTO frame.
    /// </summary>
    internal bool TryBuildProtectedHandshakeControlPacket(
        ReadOnlySpan<byte> framePayload,
        QuicTlsPacketProtectionMaterial material,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        protectedPacket = [];
        packetNumber = default;

        if (framePayload.IsEmpty
            || !QuicHandshakePacketProtection.TryCreate(material, out QuicHandshakePacketProtection protection))
        {
            return false;
        }

        if (!TryBuildLongHeaderControlPlaintextPacket(
            QuicLongPacketType.Handshake,
            framePayload,
            destinationConnectionId,
            token: ReadOnlySpan<byte>.Empty,
            includeTokenLengthField: false,
            minimumProtectedPacketLength: 0,
            out packetNumber,
            out byte[] plaintextPacket))
        {
            packetNumber = default;
            return false;
        }

        byte[] protectedPacketBuffer = new byte[plaintextPacket.Length + QuicInitialPacketProtection.AuthenticationTagLength];
        if (!protection.TryProtect(plaintextPacket, protectedPacketBuffer, out int protectedBytesWritten))
        {
            packetNumber = default;
            return false;
        }

        if (protectedBytesWritten != protectedPacketBuffer.Length)
        {
            packetNumber = default;
            return false;
        }

        protectedPacket = protectedPacketBuffer;
        return true;
    }

    internal bool TryBuildProtectedHandshakePacketForRetransmission(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> destinationConnectionId,
        ReadOnlySpan<byte> sourceConnectionId,
        QuicTlsPacketProtectionMaterial material,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedHandshakePacketForRetransmission(
            cryptoPayload,
            cryptoPayloadOffset,
            destinationConnectionId,
            sourceConnectionId,
            ReadOnlySpan<byte>.Empty,
            material,
            out packetNumber,
            out protectedPacket);
    }

    internal bool TryBuildProtectedHandshakePacketForRetransmission(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> destinationConnectionId,
        ReadOnlySpan<byte> sourceConnectionId,
        ReadOnlySpan<byte> prefixFramePayload,
        QuicTlsPacketProtectionMaterial material,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        byte[] savedDestinationConnectionId = this.destinationConnectionId;
        byte[] savedSourceConnectionId = this.sourceConnectionId;

        try
        {
            this.destinationConnectionId = destinationConnectionId.ToArray();
            this.sourceConnectionId = sourceConnectionId.ToArray();
            return TryBuildProtectedHandshakePacket(
                cryptoPayload,
                cryptoPayloadOffset,
                prefixFramePayload,
                material,
                out packetNumber,
                out protectedPacket);
        }
        finally
        {
            this.destinationConnectionId = savedDestinationConnectionId;
            this.sourceConnectionId = savedSourceConnectionId;
        }
    }

    /// <summary>
    /// Formats and protects a 1-RTT short-header packet from a STREAM/control payload.
    /// </summary>
    public bool TryBuildProtectedApplicationDataPacket(
        ReadOnlySpan<byte> applicationPayload,
        QuicTlsPacketProtectionMaterial material,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedApplicationDataPacket(
            applicationPayload,
            material,
            out _,
            out protectedPacket);
    }

    /// <summary>
    /// Formats and protects a 1-RTT short-header packet from a STREAM/control payload.
    /// </summary>
    public bool TryBuildProtectedApplicationDataPacket(
        ReadOnlySpan<byte> applicationPayload,
        QuicTlsPacketProtectionMaterial material,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedApplicationDataPacket(
            applicationPayload,
            material,
            keyPhase: false,
            out packetNumber,
            out protectedPacket);
    }

    /// <summary>
    /// Formats and protects a 1-RTT short-header packet from a STREAM/control payload and an explicit Key Phase bit.
    /// </summary>
    public bool TryBuildProtectedApplicationDataPacket(
        ReadOnlySpan<byte> applicationPayload,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedApplicationDataPacket(
            applicationPayload,
            material,
            keyPhase,
            out _,
            out protectedPacket);
    }

    /// <summary>
    /// Formats and protects a 1-RTT short-header packet from a STREAM/control payload and an explicit Key Phase bit.
    /// </summary>
    public bool TryBuildProtectedApplicationDataPacket(
        ReadOnlySpan<byte> applicationPayload,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedApplicationDataPacket(
            applicationPayload,
            material,
            keyPhase,
            spinBit: true,
            out packetNumber,
            out protectedPacket);
    }

    internal bool TryReserveApplicationPacketNumber(out ulong packetNumber)
    {
        packetNumber = default;

        if (nextApplicationPacketNumber >= QuicVariableLengthInteger.MaxValue)
        {
            return false;
        }

        packetNumber = nextApplicationPacketNumber;
        nextApplicationPacketNumber = packetNumber + 1;
        return true;
    }

    internal bool TryBuildProtectedApplicationDataPacket(
        ReadOnlySpan<byte> applicationPayload,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        bool spinBit,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedApplicationDataPacket(
            applicationPayload,
            material,
            keyPhase,
            spinBit,
            greaseQuicBit: false,
            out packetNumber,
            out protectedPacket);
    }

    internal bool TryBuildProtectedApplicationDataPacket(
        ReadOnlySpan<byte> applicationPayload,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        bool spinBit,
        bool greaseQuicBit,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        protectedPacket = [];
        packetNumber = default;

        if (applicationPayload.IsEmpty
            || destinationConnectionId.Length > MaximumConnectionIdLength
            || material.EncryptionLevel != QuicTlsEncryptionLevel.OneRtt)
        {
            return false;
        }

        if (nextApplicationPacketNumber >= QuicVariableLengthInteger.MaxValue)
        {
            return false;
        }

        ulong currentPacketNumber = nextApplicationPacketNumber;

        if (!TryBuildApplicationDataPlaintextPacket(
                applicationPayload,
                ackFrame: null,
                ackFramePayloadLength: 0,
                keyPhase,
                spinBit,
                greaseQuicBit,
                currentPacketNumber,
                out QuicBufferLease plaintextPacket,
                out int packetNumberOffset,
                out int packetNumberLength))
        {
            return false;
        }

        try
        {
            if (!TryProtectApplicationDataPacket(
                    material,
                    plaintextPacket.Span,
                    packetNumberOffset,
                    packetNumberLength,
                    out protectedPacket))
            {
                return false;
            }

            packetNumber = currentPacketNumber;
            nextApplicationPacketNumber = currentPacketNumber + 1;
            return true;
        }
        finally
        {
            plaintextPacket.Dispose();
        }
    }

    internal bool TryBuildProtectedApplicationDataPacket(
        ReadOnlySpan<byte> applicationPayload,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        bool spinBit,
        bool greaseQuicBit,
        Span<byte> destination,
        out ulong packetNumber,
        out int protectedPacketLength)
    {
        packetNumber = default;
        protectedPacketLength = default;

        if (applicationPayload.IsEmpty
            || destinationConnectionId.Length > MaximumConnectionIdLength
            || material.EncryptionLevel != QuicTlsEncryptionLevel.OneRtt
            || nextApplicationPacketNumber >= QuicVariableLengthInteger.MaxValue)
        {
            return false;
        }

        ulong currentPacketNumber = nextApplicationPacketNumber;
        if (!TryBuildApplicationDataPlaintextPacket(
                applicationPayload,
                ackFrame: null,
                ackFramePayloadLength: 0,
                keyPhase,
                spinBit,
                greaseQuicBit,
                currentPacketNumber,
                out QuicBufferLease plaintextPacket,
                out int packetNumberOffset,
                out int packetNumberLength))
        {
            return false;
        }

        try
        {
            if (!TryProtectApplicationDataPacket(
                    material,
                    plaintextPacket.Span,
                    packetNumberOffset,
                    packetNumberLength,
                    destination,
                    out protectedPacketLength))
            {
                return false;
            }

            packetNumber = currentPacketNumber;
            nextApplicationPacketNumber = currentPacketNumber + 1;
            return true;
        }
        finally
        {
            plaintextPacket.Dispose();
        }
    }

    internal bool TryBuildProtectedApplicationDataPacketLease(
        ReadOnlySpan<byte> applicationPayload,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        out ulong packetNumber,
        out QuicBufferLease protectedPacket)
    {
        return TryBuildProtectedApplicationDataPacketLease(
            applicationPayload,
            material,
            keyPhase,
            spinBit: true,
            out packetNumber,
            out protectedPacket);
    }

    internal bool TryBuildProtectedApplicationDataPacketLease(
        ReadOnlySpan<byte> applicationPayload,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        bool spinBit,
        out ulong packetNumber,
        out QuicBufferLease protectedPacket)
    {
        return TryBuildProtectedApplicationDataPacketLease(
            applicationPayload,
            material,
            keyPhase,
            spinBit,
            greaseQuicBit: false,
            out packetNumber,
            out protectedPacket);
    }

    internal bool TryBuildProtectedApplicationDataPacketLease(
        ReadOnlySpan<byte> applicationPayload,
        QuicAckFrame ackFrame,
        int ackFramePayloadLength,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        bool spinBit,
        bool greaseQuicBit,
        out ulong packetNumber,
        out QuicBufferLease protectedPacket)
    {
        return TryBuildProtectedApplicationDataPacketLeaseCore(
            applicationPayload,
            ackFrame,
            ackFramePayloadLength,
            material,
            keyPhase,
            spinBit,
            greaseQuicBit,
            out packetNumber,
            out protectedPacket);
    }

    internal bool TryBuildProtectedApplicationDataPacketLease(
        ReadOnlySpan<byte> applicationPayload,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        bool spinBit,
        bool greaseQuicBit,
        out ulong packetNumber,
        out QuicBufferLease protectedPacket)
    {
        protectedPacket = default;
        packetNumber = default;

        return TryBuildProtectedApplicationDataPacketLeaseCore(
            applicationPayload,
            ackFrame: null,
            ackFramePayloadLength: 0,
            material,
            keyPhase,
            spinBit,
            greaseQuicBit,
            out packetNumber,
            out protectedPacket);
    }

    private bool TryBuildProtectedApplicationDataPacketLeaseCore(
        ReadOnlySpan<byte> applicationPayload,
        QuicAckFrame? ackFrame,
        int ackFramePayloadLength,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        bool spinBit,
        bool greaseQuicBit,
        out ulong packetNumber,
        out QuicBufferLease protectedPacket)
    {
        protectedPacket = default;
        packetNumber = default;

        if (applicationPayload.IsEmpty
            || destinationConnectionId.Length > MaximumConnectionIdLength
            || material.EncryptionLevel != QuicTlsEncryptionLevel.OneRtt)
        {
            return false;
        }

        if ((ackFrame is null) != (ackFramePayloadLength == 0))
        {
            return false;
        }

        if (nextApplicationPacketNumber >= QuicVariableLengthInteger.MaxValue)
        {
            return false;
        }

        ulong currentPacketNumber = nextApplicationPacketNumber;

        if (!TryBuildApplicationDataPlaintextPacket(
                applicationPayload,
                ackFrame,
                ackFramePayloadLength,
                keyPhase,
                spinBit,
                greaseQuicBit,
                currentPacketNumber,
                out QuicBufferLease plaintextPacket,
                out int packetNumberOffset,
                out int packetNumberLength))
        {
            return false;
        }

        try
        {
            if (!TryProtectApplicationDataPacket(
                    material,
                    plaintextPacket.Span,
                    packetNumberOffset,
                    packetNumberLength,
                    out protectedPacket))
            {
                return false;
            }

            packetNumber = currentPacketNumber;
            nextApplicationPacketNumber = currentPacketNumber + 1;
            return true;
        }
        finally
        {
            plaintextPacket.Dispose();
        }
    }

    internal bool TryBuildProtectedApplicationDataPacketForRetransmission(
        ReadOnlySpan<byte> applicationPayload,
        ulong minimumPacketNumberExclusive,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedApplicationDataPacketForRetransmission(
            applicationPayload,
            minimumPacketNumberExclusive,
            material,
            keyPhase,
            spinBit: true,
            out packetNumber,
            out protectedPacket);
    }

    internal bool TryBuildProtectedApplicationDataPacketForRetransmission(
        ReadOnlySpan<byte> applicationPayload,
        ulong minimumPacketNumberExclusive,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        bool spinBit,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedApplicationDataPacketForRetransmission(
            applicationPayload,
            minimumPacketNumberExclusive,
            material,
            keyPhase,
            spinBit,
            greaseQuicBit: false,
            out packetNumber,
            out protectedPacket);
    }

    internal bool TryBuildProtectedApplicationDataPacketForRetransmission(
        ReadOnlySpan<byte> applicationPayload,
        ulong minimumPacketNumberExclusive,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        bool spinBit,
        bool greaseQuicBit,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        protectedPacket = [];
        packetNumber = default;

        if (minimumPacketNumberExclusive >= QuicVariableLengthInteger.MaxValue - 1)
        {
            nextApplicationPacketNumber = QuicVariableLengthInteger.MaxValue;
            return false;
        }

        if (nextApplicationPacketNumber <= minimumPacketNumberExclusive)
        {
            nextApplicationPacketNumber = minimumPacketNumberExclusive + 1;
        }

        return TryBuildProtectedApplicationDataPacket(
            applicationPayload,
            material,
            keyPhase,
            spinBit,
            greaseQuicBit,
            out packetNumber,
            out protectedPacket);
    }

    /// <summary>
    /// Formats and protects a 0-RTT long-header packet from an application payload.
    /// </summary>
    internal bool TryBuildProtectedZeroRttApplicationPacket(
        ReadOnlySpan<byte> applicationPayload,
        QuicTlsPacketProtectionMaterial material,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedZeroRttApplicationPacket(
            applicationPayload,
            material,
            out _,
            out protectedPacket);
    }

    /// <summary>
    /// Formats and protects a 0-RTT long-header packet from an application payload.
    /// </summary>
    internal bool TryBuildProtectedZeroRttApplicationPacket(
        ReadOnlySpan<byte> applicationPayload,
        QuicTlsPacketProtectionMaterial material,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        protectedPacket = [];
        packetNumber = default;

        if (applicationPayload.IsEmpty
            || material.EncryptionLevel != QuicTlsEncryptionLevel.ZeroRtt)
        {
            return false;
        }

        if (nextApplicationPacketNumber >= QuicVariableLengthInteger.MaxValue)
        {
            return false;
        }

        ulong currentPacketNumber = nextApplicationPacketNumber;

        if (!TryBuildZeroRttApplicationPlaintextPacket(
            applicationPayload,
            currentPacketNumber,
            out byte[] plaintextPacket,
            out int packetNumberOffset,
            out int packetNumberLength))
        {
            return false;
        }

        if (!TryProtectApplicationDataPacket(
            material,
            plaintextPacket,
            packetNumberOffset,
            packetNumberLength,
            out protectedPacket))
        {
            return false;
        }

        packetNumber = currentPacketNumber;
        nextApplicationPacketNumber = currentPacketNumber + 1;
        return true;
    }

    /// <summary>
    /// Opens a protected 1-RTT short-header packet and returns the unprotected packet bytes plus payload layout.
    /// </summary>
    public bool TryOpenProtectedApplicationDataPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength)
    {
        return TryOpenProtectedApplicationDataPacket(
            protectedPacket,
            material,
            allowClearedFixedBit: false,
            out openedPacket,
            out payloadOffset,
            out payloadLength,
            out _);
    }

    /// <summary>
    /// Opens a protected 1-RTT short-header packet and returns the unprotected packet bytes plus payload layout.
    /// </summary>
    public bool TryOpenProtectedApplicationDataPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        bool allowClearedFixedBit,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength)
    {
        return TryOpenProtectedApplicationDataPacket(
            protectedPacket,
            material,
            allowClearedFixedBit,
            out openedPacket,
            out payloadOffset,
            out payloadLength,
            out _);
    }

    /// <summary>
    /// Opens a protected 1-RTT short-header packet using the expected packet number to reconstruct truncated packet numbers before AEAD opening.
    /// </summary>
    public bool TryOpenProtectedApplicationDataPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        ulong expectedPacketNumber,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength)
    {
        return TryOpenProtectedApplicationDataPacket(
            protectedPacket,
            material,
            expectedPacketNumber,
            allowClearedFixedBit: false,
            out openedPacket,
            out payloadOffset,
            out payloadLength,
            out _);
    }

    /// <summary>
    /// Opens a protected 1-RTT short-header packet using the expected packet number to reconstruct truncated packet numbers before AEAD opening.
    /// </summary>
    public bool TryOpenProtectedApplicationDataPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        ulong expectedPacketNumber,
        bool allowClearedFixedBit,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength)
    {
        return TryOpenProtectedApplicationDataPacket(
            protectedPacket,
            material,
            expectedPacketNumber,
            allowClearedFixedBit,
            out openedPacket,
            out payloadOffset,
            out payloadLength,
            out _);
    }

    /// <summary>
    /// Opens a protected 1-RTT short-header packet, returns the unprotected packet bytes plus payload layout, and reports the observed Key Phase bit.
    /// </summary>
    public bool TryOpenProtectedApplicationDataPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength,
        out bool keyPhase)
    {
        return TryOpenProtectedApplicationDataPacket(
            protectedPacket,
            material,
            expectedPacketNumber: null,
            allowClearedFixedBit: false,
            out openedPacket,
            out payloadOffset,
            out payloadLength,
            out keyPhase);
    }

    /// <summary>
    /// Opens a protected 1-RTT short-header packet, returns the unprotected packet bytes plus payload layout, and reports the observed Key Phase bit.
    /// </summary>
    public bool TryOpenProtectedApplicationDataPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        bool allowClearedFixedBit,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength,
        out bool keyPhase)
    {
        return TryOpenProtectedApplicationDataPacket(
            protectedPacket,
            material,
            expectedPacketNumber: null,
            allowClearedFixedBit,
            out openedPacket,
            out payloadOffset,
            out payloadLength,
            out keyPhase);
    }

    /// <summary>
    /// Opens a protected 1-RTT short-header packet, returns the unprotected packet bytes plus payload layout, and reports the observed Key Phase bit.
    /// </summary>
    public bool TryOpenProtectedApplicationDataPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        ulong expectedPacketNumber,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength,
        out bool keyPhase)
    {
        return TryOpenProtectedApplicationDataPacket(
            protectedPacket,
            material,
            (ulong?)expectedPacketNumber,
            allowClearedFixedBit: false,
            out openedPacket,
            out payloadOffset,
            out payloadLength,
            out keyPhase);
    }

    /// <summary>
    /// Opens a protected 1-RTT short-header packet, returns the unprotected packet bytes plus payload layout, and reports the observed Key Phase bit.
    /// </summary>
    public bool TryOpenProtectedApplicationDataPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        ulong expectedPacketNumber,
        bool allowClearedFixedBit,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength,
        out bool keyPhase)
    {
        return TryOpenProtectedApplicationDataPacket(
            protectedPacket,
            material,
            (ulong?)expectedPacketNumber,
            allowClearedFixedBit,
            out openedPacket,
            out payloadOffset,
            out payloadLength,
            out keyPhase);
    }

    private bool TryOpenProtectedApplicationDataPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        ulong? expectedPacketNumber,
        bool allowClearedFixedBit,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength,
        out bool keyPhase)
    {
        openedPacket = [];
        payloadOffset = default;
        payloadLength = default;
        keyPhase = default;

        if (destinationConnectionId.Length > MaximumConnectionIdLength
            || material.EncryptionLevel != QuicTlsEncryptionLevel.OneRtt)
        {
            return false;
        }

        int sourceConnectionIdLength = sourceConnectionId.Length;
        int destinationConnectionIdLength = destinationConnectionId.Length;
        if (sourceConnectionIdLength > 0)
        {
            for (int packetNumberLength = 1; packetNumberLength <= ApplicationPacketNumberLength; packetNumberLength++)
            {
                if (TryOpenApplicationDataPacket(
                    protectedPacket,
                    material,
                    sourceConnectionIdLength,
                    packetNumberLength,
                    expectedPacketNumber,
                    allowClearedFixedBit,
                    out openedPacket,
                    out payloadOffset,
                    out payloadLength,
                    out keyPhase))
                {
                    return true;
                }
            }

            if (sourceConnectionIdLength == destinationConnectionIdLength)
            {
                return false;
            }
        }

        for (int packetNumberLength = 1; packetNumberLength <= ApplicationPacketNumberLength; packetNumberLength++)
        {
            if (TryOpenApplicationDataPacket(
                protectedPacket,
                material,
                destinationConnectionIdLength,
                packetNumberLength,
                expectedPacketNumber,
                allowClearedFixedBit,
                out openedPacket,
                out payloadOffset,
                out payloadLength,
                out keyPhase))
            {
                return true;
            }
        }

        return false;
    }

    internal bool TryOpenProtectedApplicationDataPacketLease(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        ulong expectedPacketNumber,
        out QuicBufferLease openedPacket,
        out int payloadOffset,
        out int payloadLength,
        out bool keyPhase)
    {
        return TryOpenProtectedApplicationDataPacketLease(
            protectedPacket,
            material,
            expectedPacketNumber,
            allowClearedFixedBit: false,
            out openedPacket,
            out payloadOffset,
            out payloadLength,
            out keyPhase);
    }

    /// <summary>
    /// Opens a protected 1-RTT short-header packet and returns the unprotected packet bytes plus payload layout.
    /// </summary>
    internal bool TryOpenProtectedApplicationDataPacketLease(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        ulong expectedPacketNumber,
        bool allowClearedFixedBit,
        out QuicBufferLease openedPacket,
        out int payloadOffset,
        out int payloadLength,
        out bool keyPhase)
    {
        openedPacket = default;
        payloadOffset = default;
        payloadLength = default;
        keyPhase = default;

        if (destinationConnectionId.Length > MaximumConnectionIdLength
            || material.EncryptionLevel != QuicTlsEncryptionLevel.OneRtt)
        {
            return false;
        }

        int sourceConnectionIdLength = sourceConnectionId.Length;
        int destinationConnectionIdLength = destinationConnectionId.Length;
        if (sourceConnectionIdLength > 0)
        {
            for (int packetNumberLength = 1; packetNumberLength <= ApplicationPacketNumberLength; packetNumberLength++)
            {
                if (TryOpenApplicationDataPacket(
                    protectedPacket,
                    material,
                    sourceConnectionIdLength,
                    packetNumberLength,
                    expectedPacketNumber,
                    allowClearedFixedBit,
                    out openedPacket,
                    out payloadOffset,
                    out payloadLength,
                    out keyPhase))
                {
                    return true;
                }
            }

            if (sourceConnectionIdLength == destinationConnectionIdLength)
            {
                return false;
            }
        }

        for (int packetNumberLength = 1; packetNumberLength <= ApplicationPacketNumberLength; packetNumberLength++)
        {
            if (TryOpenApplicationDataPacket(
                protectedPacket,
                material,
                destinationConnectionIdLength,
                packetNumberLength,
                expectedPacketNumber,
                allowClearedFixedBit,
                out openedPacket,
                out payloadOffset,
                out payloadLength,
                out keyPhase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Opens a protected 0-RTT long-header application packet and returns the unprotected packet bytes plus payload layout.
    /// </summary>
    internal bool TryOpenProtectedZeroRttApplicationDataPacketLease(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        out QuicBufferLease openedPacket,
        out int payloadOffset,
        out int payloadLength,
        ulong? expectedPacketNumber = null)
    {
        openedPacket = default;
        payloadOffset = default;
        payloadLength = default;

        if (material.EncryptionLevel != QuicTlsEncryptionLevel.ZeroRtt)
        {
            return false;
        }

        return TryOpenZeroRttApplicationDataPacket(
            protectedPacket,
            material,
            out openedPacket,
            out payloadOffset,
            out payloadLength,
            expectedPacketNumber);
    }

    internal bool TryBuildHandshakePlaintextPacketForTest(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        out byte[] plaintextPacket)
    {
        return TryBuildHandshakePlaintextPacket(
            cryptoPayload,
            cryptoPayloadOffset,
            ReadOnlySpan<byte>.Empty,
            out _,
            out plaintextPacket);
    }

    /// <summary>
    /// Opens a protected Initial packet and returns the unprotected packet bytes plus payload layout.
    /// </summary>
    public bool TryOpenInitialPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicInitialPacketProtection protection,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength)
    {
        if (!TryOpenInitialPacketLease(
                protectedPacket,
                protection,
                requireZeroTokenLength: false,
                allowClearedFixedBit: false,
                out QuicBufferLease openedPacketLease,
                out payloadOffset,
                out payloadLength))
        {
            openedPacket = [];
            return false;
        }

        openedPacket = openedPacketLease.TransferOwnership(out int openedPacketLength);
        if (openedPacketLength != openedPacket.Length)
        {
            Array.Resize(ref openedPacket, openedPacketLength);
        }

        return true;
    }

    /// <summary>
    /// Opens a protected Initial packet and returns the unprotected packet bytes plus payload layout.
    /// </summary>
    public bool TryOpenInitialPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicInitialPacketProtection protection,
        bool requireZeroTokenLength,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength)
    {
        return TryOpenInitialPacket(
            protectedPacket,
            protection,
            requireZeroTokenLength,
            allowClearedFixedBit: false,
            out openedPacket,
            out payloadOffset,
            out payloadLength);
    }

    /// <summary>
    /// Opens a protected Initial packet and returns the unprotected packet bytes plus payload layout.
    /// </summary>
    public bool TryOpenInitialPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicInitialPacketProtection protection,
        bool requireZeroTokenLength,
        bool allowClearedFixedBit,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength)
    {
        if (!TryOpenInitialPacketLease(
                protectedPacket,
                protection,
                requireZeroTokenLength,
                allowClearedFixedBit,
                out QuicBufferLease openedPacketLease,
                out payloadOffset,
                out payloadLength))
        {
            openedPacket = [];
            return false;
        }

        openedPacket = openedPacketLease.TransferOwnership(out int openedPacketLength);
        if (openedPacketLength != openedPacket.Length)
        {
            Array.Resize(ref openedPacket, openedPacketLength);
        }

        return true;
    }

    internal bool TryOpenOutboundInitialPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicInitialPacketProtection protection,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength)
    {
        if (!TryOpenOutboundInitialPacketLease(
                protectedPacket,
                protection,
                out QuicBufferLease openedPacketLease,
                out payloadOffset,
                out payloadLength))
        {
            openedPacket = [];
            return false;
        }

        openedPacket = openedPacketLease.TransferOwnership(out int openedPacketLength);
        if (openedPacketLength != openedPacket.Length)
        {
            Array.Resize(ref openedPacket, openedPacketLength);
        }

        return true;
    }

    internal bool TryOpenInitialPacketLease(
        ReadOnlySpan<byte> protectedPacket,
        QuicInitialPacketProtection protection,
        bool requireZeroTokenLength,
        bool allowClearedFixedBit,
        out QuicBufferLease openedPacket,
        out int payloadOffset,
        out int payloadLength,
        ulong? expectedPacketNumber = null)
    {
        openedPacket = default;
        payloadOffset = default;
        payloadLength = default;

        int openedPacketBufferLength = protectedPacket.Length - QuicInitialPacketProtection.AuthenticationTagLength;
        if (openedPacketBufferLength < 0)
        {
            return false;
        }

        openedPacket = QuicBufferPool.RentLease(
            openedPacketBufferLength,
            QuicBufferPoolOwner.Handshake);
        bool success = false;
        try
        {
            if (!protection.TryOpen(
                    protectedPacket,
                    openedPacket.Span,
                    allowClearedFixedBit,
                    out int openedBytesWritten,
                    expectedPacketNumber))
            {
                return false;
            }

            if (!TryParseInitialPayloadLayout(
                    openedPacket.Span[..openedBytesWritten],
                    requireZeroTokenLength,
                    out payloadOffset,
                    out payloadLength))
            {
                return false;
            }

            openedPacket.SetLength(openedBytesWritten);
            success = true;
            return true;
        }
        finally
        {
            if (!success)
            {
                openedPacket.Dispose();
                openedPacket = default;
            }
        }
    }

    internal bool TryOpenOutboundInitialPacketLease(
        ReadOnlySpan<byte> protectedPacket,
        QuicInitialPacketProtection protection,
        out QuicBufferLease openedPacket,
        out int payloadOffset,
        out int payloadLength)
    {
        openedPacket = default;
        payloadOffset = default;
        payloadLength = default;

        int openedPacketBufferLength = protectedPacket.Length - QuicInitialPacketProtection.AuthenticationTagLength;
        if (openedPacketBufferLength < 0)
        {
            return false;
        }

        openedPacket = QuicBufferPool.RentLease(
            openedPacketBufferLength,
            QuicBufferPoolOwner.Handshake);
        bool success = false;
        try
        {
            if (!protection.TryOpenOutbound(protectedPacket, openedPacket.Span, out int openedBytesWritten))
            {
                return false;
            }

            if (!TryParseInitialPayloadLayout(
                    openedPacket.Span[..openedBytesWritten],
                    requireZeroTokenLength: false,
                    out payloadOffset,
                    out payloadLength))
            {
                return false;
            }

            openedPacket.SetLength(openedBytesWritten);
            success = true;
            return true;
        }
        finally
        {
            if (!success)
            {
                openedPacket.Dispose();
                openedPacket = default;
            }
        }
    }

    /// <summary>
    /// Formats and protects an Initial packet from a CRYPTO payload and its stream offset.
    /// </summary>
    public bool TryBuildProtectedInitialPacket(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        QuicInitialPacketProtection protection,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedInitialPacket(
            cryptoPayload,
            cryptoPayloadOffset,
            initialDestinationConnectionId,
            ReadOnlySpan<byte>.Empty,
            protection,
            out _,
            out protectedPacket);
    }

    /// <summary>
    /// Formats and protects an Initial packet from prefix frame bytes plus a CRYPTO payload and its stream offset.
    /// </summary>
    public bool TryBuildProtectedInitialPacket(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> prefixFramePayload,
        QuicInitialPacketProtection protection,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedInitialPacket(
            cryptoPayload,
            cryptoPayloadOffset,
            initialDestinationConnectionId,
            ReadOnlySpan<byte>.Empty,
            prefixFramePayload,
            protection,
            out _,
            out protectedPacket);
    }

    public bool TryBuildProtectedInitialPacket(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        QuicInitialPacketProtection protection,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedInitialPacket(
            cryptoPayload,
            cryptoPayloadOffset,
            initialDestinationConnectionId,
            ReadOnlySpan<byte>.Empty,
            protection,
            out packetNumber,
            out protectedPacket);
    }

    public bool TryBuildProtectedInitialPacket(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> prefixFramePayload,
        QuicInitialPacketProtection protection,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedInitialPacket(
            cryptoPayload,
            cryptoPayloadOffset,
            initialDestinationConnectionId,
            ReadOnlySpan<byte>.Empty,
            prefixFramePayload,
            protection,
            out packetNumber,
            out protectedPacket);
    }

    internal bool TryBuildProtectedInitialPacketForHandshakeDestination(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        QuicInitialPacketProtection protection,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedInitialPacketForHandshakeDestination(
            cryptoPayload,
            cryptoPayloadOffset,
            protection,
            out _,
            out protectedPacket);
    }

    internal bool TryBuildProtectedInitialPacketForHandshakeDestination(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> prefixFramePayload,
        QuicInitialPacketProtection protection,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedInitialPacketForHandshakeDestination(
            cryptoPayload,
            cryptoPayloadOffset,
            prefixFramePayload,
            protection,
            out _,
            out protectedPacket);
    }

    internal bool TryBuildProtectedInitialPacketForHandshakeDestination(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        QuicInitialPacketProtection protection,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedInitialPacket(
            cryptoPayload,
            cryptoPayloadOffset,
            destinationConnectionId,
            ReadOnlySpan<byte>.Empty,
            protection,
            out packetNumber,
            out protectedPacket);
    }

    internal bool TryBuildProtectedInitialPacketForHandshakeDestination(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> prefixFramePayload,
        QuicInitialPacketProtection protection,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedInitialPacket(
            cryptoPayload,
            cryptoPayloadOffset,
            destinationConnectionId,
            ReadOnlySpan<byte>.Empty,
            prefixFramePayload,
            protection,
            out packetNumber,
            out protectedPacket);
    }

    /// <summary>
    /// Formats and protects an Initial packet to the handshake destination carrying control frames only.
    /// </summary>
    internal bool TryBuildProtectedInitialControlPacketForHandshakeDestination(
        ReadOnlySpan<byte> framePayload,
        QuicInitialPacketProtection protection,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedInitialControlPacket(
            framePayload,
            destinationConnectionId,
            token: ReadOnlySpan<byte>.Empty,
            protection,
            out packetNumber,
            out protectedPacket);
    }

    internal bool TryBuildProtectedInitialControlPacket(
        ReadOnlySpan<byte> framePayload,
        ReadOnlySpan<byte> destinationConnectionId,
        ReadOnlySpan<byte> token,
        QuicInitialPacketProtection protection,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        protectedPacket = [];
        packetNumber = default;

        if (framePayload.IsEmpty)
        {
            return false;
        }

        if (!TryBuildLongHeaderControlPlaintextPacket(
            QuicLongPacketType.Initial,
            framePayload,
            destinationConnectionId,
            token,
            includeTokenLengthField: true,
            minimumProtectedPacketLength: QuicVersionNegotiation.Version1MinimumDatagramPayloadSize,
            out packetNumber,
            out byte[] plaintextPacket))
        {
            packetNumber = default;
            return false;
        }

        byte[] protectedPacketBuffer = new byte[plaintextPacket.Length + QuicInitialPacketProtection.AuthenticationTagLength];
        if (!protection.TryProtect(plaintextPacket, protectedPacketBuffer, out int protectedBytesWritten))
        {
            packetNumber = default;
            return false;
        }

        if (protectedBytesWritten != protectedPacketBuffer.Length)
        {
            packetNumber = default;
            return false;
        }

        protectedPacket = protectedPacketBuffer;
        return true;
    }

    internal bool TryBuildProtectedInitialPacket(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> destinationConnectionId,
        ReadOnlySpan<byte> token,
        QuicInitialPacketProtection protection,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedInitialPacketCore(
            cryptoPayload,
            cryptoPayloadOffset,
            destinationConnectionId,
            token,
            ReadOnlySpan<byte>.Empty,
            protection,
            out _,
            out protectedPacket);
    }

    internal bool TryBuildProtectedInitialPacket(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> destinationConnectionId,
        ReadOnlySpan<byte> token,
        ReadOnlySpan<byte> prefixFramePayload,
        QuicInitialPacketProtection protection,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedInitialPacketCore(
            cryptoPayload,
            cryptoPayloadOffset,
            destinationConnectionId,
            token,
            prefixFramePayload,
            protection,
            out _,
            out protectedPacket);
    }

    internal bool TryBuildProtectedInitialPacket(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> destinationConnectionId,
        ReadOnlySpan<byte> token,
        QuicInitialPacketProtection protection,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedInitialPacketCore(
            cryptoPayload,
            cryptoPayloadOffset,
            destinationConnectionId,
            token,
            ReadOnlySpan<byte>.Empty,
            protection,
            out packetNumber,
            out protectedPacket);
    }

    internal bool TryBuildProtectedInitialPacket(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> destinationConnectionId,
        ReadOnlySpan<byte> token,
        ReadOnlySpan<byte> prefixFramePayload,
        QuicInitialPacketProtection protection,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedInitialPacketCore(
            cryptoPayload,
            cryptoPayloadOffset,
            destinationConnectionId,
            token,
            prefixFramePayload,
            protection,
            out packetNumber,
            out protectedPacket);
    }

    internal bool TryBuildProtectedInitialPacketForRetransmission(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> initialDestinationConnectionId,
        ReadOnlySpan<byte> destinationConnectionId,
        ReadOnlySpan<byte> sourceConnectionId,
        ReadOnlySpan<byte> token,
        QuicInitialPacketProtection protection,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        return TryBuildProtectedInitialPacketForRetransmission(
            cryptoPayload,
            cryptoPayloadOffset,
            initialDestinationConnectionId,
            destinationConnectionId,
            sourceConnectionId,
            token,
            ReadOnlySpan<byte>.Empty,
            protection,
            out packetNumber,
            out protectedPacket);
    }

    internal bool TryBuildProtectedInitialPacketForRetransmission(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> initialDestinationConnectionId,
        ReadOnlySpan<byte> destinationConnectionId,
        ReadOnlySpan<byte> sourceConnectionId,
        ReadOnlySpan<byte> token,
        ReadOnlySpan<byte> prefixFramePayload,
        QuicInitialPacketProtection protection,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        byte[] savedInitialDestinationConnectionId = this.initialDestinationConnectionId;
        byte[] savedDestinationConnectionId = this.destinationConnectionId;
        byte[] savedSourceConnectionId = this.sourceConnectionId;

        try
        {
            this.initialDestinationConnectionId = initialDestinationConnectionId.ToArray();
            this.destinationConnectionId = destinationConnectionId.ToArray();
            this.sourceConnectionId = sourceConnectionId.ToArray();
            return TryBuildProtectedInitialPacket(
                cryptoPayload,
                cryptoPayloadOffset,
                destinationConnectionId,
                token,
                prefixFramePayload,
                protection,
                out packetNumber,
                out protectedPacket);
        }
        finally
        {
            this.initialDestinationConnectionId = savedInitialDestinationConnectionId;
            this.destinationConnectionId = savedDestinationConnectionId;
            this.sourceConnectionId = savedSourceConnectionId;
        }
    }

    private bool TryBuildProtectedInitialPacketCore(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> destinationConnectionId,
        ReadOnlySpan<byte> token,
        ReadOnlySpan<byte> prefixFramePayload,
        QuicInitialPacketProtection protection,
        out ulong packetNumber,
        out byte[] protectedPacket)
    {
        protectedPacket = [];
        packetNumber = default;

        if (cryptoPayload.IsEmpty
            || !TryBuildInitialPlaintextPacket(
                cryptoPayload,
                cryptoPayloadOffset,
                destinationConnectionId,
                token,
                prefixFramePayload,
                out packetNumber,
                out byte[] plaintextPacket))
        {
            return false;
        }

        byte[] protectedPacketBuffer = new byte[plaintextPacket.Length + QuicInitialPacketProtection.AuthenticationTagLength];
        if (!protection.TryProtect(plaintextPacket, protectedPacketBuffer, out int protectedBytesWritten))
        {
            packetNumber = default;
            return false;
        }

        if (protectedBytesWritten != protectedPacketBuffer.Length)
        {
            packetNumber = default;
            return false;
        }

        protectedPacket = protectedPacketBuffer;
        return true;
    }

    private bool TryBuildHandshakePlaintextPacket(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> prefixFramePayload,
        out ulong packetNumber,
        out byte[] plaintextPacket)
    {
        plaintextPacket = [];
        packetNumber = default;

        if (!TryFormatCryptoFramePayload(
            cryptoPayload,
            cryptoPayloadOffset,
            out byte[] cryptoFramePayload,
            out int cryptoFramePayloadLength))
        {
            return false;
        }

        try
        {
            if (prefixFramePayload.Length > int.MaxValue - cryptoFramePayloadLength)
            {
                return false;
            }

            if (nextPacketNumber >= QuicVariableLengthInteger.MaxValue)
            {
                return false;
            }

            ulong currentPacketNumber = nextPacketNumber;

            int framePayloadLength = prefixFramePayload.Length + cryptoFramePayloadLength;
            int paddedPayloadLength = Math.Max(framePayloadLength, HandshakeMinimumProtectedPayloadLength);
            int packetNumberLength = HandshakePacketNumberLength;

            Span<byte> lengthFieldBuffer = stackalloc byte[QuicVariableLengthInteger.MaxEncodedLength];
            ulong lengthFieldValue = (ulong)(packetNumberLength + paddedPayloadLength + QuicInitialPacketProtection.AuthenticationTagLength);
            if (!QuicVariableLengthInteger.TryFormat(lengthFieldValue, lengthFieldBuffer, out int lengthFieldBytesWritten))
            {
                return false;
            }

            byte[] versionSpecificData = QuicBufferPool.RentBytes(
                lengthFieldBytesWritten + packetNumberLength + paddedPayloadLength,
                QuicBufferPoolOwner.Handshake);
            try
            {
                int versionSpecificDataIndex = 0;

                lengthFieldBuffer[..lengthFieldBytesWritten].CopyTo(versionSpecificData);
                versionSpecificDataIndex += lengthFieldBytesWritten;

                BinaryPrimitives.WriteUInt32BigEndian(
                    versionSpecificData.AsSpan(versionSpecificDataIndex, packetNumberLength),
                    unchecked((uint)currentPacketNumber));
                versionSpecificDataIndex += packetNumberLength;

                prefixFramePayload.CopyTo(versionSpecificData.AsSpan(versionSpecificDataIndex));
                versionSpecificDataIndex += prefixFramePayload.Length;

                cryptoFramePayload.AsSpan(0, cryptoFramePayloadLength).CopyTo(versionSpecificData.AsSpan(versionSpecificDataIndex));
                versionSpecificDataIndex += cryptoFramePayloadLength;

                if (paddedPayloadLength > framePayloadLength)
                {
                    versionSpecificData.AsSpan(versionSpecificDataIndex, paddedPayloadLength - framePayloadLength).Fill(0);
                }

                packetNumber = currentPacketNumber;
                byte headerControlBits = (byte)(
                    QuicPacketHeaderBits.FixedBitMask
                    | (QuicVersionNegotiation.GetLongHeaderPacketTypeBits(initialPacketVersion, QuicLongPacketType.Handshake) << QuicPacketHeaderBits.LongPacketTypeBitsShift)
                    | (packetNumberLength - 1));

                plaintextPacket = BuildLongHeaderPacket(
                    headerControlBits,
                    initialPacketVersion,
                    destinationConnectionId,
                    sourceConnectionId,
                    token: ReadOnlySpan<byte>.Empty,
                    versionSpecificData.AsSpan(0, lengthFieldBytesWritten + packetNumberLength + paddedPayloadLength),
                    includeTokenLengthField: false);

                nextPacketNumber = currentPacketNumber + 1;
                return true;
            }
            finally
            {
                QuicBufferPool.ReturnBytes(versionSpecificData);
            }
        }
        finally
        {
            QuicBufferPool.ReturnBytes(cryptoFramePayload);
        }
    }

    private bool TryBuildLongHeaderControlPlaintextPacket(
        QuicLongPacketType packetType,
        ReadOnlySpan<byte> framePayload,
        ReadOnlySpan<byte> destinationConnectionId,
        ReadOnlySpan<byte> token,
        bool includeTokenLengthField,
        int minimumProtectedPacketLength,
        out ulong packetNumber,
        out byte[] plaintextPacket)
    {
        plaintextPacket = [];
        packetNumber = default;

        if (framePayload.IsEmpty
            || sourceConnectionId.Length == 0
            || nextPacketNumber >= QuicVariableLengthInteger.MaxValue)
        {
            return false;
        }

        int packetNumberLength = HandshakePacketNumberLength;
        int paddedPayloadLength = Math.Max(framePayload.Length, HandshakeMinimumProtectedPayloadLength);
        byte longPacketTypeBits = QuicVersionNegotiation.GetLongHeaderPacketTypeBits(initialPacketVersion, packetType);
        int lengthFieldBytesWritten;
        Span<byte> lengthFieldProbe = stackalloc byte[QuicVariableLengthInteger.MaxEncodedLength];
        Span<byte> tokenLengthProbe = stackalloc byte[QuicVariableLengthInteger.MaxEncodedLength];

        while (true)
        {
            ulong lengthFieldValue = (ulong)(packetNumberLength + paddedPayloadLength + QuicInitialPacketProtection.AuthenticationTagLength);
            if (!QuicVariableLengthInteger.TryFormat(lengthFieldValue, lengthFieldProbe, out lengthFieldBytesWritten))
            {
                return false;
            }

            int tokenLengthBytesWritten = 0;
            if (includeTokenLengthField)
            {
                if (!QuicVariableLengthInteger.TryFormat((ulong)token.Length, tokenLengthProbe, out tokenLengthBytesWritten))
                {
                    return false;
                }
            }

            int protectedPacketLength = LongHeaderFixedPrefixLength
                + LongHeaderConnectionIdLengthFieldsLength
                + destinationConnectionId.Length
                + sourceConnectionId.Length
                + (includeTokenLengthField ? tokenLengthBytesWritten + token.Length : 0)
                + lengthFieldBytesWritten
                + packetNumberLength
                + paddedPayloadLength
                + QuicInitialPacketProtection.AuthenticationTagLength;

            if (protectedPacketLength >= minimumProtectedPacketLength)
            {
                // Padding may widen the Length varint. Reclaim only padding,
                // and only when the adjusted value still uses that width.
                int excess = protectedPacketLength - minimumProtectedPacketLength;
                if (excess > 0 && excess <= paddedPayloadLength - Math.Max(framePayload.Length, HandshakeMinimumProtectedPayloadLength)
                    && QuicVariableLengthInteger.TryGetEncodedLength(lengthFieldValue - (ulong)excess, out int width)
                    && width == lengthFieldBytesWritten)
                {
                    paddedPayloadLength -= excess;
                }

                break;
            }

            paddedPayloadLength += minimumProtectedPacketLength - protectedPacketLength;
        }

        ulong currentPacketNumber = nextPacketNumber;
        ulong finalLengthFieldValue = (ulong)(packetNumberLength + paddedPayloadLength + QuicInitialPacketProtection.AuthenticationTagLength);
        Span<byte> lengthFieldBuffer = stackalloc byte[QuicVariableLengthInteger.MaxEncodedLength];
        if (!QuicVariableLengthInteger.TryFormat(finalLengthFieldValue, lengthFieldBuffer, out lengthFieldBytesWritten))
        {
            return false;
        }

        byte[] versionSpecificData = QuicBufferPool.RentBytes(
            lengthFieldBytesWritten + packetNumberLength + paddedPayloadLength,
            QuicBufferPoolOwner.Handshake);
        try
        {
            int versionSpecificDataIndex = 0;

            lengthFieldBuffer[..lengthFieldBytesWritten].CopyTo(versionSpecificData);
            versionSpecificDataIndex += lengthFieldBytesWritten;

            BinaryPrimitives.WriteUInt32BigEndian(
                versionSpecificData.AsSpan(versionSpecificDataIndex, packetNumberLength),
                unchecked((uint)currentPacketNumber));
            versionSpecificDataIndex += packetNumberLength;

            framePayload.CopyTo(versionSpecificData.AsSpan(versionSpecificDataIndex));
            versionSpecificDataIndex += framePayload.Length;

            if (paddedPayloadLength > framePayload.Length)
            {
                versionSpecificData.AsSpan(versionSpecificDataIndex, paddedPayloadLength - framePayload.Length).Fill(0);
            }

            packetNumber = currentPacketNumber;
            byte headerControlBits = (byte)(
                QuicPacketHeaderBits.FixedBitMask
                | (longPacketTypeBits << QuicPacketHeaderBits.LongPacketTypeBitsShift)
                | (packetNumberLength - 1));

            plaintextPacket = BuildLongHeaderPacket(
                headerControlBits,
                initialPacketVersion,
                destinationConnectionId,
                sourceConnectionId,
                token,
                versionSpecificData.AsSpan(0, lengthFieldBytesWritten + packetNumberLength + paddedPayloadLength),
                includeTokenLengthField);

            nextPacketNumber = currentPacketNumber + 1;
            return true;
        }
        finally
        {
            QuicBufferPool.ReturnBytes(versionSpecificData);
        }
    }

    private bool TryBuildInitialPlaintextPacket(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        ReadOnlySpan<byte> destinationConnectionId,
        ReadOnlySpan<byte> token,
        ReadOnlySpan<byte> prefixFramePayload,
        out ulong packetNumber,
        out byte[] plaintextPacket)
    {
        plaintextPacket = [];
        packetNumber = default;

        if (sourceConnectionId.Length == 0)
        {
            return false;
        }

        if (!TryFormatCryptoFramePayload(
            cryptoPayload,
            cryptoPayloadOffset,
            out byte[] cryptoFramePayload,
            out int cryptoFramePayloadLength))
        {
            return false;
        }

        try
        {
            if (prefixFramePayload.Length > int.MaxValue - cryptoFramePayloadLength)
            {
                return false;
            }

            int framePayloadLength = prefixFramePayload.Length + cryptoFramePayloadLength;
            int paddedPayloadLength = Math.Max(framePayloadLength, HandshakeMinimumProtectedPayloadLength);
            int packetNumberLength = HandshakePacketNumberLength;
            int lengthFieldBytesWritten;
            Span<byte> lengthFieldBuffer = stackalloc byte[QuicVariableLengthInteger.MaxEncodedLength];
            if (!QuicVariableLengthInteger.TryGetEncodedLength((ulong)token.Length, out int tokenLengthBytes))
            {
                return false;
            }

            while (true)
            {
                ulong lengthFieldValue = (ulong)(packetNumberLength + paddedPayloadLength + QuicInitialPacketProtection.AuthenticationTagLength);
                if (!QuicVariableLengthInteger.TryFormat(lengthFieldValue, lengthFieldBuffer, out lengthFieldBytesWritten))
                {
                    return false;
                }

                int minimumProtectedPacketLength = 1
                    + LongHeaderVersionLength
                    + 1 + destinationConnectionId.Length
                    + 1 + sourceConnectionId.Length
                    + tokenLengthBytes + token.Length
                    + lengthFieldBytesWritten
                    + packetNumberLength
                    + paddedPayloadLength
                    + QuicInitialPacketProtection.AuthenticationTagLength;
                if (minimumProtectedPacketLength >= QuicVersionNegotiation.Version1MinimumDatagramPayloadSize)
                {
                    break;
                }

                paddedPayloadLength += QuicVersionNegotiation.Version1MinimumDatagramPayloadSize - minimumProtectedPacketLength;
            }

            if (nextPacketNumber >= QuicVariableLengthInteger.MaxValue)
            {
                return false;
            }

            ulong currentPacketNumber = nextPacketNumber;

            byte[] versionSpecificData = QuicBufferPool.RentBytes(
                lengthFieldBytesWritten + packetNumberLength + paddedPayloadLength,
                QuicBufferPoolOwner.Handshake);
            try
            {
                int versionSpecificDataIndex = 0;

                lengthFieldBuffer[..lengthFieldBytesWritten].CopyTo(versionSpecificData);
                versionSpecificDataIndex += lengthFieldBytesWritten;

                BinaryPrimitives.WriteUInt32BigEndian(
                    versionSpecificData.AsSpan(versionSpecificDataIndex, packetNumberLength),
                    unchecked((uint)currentPacketNumber));
                versionSpecificDataIndex += packetNumberLength;

                prefixFramePayload.CopyTo(versionSpecificData.AsSpan(versionSpecificDataIndex));
                versionSpecificDataIndex += prefixFramePayload.Length;

                cryptoFramePayload.AsSpan(0, cryptoFramePayloadLength).CopyTo(versionSpecificData.AsSpan(versionSpecificDataIndex));
                versionSpecificDataIndex += cryptoFramePayloadLength;

                if (paddedPayloadLength > framePayloadLength)
                {
                    versionSpecificData.AsSpan(versionSpecificDataIndex, paddedPayloadLength - framePayloadLength).Fill(0);
                }

                packetNumber = currentPacketNumber;
                byte headerControlBits = (byte)(
                    QuicPacketHeaderBits.FixedBitMask
                    | (QuicVersionNegotiation.GetLongHeaderPacketTypeBits(initialPacketVersion, QuicLongPacketType.Initial) << QuicPacketHeaderBits.LongPacketTypeBitsShift)
                    | (packetNumberLength - 1));

                plaintextPacket = BuildLongHeaderPacket(
                    headerControlBits,
                    initialPacketVersion,
                    destinationConnectionId,
                    sourceConnectionId,
                    token,
                    versionSpecificData.AsSpan(0, lengthFieldBytesWritten + packetNumberLength + paddedPayloadLength),
                    includeTokenLengthField: true);

                nextPacketNumber = currentPacketNumber + 1;
                return true;
            }
            finally
            {
                QuicBufferPool.ReturnBytes(versionSpecificData);
            }
        }
        finally
        {
            QuicBufferPool.ReturnBytes(cryptoFramePayload);
        }
    }

    private static bool TryFormatCryptoFramePayload(
        ReadOnlySpan<byte> cryptoPayload,
        ulong cryptoPayloadOffset,
        out byte[] cryptoFramePayload,
        out int cryptoFramePayloadLength)
    {
        cryptoFramePayload = [];
        cryptoFramePayloadLength = default;

        if (cryptoPayloadOffset > QuicVariableLengthInteger.MaxValue - (ulong)cryptoPayload.Length)
        {
            return false;
        }

        if (cryptoPayload.Length > int.MaxValue - CryptoFramePayloadBufferOverhead)
        {
            return false;
        }

        byte[] buffer = QuicBufferPool.RentBytes(
            cryptoPayload.Length + CryptoFramePayloadBufferOverhead,
            QuicBufferPoolOwner.Handshake);
        try
        {
            if (!QuicFrameCodec.TryFormatCryptoFrame(
                new QuicCryptoFrame(cryptoPayloadOffset, cryptoPayload),
                buffer,
                out int bytesWritten))
            {
                QuicBufferPool.ReturnBytes(buffer);
                return false;
            }

            cryptoFramePayload = buffer;
            cryptoFramePayloadLength = bytesWritten;
            return true;
        }
        catch
        {
            QuicBufferPool.ReturnBytes(buffer);
            throw;
        }
    }

    private static bool TryParseHandshakePayloadLayout(
        ReadOnlySpan<byte> openedPacket,
        out int payloadOffset,
        out int payloadLength)
    {
        payloadOffset = default;
        payloadLength = default;

        if (!QuicPacketParsing.TryParseLongHeaderFields(
            openedPacket,
            out byte headerControlBits,
            out uint version,
            out _,
            out _,
            out ReadOnlySpan<byte> versionSpecificData)
            || !QuicVersionNegotiation.IsSupportedTransportVersion(version)
            || !QuicVersionNegotiation.TryGetLongHeaderPacketType(
                version,
                (byte)((headerControlBits & QuicPacketHeaderBits.LongPacketTypeBitsMask) >> QuicPacketHeaderBits.LongPacketTypeBitsShift),
                out QuicLongPacketType longPacketType)
            || longPacketType != QuicLongPacketType.Handshake
            || !QuicVariableLengthInteger.TryParse(versionSpecificData, out ulong lengthFieldValue, out int lengthBytes))
        {
            return false;
        }

        int packetNumberLength = (headerControlBits & QuicPacketHeaderBits.PacketNumberLengthBitsMask) + 1;
        int remainingAfterLength = versionSpecificData.Length - lengthBytes;
        ulong availableBytesIncludingTag = (ulong)remainingAfterLength + QuicInitialPacketProtection.AuthenticationTagLength;
        if (lengthFieldValue < (ulong)(packetNumberLength + QuicInitialPacketProtection.AuthenticationTagLength)
            || lengthFieldValue > availableBytesIncludingTag)
        {
            return false;
        }

        int versionSpecificDataOffset = openedPacket.Length - versionSpecificData.Length;
        payloadOffset = versionSpecificDataOffset + lengthBytes + packetNumberLength;
        payloadLength = checked((int)lengthFieldValue) - packetNumberLength - QuicInitialPacketProtection.AuthenticationTagLength;
        return payloadOffset >= 0 && payloadLength >= 0 && payloadOffset + payloadLength <= openedPacket.Length;
    }

    private static byte[] BuildLongHeaderPacket(
        byte headerControlBits,
        uint version,
        ReadOnlySpan<byte> destinationConnectionId,
        ReadOnlySpan<byte> sourceConnectionId,
        ReadOnlySpan<byte> token,
        ReadOnlySpan<byte> versionSpecificData,
        bool includeTokenLengthField)
    {
        Span<byte> tokenLengthBuffer = stackalloc byte[QuicVariableLengthInteger.MaxEncodedLength];
        int tokenLengthBytesWritten = 0;
        if (includeTokenLengthField)
        {
            if (!QuicVariableLengthInteger.TryFormat((ulong)token.Length, tokenLengthBuffer, out tokenLengthBytesWritten))
            {
                throw new InvalidOperationException("The token length could not be formatted.");
            }
        }

        byte[] packet = new byte[1
            + sizeof(uint)
            + 1 + destinationConnectionId.Length
            + 1 + sourceConnectionId.Length
            + (includeTokenLengthField ? tokenLengthBytesWritten + token.Length : 0)
            + versionSpecificData.Length];
        packet[0] = (byte)(QuicPacketHeaderBits.HeaderFormBitMask | (headerControlBits & QuicPacketHeaderBits.HeaderControlBitsMask));
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(1, sizeof(uint)), version);
        packet[DestinationConnectionIdLengthOffset] = (byte)destinationConnectionId.Length;

        int sourceConnectionIdLengthOffset = DestinationConnectionIdOffset + destinationConnectionId.Length;
        destinationConnectionId.CopyTo(packet.AsSpan(DestinationConnectionIdOffset));
        packet[sourceConnectionIdLengthOffset] = (byte)sourceConnectionId.Length;

        int versionSpecificDataOffset = sourceConnectionIdLengthOffset + 1 + sourceConnectionId.Length;
        if (includeTokenLengthField)
        {
            tokenLengthBuffer[..tokenLengthBytesWritten].CopyTo(packet.AsSpan(versionSpecificDataOffset));
            token.CopyTo(packet.AsSpan(versionSpecificDataOffset + tokenLengthBytesWritten));
            versionSpecificDataOffset += tokenLengthBytesWritten + token.Length;
        }

        sourceConnectionId.CopyTo(packet.AsSpan(sourceConnectionIdLengthOffset + 1));
        versionSpecificData.CopyTo(packet.AsSpan(versionSpecificDataOffset));

        return packet;
    }

    private static bool TryParseInitialPayloadLayout(
        ReadOnlySpan<byte> openedPacket,
        bool requireZeroTokenLength,
        out int payloadOffset,
        out int payloadLength)
    {
        payloadOffset = default;
        payloadLength = default;

        if (!QuicPacketParsing.TryParseLongHeaderFields(
            openedPacket,
            out byte headerControlBits,
            out uint version,
            out _,
            out _,
            out ReadOnlySpan<byte> versionSpecificData)
            || !QuicVersionNegotiation.IsSupportedTransportVersion(version)
            || !QuicVersionNegotiation.TryGetLongHeaderPacketType(
                version,
                (byte)((headerControlBits & QuicPacketHeaderBits.LongPacketTypeBitsMask) >> QuicPacketHeaderBits.LongPacketTypeBitsShift),
                out QuicLongPacketType longPacketType)
            || longPacketType != QuicLongPacketType.Initial
            || !QuicVariableLengthInteger.TryParse(versionSpecificData, out ulong tokenLength, out int tokenLengthBytes)
            || (requireZeroTokenLength && tokenLength != 0))
        {
            return false;
        }

        int remainingAfterToken = versionSpecificData.Length - tokenLengthBytes;
        if (tokenLength > (ulong)remainingAfterToken)
        {
            return false;
        }

        ReadOnlySpan<byte> afterToken = versionSpecificData.Slice(tokenLengthBytes + (int)tokenLength);
        if (!QuicVariableLengthInteger.TryParse(afterToken, out ulong lengthFieldValue, out int lengthFieldBytes))
        {
            return false;
        }

        int packetNumberLength = (headerControlBits & QuicPacketHeaderBits.PacketNumberLengthBitsMask) + 1;
        int remainingAfterLength = afterToken.Length - lengthFieldBytes;
        ulong availableBytesIncludingTag = (ulong)remainingAfterLength + QuicInitialPacketProtection.AuthenticationTagLength;
        if (lengthFieldValue < (ulong)(packetNumberLength + QuicInitialPacketProtection.AuthenticationTagLength)
            || lengthFieldValue > availableBytesIncludingTag)
        {
            return false;
        }

        int versionSpecificDataOffset = openedPacket.Length - versionSpecificData.Length;
        payloadOffset = versionSpecificDataOffset + tokenLengthBytes + (int)tokenLength + lengthFieldBytes + packetNumberLength;
        payloadLength = checked((int)lengthFieldValue) - packetNumberLength - QuicInitialPacketProtection.AuthenticationTagLength;
        return payloadOffset >= 0 && payloadLength >= 0 && payloadOffset + payloadLength <= openedPacket.Length;
    }

    private bool TryBuildApplicationDataPlaintextPacket(
        ReadOnlySpan<byte> applicationPayload,
        QuicAckFrame? ackFrame,
        int ackFramePayloadLength,
        bool keyPhase,
        bool spinBit,
        bool greaseQuicBit,
        ulong packetNumber,
        out QuicBufferLease plaintextPacket,
        out int packetNumberOffset,
        out int packetNumberLength)
    {
        plaintextPacket = default;
        packetNumberOffset = default;
        packetNumberLength = ApplicationPacketNumberLength;

        int payloadLength = checked(applicationPayload.Length + ackFramePayloadLength);
        int fixedPacketPrefixLength = 1 + destinationConnectionId.Length + packetNumberLength;
        if (destinationConnectionId.Length > MaximumConnectionIdLength
            || payloadLength > int.MaxValue - fixedPacketPrefixLength)
        {
            return false;
        }

        int paddedPayloadLength = Math.Max(payloadLength, ApplicationMinimumProtectedPayloadLength);
        packetNumberOffset = fixedPacketPrefixLength - packetNumberLength;
        bool spinBitEnabled = enableRandomizedSpinBitSelection && spinBit && !ShouldDisableSpinBit(destinationConnectionId);

        plaintextPacket = QuicBufferPool.RentLease(
            fixedPacketPrefixLength + paddedPayloadLength,
            QuicBufferPoolOwner.OutboundPacketProtection);
        try
        {
            Span<byte> packet = plaintextPacket.Span;
            packet[0] = (byte)(
                (greaseQuicBit ? 0 : QuicPacketHeaderBits.FixedBitMask)
                | (spinBitEnabled ? QuicPacketHeaderBits.SpinBitMask : 0)
                | (keyPhase ? QuicPacketHeaderBits.KeyPhaseBitMask : 0)
                | (packetNumberLength - 1));
            destinationConnectionId.CopyTo(packet[1..]);

            BinaryPrimitives.WriteUInt32BigEndian(
                packet.Slice(packetNumberOffset, packetNumberLength),
                unchecked((uint)packetNumber));

            Span<byte> payloadDestination = packet.Slice(fixedPacketPrefixLength, paddedPayloadLength);
            if (ackFrame is not null)
            {
                if (!QuicConnectionAckHelpers.TryFormatOutboundAckFramePayload(
                    ackFrame,
                    payloadDestination.Slice(0, ackFramePayloadLength),
                    out int ackFrameBytesWritten)
                    || ackFrameBytesWritten != ackFramePayloadLength)
                {
                    return false;
                }
            }

            applicationPayload.CopyTo(payloadDestination.Slice(ackFramePayloadLength));

            if (paddedPayloadLength > payloadLength)
            {
                payloadDestination.Slice(payloadLength, paddedPayloadLength - payloadLength).Fill(0);
            }

            plaintextPacket.SetLength(fixedPacketPrefixLength + paddedPayloadLength);
            return true;
        }
        catch
        {
            plaintextPacket.Dispose();
            plaintextPacket = default;
            return false;
        }
    }

    private bool TryBuildZeroRttApplicationPlaintextPacket(
        ReadOnlySpan<byte> applicationPayload,
        ulong packetNumber,
        out byte[] plaintextPacket,
        out int packetNumberOffset,
        out int packetNumberLength)
    {
        plaintextPacket = [];
        packetNumberOffset = default;
        packetNumberLength = ApplicationPacketNumberLength;

        ReadOnlySpan<byte> effectiveDestinationConnectionId = destinationConnectionId.Length == 0
            ? initialDestinationConnectionId
            : destinationConnectionId;

        if (effectiveDestinationConnectionId.Length == 0
            || sourceConnectionId.Length == 0
            || applicationPayload.Length > int.MaxValue - LongHeaderFixedPrefixLength - LongHeaderConnectionIdLengthFieldsLength - effectiveDestinationConnectionId.Length - sourceConnectionId.Length - packetNumberLength - ApplicationMinimumProtectedPayloadLength)
        {
            return false;
        }

        int paddedPayloadLength = Math.Max(applicationPayload.Length, ApplicationMinimumProtectedPayloadLength);
        Span<byte> lengthFieldBuffer = stackalloc byte[QuicVariableLengthInteger.MaxEncodedLength];
        ulong lengthFieldValue = (ulong)(packetNumberLength + paddedPayloadLength + QuicInitialPacketProtection.AuthenticationTagLength);
        if (!QuicVariableLengthInteger.TryFormat(lengthFieldValue, lengthFieldBuffer, out int lengthFieldBytes))
        {
            return false;
        }

        int longHeaderPrefixLength = LongHeaderFixedPrefixLength
            + 1
            + effectiveDestinationConnectionId.Length
            + 1
            + sourceConnectionId.Length;
        if (longHeaderPrefixLength > int.MaxValue - lengthFieldBytes - packetNumberLength - paddedPayloadLength)
        {
            return false;
        }

        packetNumberOffset = longHeaderPrefixLength + lengthFieldBytes;

        byte[] versionSpecificData = QuicBufferPool.RentBytes(
            lengthFieldBytes + packetNumberLength + paddedPayloadLength,
            QuicBufferPoolOwner.OutboundPacketProtection);
        try
        {
            lengthFieldBuffer.Slice(0, lengthFieldBytes).CopyTo(versionSpecificData);
            BinaryPrimitives.WriteUInt32BigEndian(
                versionSpecificData.AsSpan(lengthFieldBytes, packetNumberLength),
                unchecked((uint)packetNumber));

            applicationPayload.CopyTo(versionSpecificData.AsSpan(lengthFieldBytes + packetNumberLength));
            if (paddedPayloadLength > applicationPayload.Length)
            {
                versionSpecificData.AsSpan(
                    lengthFieldBytes + packetNumberLength + applicationPayload.Length,
                    paddedPayloadLength - applicationPayload.Length).Fill(0);
            }

            byte headerControlBits = (byte)(
                QuicPacketHeaderBits.FixedBitMask
                | (QuicVersionNegotiation.GetLongHeaderPacketTypeBits(initialPacketVersion, QuicLongPacketType.ZeroRtt) << QuicPacketHeaderBits.LongPacketTypeBitsShift)
                | (packetNumberLength - 1));

            plaintextPacket = BuildLongHeaderPacket(
                headerControlBits,
                initialPacketVersion,
                effectiveDestinationConnectionId,
                sourceConnectionId,
                token: ReadOnlySpan<byte>.Empty,
                versionSpecificData.AsSpan(0, lengthFieldBytes + packetNumberLength + paddedPayloadLength),
                includeTokenLengthField: false);
            return true;
        }
        finally
        {
            QuicBufferPool.ReturnBytes(versionSpecificData);
        }
    }

    private bool TryProtectApplicationDataPacket(
        QuicTlsPacketProtectionMaterial material,
        ReadOnlySpan<byte> plaintextPacket,
        int packetNumberOffset,
        int packetNumberLength,
        out byte[] protectedPacket)
    {
        protectedPacket = [];

        if (!TryValidatePacketProtectionMaterial(material))
        {
            return false;
        }

        int plaintextPayloadLength = plaintextPacket.Length - packetNumberOffset - packetNumberLength;
        if (plaintextPayloadLength < ApplicationMinimumProtectedPayloadLength)
        {
            return false;
        }

        byte[] protectedPacketBuffer = new byte[plaintextPacket.Length + QuicInitialPacketProtection.AuthenticationTagLength];
        plaintextPacket[..(packetNumberOffset + packetNumberLength)].CopyTo(protectedPacketBuffer);

        Span<byte> nonce = stackalloc byte[QuicInitialPacketProtection.AeadNonceLength];
        QuicPacketNumberEncoding.BuildNonce(
            material.AeadIvBytes,
            ReadPacketNumber(plaintextPacket, packetNumberOffset, packetNumberLength),
            nonce);

        if (!TryEncryptPacketPayload(
            material,
            nonce,
            plaintextPacket.Slice(packetNumberOffset + packetNumberLength, plaintextPayloadLength),
            protectedPacketBuffer.AsSpan(packetNumberOffset + packetNumberLength, plaintextPayloadLength),
            protectedPacketBuffer.AsSpan(plaintextPacket.Length, QuicInitialPacketProtection.AuthenticationTagLength),
            protectedPacketBuffer.AsSpan(0, packetNumberOffset + packetNumberLength)))
        {
            return false;
        }

        if (!TryApplyHeaderProtection(
            material,
            protectedPacketBuffer,
            packetNumberOffset,
            packetNumberLength))
        {
            return false;
        }

        protectedPacket = protectedPacketBuffer;
        return true;
    }

    private bool TryProtectApplicationDataPacket(
        QuicTlsPacketProtectionMaterial material,
        ReadOnlySpan<byte> plaintextPacket,
        int packetNumberOffset,
        int packetNumberLength,
        out QuicBufferLease protectedPacket)
    {
        protectedPacket = default;

        if (!TryValidatePacketProtectionMaterial(material))
        {
            return false;
        }

        int plaintextPayloadLength = plaintextPacket.Length - packetNumberOffset - packetNumberLength;
        if (plaintextPayloadLength < ApplicationMinimumProtectedPayloadLength)
        {
            return false;
        }

        protectedPacket = QuicBufferPool.RentLease(
            plaintextPacket.Length + QuicInitialPacketProtection.AuthenticationTagLength,
            QuicBufferPoolOwner.OutboundPacketProtection);
        bool success = false;
        try
        {
            Span<byte> protectedPacketBuffer = protectedPacket.Span;
            plaintextPacket[..(packetNumberOffset + packetNumberLength)].CopyTo(protectedPacketBuffer);

            Span<byte> nonce = stackalloc byte[QuicInitialPacketProtection.AeadNonceLength];
            QuicPacketNumberEncoding.BuildNonce(
                material.AeadIvBytes,
                ReadPacketNumber(plaintextPacket, packetNumberOffset, packetNumberLength),
                nonce);

        if (!TryEncryptPacketPayload(
                material,
                nonce,
                plaintextPacket.Slice(packetNumberOffset + packetNumberLength, plaintextPayloadLength),
                protectedPacketBuffer.Slice(packetNumberOffset + packetNumberLength, plaintextPayloadLength),
                protectedPacketBuffer.Slice(plaintextPacket.Length, QuicInitialPacketProtection.AuthenticationTagLength),
                protectedPacketBuffer[..(packetNumberOffset + packetNumberLength)]))
        {
            return false;
        }

            if (!TryApplyHeaderProtection(
                material,
                protectedPacketBuffer,
                packetNumberOffset,
                packetNumberLength))
            {
                return false;
            }

            protectedPacket.SetLength(plaintextPacket.Length + QuicInitialPacketProtection.AuthenticationTagLength);
            success = true;
            return true;
        }
        finally
        {
            if (!success)
            {
                protectedPacket.Dispose();
                protectedPacket = default;
            }
        }
    }

    private bool TryProtectApplicationDataPacket(
        QuicTlsPacketProtectionMaterial material,
        ReadOnlySpan<byte> plaintextPacket,
        int packetNumberOffset,
        int packetNumberLength,
        Span<byte> destination,
        out int protectedPacketLength)
    {
        protectedPacketLength = default;

        if (!TryValidatePacketProtectionMaterial(material))
        {
            return false;
        }

        int plaintextPayloadLength = plaintextPacket.Length - packetNumberOffset - packetNumberLength;
        if (plaintextPayloadLength < ApplicationMinimumProtectedPayloadLength)
        {
            return false;
        }

        int requiredLength = plaintextPacket.Length + QuicInitialPacketProtection.AuthenticationTagLength;
        if (destination.Length < requiredLength)
        {
            return false;
        }

        Span<byte> protectedPacketBuffer = destination[..requiredLength];
        plaintextPacket[..(packetNumberOffset + packetNumberLength)].CopyTo(protectedPacketBuffer);

        Span<byte> nonce = stackalloc byte[QuicInitialPacketProtection.AeadNonceLength];
        QuicPacketNumberEncoding.BuildNonce(
            material.AeadIvBytes,
            ReadPacketNumber(plaintextPacket, packetNumberOffset, packetNumberLength),
            nonce);

        if (!TryEncryptPacketPayload(
                material,
                nonce,
                plaintextPacket.Slice(packetNumberOffset + packetNumberLength, plaintextPayloadLength),
                protectedPacketBuffer.Slice(packetNumberOffset + packetNumberLength, plaintextPayloadLength),
                protectedPacketBuffer.Slice(plaintextPacket.Length, QuicInitialPacketProtection.AuthenticationTagLength),
                protectedPacketBuffer[..(packetNumberOffset + packetNumberLength)])
            || !TryApplyHeaderProtection(
                material,
                protectedPacketBuffer,
                packetNumberOffset,
                packetNumberLength))
        {
            return false;
        }

        protectedPacketLength = requiredLength;
        return true;
    }

    private bool TryOpenApplicationDataPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        int connectionIdLength,
        int packetNumberLength,
        ulong? expectedPacketNumber,
        bool allowClearedFixedBit,
        out byte[] openedPacket,
        out int payloadOffset,
        out int payloadLength,
        out bool keyPhase)
    {
        openedPacket = [];
        payloadOffset = default;
        payloadLength = default;
        keyPhase = default;

        if (!TryValidatePacketProtectionMaterial(material)
            || connectionIdLength < 0
            || packetNumberLength < 1
            || packetNumberLength > ApplicationPacketNumberLength
            || connectionIdLength > MaximumConnectionIdLength)
        {
            return false;
        }

        int packetNumberOffset = 1 + connectionIdLength;
        int ciphertextPayloadLength = protectedPacket.Length - packetNumberOffset - packetNumberLength - QuicInitialPacketProtection.AuthenticationTagLength;
        // Incoming short-header packets can legitimately carry tiny payloads, such as a FIN-only STREAM frame.
        if (ciphertextPayloadLength < 0)
        {
            return false;
        }

        int sampleOffset = packetNumberOffset + QuicInitialPacketProtection.HeaderProtectionSampleOffset;
        if (protectedPacket.Length < sampleOffset + QuicInitialPacketProtection.HeaderProtectionSampleLength)
        {
            return false;
        }

        Span<byte> mask = stackalloc byte[HeaderProtectionMaskLength];
        if (!material.TryGenerateHeaderProtectionMask(
            protectedPacket.Slice(sampleOffset, QuicInitialPacketProtection.HeaderProtectionSampleLength),
            mask))
        {
            return false;
        }

        byte unmaskedFirstByte = (byte)(protectedPacket[0] ^ (mask[0] & QuicPacketHeaderBits.ShortTypeSpecificBitsMask));
        if ((unmaskedFirstByte & QuicPacketHeaderBits.HeaderFormBitMask) != 0
            || (!allowClearedFixedBit && (unmaskedFirstByte & QuicPacketHeaderBits.FixedBitMask) == 0)
            || ((unmaskedFirstByte & QuicPacketHeaderBits.PacketNumberLengthBitsMask) + 1) != packetNumberLength
            || (unmaskedFirstByte & QuicPacketHeaderBits.ShortReservedBitsMask) != 0)
        {
            DebugApplicationOpenFailure(
                "short-header-unmask-rejected",
                protectedPacket.Length,
                connectionIdLength,
                packetNumberLength,
                expectedPacketNumber);
            return false;
        }

        bool observedKeyPhase = (unmaskedFirstByte & QuicPacketHeaderBits.KeyPhaseBitMask) != 0;

        int unprotectedPacketLength = protectedPacket.Length - QuicInitialPacketProtection.AuthenticationTagLength;
        byte[] openedPacketBuffer = new byte[unprotectedPacketLength];
        protectedPacket[..packetNumberOffset].CopyTo(openedPacketBuffer);
        openedPacketBuffer[0] = unmaskedFirstByte;

        for (int i = 0; i < packetNumberLength; i++)
        {
            openedPacketBuffer[packetNumberOffset + i] = (byte)(protectedPacket[packetNumberOffset + i] ^ mask[1 + i]);
        }

        ulong packetNumber = ReadPacketNumber(openedPacketBuffer, packetNumberOffset, packetNumberLength);
        if (expectedPacketNumber.HasValue)
        {
            packetNumber = QuicPacketNumberEncoding.ExpandTruncatedPacketNumber(
                packetNumber,
                packetNumberLength,
                expectedPacketNumber.Value);
        }

        Span<byte> nonce = stackalloc byte[QuicInitialPacketProtection.AeadNonceLength];
        QuicPacketNumberEncoding.BuildNonce(
            material.AeadIvBytes,
            packetNumber,
            nonce);

        if (!TryDecryptPacketPayload(
            material,
            nonce,
            protectedPacket.Slice(packetNumberOffset + packetNumberLength, ciphertextPayloadLength),
            protectedPacket.Slice(packetNumberOffset + packetNumberLength + ciphertextPayloadLength, QuicInitialPacketProtection.AuthenticationTagLength),
            openedPacketBuffer.AsSpan(packetNumberOffset + packetNumberLength, ciphertextPayloadLength),
            openedPacketBuffer[..(packetNumberOffset + packetNumberLength)]))
        {
            return false;
        }

        // Only publish the observed Key Phase after the packet authenticates successfully.
        keyPhase = observedKeyPhase;
        openedPacket = openedPacketBuffer;
        payloadOffset = packetNumberOffset + packetNumberLength;
        payloadLength = ciphertextPayloadLength;
        return true;
    }

    private bool TryOpenApplicationDataPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        int connectionIdLength,
        int packetNumberLength,
        ulong? expectedPacketNumber,
        bool allowClearedFixedBit,
        out QuicBufferLease openedPacket,
        out int payloadOffset,
        out int payloadLength,
        out bool keyPhase)
    {
        openedPacket = default;
        payloadOffset = default;
        payloadLength = default;
        keyPhase = default;

        if (!TryValidatePacketProtectionMaterial(material)
            || connectionIdLength < 0
            || packetNumberLength < 1
            || packetNumberLength > ApplicationPacketNumberLength
            || connectionIdLength > MaximumConnectionIdLength)
        {
            return false;
        }

        int packetNumberOffset = 1 + connectionIdLength;
        int ciphertextPayloadLength = protectedPacket.Length - packetNumberOffset - packetNumberLength - QuicInitialPacketProtection.AuthenticationTagLength;
        // Incoming short-header packets can legitimately carry tiny payloads, such as a FIN-only STREAM frame.
        if (ciphertextPayloadLength < 0)
        {
            return false;
        }

        int sampleOffset = packetNumberOffset + QuicInitialPacketProtection.HeaderProtectionSampleOffset;
        if (protectedPacket.Length < sampleOffset + QuicInitialPacketProtection.HeaderProtectionSampleLength)
        {
            return false;
        }

        Span<byte> mask = stackalloc byte[HeaderProtectionMaskLength];
        if (!material.TryGenerateHeaderProtectionMask(
            protectedPacket.Slice(sampleOffset, QuicInitialPacketProtection.HeaderProtectionSampleLength),
            mask))
        {
            return false;
        }

        byte unmaskedFirstByte = (byte)(protectedPacket[0] ^ (mask[0] & QuicPacketHeaderBits.ShortTypeSpecificBitsMask));
        if ((unmaskedFirstByte & QuicPacketHeaderBits.HeaderFormBitMask) != 0
            || (!allowClearedFixedBit && (unmaskedFirstByte & QuicPacketHeaderBits.FixedBitMask) == 0)
            || ((unmaskedFirstByte & QuicPacketHeaderBits.PacketNumberLengthBitsMask) + 1) != packetNumberLength
            || (unmaskedFirstByte & QuicPacketHeaderBits.ShortReservedBitsMask) != 0)
        {
            return false;
        }

        bool observedKeyPhase = (unmaskedFirstByte & QuicPacketHeaderBits.KeyPhaseBitMask) != 0;

        int unprotectedPacketLength = protectedPacket.Length - QuicInitialPacketProtection.AuthenticationTagLength;
        openedPacket = QuicBufferPool.RentLease(
            unprotectedPacketLength,
            QuicBufferPoolOwner.InboundPacketProtection);
        bool success = false;
        try
        {
            Span<byte> openedPacketBuffer = openedPacket.Span;
            protectedPacket[..packetNumberOffset].CopyTo(openedPacketBuffer);
            openedPacketBuffer[0] = unmaskedFirstByte;

            for (int i = 0; i < packetNumberLength; i++)
            {
                openedPacketBuffer[packetNumberOffset + i] = (byte)(protectedPacket[packetNumberOffset + i] ^ mask[1 + i]);
            }

            ulong packetNumber = ReadPacketNumber(openedPacketBuffer, packetNumberOffset, packetNumberLength);
            if (expectedPacketNumber.HasValue)
            {
                packetNumber = QuicPacketNumberEncoding.ExpandTruncatedPacketNumber(
                    packetNumber,
                    packetNumberLength,
                    expectedPacketNumber.Value);
            }

            Span<byte> nonce = stackalloc byte[QuicInitialPacketProtection.AeadNonceLength];
            QuicPacketNumberEncoding.BuildNonce(
                material.AeadIvBytes,
                packetNumber,
                nonce);

            if (!TryDecryptPacketPayload(
                material,
                nonce,
                protectedPacket.Slice(packetNumberOffset + packetNumberLength, ciphertextPayloadLength),
                protectedPacket.Slice(packetNumberOffset + packetNumberLength + ciphertextPayloadLength, QuicInitialPacketProtection.AuthenticationTagLength),
                openedPacketBuffer.Slice(packetNumberOffset + packetNumberLength, ciphertextPayloadLength),
                openedPacketBuffer[..(packetNumberOffset + packetNumberLength)]))
            {
                DebugApplicationOpenFailure(
                    "decrypt-failed",
                    protectedPacket.Length,
                    connectionIdLength,
                    packetNumberLength,
                    expectedPacketNumber);
                return false;
            }

            // Only publish the observed Key Phase after the packet authenticates successfully.
            keyPhase = observedKeyPhase;
            openedPacket.SetLength(unprotectedPacketLength);
            payloadOffset = packetNumberOffset + packetNumberLength;
            payloadLength = ciphertextPayloadLength;
            success = true;
            return true;
        }
        finally
        {
            if (!success)
            {
                openedPacket.Dispose();
                openedPacket = default;
            }
        }
    }

    private static void DebugApplicationOpenFailure(
        string reason,
        int datagramLength,
        int connectionIdLength,
        int packetNumberLength,
        ulong? expectedPacketNumber)
    {
        if (!ApplicationOpenDebugEnabled)
        {
            return;
        }

        Console.Error.WriteLine(
            $"app-open-failed reason={reason} len={datagramLength} cidLength={connectionIdLength} pnLength={packetNumberLength} expectedPn={expectedPacketNumber?.ToString() ?? "none"}.");
    }

    private bool TryOpenZeroRttApplicationDataPacket(
        ReadOnlySpan<byte> protectedPacket,
        QuicTlsPacketProtectionMaterial material,
        out QuicBufferLease openedPacket,
        out int payloadOffset,
        out int payloadLength,
        ulong? expectedPacketNumber)
    {
        openedPacket = default;
        payloadOffset = default;
        payloadLength = default;

        if (!TryValidatePacketProtectionMaterial(material)
            || !QuicPacketParsing.TryParseLongHeaderFields(
                protectedPacket,
                out byte protectedHeaderControlBits,
                out uint version,
                out _,
                out _,
                out ReadOnlySpan<byte> versionSpecificData)
            || !QuicVersionNegotiation.IsSupportedTransportVersion(version)
            || !QuicVersionNegotiation.TryGetLongHeaderPacketType(
                version,
                (byte)((protectedHeaderControlBits & QuicPacketHeaderBits.LongPacketTypeBitsMask) >> QuicPacketHeaderBits.LongPacketTypeBitsShift),
                out QuicLongPacketType longPacketType)
            || longPacketType != QuicLongPacketType.ZeroRtt
            || !QuicVariableLengthInteger.TryParse(versionSpecificData, out ulong lengthFieldValue, out int lengthFieldBytes))
        {
            return false;
        }

        int remainingAfterLength = versionSpecificData.Length - lengthFieldBytes;
        if (lengthFieldValue != (ulong)remainingAfterLength
            || lengthFieldValue > int.MaxValue)
        {
            return false;
        }

        int versionSpecificDataOffset = protectedPacket.Length - versionSpecificData.Length;
        int packetNumberOffset = versionSpecificDataOffset + lengthFieldBytes;
        int sampleOffset = packetNumberOffset + QuicInitialPacketProtection.HeaderProtectionSampleOffset;
        if (packetNumberOffset < 0
            || sampleOffset > protectedPacket.Length - QuicInitialPacketProtection.HeaderProtectionSampleLength)
        {
            return false;
        }

        Span<byte> mask = stackalloc byte[HeaderProtectionMaskLength];
        if (!material.TryGenerateHeaderProtectionMask(
            protectedPacket.Slice(sampleOffset, QuicInitialPacketProtection.HeaderProtectionSampleLength),
            mask))
        {
            return false;
        }

        byte unmaskedFirstByte = (byte)(protectedPacket[0] ^ (mask[0] & QuicPacketHeaderBits.TypeSpecificBitsMask));
        int packetNumberLength = (unmaskedFirstByte & QuicPacketHeaderBits.PacketNumberLengthBitsMask) + 1;
        if ((unmaskedFirstByte & QuicPacketHeaderBits.HeaderFormBitMask) == 0
            || (unmaskedFirstByte & QuicPacketHeaderBits.FixedBitMask) == 0
            || !QuicVersionNegotiation.IsLongHeaderPacketType(
                version,
                (byte)((unmaskedFirstByte & QuicPacketHeaderBits.LongPacketTypeBitsMask) >> QuicPacketHeaderBits.LongPacketTypeBitsShift),
                QuicLongPacketType.ZeroRtt)
            || (unmaskedFirstByte & QuicPacketHeaderBits.LongReservedBitsMask) != 0
            || packetNumberLength < 1
            || packetNumberLength > ApplicationPacketNumberLength)
        {
            return false;
        }

        int ciphertextPayloadLength = checked((int)lengthFieldValue) - packetNumberLength - QuicInitialPacketProtection.AuthenticationTagLength;
        if (ciphertextPayloadLength < 0
            || packetNumberOffset > protectedPacket.Length - packetNumberLength - ciphertextPayloadLength - QuicInitialPacketProtection.AuthenticationTagLength)
        {
            return false;
        }

        int unprotectedPacketLength = protectedPacket.Length - QuicInitialPacketProtection.AuthenticationTagLength;
        openedPacket = QuicBufferPool.RentLease(
            unprotectedPacketLength,
            QuicBufferPoolOwner.InboundPacketProtection);
        bool success = false;
        try
        {
            Span<byte> openedPacketBuffer = openedPacket.Span;
            protectedPacket[..packetNumberOffset].CopyTo(openedPacketBuffer);
            openedPacketBuffer[0] = unmaskedFirstByte;

            for (int i = 0; i < packetNumberLength; i++)
            {
                openedPacketBuffer[packetNumberOffset + i] = (byte)(protectedPacket[packetNumberOffset + i] ^ mask[1 + i]);
            }

            Span<byte> nonce = stackalloc byte[QuicInitialPacketProtection.AeadNonceLength];
            QuicPacketNumberEncoding.BuildNonce(
                material.AeadIvBytes,
                QuicPacketNumberEncoding.Decode(openedPacketBuffer.Slice(packetNumberOffset, packetNumberLength), expectedPacketNumber),
                nonce);

            if (!TryDecryptPacketPayload(
                material,
                nonce,
                protectedPacket.Slice(packetNumberOffset + packetNumberLength, ciphertextPayloadLength),
                protectedPacket.Slice(packetNumberOffset + packetNumberLength + ciphertextPayloadLength, QuicInitialPacketProtection.AuthenticationTagLength),
                openedPacketBuffer.Slice(packetNumberOffset + packetNumberLength, ciphertextPayloadLength),
                openedPacketBuffer[..(packetNumberOffset + packetNumberLength)]))
            {
                return false;
            }

            openedPacket.SetLength(unprotectedPacketLength);
            payloadOffset = packetNumberOffset + packetNumberLength;
            payloadLength = ciphertextPayloadLength;
            success = true;
            return true;
        }
        finally
        {
            if (!success)
            {
                openedPacket.Dispose();
                openedPacket = default;
            }
        }
    }

    private static bool TryEncryptPacketPayload(
        QuicTlsPacketProtectionMaterial material,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> associatedData)
    {
        return material.TryEncryptPacketPayload(nonce, plaintext, ciphertext, tag, associatedData);
    }

    private static bool TryDecryptPacketPayload(
        QuicTlsPacketProtectionMaterial material,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        Span<byte> plaintext,
        ReadOnlySpan<byte> associatedData)
    {
        return material.TryDecryptPacketPayload(nonce, ciphertext, tag, plaintext, associatedData);
    }

    private static bool TryApplyHeaderProtection(
        QuicTlsPacketProtectionMaterial material,
        Span<byte> packet,
        int packetNumberOffset,
        int packetNumberLength)
    {
        Span<byte> mask = stackalloc byte[HeaderProtectionMaskLength];
        if (!material.TryGenerateHeaderProtectionMask(
            packet.Slice(packetNumberOffset + QuicInitialPacketProtection.HeaderProtectionSampleOffset, QuicInitialPacketProtection.HeaderProtectionSampleLength),
            mask))
        {
            return false;
        }

        byte firstByteMask = (packet[0] & QuicPacketHeaderBits.HeaderFormBitMask) == 0
            ? QuicPacketHeaderBits.ShortTypeSpecificBitsMask
            : QuicPacketHeaderBits.TypeSpecificBitsMask;

        packet[0] ^= (byte)(mask[0] & firstByteMask);
        for (int i = 0; i < packetNumberLength; i++)
        {
            packet[packetNumberOffset + i] ^= mask[1 + i];
        }

        return true;
    }

    private static ulong ReadPacketNumber(
        ReadOnlySpan<byte> packet,
        int packetNumberOffset,
        int packetNumberLength)
    {
        ulong packetNumber = 0;
        for (int i = 0; i < packetNumberLength; i++)
        {
            packetNumber = (packetNumber << BitsPerByte) | packet[packetNumberOffset + i];
        }

        return packetNumber;
    }

    private static bool TryValidatePacketProtectionMaterial(QuicTlsPacketProtectionMaterial material)
    {
        return QuicAeadAlgorithmMetadata.TryGetPacketProtectionLengths(
            material.Algorithm,
            out int expectedAeadKeyLength,
            out int expectedAeadIvLength,
            out int expectedHeaderProtectionKeyLength)
            && material.AeadKey.Length == expectedAeadKeyLength
            && material.AeadIv.Length == expectedAeadIvLength
            && material.HeaderProtectionKey.Length == expectedHeaderProtectionKeyLength;
    }

    private static bool ShouldDisableSpinBit(ReadOnlySpan<byte> connectionId)
    {
        return connectionId.IsEmpty || (connectionId[0] & SpinBitSelectionMask) == 0;
    }

    private static bool TrySetConnectionId(ref byte[] target, ReadOnlySpan<byte> connectionId, bool allowOverwrite)
    {
        if (target.AsSpan().SequenceEqual(connectionId))
        {
            return true;
        }

        if (!allowOverwrite && target.Length != 0)
        {
            return false;
        }

        target = connectionId.ToArray();
        return true;
    }
}
