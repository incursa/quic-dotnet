// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

/// <summary>
/// Parses version-independent QUIC packet headers from byte spans.
/// </summary>
internal static class QuicPacketParser
{
    private const int LongHeaderFixedPrefixLength = 1 + sizeof(uint);

    /// <summary>
    /// Classifies a packet by the high bit of the first byte.
    /// </summary>
    internal static bool TryClassifyHeaderForm(ReadOnlySpan<byte> packet, out QuicHeaderForm headerForm)
    {
        if (packet.IsEmpty)
        {
            headerForm = default;
            return false;
        }

        headerForm = (packet[0] & QuicPacketHeaderBits.HeaderFormBitMask) == 0 ? QuicHeaderForm.Short : QuicHeaderForm.Long;
        return true;
    }

    /// <summary>
    /// Parses a long-header-form packet into a span-backed view.
    /// </summary>
    internal static bool TryParseLongHeader(ReadOnlySpan<byte> packet, out QuicLongHeaderPacket header)
    {
        return TryParseLongHeader(packet, allowClearedFixedBit: false, out header);
    }

    /// <summary>
    /// Parses a long-header-form packet into a span-backed view.
    /// </summary>
    internal static bool TryParseLongHeader(
        ReadOnlySpan<byte> packet,
        bool allowClearedFixedBit,
        out QuicLongHeaderPacket header)
    {
        if (!QuicPacketParsing.TryParseLongHeaderFields(
            packet,
            out byte headerControlBits,
            out uint version,
            out ReadOnlySpan<byte> destinationConnectionId,
            out ReadOnlySpan<byte> sourceConnectionId,
            out ReadOnlySpan<byte> versionSpecificData))
        {
            header = default;
            return false;
        }

        if (!QuicVersionNegotiation.IsVersionNegotiationVersion(version)
            && !allowClearedFixedBit
            && (headerControlBits & QuicPacketHeaderBits.FixedBitMask) == 0)
        {
            header = default;
            return false;
        }

        if (!QuicPacketParsing.TryValidateVersionSpecificLongHeaderFields(
            headerControlBits,
            version,
            destinationConnectionId.Length,
            sourceConnectionId.Length,
            versionSpecificData))
        {
            header = default;
            return false;
        }

        header = new QuicLongHeaderPacket(
            headerControlBits,
            version,
            destinationConnectionId,
            sourceConnectionId,
            versionSpecificData);
        return true;
    }

    /// <summary>
    /// Parses a short-header-form packet into an opaque remainder view.
    /// </summary>
    internal static bool TryParseShortHeader(ReadOnlySpan<byte> packet, out QuicShortHeaderPacket header)
    {
        return TryParseShortHeader(packet, allowClearedFixedBit: false, out header);
    }

    /// <summary>
    /// Parses a short-header-form packet into an opaque remainder view.
    /// </summary>
    internal static bool TryParseShortHeader(
        ReadOnlySpan<byte> packet,
        bool allowClearedFixedBit,
        out QuicShortHeaderPacket header)
    {
        if (!IsRecognizableShortHeaderPacket(packet, allowClearedFixedBit)
            || (packet[0] & QuicPacketHeaderBits.ShortReservedBitsMask) != 0)
        {
            header = default;
            return false;
        }

        header = new QuicShortHeaderPacket((byte)(packet[0] & QuicPacketHeaderBits.HeaderControlBitsMask), packet.Slice(1));
        return true;
    }

    /// <summary>
    /// Parses a Version Negotiation packet.
    /// </summary>
    internal static bool TryParseVersionNegotiation(ReadOnlySpan<byte> packet, out QuicVersionNegotiationPacket header)
    {
        if (!QuicPacketParsing.TryParseLongHeaderFields(
            packet,
            out byte headerControlBits,
            out uint version,
            out ReadOnlySpan<byte> destinationConnectionId,
            out ReadOnlySpan<byte> sourceConnectionId,
            out ReadOnlySpan<byte> supportedVersionBytes))
        {
            header = default;
            return false;
        }

        if (!QuicVersionNegotiation.IsVersionNegotiationVersion(version)
            || supportedVersionBytes.IsEmpty
            || (supportedVersionBytes.Length % QuicVersionNegotiationPacket.SupportedVersionLength) != 0)
        {
            header = default;
            return false;
        }

        header = new QuicVersionNegotiationPacket(
            headerControlBits,
            destinationConnectionId,
            sourceConnectionId,
            supportedVersionBytes);
        return true;
    }

    /// <summary>
    /// Maps a packet header to its packet number space when the packet uses a supported QUIC packet type.
    /// </summary>
    internal static bool TryGetPacketNumberSpace(ReadOnlySpan<byte> packet, out QuicPacketNumberSpace packetNumberSpace)
    {
        return TryGetPacketNumberSpace(packet, allowClearedFixedBit: false, out packetNumberSpace);
    }

    /// <summary>
    /// Maps a packet header to its packet number space when the packet uses a supported QUIC packet type.
    /// </summary>
    internal static bool TryGetPacketNumberSpace(
        ReadOnlySpan<byte> packet,
        bool allowClearedFixedBit,
        out QuicPacketNumberSpace packetNumberSpace)
    {
        packetNumberSpace = default;

        if (!TryClassifyHeaderForm(packet, out QuicHeaderForm headerForm))
        {
            return false;
        }

        if (headerForm == QuicHeaderForm.Short)
        {
            if (!IsRecognizableShortHeaderPacket(packet, allowClearedFixedBit))
            {
                return false;
            }

            packetNumberSpace = QuicPacketNumberSpace.ApplicationData;
            return true;
        }

        if (!TryParseLongHeader(packet, allowClearedFixedBit, out QuicLongHeaderPacket header)
            || header.IsVersionNegotiation
            || !QuicVersionNegotiation.IsSupportedTransportVersion(header.Version))
        {
            return false;
        }

        return TryMapLongHeaderToPacketNumberSpace(header.Version, header.LongPacketTypeBits, out packetNumberSpace);
    }

    /// <summary>
    /// Computes the length of the leading QUIC packet inside a UDP datagram so coalesced packets can be split.
    /// </summary>
    // CONTEXT: Coalesced datagrams are split by decoding only the leading packet length, so this path
    // keeps the long-header parse just deep enough to validate the length-bearing fields without fully
    // decoding packet payloads. Short-header packets consume the whole datagram because they do not
    // carry a length field.
    // SEE: code:src/Incursa.Quic/QuicPacketParser.cs#TryParseLongHeader
    // SEE: code:src/Incursa.Quic/QuicPacketParser.cs#TryGetPacketNumberSpace
    internal static bool TryGetPacketLength(ReadOnlySpan<byte> datagram, out int packetLength)
    {
        return TryGetPacketLength(datagram, allowClearedFixedBit: false, out packetLength);
    }

    /// <summary>
    /// Computes the length of the leading QUIC packet inside a UDP datagram so coalesced packets can be split.
    /// </summary>
    internal static bool TryGetPacketLength(
        ReadOnlySpan<byte> datagram,
        bool allowClearedFixedBit,
        out int packetLength)
        => TryGetPacketLength(datagram, allowClearedFixedBit, validateHeader: true, out packetLength);

    // A damaged packet can still have a reliable end. Header protection masks the
    // packet number width, so it cannot determine the next member's offset.
    internal static bool TryGetDatagramMemberLength(
        ReadOnlySpan<byte> datagram,
        out int packetLength,
        bool allowClearedFixedBit = false)
        => TryGetPacketLength(datagram, allowClearedFixedBit, validateHeader: false, out packetLength);

    private static bool TryGetPacketLength(
        ReadOnlySpan<byte> datagram,
        bool allowClearedFixedBit,
        bool validateHeader,
        out int packetLength)
    {
        packetLength = default;

        if (!TryClassifyHeaderForm(datagram, out QuicHeaderForm headerForm))
        {
            return false;
        }

        if (headerForm == QuicHeaderForm.Short)
        {
            if (!IsRecognizableShortHeaderPacket(datagram, allowClearedFixedBit))
            {
                return false;
            }

            packetLength = datagram.Length;
            return true;
        }

        if (!QuicPacketParsing.TryParseLongHeaderFields(
                datagram,
                out byte headerControlBits,
                out uint version,
                out ReadOnlySpan<byte> destinationConnectionId,
                out ReadOnlySpan<byte> sourceConnectionId,
                out ReadOnlySpan<byte> versionSpecificData))
        {
            return false;
        }

        int longHeaderPrefixLength = LongHeaderFixedPrefixLength
            + 1
            + destinationConnectionId.Length
            + 1
            + sourceConnectionId.Length;

        // A long header can delimit the next packet even when its fixed bit is
        // invalid. The per-packet parser still enforces the negotiated policy.
        if (validateHeader
            && !QuicVersionNegotiation.IsVersionNegotiationVersion(version)
            && !allowClearedFixedBit
            && (headerControlBits & QuicPacketHeaderBits.FixedBitMask) == 0)
        {
            return false;
        }

        if (validateHeader && !QuicPacketParsing.TryValidateVersionSpecificLongHeaderFields(
                headerControlBits,
                version,
                destinationConnectionId.Length,
                sourceConnectionId.Length,
                versionSpecificData))
        {
            return false;
        }

        if (QuicVersionNegotiation.IsVersionNegotiationVersion(version))
        {
            if (!TryParseVersionNegotiation(datagram, out _))
            {
                return false;
            }

            packetLength = datagram.Length;
            return true;
        }

        if (!QuicVersionNegotiation.IsSupportedTransportVersion(version))
        {
            if (!TryParseLongHeader(datagram, allowClearedFixedBit, out _))
            {
                return false;
            }

            packetLength = datagram.Length;
            return true;
        }

        if (!QuicVersionNegotiation.TryGetLongHeaderPacketType(
            version,
            (byte)((headerControlBits & QuicPacketHeaderBits.LongPacketTypeBitsMask) >> QuicPacketHeaderBits.LongPacketTypeBitsShift),
            out QuicLongPacketType longPacketType))
        {
            if (!TryParseLongHeader(datagram, allowClearedFixedBit, out _))
            {
                return false;
            }

            packetLength = datagram.Length;
            return true;
        }

        switch (longPacketType)
        {
            case QuicLongPacketType.Initial:
                if (!TryGetInitialVersionSpecificLength(
                        versionSpecificData,
                        out int initialVersionSpecificLength))
                {
                    return false;
                }

                packetLength = longHeaderPrefixLength + initialVersionSpecificLength;
                return packetLength <= datagram.Length;

            case QuicLongPacketType.ZeroRtt:
            case QuicLongPacketType.Handshake:
                if (!TryGetLengthDelimitedVersionSpecificLength(
                        versionSpecificData,
                        out int lengthDelimitedVersionSpecificLength))
                {
                    return false;
                }

                packetLength = longHeaderPrefixLength + lengthDelimitedVersionSpecificLength;
                return packetLength <= datagram.Length;

            default:
                if (!TryParseLongHeader(datagram, allowClearedFixedBit, out _))
                {
                    return false;
                }

                packetLength = datagram.Length;
                return true;
        }
    }

    private static bool IsRecognizableShortHeaderPacket(ReadOnlySpan<byte> packet, bool allowClearedFixedBit)
    {
        return !packet.IsEmpty
            && (packet[0] & QuicPacketHeaderBits.HeaderFormBitMask) == 0
            && (allowClearedFixedBit || (packet[0] & QuicPacketHeaderBits.FixedBitMask) != 0);
    }

    private static bool TryMapLongHeaderToPacketNumberSpace(
        uint version,
        byte longPacketTypeBits,
        out QuicPacketNumberSpace packetNumberSpace)
    {
        if (!QuicVersionNegotiation.TryGetLongHeaderPacketType(version, longPacketTypeBits, out QuicLongPacketType longPacketType))
        {
            packetNumberSpace = default;
            return false;
        }

        switch (longPacketType)
        {
            case QuicLongPacketType.Initial:
                packetNumberSpace = QuicPacketNumberSpace.Initial;
                return true;
            case QuicLongPacketType.ZeroRtt:
                packetNumberSpace = QuicPacketNumberSpace.ApplicationData;
                return true;
            case QuicLongPacketType.Handshake:
                packetNumberSpace = QuicPacketNumberSpace.Handshake;
                return true;
            default:
                packetNumberSpace = default;
                return false;
        }
    }

    private static bool TryGetInitialVersionSpecificLength(
        ReadOnlySpan<byte> versionSpecificData,
        out int versionSpecificLength)
    {
        versionSpecificLength = default;

        if (!QuicVariableLengthInteger.TryParse(versionSpecificData, out ulong tokenLength, out int tokenLengthBytes))
        {
            return false;
        }

        int remainingAfterTokenLength = versionSpecificData.Length - tokenLengthBytes;
        if (tokenLength > (ulong)remainingAfterTokenLength
            || tokenLength > (ulong)(int.MaxValue - tokenLengthBytes))
        {
            return false;
        }

        int tokenSectionLength = tokenLengthBytes + checked((int)tokenLength);
        if (!TryGetLengthDelimitedVersionSpecificLength(
                versionSpecificData[tokenSectionLength..],
                out int remainingVersionSpecificLength))
        {
            return false;
        }

        versionSpecificLength = tokenSectionLength + remainingVersionSpecificLength;
        return versionSpecificLength <= versionSpecificData.Length;
    }

    private static bool TryGetLengthDelimitedVersionSpecificLength(
        ReadOnlySpan<byte> versionSpecificData,
        out int versionSpecificLength)
    {
        versionSpecificLength = default;

        if (!QuicVariableLengthInteger.TryParse(versionSpecificData, out ulong lengthFieldValue, out int lengthFieldBytes))
        {
            return false;
        }

        int remainingAfterLength = versionSpecificData.Length - lengthFieldBytes;
        if (lengthFieldValue > (ulong)remainingAfterLength)
        {
            return false;
        }

        versionSpecificLength = lengthFieldBytes + checked((int)lengthFieldValue);
        return true;
    }
}
