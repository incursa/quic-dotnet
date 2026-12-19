// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;

namespace Incursa.Quic;

/// <summary>Checks the path and outgoing QUIC header quoted by a packet size report.</summary>
internal static class QuicPathFeedback
{
    internal static bool HasEndpoints(in QuicConnectionPathIdentity path)
        => path.RemotePort is > 0 and <= IPEndPoint.MaxPort
            && path.LocalPort is > 0 and <= IPEndPoint.MaxPort
            && HasAddress(path.RemoteAddress)
            && HasAddress(path.LocalAddress);

    private static bool HasAddress(string? text)
    {
        if (!IPAddress.TryParse(text, out IPAddress? address))
        {
            return false;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return !address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any);
    }

    internal static bool MatchesQuote(
        ReadOnlySpan<byte> packet,
        ReadOnlySpan<byte> destination,
        ReadOnlySpan<byte> source,
        uint version,
        bool peerAllowsGreasing)
    {
        if (!QuicPacketParser.TryClassifyHeaderForm(packet, out var form))
        {
            return false;
        }

        if (form == QuicHeaderForm.Short)
        {
            // The short header has no length field for the destination ID. Only the sender
            // knows its length, and the lower five flag bits are still protected in a quote.
            return !destination.IsEmpty
                && (peerAllowsGreasing || (packet[0] & QuicPacketHeaderBits.FixedBitMask) != 0)
                && packet[1..].StartsWith(destination);
        }

        return (!destination.IsEmpty || !source.IsEmpty)
            && QuicPacketParser.TryParseLongHeader(packet, peerAllowsGreasing, out var header)
            && !header.IsVersionNegotiation
            && header.Version == version
            && header.DestinationConnectionId.SequenceEqual(destination)
            && header.SourceConnectionId.SequenceEqual(source);
    }
}
