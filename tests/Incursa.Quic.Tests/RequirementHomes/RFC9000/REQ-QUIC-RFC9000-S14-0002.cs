// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

/// <workbench-requirements generated="true" source="manual">
///   <workbench-requirement requirementId="REQ-QUIC-RFC9000-S14-0002">The datagram size calculation MUST count all QUIC headers and protected payloads in one UDP payload, excluding the UDP and IP headers.</workbench-requirement>
/// </workbench-requirements>
[Requirement("REQ-QUIC-RFC9000-S14-0002")]
public sealed class REQ_QUIC_RFC9000_S14_0002
{
    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Requirement("REQ-QUIC-RFC9000-S14-0002")]
    [Trait("Category", "Positive")]
    public void TryParseLongHeader_AllowsAPacketWithALengthFieldToBeFollowedByAnotherPacketInTheSameDatagram()
    {
        byte[] firstVersionSpecificData = QuicHeaderTestData.BuildInitialVersionSpecificData(
            token: [0xAA],
            packetNumber: [0x01, 0x02],
            protectedPayload: [0xBB]);
        byte[] firstPacket = QuicHeaderTestData.BuildLongHeader(
            headerControlBits: 0x42,
            version: 1,
            destinationConnectionId: [0x10, 0x11],
            sourceConnectionId: [0x20],
            firstVersionSpecificData);
        byte[] secondPacket = QuicHeaderTestData.BuildShortHeader(0x24, [0x30, 0x31, 0x32]);
        byte[] datagram = [.. firstPacket, .. secondPacket];

        Assert.Equal(firstPacket.Length + secondPacket.Length, datagram.Length);
        Assert.True(QuicPacketParser.TryParseLongHeader(datagram[..firstPacket.Length], out QuicLongHeaderPacket header));
        Assert.True(firstVersionSpecificData.AsSpan().SequenceEqual(header.VersionSpecificData));
        Assert.True(QuicPacketParser.TryParseShortHeader(datagram.AsSpan(firstPacket.Length), out QuicShortHeaderPacket trailingHeader));
        Assert.Equal(secondPacket.Length - 1, trailingHeader.Remainder.Length);
        Assert.True(secondPacket.AsSpan(1).SequenceEqual(trailingHeader.Remainder));
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Requirement("REQ-QUIC-RFC9000-S14-0002")]
    [Trait("Category", "Negative")]
    public void TryParseLongHeader_RejectsACoalescedDatagramWhenTheFirstPacketIsTruncatedBeforeItsLengthDelimitedPayloadCompletes()
    {
        byte[] firstVersionSpecificData = QuicHeaderTestData.BuildInitialVersionSpecificData(
            token: [0xAA],
            packetNumber: [0x01, 0x02],
            protectedPayload: [0xBB]);
        byte[] firstPacket = QuicHeaderTestData.BuildLongHeader(
            headerControlBits: 0x42,
            version: 1,
            destinationConnectionId: [0x10, 0x11],
            sourceConnectionId: [0x20],
            firstVersionSpecificData);
        byte[] truncatedFirstPacket = firstPacket[..^2];
        byte[] secondPacket = QuicHeaderTestData.BuildShortHeader(0x24, [0x30, 0x31, 0x32]);
        byte[] datagram = [.. truncatedFirstPacket, .. secondPacket];

        Assert.False(QuicPacketParser.TryParseLongHeader(datagram[..truncatedFirstPacket.Length], out _));
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Edge)]
    [Requirement("REQ-QUIC-RFC9000-S14-0002")]
    [Trait("Category", "Edge")]
    public void TryParseLongHeader_AllowsTheShortestValidCoalescedDatagram()
    {
        byte[] firstVersionSpecificData = QuicHeaderTestData.BuildInitialVersionSpecificData(
            token: [],
            packetNumber: [0x01, 0x02, 0x03],
            protectedPayload: []);
        byte[] firstPacket = QuicHeaderTestData.BuildLongHeader(
            headerControlBits: 0x42,
            version: 1,
            destinationConnectionId: [],
            sourceConnectionId: [],
            firstVersionSpecificData);
        byte[] secondPacket = QuicHeaderTestData.BuildShortHeader(0x24, []);
        byte[] datagram = [.. firstPacket, .. secondPacket];

        Assert.Equal(firstPacket.Length + secondPacket.Length, datagram.Length);
        Assert.True(QuicPacketParser.TryParseLongHeader(datagram[..firstPacket.Length], out QuicLongHeaderPacket header));
        Assert.Equal(0, header.DestinationConnectionIdLength);
        Assert.Equal(0, header.SourceConnectionIdLength);
        Assert.True(firstVersionSpecificData.AsSpan().SequenceEqual(header.VersionSpecificData));
        Assert.True(QuicPacketParser.TryParseShortHeader(datagram.AsSpan(firstPacket.Length), out QuicShortHeaderPacket trailingHeader));
        Assert.True(trailingHeader.Remainder.IsEmpty);
    }
}
