// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-RFC9000-S14-0003")]
public sealed class REQ_QUIC_RFC9000_S14_0003
{
    [Fact]
    /// <workbench-requirements generated="true" source="workbench quality sync">
    ///   <workbench-requirement requirementId="REQ-QUIC-RFC9000-S14-0003">The implementation MUST represent a path's maximum datagram size as the largest UDP payload it considers deliverable in one datagram on that path.</workbench-requirement>
    ///   <workbench-requirement requirementId="REQ-QUIC-RFC9000-0856">QUIC MUST NOT be used if the network path cannot support a maximum datagram size of at least 1200 bytes.</workbench-requirement>
    ///   <workbench-requirement requirementId="REQ-QUIC-RFC9000-0281">Clients that support multiple QUIC versions SHOULD ensure that the first UDP datagram they send is sized to the largest of the minimum datagram sizes from all versions they support, using PADDING frames as necessary.</workbench-requirement>
    ///   <workbench-requirement requirementId="REQ-QUIC-RFC9000-S6-0002">Clients that support multiple QUIC versions SHOULD ensure that the first UDP datagram they send is sized to the largest of the minimum datagram sizes from all versions they support, using PADDING frames (Section 19.1) as necessary.</workbench-requirement>
    /// </workbench-requirements>
    [Requirement("REQ-QUIC-RFC9000-S14-0003")]
    [Requirement("REQ-QUIC-RFC9000-0856")]
    [Requirement("REQ-QUIC-RFC9000-0281")]
    [Requirement("REQ-QUIC-RFC9000-S6-0002")]
    [Requirement("REQ-QUIC-RFC9000-S15-0003")]
    [CoverageType(RequirementCoverageType.Positive)]
    public void TryGetRequiredInitialDatagramPayloadSize_UsesTheKnownMinimumForVersion1()
    {
        Assert.True(QuicVersionNegotiation.TryGetRequiredInitialDatagramPayloadSize(
            [QuicVersionNegotiation.Version1],
            out int requiredPayloadSize));
        Assert.Equal(QuicVersionNegotiation.Version1MinimumDatagramPayloadSize, requiredPayloadSize);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void TryGetRequiredInitialDatagramPayloadSize_RejectsEmptyAndUnknownVersionLists()
    {
        Assert.False(QuicVersionNegotiation.TryGetRequiredInitialDatagramPayloadSize([], out int requiredPayloadSize));
        Assert.Equal(0, requiredPayloadSize);

        Assert.False(QuicVersionNegotiation.TryGetRequiredInitialDatagramPayloadSize([0x0A0A0A0A], out requiredPayloadSize));
        Assert.Equal(0, requiredPayloadSize);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void TryGetRequiredInitialDatagramPayloadSize_UsesTheKnownMinimumWhenVersion1IsRepeated()
    {
        Assert.True(QuicVersionNegotiation.TryGetRequiredInitialDatagramPayloadSize(
            [QuicVersionNegotiation.Version1, QuicVersionNegotiation.Version1],
            out int requiredPayloadSize));

        Assert.Equal(QuicVersionNegotiation.Version1MinimumDatagramPayloadSize, requiredPayloadSize);
    }
}
