// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

/// <workbench-requirements generated="true" source="workbench quality sync">
///   <workbench-requirement requirementId="RFC9002-S5-3-P12-S1-R01">The Incursa.Quic RTT estimator MUST initialize `smoothed_rtt` to `kInitialRtt`.</workbench-requirement>
/// </workbench-requirements>
[Requirement("RFC9002-S5-3-P12-S1-R01")]
public sealed class RFC9002_S5_3_P12_S1_R01
{
    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    public void Constructor_InitializesSmoothedRttFromTheConfiguredInitialRtt()
    {
        QuicRttEstimator estimator = new(initialRttMicros: 123_000);

        Assert.False(estimator.HasRttSample);
        Assert.Equal(123_000UL, estimator.InitialRttMicros);
        Assert.Equal(123_000UL, estimator.SmoothedRttMicros);
    }
}
