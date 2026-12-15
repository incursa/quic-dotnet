// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;

namespace Incursa.Quic.Tests;

[Requirement("RFC9000-S9-6-2-P2-S3-R01")]
[Requirement("RFC9000-S21-5-6-P4-S1-R01")]
public sealed class RFC9000_S9_6_2_P2_S3_R01
{
    private static readonly QuicConnectionPathIdentity OriginalPath = new("203.0.113.60", RemotePort: 443);
    private static readonly byte[] InitialSourceConnectionId = [0x10, 0x11, 0x12, 0x13];
    private static readonly byte[] PreferredConnectionId = [0x20, 0x21, 0x22, 0x23];
    private static readonly byte[] PreferredIpv4Address = [198, 51, 100, 60];
    private static readonly byte[] PreferredIpv6Address = [0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00, 0x3C];
    private static readonly byte[] PreferredStatelessResetToken = [0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F];
    private static readonly QuicConnectionPathIdentity PreferredPath = new(new IPAddress(PreferredIpv4Address).ToString(), RemotePort: 9443);
    private static readonly QuicConnectionPathIdentity PreferredIpv6Path = new(new IPAddress(PreferredIpv6Address).ToString(), RemotePort: 9553);

    [Fact]
    [Requirement("RFC9000-S9-6-2-P2-S3-R01")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ServerKeepsSendingNonProbingPacketsFromTheOriginalAddressBeforePreferredAddressValidationCompletes()
    {
        QuicConnectionRuntime runtime = CreateRuntime();

        QuicConnectionTransitionResult probeResult = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 20,
                PreferredPath,
                new byte[QuicVersionNegotiation.Version1MinimumDatagramPayloadSize]),
            nowTicks: 20);

        Assert.True(probeResult.StateChanged);
        QuicS8P2PathValidationTestSupport.AssertSinglePathChallengeDatagram(
            probeResult,
            PreferredPath,
            runtime: runtime);
        Assert.True(runtime.CandidatePaths.TryGetValue(PreferredPath, out QuicConnectionCandidatePathRecord candidatePath));
        Assert.False(candidatePath.Validation.IsValidated);

        QuicS9P6P1PreferredAddressTestSupport.ConfirmHandshake(runtime, observedAtTicks: 29);
        Assert.Equal(OriginalPath, runtime.ActivePath!.Value.Identity);

        QuicConnectionTransitionResult closeResult = runtime.Transition(
            new QuicConnectionConnectionCloseFrameReceivedEvent(
                ObservedAtTicks: 30,
                QuicPathMigrationRecoveryTestSupport.CreateConnectionCloseMetadata()),
            nowTicks: 30);

        Assert.True(closeResult.StateChanged);
        Assert.Contains(closeResult.Effects, effect =>
            effect is QuicConnectionSendDatagramEffect sendDatagramEffect
            && sendDatagramEffect.PathIdentity == OriginalPath);
        Assert.DoesNotContain(closeResult.Effects, effect =>
            effect is QuicConnectionSendDatagramEffect sendDatagramEffect
            && sendDatagramEffect.PathIdentity == PreferredPath);
        Assert.Equal(QuicConnectionPhase.Draining, runtime.Phase);
        Assert.Null(runtime.ActivePath);
        Assert.Empty(runtime.CandidatePaths);
    }

    [Fact]
    [Requirement("RFC9000-S9-6-2-P2-S3-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ServerMovesNonProbingPacketsToThePreferredAddressAfterValidationCompletes()
    {
        QuicConnectionRuntime runtime = CreateRuntime();

        QuicConnectionTransitionResult probeResult = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 20,
                PreferredPath,
                new byte[QuicVersionNegotiation.Version1MinimumDatagramPayloadSize]),
            nowTicks: 20);

        Assert.True(probeResult.StateChanged);
        QuicS8P2PathValidationTestSupport.AssertSinglePathChallengeDatagram(
            probeResult,
            PreferredPath,
            runtime: runtime);
        Assert.True(runtime.CandidatePaths.TryGetValue(PreferredPath, out QuicConnectionCandidatePathRecord candidatePath));
        Assert.False(candidatePath.Validation.IsValidated);

        QuicConnectionTransitionResult validationResult = QuicPathMigrationRecoveryTestSupport.ValidatePath(
            runtime,
            PreferredPath,
            observedAtTicks: 30);

        Assert.True(validationResult.StateChanged);
        Assert.True(runtime.ActivePath.HasValue);
        Assert.Equal(PreferredPath, runtime.ActivePath!.Value.Identity);
        Assert.True(runtime.ActivePath!.Value.IsValidated);
        Assert.Equal(PreferredPath.RemoteAddress, runtime.LastValidatedRemoteAddress);
        Assert.False(runtime.CandidatePaths.ContainsKey(PreferredPath));
        Assert.True(runtime.RecentlyValidatedPaths.ContainsKey(PreferredPath));
        Assert.Contains(validationResult.Effects, effect =>
            effect is QuicConnectionPromoteActivePathEffect promoteActivePathEffect
            && promoteActivePathEffect.PathIdentity == PreferredPath
            && !promoteActivePathEffect.RestoreSavedState);

        QuicS9P6P1PreferredAddressTestSupport.ConfirmHandshake(runtime, observedAtTicks: 39);

        QuicConnectionTransitionResult closeResult = runtime.Transition(
            new QuicConnectionConnectionCloseFrameReceivedEvent(
                ObservedAtTicks: 40,
                QuicPathMigrationRecoveryTestSupport.CreateConnectionCloseMetadata()),
            nowTicks: 40);

        Assert.True(closeResult.StateChanged);
        Assert.Contains(closeResult.Effects, effect =>
            effect is QuicConnectionSendDatagramEffect sendDatagramEffect
            && sendDatagramEffect.PathIdentity == PreferredPath);
        Assert.DoesNotContain(closeResult.Effects, effect =>
            effect is QuicConnectionSendDatagramEffect sendDatagramEffect
            && sendDatagramEffect.PathIdentity == OriginalPath);
    }

    [Fact]
    [Requirement("RFC9000-S9-6-2-P2-S3-R01")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ServerMovesNonProbingPacketsToTheChosenIpv6PreferredAddressAfterValidationCompletes()
    {
        QuicConnectionRuntime runtime = CreateRuntime();

        QuicConnectionTransitionResult probeResult = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 20,
                PreferredIpv6Path,
                new byte[QuicVersionNegotiation.Version1MinimumDatagramPayloadSize]),
            nowTicks: 20);

        Assert.True(probeResult.StateChanged);
        QuicS8P2PathValidationTestSupport.AssertSinglePathChallengeDatagram(
            probeResult,
            PreferredIpv6Path,
            runtime: runtime);
        Assert.True(runtime.CandidatePaths.TryGetValue(PreferredIpv6Path, out QuicConnectionCandidatePathRecord candidatePath));
        Assert.False(candidatePath.Validation.IsValidated);

        QuicConnectionTransitionResult validationResult = QuicPathMigrationRecoveryTestSupport.ValidatePath(
            runtime,
            PreferredIpv6Path,
            observedAtTicks: 30);

        Assert.True(validationResult.StateChanged);
        Assert.True(runtime.ActivePath.HasValue);
        Assert.Equal(PreferredIpv6Path, runtime.ActivePath!.Value.Identity);
        Assert.True(runtime.ActivePath!.Value.IsValidated);
        Assert.Equal(PreferredIpv6Path.RemoteAddress, runtime.LastValidatedRemoteAddress);
        Assert.False(runtime.CandidatePaths.ContainsKey(PreferredIpv6Path));
        Assert.True(runtime.RecentlyValidatedPaths.ContainsKey(PreferredIpv6Path));
        Assert.Contains(validationResult.Effects, effect =>
            effect is QuicConnectionPromoteActivePathEffect promoteActivePathEffect
            && promoteActivePathEffect.PathIdentity == PreferredIpv6Path
            && !promoteActivePathEffect.RestoreSavedState);

        QuicS9P6P1PreferredAddressTestSupport.ConfirmHandshake(runtime, observedAtTicks: 39);

        QuicConnectionTransitionResult closeResult = runtime.Transition(
            new QuicConnectionConnectionCloseFrameReceivedEvent(
                ObservedAtTicks: 40,
                QuicPathMigrationRecoveryTestSupport.CreateConnectionCloseMetadata()),
            nowTicks: 40);

        Assert.True(closeResult.StateChanged);
        Assert.Contains(closeResult.Effects, effect =>
            effect is QuicConnectionSendDatagramEffect sendDatagramEffect
            && sendDatagramEffect.PathIdentity == PreferredIpv6Path);
        Assert.DoesNotContain(closeResult.Effects, effect =>
            effect is QuicConnectionSendDatagramEffect sendDatagramEffect
            && sendDatagramEffect.PathIdentity == OriginalPath);
        Assert.DoesNotContain(closeResult.Effects, effect =>
            effect is QuicConnectionSendDatagramEffect sendDatagramEffect
            && sendDatagramEffect.PathIdentity == PreferredPath);
    }

    [Theory]
    [InlineData(false, 20, 30, 40, 50)]
    [InlineData(true, 22, 35, 49, 63)]
    [InlineData(false, 101, 144, 177, 211)]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Requirement("RFC9000-S9-6-2-P2-S3-R01")]
    [Requirement("RFC9000-S9-6-2-P4-S2-R01")]
    [Requirement("RFC9000-S21-5-6-P4-S1-R01")]
    [Trait("Category", "Fuzz")]
    public void Fuzz_PreferredAddressValidationGatesNonProbingPacketsAndIgnoresOldAddressPackets(
        bool useIpv6PreferredAddress,
        long probeTicks,
        long validationTicks,
        long closeTicks,
        long oldAddressTicks)
    {
        QuicConnectionPathIdentity preferredPath = useIpv6PreferredAddress
            ? PreferredIpv6Path
            : PreferredPath;
        QuicConnectionPathIdentity otherPreferredPath = useIpv6PreferredAddress
            ? PreferredPath
            : PreferredIpv6Path;
        QuicConnectionRuntime runtime = CreateRuntime();

        QuicConnectionTransitionResult probeResult = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: probeTicks,
                preferredPath,
                new byte[QuicVersionNegotiation.Version1MinimumDatagramPayloadSize]),
            nowTicks: probeTicks);

        Assert.True(probeResult.StateChanged);
        QuicS8P2PathValidationTestSupport.AssertSinglePathChallengeDatagram(
            probeResult,
            preferredPath,
            runtime: runtime);
        Assert.True(runtime.CandidatePaths.TryGetValue(preferredPath, out QuicConnectionCandidatePathRecord candidatePath));
        Assert.False(candidatePath.Validation.IsValidated);
        Assert.Equal(OriginalPath, runtime.ActivePath!.Value.Identity);

        QuicConnectionTransitionResult validationResult = QuicPathMigrationRecoveryTestSupport.ValidatePath(
            runtime,
            preferredPath,
            observedAtTicks: validationTicks);

        Assert.True(validationResult.StateChanged);
        Assert.True(runtime.ActivePath.HasValue);
        Assert.Equal(preferredPath, runtime.ActivePath!.Value.Identity);
        Assert.True(runtime.ActivePath!.Value.IsValidated);
        Assert.Equal(preferredPath.RemoteAddress, runtime.LastValidatedRemoteAddress);
        Assert.False(runtime.CandidatePaths.ContainsKey(preferredPath));
        Assert.True(runtime.RecentlyValidatedPaths.ContainsKey(preferredPath));
        Assert.Contains(validationResult.Effects, effect =>
            effect is QuicConnectionPromoteActivePathEffect promoteActivePathEffect
            && promoteActivePathEffect.PathIdentity == preferredPath
            && !promoteActivePathEffect.RestoreSavedState);

        QuicS9P6P1PreferredAddressTestSupport.ConfirmHandshake(runtime, observedAtTicks: closeTicks - 1);

        QuicConnectionTransitionResult closeResult = runtime.Transition(
            new QuicConnectionConnectionCloseFrameReceivedEvent(
                ObservedAtTicks: closeTicks,
                QuicPathMigrationRecoveryTestSupport.CreateConnectionCloseMetadata()),
            nowTicks: closeTicks);

        Assert.True(closeResult.StateChanged);
        Assert.Contains(closeResult.Effects, effect =>
            effect is QuicConnectionSendDatagramEffect sendDatagramEffect
            && sendDatagramEffect.PathIdentity == preferredPath);
        Assert.DoesNotContain(closeResult.Effects, effect =>
            effect is QuicConnectionSendDatagramEffect sendDatagramEffect
            && sendDatagramEffect.PathIdentity == OriginalPath);
        Assert.DoesNotContain(closeResult.Effects, effect =>
            effect is QuicConnectionSendDatagramEffect sendDatagramEffect
            && sendDatagramEffect.PathIdentity == otherPreferredPath);

        QuicConnectionTransitionResult oldAddressResult = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: oldAddressTicks,
                OriginalPath,
                new byte[QuicVersionNegotiation.Version1MinimumDatagramPayloadSize]),
            nowTicks: oldAddressTicks);

        Assert.False(oldAddressResult.StateChanged);
        Assert.Equal(QuicConnectionPhase.Draining, runtime.Phase);
        Assert.Null(runtime.ActivePath);
        Assert.Empty(runtime.RecentlyValidatedPaths);
        Assert.False(runtime.CandidatePaths.ContainsKey(OriginalPath));
        Assert.DoesNotContain(oldAddressResult.Effects, effect =>
            effect is QuicConnectionPromoteActivePathEffect promoteActivePathEffect
            && promoteActivePathEffect.PathIdentity == OriginalPath);
    }

    private static QuicConnectionRuntime CreateRuntime()
    {
        return QuicPathMigrationRecoveryTestSupport.CreateRuntimeWithOneRttKeysAndCommittedPeerTransportParameters(
            OriginalPath,
            CreatePeerTransportParameters());
    }

    private static QuicTransportParameters CreatePeerTransportParameters()
    {
        return new QuicTransportParameters
        {
            InitialSourceConnectionId = InitialSourceConnectionId,
            PreferredAddress = new QuicPreferredAddress
            {
                IPv4Address = PreferredIpv4Address,
                IPv4Port = 9443,
                IPv6Address = PreferredIpv6Address,
                IPv6Port = 9553,
                ConnectionId = PreferredConnectionId,
                StatelessResetToken = PreferredStatelessResetToken,
            },
        };
    }
}
