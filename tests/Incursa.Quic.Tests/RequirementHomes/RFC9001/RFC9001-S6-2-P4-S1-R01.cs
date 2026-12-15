// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Linq;
using System.Reflection;

namespace Incursa.Quic.Tests;

/// <workbench-requirements generated="true" source="manual trace slice">
///   <workbench-requirement requirementId="RFC9001-S6-2-P4-S1-R01">An endpoint MAY treat an acknowledgment carried in an old-key packet that acknowledges a newer-key packet as a connection error of type KEY_UPDATE_ERROR.</workbench-requirement>
/// </workbench-requirements>
[Requirement("RFC9001-S6-2-P4-S1-R01")]
public sealed class REQ_QUIC_RFC9001_S6P2_0004
{
    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ActiveClientRuntimeAllowsOldKeyAckPacketsThatAcknowledgeNewerKeyPackets()
    {
        AssertRuntimeAllowsOldKeyAckPacketsThatAcknowledgeNewerKeyPackets(
            QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ActiveServerRuntimeAllowsOldKeyAckPacketsThatAcknowledgeNewerKeyPackets()
    {
        AssertRuntimeAllowsOldKeyAckPacketsThatAcknowledgeNewerKeyPackets(
            () => QuicPostHandshakeTicketTestSupport.CreateFinishedServerRuntime());
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ActiveClientRuntimeAllowsOldKeyAckPacketsThatOnlyAcknowledgeOldKeyPackets()
    {
        using QuicConnectionRuntime runtime = QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime();
        QuicRfc9001KeyPhaseTestSupport.ConfigureKeyPhaseDestinationConnectionId(runtime);
        QuicHandshakeFlowCoordinator peerCoordinator = QuicRfc9001KeyPhaseTestSupport.CreatePacketCoordinator(runtime);

        QuicTlsPacketProtectionMaterial currentOpenMaterial =
            runtime.TlsState.OneRttOpenPacketProtectionMaterial!.Value;
        KeyValuePair<QuicConnectionSentPacketKey, QuicConnectionSentPacket> oldKeyPacket = ReceiveApplicationPacketsAndSeedTrackedPacket(
            runtime,
            peerCoordinator,
            currentOpenMaterial,
            keyPhase: false,
            QuicRfc9001KeyPhaseTestSupport.CreatePingPayload(),
            observedAtTicks: 1);
        Assert.Equal(0U, oldKeyPacket.Value.OneRttKeyPhase);

        Assert.True(QuicRfc9001KeyPhaseTestSupport.TryInstallRuntimeOneRttKeyUpdate(runtime));
        QuicTlsPacketProtectionMaterial retainedOldOpenMaterial =
            runtime.TlsState.RetainedOldOneRttOpenPacketProtectionMaterial!.Value;
        KeyValuePair<QuicConnectionSentPacketKey, QuicConnectionSentPacket> newerKeyPacket = ReceiveApplicationPacketsAndSeedTrackedPacket(
            runtime,
            peerCoordinator,
            retainedOldOpenMaterial,
            keyPhase: false,
            QuicRfc9001KeyPhaseTestSupport.CreatePingPayload(),
            observedAtTicks: 10);
        Assert.Equal(1U, newerKeyPacket.Value.OneRttKeyPhase);

        byte[] oldKeyAckPacket = BuildProtectedApplicationPacket(
            runtime,
            retainedOldOpenMaterial,
            keyPhase: false,
            CreateAckPayload(oldKeyPacket.Key.PacketNumber));

        QuicConnectionTransitionResult result = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 20,
                QuicRfc9001KeyPhaseTestSupport.PacketPathIdentity,
                oldKeyAckPacket),
            nowTicks: 20);

        Assert.False(result.Effects.OfType<QuicConnectionNotifyStreamsOfTerminalStateEffect>().Any());
        Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
        Assert.Null(runtime.TerminalState);
        Assert.Null(runtime.TlsState.FatalAlertCode);
        Assert.False(runtime.SendRuntime.SentPackets.ContainsKey(oldKeyPacket.Key));
        Assert.True(runtime.SendRuntime.SentPackets.ContainsKey(newerKeyPacket.Key));
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ActiveClientRuntimeAllowsOldPhaseTwoAckPacketsThatAcknowledgePhaseThreePackets()
    {
        using QuicConnectionRuntime runtime = QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime();
        QuicRfc9001RepeatedKeyUpdateTestSupport.PrepareLocalPhaseThreeWithPhaseTwoRetained(runtime);

        QuicConnectionSentPacketKey currentPhasePacketKey = new(
            QuicPacketNumberSpace.ApplicationData,
            90);
        QuicRfc9001KeyUpdateRetentionTestSupport.SeedTrackedOneRttPacket(
            runtime,
            currentPhasePacketKey.PacketNumber,
            sentAtMicros: 900,
            keyPhase: runtime.TlsState.CurrentOneRttKeyPhase);

        QuicTlsPacketProtectionMaterial retainedPhaseTwoOpenMaterial =
            runtime.TlsState.RetainedOldOneRttOpenPacketProtectionMaterial!.Value;
        byte[] oldKeyAckPacket = BuildProtectedApplicationPacket(
            runtime,
            retainedPhaseTwoOpenMaterial,
            keyPhase: false,
            CreateAckPayload(currentPhasePacketKey.PacketNumber));

        QuicConnectionTransitionResult result = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 70_000,
                QuicRfc9001KeyPhaseTestSupport.PacketPathIdentity,
                oldKeyAckPacket),
            nowTicks: 70_000);

        Assert.True(result.StateChanged);
        Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
        Assert.Null(runtime.TerminalState);
        Assert.Null(runtime.TlsState.FatalAlertCode);
        Assert.False(runtime.SendRuntime.SentPackets.ContainsKey(currentPhasePacketKey));
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ActiveClientRuntimeAllowsOldPhaseTwoAckPacketsThatOnlyAcknowledgePhaseTwoPackets()
    {
        using QuicConnectionRuntime runtime = QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime();
        QuicRfc9001RepeatedKeyUpdateTestSupport.PrepareLocalPhaseThreeWithPhaseTwoRetained(runtime);

        QuicConnectionSentPacketKey oldPhasePacketKey = new(
            QuicPacketNumberSpace.ApplicationData,
            91);
        QuicConnectionSentPacketKey currentPhasePacketKey = new(
            QuicPacketNumberSpace.ApplicationData,
            92);
        QuicRfc9001KeyUpdateRetentionTestSupport.SeedTrackedOneRttPacket(
            runtime,
            oldPhasePacketKey.PacketNumber,
            sentAtMicros: 910,
            keyPhase: 2);
        QuicRfc9001KeyUpdateRetentionTestSupport.SeedTrackedOneRttPacket(
            runtime,
            currentPhasePacketKey.PacketNumber,
            sentAtMicros: 920,
            keyPhase: runtime.TlsState.CurrentOneRttKeyPhase);

        QuicTlsPacketProtectionMaterial retainedPhaseTwoOpenMaterial =
            runtime.TlsState.RetainedOldOneRttOpenPacketProtectionMaterial!.Value;
        byte[] oldKeyAckPacket = BuildProtectedApplicationPacket(
            runtime,
            retainedPhaseTwoOpenMaterial,
            keyPhase: false,
            CreateAckPayload(oldPhasePacketKey.PacketNumber));

        QuicConnectionTransitionResult result = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 80_000,
                QuicRfc9001KeyPhaseTestSupport.PacketPathIdentity,
                oldKeyAckPacket),
            nowTicks: 80_000);

        Assert.False(result.Effects.OfType<QuicConnectionNotifyStreamsOfTerminalStateEffect>().Any());
        Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
        Assert.Null(runtime.TerminalState);
        Assert.Null(runtime.TlsState.FatalAlertCode);
        Assert.False(runtime.SendRuntime.SentPackets.ContainsKey(oldPhasePacketKey));
        Assert.True(runtime.SendRuntime.SentPackets.ContainsKey(currentPhasePacketKey));
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ActiveClientRuntimeAllowsOldPhaseThreeAckPacketsThatAcknowledgePhaseFourPackets()
    {
        using QuicConnectionRuntime runtime = QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime();
        QuicRfc9001RepeatedKeyUpdateTestSupport.PrepareLocalPhaseFourWithPhaseThreeRetained(runtime);

        QuicConnectionSentPacketKey currentPhasePacketKey = new(
            QuicPacketNumberSpace.ApplicationData,
            190);
        QuicRfc9001KeyUpdateRetentionTestSupport.SeedTrackedOneRttPacket(
            runtime,
            currentPhasePacketKey.PacketNumber,
            sentAtMicros: 1_900,
            keyPhase: runtime.TlsState.CurrentOneRttKeyPhase);

        QuicTlsPacketProtectionMaterial retainedPhaseThreeOpenMaterial =
            runtime.TlsState.RetainedOldOneRttOpenPacketProtectionMaterial!.Value;
        byte[] oldKeyAckPacket = BuildProtectedApplicationPacket(
            runtime,
            retainedPhaseThreeOpenMaterial,
            keyPhase: true,
            CreateAckPayload(currentPhasePacketKey.PacketNumber));

        QuicConnectionTransitionResult result = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 90_000,
                QuicRfc9001KeyPhaseTestSupport.PacketPathIdentity,
                oldKeyAckPacket),
            nowTicks: 90_000);

        Assert.True(result.StateChanged);
        Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
        Assert.Null(runtime.TerminalState);
        Assert.Null(runtime.TlsState.FatalAlertCode);
        Assert.False(runtime.SendRuntime.SentPackets.ContainsKey(currentPhasePacketKey));
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ActiveClientRuntimeAllowsOldPhaseThreeAckPacketsThatOnlyAcknowledgePhaseThreePackets()
    {
        using QuicConnectionRuntime runtime = QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime();
        QuicRfc9001RepeatedKeyUpdateTestSupport.PrepareLocalPhaseFourWithPhaseThreeRetained(runtime);

        QuicConnectionSentPacketKey oldPhasePacketKey = new(
            QuicPacketNumberSpace.ApplicationData,
            191);
        QuicConnectionSentPacketKey currentPhasePacketKey = new(
            QuicPacketNumberSpace.ApplicationData,
            192);
        QuicRfc9001KeyUpdateRetentionTestSupport.SeedTrackedOneRttPacket(
            runtime,
            oldPhasePacketKey.PacketNumber,
            sentAtMicros: 1_910,
            keyPhase: 3);
        QuicRfc9001KeyUpdateRetentionTestSupport.SeedTrackedOneRttPacket(
            runtime,
            currentPhasePacketKey.PacketNumber,
            sentAtMicros: 1_920,
            keyPhase: runtime.TlsState.CurrentOneRttKeyPhase);

        QuicTlsPacketProtectionMaterial retainedPhaseThreeOpenMaterial =
            runtime.TlsState.RetainedOldOneRttOpenPacketProtectionMaterial!.Value;
        byte[] oldKeyAckPacket = BuildProtectedApplicationPacket(
            runtime,
            retainedPhaseThreeOpenMaterial,
            keyPhase: true,
            CreateAckPayload(oldPhasePacketKey.PacketNumber));

        QuicConnectionTransitionResult result = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 100_000,
                QuicRfc9001KeyPhaseTestSupport.PacketPathIdentity,
                oldKeyAckPacket),
            nowTicks: 100_000);

        Assert.False(result.Effects.OfType<QuicConnectionNotifyStreamsOfTerminalStateEffect>().Any());
        Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
        Assert.Null(runtime.TerminalState);
        Assert.Null(runtime.TlsState.FatalAlertCode);
        Assert.False(runtime.SendRuntime.SentPackets.ContainsKey(oldPhasePacketKey));
        Assert.True(runtime.SendRuntime.SentPackets.ContainsKey(currentPhasePacketKey));
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ActiveClientRuntimeAllowsOldPhaseFourAckPacketsThatAcknowledgePhaseFivePackets()
    {
        using QuicConnectionRuntime runtime = QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime();
        QuicRfc9001RepeatedKeyUpdateTestSupport.PrepareLocalPhaseFiveWithPhaseFourRetained(runtime);

        QuicConnectionSentPacketKey currentPhasePacketKey = new(
            QuicPacketNumberSpace.ApplicationData,
            290);
        QuicRfc9001KeyUpdateRetentionTestSupport.SeedTrackedOneRttPacket(
            runtime,
            currentPhasePacketKey.PacketNumber,
            sentAtMicros: 2_900,
            keyPhase: runtime.TlsState.CurrentOneRttKeyPhase);

        QuicTlsPacketProtectionMaterial retainedPhaseFourOpenMaterial =
            runtime.TlsState.RetainedOldOneRttOpenPacketProtectionMaterial!.Value;
        byte[] oldKeyAckPacket = BuildProtectedApplicationPacket(
            runtime,
            retainedPhaseFourOpenMaterial,
            keyPhase: false,
            CreateAckPayload(currentPhasePacketKey.PacketNumber));

        QuicConnectionTransitionResult result = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 120_000,
                QuicRfc9001KeyPhaseTestSupport.PacketPathIdentity,
                oldKeyAckPacket),
            nowTicks: 120_000);

        Assert.True(result.StateChanged);
        Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
        Assert.Null(runtime.TerminalState);
        Assert.Null(runtime.TlsState.FatalAlertCode);
        Assert.False(runtime.SendRuntime.SentPackets.ContainsKey(currentPhasePacketKey));
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ActiveClientRuntimeAllowsOldPhaseFourAckPacketsThatOnlyAcknowledgePhaseFourPackets()
    {
        using QuicConnectionRuntime runtime = QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime();
        QuicRfc9001RepeatedKeyUpdateTestSupport.PrepareLocalPhaseFiveWithPhaseFourRetained(runtime);

        QuicConnectionSentPacketKey oldPhasePacketKey = new(
            QuicPacketNumberSpace.ApplicationData,
            291);
        QuicConnectionSentPacketKey currentPhasePacketKey = new(
            QuicPacketNumberSpace.ApplicationData,
            292);
        QuicRfc9001KeyUpdateRetentionTestSupport.SeedTrackedOneRttPacket(
            runtime,
            oldPhasePacketKey.PacketNumber,
            sentAtMicros: 2_910,
            keyPhase: 4);
        QuicRfc9001KeyUpdateRetentionTestSupport.SeedTrackedOneRttPacket(
            runtime,
            currentPhasePacketKey.PacketNumber,
            sentAtMicros: 2_920,
            keyPhase: runtime.TlsState.CurrentOneRttKeyPhase);

        QuicTlsPacketProtectionMaterial retainedPhaseFourOpenMaterial =
            runtime.TlsState.RetainedOldOneRttOpenPacketProtectionMaterial!.Value;
        byte[] oldKeyAckPacket = BuildProtectedApplicationPacket(
            runtime,
            retainedPhaseFourOpenMaterial,
            keyPhase: false,
            CreateAckPayload(oldPhasePacketKey.PacketNumber));

        QuicConnectionTransitionResult result = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 130_000,
                QuicRfc9001KeyPhaseTestSupport.PacketPathIdentity,
                oldKeyAckPacket),
            nowTicks: 130_000);

        Assert.False(result.Effects.OfType<QuicConnectionNotifyStreamsOfTerminalStateEffect>().Any());
        Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
        Assert.Null(runtime.TerminalState);
        Assert.Null(runtime.TlsState.FatalAlertCode);
        Assert.False(runtime.SendRuntime.SentPackets.ContainsKey(oldPhasePacketKey));
        Assert.True(runtime.SendRuntime.SentPackets.ContainsKey(currentPhasePacketKey));
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Fuzz)]
    public void FuzzOldKeyAckPacketsThatAcknowledgeNewerKeyPackets_AreProcessedAcrossRepresentativePayloadSizes()
    {
        Random random = new(unchecked((int)0x9001_6204));

        for (int iteration = 0; iteration < 32; iteration++)
        {
            using QuicConnectionRuntime runtime = QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime();
            QuicRfc9001KeyPhaseTestSupport.ConfigureKeyPhaseDestinationConnectionId(runtime);
            QuicHandshakeFlowCoordinator peerCoordinator = QuicRfc9001KeyPhaseTestSupport.CreatePacketCoordinator(runtime);

            QuicTlsPacketProtectionMaterial currentOpenMaterial =
                runtime.TlsState.OneRttOpenPacketProtectionMaterial!.Value;
            _ = ReceiveApplicationPacketsAndSeedTrackedPacket(
                runtime,
                peerCoordinator,
                currentOpenMaterial,
                keyPhase: false,
                CreateAckElicitingPayload(random.Next(1, 96)),
                observedAtTicks: iteration * 30 + 1);

            Assert.True(QuicRfc9001KeyPhaseTestSupport.TryInstallRuntimeOneRttKeyUpdate(runtime));
            QuicTlsPacketProtectionMaterial retainedOldOpenMaterial =
                runtime.TlsState.RetainedOldOneRttOpenPacketProtectionMaterial!.Value;
            KeyValuePair<QuicConnectionSentPacketKey, QuicConnectionSentPacket> newerKeyPacket = ReceiveApplicationPacketsAndSeedTrackedPacket(
                runtime,
                peerCoordinator,
                retainedOldOpenMaterial,
                keyPhase: false,
                CreateAckElicitingPayload(random.Next(1, 96)),
                observedAtTicks: iteration * 30 + 10);

            byte[] oldKeyAckPacket = BuildProtectedApplicationPacket(
                runtime,
                retainedOldOpenMaterial,
                keyPhase: false,
                CreateAckPayload(
                    newerKeyPacket.Key.PacketNumber,
                    ackDelay: (ulong)random.Next(0, 64)));

            QuicConnectionTransitionResult result = runtime.Transition(
                new QuicConnectionPacketReceivedEvent(
                    ObservedAtTicks: iteration * 30 + 20,
                    QuicRfc9001KeyPhaseTestSupport.PacketPathIdentity,
                    oldKeyAckPacket),
                nowTicks: iteration * 30 + 20);

            Assert.True(result.StateChanged);
            Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
            Assert.Null(runtime.TerminalState);
            Assert.Null(runtime.TlsState.FatalAlertCode);
            Assert.False(runtime.SendRuntime.SentPackets.ContainsKey(newerKeyPacket.Key));
        }
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Fuzz)]
    public void FuzzOldPhaseTwoAckPacketsThatAcknowledgePhaseThreePackets_AreProcessedAcrossRepresentativePayloadSizes()
    {
        Random random = new(unchecked((int)0x9001_6234));

        for (int iteration = 0; iteration < 32; iteration++)
        {
            using QuicConnectionRuntime runtime = QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime();
            QuicRfc9001RepeatedKeyUpdateTestSupport.PrepareLocalPhaseThreeWithPhaseTwoRetained(runtime);

            ulong currentPhasePacketNumber = (ulong)(120 + iteration);
            QuicRfc9001KeyUpdateRetentionTestSupport.SeedTrackedOneRttPacket(
                runtime,
                currentPhasePacketNumber,
                sentAtMicros: (ulong)(1_200 + iteration),
                keyPhase: runtime.TlsState.CurrentOneRttKeyPhase);

            QuicTlsPacketProtectionMaterial retainedPhaseTwoOpenMaterial =
                runtime.TlsState.RetainedOldOneRttOpenPacketProtectionMaterial!.Value;
            byte[] oldKeyAckPacket = BuildProtectedApplicationPacket(
                runtime,
                retainedPhaseTwoOpenMaterial,
                keyPhase: false,
                CreateAckPayload(
                    currentPhasePacketNumber,
                    ackDelay: (ulong)random.Next(0, 64)));

            QuicConnectionTransitionResult result = runtime.Transition(
                new QuicConnectionPacketReceivedEvent(
                    ObservedAtTicks: 90_000 + iteration,
                    QuicRfc9001KeyPhaseTestSupport.PacketPathIdentity,
                    oldKeyAckPacket),
                nowTicks: 90_000 + iteration);

            Assert.True(result.StateChanged);
            Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
            Assert.Null(runtime.TerminalState);
            Assert.Null(runtime.TlsState.FatalAlertCode);
        }
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Fuzz)]
    public void FuzzOldPhaseThreeAckPacketsThatAcknowledgePhaseFourPackets_AreProcessedAcrossRepresentativePayloadSizes()
    {
        Random random = new(unchecked((int)0x9001_6244));

        for (int iteration = 0; iteration < 32; iteration++)
        {
            using QuicConnectionRuntime runtime = QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime();
            QuicRfc9001RepeatedKeyUpdateTestSupport.PrepareLocalPhaseFourWithPhaseThreeRetained(runtime);

            ulong currentPhasePacketNumber = (ulong)(220 + iteration);
            QuicRfc9001KeyUpdateRetentionTestSupport.SeedTrackedOneRttPacket(
                runtime,
                currentPhasePacketNumber,
                sentAtMicros: (ulong)(2_200 + iteration),
                keyPhase: runtime.TlsState.CurrentOneRttKeyPhase);

            QuicTlsPacketProtectionMaterial retainedPhaseThreeOpenMaterial =
                runtime.TlsState.RetainedOldOneRttOpenPacketProtectionMaterial!.Value;
            byte[] oldKeyAckPacket = BuildProtectedApplicationPacket(
                runtime,
                retainedPhaseThreeOpenMaterial,
                keyPhase: true,
                CreateAckPayload(
                    currentPhasePacketNumber,
                    ackDelay: (ulong)random.Next(0, 64)));

            QuicConnectionTransitionResult result = runtime.Transition(
                new QuicConnectionPacketReceivedEvent(
                    ObservedAtTicks: 110_000 + iteration,
                    QuicRfc9001KeyPhaseTestSupport.PacketPathIdentity,
                    oldKeyAckPacket),
                nowTicks: 110_000 + iteration);

            Assert.True(result.StateChanged);
            Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
            Assert.Null(runtime.TerminalState);
            Assert.Null(runtime.TlsState.FatalAlertCode);
        }
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Fuzz)]
    public void FuzzOldPhaseFourAckPacketsThatAcknowledgePhaseFivePackets_AreProcessedAcrossRepresentativePayloadSizes()
    {
        Random random = new(unchecked((int)0x9001_6254));

        for (int iteration = 0; iteration < 32; iteration++)
        {
            using QuicConnectionRuntime runtime = QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime();
            QuicRfc9001RepeatedKeyUpdateTestSupport.PrepareLocalPhaseFiveWithPhaseFourRetained(runtime);

            ulong currentPhasePacketNumber = (ulong)(320 + iteration);
            QuicRfc9001KeyUpdateRetentionTestSupport.SeedTrackedOneRttPacket(
                runtime,
                currentPhasePacketNumber,
                sentAtMicros: (ulong)(3_200 + iteration),
                keyPhase: runtime.TlsState.CurrentOneRttKeyPhase);

            QuicTlsPacketProtectionMaterial retainedPhaseFourOpenMaterial =
                runtime.TlsState.RetainedOldOneRttOpenPacketProtectionMaterial!.Value;
            byte[] oldKeyAckPacket = BuildProtectedApplicationPacket(
                runtime,
                retainedPhaseFourOpenMaterial,
                keyPhase: false,
                CreateAckPayload(
                    currentPhasePacketNumber,
                    ackDelay: (ulong)random.Next(0, 64)));

            QuicConnectionTransitionResult result = runtime.Transition(
                new QuicConnectionPacketReceivedEvent(
                    ObservedAtTicks: 140_000 + iteration,
                    QuicRfc9001KeyPhaseTestSupport.PacketPathIdentity,
                    oldKeyAckPacket),
                nowTicks: 140_000 + iteration);

            Assert.True(result.StateChanged);
            Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
            Assert.Null(runtime.TerminalState);
            Assert.Null(runtime.TlsState.FatalAlertCode);
        }
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Fuzz)]
    public void FuzzLaterOldKeyAckPacketsThatAcknowledgeNewerKeyPackets_AreProcessed()
    {
        Random random = new(unchecked((int)0x9001_6265));

        for (int iteration = 0; iteration < 16; iteration++)
        {
            uint targetPhase = (uint)random.Next(6, 25);
            using QuicConnectionRuntime runtime = QuicPostHandshakeTicketTestSupport.CreateFinishedClientRuntime();
            QuicRfc9001RepeatedKeyUpdateTestSupport.ConfigureRuntime(runtime);
            QuicRfc9001RepeatedKeyUpdateTestSupport.PrepareLocalPhaseWithPreviousRetained(
                runtime,
                targetPhase);

            ulong currentPhasePacketNumber = (ulong)(500 + iteration);
            QuicRfc9001KeyUpdateRetentionTestSupport.SeedTrackedOneRttPacket(
                runtime,
                currentPhasePacketNumber,
                sentAtMicros: (ulong)(5_000 + iteration),
                keyPhase: targetPhase);

            QuicTlsPacketProtectionMaterial retainedPreviousOpenMaterial =
                runtime.TlsState.RetainedOldOneRttOpenPacketProtectionMaterial!.Value;
            byte[] oldKeyAckPacket = BuildProtectedApplicationPacket(
                runtime,
                retainedPreviousOpenMaterial,
                keyPhase: ((targetPhase - 1U) & 1U) == 1U,
                CreateAckPayload(
                    currentPhasePacketNumber,
                    ackDelay: (ulong)random.Next(0, 64)));

            QuicConnectionTransitionResult result = runtime.Transition(
                new QuicConnectionPacketReceivedEvent(
                    ObservedAtTicks: 150_000 + iteration,
                    QuicRfc9001KeyPhaseTestSupport.PacketPathIdentity,
                    oldKeyAckPacket),
                nowTicks: 150_000 + iteration);

            Assert.True(result.StateChanged);
            Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
            Assert.Null(runtime.TerminalState);
            Assert.Null(runtime.TlsState.FatalAlertCode);
        }
    }

    private static void AssertRuntimeAllowsOldKeyAckPacketsThatAcknowledgeNewerKeyPackets(
        Func<QuicConnectionRuntime> runtimeFactory)
    {
        using QuicConnectionRuntime runtime = runtimeFactory();
        QuicRfc9001KeyPhaseTestSupport.ConfigureKeyPhaseDestinationConnectionId(runtime);
        MarkServerHandshakeDoneAsAlreadySent(runtime);
        QuicHandshakeFlowCoordinator peerCoordinator = QuicRfc9001KeyPhaseTestSupport.CreatePacketCoordinator(runtime);

        Assert.True(QuicRfc9001KeyPhaseTestSupport.TryInstallRuntimeOneRttKeyUpdate(runtime));
        QuicTlsPacketProtectionMaterial retainedOldOpenMaterial =
            runtime.TlsState.RetainedOldOneRttOpenPacketProtectionMaterial!.Value;
        KeyValuePair<QuicConnectionSentPacketKey, QuicConnectionSentPacket> newerKeyPacket = ReceiveApplicationPacketsAndSeedTrackedPacket(
            runtime,
            peerCoordinator,
            retainedOldOpenMaterial,
            keyPhase: false,
            QuicRfc9001KeyPhaseTestSupport.CreatePingPayload(),
            observedAtTicks: 1);

        Assert.Equal(QuicPacketNumberSpace.ApplicationData, newerKeyPacket.Key.PacketNumberSpace);
        Assert.Equal(1U, newerKeyPacket.Value.OneRttKeyPhase);

        byte[] oldKeyAckPacket = BuildProtectedApplicationPacket(
            runtime,
            retainedOldOpenMaterial,
            keyPhase: false,
            CreateAckPayload(newerKeyPacket.Key.PacketNumber));

        QuicConnectionTransitionResult result = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 2,
                QuicRfc9001KeyPhaseTestSupport.PacketPathIdentity,
                oldKeyAckPacket),
            nowTicks: 2);

        Assert.True(result.StateChanged);
        Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
        Assert.Null(runtime.TerminalState);
        Assert.Null(runtime.TlsState.FatalAlertCode);
        Assert.DoesNotContain(result.Effects, static effect => effect is QuicConnectionNotifyStreamsOfTerminalStateEffect);
        Assert.False(runtime.SendRuntime.SentPackets.ContainsKey(newerKeyPacket.Key));
    }

    private static KeyValuePair<QuicConnectionSentPacketKey, QuicConnectionSentPacket> ReceiveApplicationPacketsAndSeedTrackedPacket(
        QuicConnectionRuntime runtime,
        QuicHandshakeFlowCoordinator peerCoordinator,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        byte[] payload,
        long observedAtTicks)
    {
        List<QuicConnectionSendDatagramEffect> sendEffects = [];
        for (int packetIndex = 0; packetIndex < 4; packetIndex++)
        {
            byte[] protectedPacket = BuildProtectedApplicationPacket(peerCoordinator, material, keyPhase, payload);
            QuicConnectionTransitionResult result = runtime.Transition(
                new QuicConnectionPacketReceivedEvent(
                    ObservedAtTicks: observedAtTicks + packetIndex,
                    QuicRfc9001KeyPhaseTestSupport.PacketPathIdentity,
                    protectedPacket),
                nowTicks: observedAtTicks + packetIndex);

            sendEffects.AddRange(result.Effects.OfType<QuicConnectionSendDatagramEffect>());
        }

        Assert.NotEmpty(sendEffects);
        QuicConnectionSendDatagramEffect responseEffect = sendEffects[^1];
        QuicHandshakeFlowCoordinator responseCoordinator = new(runtime.CurrentPeerDestinationConnectionId);
        Assert.True(responseCoordinator.TryOpenProtectedApplicationDataPacket(
            responseEffect.Datagram.Span,
            runtime.TlsState.OneRttProtectPacketProtectionMaterial!.Value,
            out byte[] openedResponse,
            out int payloadOffset,
            out int payloadLength,
            out bool responseKeyPhase));
        Assert.Equal(runtime.TlsState.CurrentOneRttKeyPhaseBit, responseKeyPhase);
        Assert.True(QuicFrameCodec.TryParseAckFrame(
            openedResponse.AsSpan(payloadOffset, payloadLength),
            out _,
            out _));

        return SeedTrackedOneRttPacketForCurrentPhase(
            runtime,
            checked((ulong)Math.Max(0, observedAtTicks)));
    }

    private static KeyValuePair<QuicConnectionSentPacketKey, QuicConnectionSentPacket> SeedTrackedOneRttPacketForCurrentPhase(
        QuicConnectionRuntime runtime,
        ulong sentAtMicros)
    {
        ulong packetNumber = runtime.SendRuntime.SentPackets.Keys
            .Where(static key => key.PacketNumberSpace == QuicPacketNumberSpace.ApplicationData)
            .Select(static key => key.PacketNumber)
            .DefaultIfEmpty()
            .Max() + 1;

        QuicRfc9001KeyUpdateRetentionTestSupport.SeedTrackedOneRttPacket(
            runtime,
            packetNumber,
            sentAtMicros,
            runtime.TlsState.CurrentOneRttKeyPhase);

        return Assert.Single(
            runtime.SendRuntime.SentPackets,
            entry => entry.Key.PacketNumberSpace == QuicPacketNumberSpace.ApplicationData
                && entry.Key.PacketNumber == packetNumber);
    }

    private static byte[] BuildProtectedApplicationPacket(
        QuicHandshakeFlowCoordinator coordinator,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        byte[] payload)
    {
        Assert.True(coordinator.TryBuildProtectedApplicationDataPacket(
            payload,
            material,
            keyPhase,
            out byte[] protectedPacket));
        return protectedPacket;
    }

    private static byte[] BuildProtectedApplicationPacket(
        QuicConnectionRuntime runtime,
        QuicTlsPacketProtectionMaterial material,
        bool keyPhase,
        byte[] payload)
    {
        return BuildProtectedApplicationPacket(
            QuicRfc9001KeyPhaseTestSupport.CreatePacketCoordinator(runtime),
            material,
            keyPhase,
            payload);
    }

    private static byte[] CreateAckPayload(ulong largestAcknowledged, ulong ackDelay = 0)
    {
        byte[] payload = new byte[64];
        Assert.True(QuicFrameCodec.TryFormatAckFrame(
            new QuicAckFrame
            {
                FrameType = 0x02,
                LargestAcknowledged = largestAcknowledged,
                AckDelay = ackDelay,
                FirstAckRange = 0,
                AdditionalRanges = [],
            },
            payload,
            out int bytesWritten));
        Assert.True(bytesWritten > 0);
        if (bytesWritten < payload.Length)
        {
            payload.AsSpan(bytesWritten).Fill(0);
        }

        return payload;
    }

    private static byte[] CreateAckElicitingPayload(int payloadLength)
    {
        byte[] payload = new byte[payloadLength];
        Assert.True(QuicFrameCodec.TryFormatPingFrame(payload, out int bytesWritten));
        Assert.Equal(1, bytesWritten);
        return payload;
    }

    private static void MarkServerHandshakeDoneAsAlreadySent(QuicConnectionRuntime runtime)
    {
        if (runtime.TlsState.Role != QuicTlsRole.Server)
        {
            return;
        }

        runtime.MarkHandshakeDonePacketSentForTests();
    }
}
