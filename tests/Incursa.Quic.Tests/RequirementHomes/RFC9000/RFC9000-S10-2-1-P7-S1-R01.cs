// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

/// <workbench-requirements generated="true" source="workbench quality sync">
///   <workbench-requirement requirementId="RFC9000-S10-2-1-P7-S1-R01">An endpoint in the closing state MUST either discard packets received from an unvalidated address or limit the cumulative size of packets it sends to an unvalidated address to three times the size of packets it receives from that address.</workbench-requirement>
/// </workbench-requirements>
[Requirement("RFC9000-S10-2-1-P7-S1-R01")]
public sealed class REQ_QUIC_RFC9000_0583
{
    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ClosingRuntimeRepliesToAttributedPacketsAndStaysWithinTheThreeToOneBudget()
    {
        QuicConnectionRuntime runtime = CreateRuntime();
        QuicProtectedCloseTestSupport.Configure(runtime);
        QuicConnectionPathIdentity path = new("203.0.113.10", RemotePort: 443);
        const int receivedPayloadBytes = 8_000;

        Assert.True(runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 0,
                path,
                new byte[receivedPayloadBytes]),
            nowTicks: 0).StateChanged);

        Assert.True(runtime.ActivePath.HasValue);
        Assert.False(runtime.ActivePath.Value.AmplificationState.IsAddressValidated);
        Assert.False(runtime.HasValidatedPath);
        ulong sentBeforeClose = runtime.ActivePath.Value.AmplificationState.SentPayloadBytes;
        Assert.Equal((ulong)receivedPayloadBytes, runtime.ActivePath.Value.AmplificationState.ReceivedPayloadBytes);

        QuicConnectionCloseMetadata closeMetadata = new(
            TransportErrorCode: QuicTransportErrorCode.ProtocolViolation,
            ApplicationErrorCode: null,
            TriggeringFrameType: 0x1c,
            ReasonPhrase: "closing");

        QuicConnectionTransitionResult closeResult = runtime.Transition(
            new QuicConnectionLocalCloseRequestedEvent(
                ObservedAtTicks: 1,
                closeMetadata),
            nowTicks: 1);

        QuicConnectionSendDatagramEffect initial = Assert.IsType<QuicConnectionSendDatagramEffect>(
            Assert.Single(closeResult.Effects, effect => effect is QuicConnectionSendDatagramEffect));
        Assert.Equal(path, initial.PathIdentity);
        ulong sentAfterClose = sentBeforeClose + (ulong)initial.Datagram.Length;
        Assert.Equal(sentAfterClose, runtime.ActivePath.Value.AmplificationState.SentPayloadBytes);

        QuicConnectionTransitionResult result = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 2,
                path,
                new byte[receivedPayloadBytes]),
            nowTicks: 2);

        QuicConnectionSendDatagramEffect reply = Assert.IsType<QuicConnectionSendDatagramEffect>(
            Assert.Single(result.Effects, effect => effect is QuicConnectionSendDatagramEffect));
        Assert.Equal(path, reply.PathIdentity);
        Assert.Equal(path, runtime.ActivePath!.Value.Identity);
        Assert.Equal(QuicConnectionPhase.Closing, runtime.Phase);
        Assert.Equal(QuicConnectionSendingMode.CloseOnly, runtime.SendingMode);
        Assert.False(runtime.CanSendOrdinaryPackets);
        Assert.True(runtime.ActivePath.HasValue);
        Assert.False(runtime.ActivePath.Value.AmplificationState.IsAddressValidated);
        Assert.False(runtime.HasValidatedPath);
        Assert.Equal((ulong)(receivedPayloadBytes * 2), runtime.ActivePath.Value.AmplificationState.ReceivedPayloadBytes);
        Assert.Equal(sentAfterClose + (ulong)reply.Datagram.Length, runtime.ActivePath.Value.AmplificationState.SentPayloadBytes);
        Assert.True(runtime.ActivePath.Value.AmplificationState.SentPayloadBytes <= runtime.ActivePath.Value.AmplificationState.ReceivedPayloadBytes * 3UL);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ClosingRuntimeSuppressesRepliesWhenTheClosePacketWouldExceedTheReplyBudget()
    {
        QuicConnectionRuntime runtime = CreateRuntime();
        QuicConnectionPathIdentity path = new("203.0.113.10", RemotePort: 443);
        const int receivedPayloadBytes = 1;

        Assert.True(runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 0,
                path,
                new byte[receivedPayloadBytes]),
            nowTicks: 0).StateChanged);

        Assert.True(runtime.ActivePath.HasValue);
        Assert.False(runtime.ActivePath.Value.AmplificationState.IsAddressValidated);
        Assert.False(runtime.HasValidatedPath);
        ulong sentBeforeClose = runtime.ActivePath.Value.AmplificationState.SentPayloadBytes;
        Assert.Equal((ulong)receivedPayloadBytes, runtime.ActivePath.Value.AmplificationState.ReceivedPayloadBytes);

        QuicConnectionCloseMetadata closeMetadata = new(
            TransportErrorCode: QuicTransportErrorCode.ProtocolViolation,
            ApplicationErrorCode: null,
            TriggeringFrameType: 0x1c,
            ReasonPhrase: "closing");

        QuicConnectionTransitionResult closeResult = runtime.Transition(
            new QuicConnectionLocalCloseRequestedEvent(
                ObservedAtTicks: 1,
                closeMetadata),
            nowTicks: 1);

        Assert.Equal(QuicConnectionPhase.Closing, runtime.Phase);
        Assert.Equal(QuicConnectionSendingMode.CloseOnly, runtime.SendingMode);
        Assert.DoesNotContain(closeResult.Effects, effect => effect is QuicConnectionSendDatagramEffect);
        Assert.Equal(sentBeforeClose, runtime.ActivePath.Value.AmplificationState.SentPayloadBytes);

        QuicConnectionTransitionResult result = runtime.Transition(
            new QuicConnectionPacketReceivedEvent(
                ObservedAtTicks: 2,
                path,
                new byte[receivedPayloadBytes]),
            nowTicks: 2);

        Assert.Equal(QuicConnectionPhase.Closing, runtime.Phase);
        Assert.Equal(QuicConnectionSendingMode.CloseOnly, runtime.SendingMode);
        Assert.DoesNotContain(result.Effects, effect => effect is QuicConnectionSendDatagramEffect);
        Assert.True(runtime.ActivePath.HasValue);
        Assert.False(runtime.ActivePath.Value.IsValidated);
        Assert.False(runtime.ActivePath.Value.AmplificationState.IsAddressValidated);
        Assert.False(runtime.HasValidatedPath);
        Assert.Equal((ulong)(receivedPayloadBytes * 2), runtime.ActivePath.Value.AmplificationState.ReceivedPayloadBytes);
        Assert.Equal(sentBeforeClose, runtime.ActivePath.Value.AmplificationState.SentPayloadBytes);
    }

    [Fact]
    [Requirement("RFC9000-S10-2-1-P7-S1-R01")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Fuzz_ClosingRuntimeKeepsUnvalidatedAddressRepliesWithinThreeToOneBudget()
    {
        int[] receivedPayloadSizes = [1, 2, 16, 1200, 8000];

        foreach (int receivedPayloadBytes in receivedPayloadSizes)
        {
            QuicConnectionRuntime runtime = CreateRuntime();
            QuicConnectionPathIdentity path = new("203.0.113.10", RemotePort: 443);

            Assert.True(runtime.Transition(
                new QuicConnectionPacketReceivedEvent(
                    ObservedAtTicks: 0,
                    path,
                    new byte[receivedPayloadBytes]),
                nowTicks: 0).StateChanged);

            Assert.True(runtime.ActivePath.HasValue);
            Assert.False(runtime.ActivePath.Value.AmplificationState.IsAddressValidated);
            Assert.False(runtime.HasValidatedPath);

            QuicConnectionCloseMetadata closeMetadata = new(
                TransportErrorCode: QuicTransportErrorCode.ProtocolViolation,
                ApplicationErrorCode: null,
                TriggeringFrameType: 0x1c,
                ReasonPhrase: "closing");

            runtime.Transition(
                new QuicConnectionLocalCloseRequestedEvent(
                    ObservedAtTicks: 1,
                    closeMetadata),
                nowTicks: 1);

            QuicConnectionTransitionResult replyResult = runtime.Transition(
                new QuicConnectionPacketReceivedEvent(
                    ObservedAtTicks: 2,
                    path,
                    new byte[receivedPayloadBytes]),
                nowTicks: 2);

            Assert.Equal(QuicConnectionPhase.Closing, runtime.Phase);
            Assert.Equal(QuicConnectionSendingMode.CloseOnly, runtime.SendingMode);
            Assert.True(runtime.ActivePath.HasValue);
            Assert.False(runtime.ActivePath.Value.AmplificationState.IsAddressValidated);
            Assert.False(runtime.HasValidatedPath);
            Assert.Equal((ulong)(receivedPayloadBytes * 2), runtime.ActivePath.Value.AmplificationState.ReceivedPayloadBytes);
            Assert.True(
                runtime.ActivePath.Value.AmplificationState.SentPayloadBytes
                <= runtime.ActivePath.Value.AmplificationState.ReceivedPayloadBytes * 3UL);

            foreach (QuicConnectionSendDatagramEffect send in replyResult.Effects.OfType<QuicConnectionSendDatagramEffect>())
            {
                Assert.Equal(path, send.PathIdentity);
            }
        }
    }

    [Theory]
    [InlineData("203.0.113.11", 443, "192.0.2.1")]
    [InlineData("203.0.113.10", 8443, "192.0.2.1")]
    [InlineData("203.0.113.10", 443, "192.0.2.2")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ClosingDiscardsChangedPathsBeforeMigration(string address, int port, string localAddress)
    {
        using QuicConnectionRuntime runtime = CreateRuntime();
        QuicProtectedCloseTestSupport.Configure(runtime);
        QuicConnectionPathIdentity original = new("203.0.113.10", "192.0.2.1", 443);
        Receive(runtime, original, 1200, 0);
        Close(runtime);
        QuicConnectionActivePathRecord retained = runtime.ActivePath!.Value;
        long deadline = runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.CloseLifetime)!.Value;

        QuicConnectionTransitionResult result = Receive(runtime, new(address, localAddress, port), 1200, 3);

        Assert.Empty(result.Effects);
        Assert.False(result.StateChanged);
        Assert.Empty(runtime.CandidatePaths);
        Assert.Equal(retained, runtime.ActivePath);
        Assert.Equal(deadline, runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.CloseLifetime));
        Assert.Equal(QuicConnectionPhase.Closing, runtime.Phase);
        Assert.Single(Receive(runtime, original, 1200, 4).Effects.OfType<QuicConnectionSendDatagramEffect>());
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ClosingIgnoresPendingValidationTraffic()
    {
        using QuicConnectionRuntime runtime = CreateRuntime();
        QuicConnectionPathIdentity original = new("203.0.113.10", RemotePort: 443);
        QuicConnectionPathIdentity other = original with { RemotePort = 8443 };
        Receive(runtime, original, 1200, 0);
        Receive(runtime, other, 1200, 1);
        QuicConnectionCandidatePathRecord candidate = runtime.CandidatePaths[other];
        Assert.False(candidate.Validation.IsValidated);
        Close(runtime);
        Assert.Empty(runtime.CandidatePaths);
        QuicConnectionActivePathRecord retained = runtime.ActivePath!.Value;

        Assert.Empty(Receive(runtime, other, 1200, 3).Effects);
        Assert.Empty(runtime.CandidatePaths);
        Assert.Null(runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.PathValidation));
        Assert.Equal(retained, runtime.ActivePath);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ClosingChargesOnlyTheFirstPathWhenNoPathWasRetained()
    {
        using QuicConnectionRuntime runtime = CreateRuntime();
        QuicProtectedCloseTestSupport.Configure(runtime);
        QuicConnectionPathIdentity first = new("203.0.113.10", RemotePort: 443);
        Close(runtime);
        Assert.Null(runtime.ActivePath);
        Assert.Empty(Receive(runtime, first, 1, 3).Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.Empty(Receive(runtime, first with { RemotePort = 8443 }, 8000, 4).Effects);
        Assert.Equal(3UL, runtime.ActivePath!.Value.AmplificationState.RemainingSendBudget);
        QuicConnectionSendDatagramEffect send = Assert.Single(
            Receive(runtime, first, 1200, 5).Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.Equal(first, send.PathIdentity);
        Assert.Equal((ulong)send.Datagram.Length, runtime.ActivePath.Value.AmplificationState.SentPayloadBytes);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Fuzz_ClosingAccountsForEachEmittedByteAcrossMixedPaths()
    {
        using QuicConnectionRuntime runtime = CreateRuntime();
        QuicProtectedCloseTestSupport.Configure(runtime);
        QuicConnectionPathIdentity original = new("203.0.113.10", RemotePort: 443);
        Receive(runtime, original, 1, 0);
        Close(runtime);
        ulong received = 1;
        ulong sent = 0;
        Random random = new(9000);
        for (int i = 0; i < 128; i++)
        {
            bool samePath = random.Next(3) != 0;
            QuicConnectionPathIdentity path = samePath ? original : original with { RemotePort = random.Next(1024, 65536) };
            int length = random.Next(4) == 0 ? 1200 : random.Next(1, 17);
            QuicConnectionTransitionResult result = Receive(runtime, path, length, i + 3);
            if (samePath)
            {
                received += (ulong)length;
            }
            else
            {
                Assert.Empty(result.Effects);
            }

            foreach (QuicConnectionSendDatagramEffect effect in result.Effects.OfType<QuicConnectionSendDatagramEffect>())
            {
                Assert.Equal(original, effect.PathIdentity);
                sent += (ulong)effect.Datagram.Length;
            }

            QuicConnectionPathAmplificationState budget = runtime.ActivePath!.Value.AmplificationState;
            Assert.Equal(received, budget.ReceivedPayloadBytes);
            Assert.Equal(sent, budget.SentPayloadBytes);
            Assert.True(sent <= 3 * received);
            Assert.Empty(runtime.CandidatePaths);
        }

        Assert.True(sent > 0);
    }

    private static QuicConnectionTransitionResult Receive(
        QuicConnectionRuntime runtime,
        QuicConnectionPathIdentity path,
        int length,
        long ticks)
        => runtime.Transition(new QuicConnectionPacketReceivedEvent(ticks, path, new byte[length]), ticks);

    private static void Close(QuicConnectionRuntime runtime)
    {
        QuicConnectionCloseMetadata close = new(QuicTransportErrorCode.ProtocolViolation, null, 0x1c, "closing");
        runtime.Transition(new QuicConnectionLocalCloseRequestedEvent(2, close), nowTicks: 2);
        Assert.Equal(QuicConnectionPhase.Closing, runtime.Phase);
    }

    private static QuicConnectionRuntime CreateRuntime()
    {
        byte[] localHandshakePrivateKey = new byte[32];
        localHandshakePrivateKey[^1] = 0x11;

        QuicConnectionRuntime runtime = new(
            QuicConnectionStreamStateTestHelpers.CreateState(),
            tlsRole: QuicTlsRole.Server,
            localHandshakePrivateKey: localHandshakePrivateKey);

        Assert.True(runtime.TrySetHandshakeDestinationConnectionId(QuicS17P2P2TestSupport.InitialDestinationConnectionId));
        Assert.True(runtime.TrySetHandshakeSourceConnectionId(QuicS17P2P2TestSupport.InitialSourceConnectionId));

        return runtime;
    }
}
