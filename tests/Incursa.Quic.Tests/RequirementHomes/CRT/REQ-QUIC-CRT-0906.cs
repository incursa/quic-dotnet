// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Net.Sockets;
using Support = Incursa.Quic.Tests.QuicS8P2PathValidationTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0906
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0904")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void PacketInformationClassifiesOnlyMessageSize()
    {
        foreach (var error in new[] { SocketError.MessageSize, SocketError.NoBufferSpaceAvailable, SocketError.InvalidArgument })
        {
            int native = new SocketException((int)error).NativeErrorCode;
            Assert.Equal(error == SocketError.MessageSize, QuicSocketPacketInformationSender.IsMessageSizeError(native));
        }

        Assert.False(QuicSocketPacketInformationSender.IsMessageSizeError(0));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0912")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void SegmentedFailureRequiresIndividualEvidence()
    {
        List<int> attempts = [];
        using var host = QuicListenerHostSendResilienceTests.CreateHost((bytes, _) =>
        {
            attempts.Add(bytes.Length);
            return attempts.Count == 1 ? throw new SocketException((int)SocketError.MessageSize) : bytes.Length;
        });
        var path = QuicListenerHostSendResilienceTests.CreateDatagramEffect(host).PathIdentity;
        const int size = QuicSocketUdpSegmentation.SegmentSize;
        byte[] batch = new byte[2 * size];
        var destination = new IPEndPoint(IPAddress.Loopback, 44321).Serialize();
        host.RetrySizeRejectedBatch(new QuicConnectionHandle(1), 0, destination, null,
        [
            new(path, batch.AsMemory(0, size), QuicEcnMarking.NotEct),
            new(path, batch.AsMemory(size), QuicEcnMarking.NotEct),
        ]);
        Assert.Equal(new[] { size, size }, attempts);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0906")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task RouteToSendingOwner()
    {
        var clock = new FakeMonotonicClock(40);
        using var first = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath();
        using var second = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath();
        Assert.True(first.TrySetActivePathMaximumDatagramSize(1472));
        Assert.True(second.TrySetActivePathMaximumDatagramSize(1472));
        await using var endpoint = new QuicConnectionRuntimeEndpoint(1, clock);
        var owner = endpoint.Host.AllocateConnectionHandle();
        var other = endpoint.Host.AllocateConnectionHandle();
        Assert.True(endpoint.TryRegisterConnection(owner, first));
        Assert.True(endpoint.TryRegisterConnection(other, second));
        var update = new QuicConnectionSendDatagramUpdate(first.ActivePath!.Value.Identity, new byte[1452], QuicEcnMarking.NotEct);
        endpoint.ReportLocalDatagramSizeRejection(null, update);
        endpoint.ReportLocalDatagramSizeRejection(owner, update);
        var observed = new TaskCompletionSource<QuicConnectionHandle>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stopping = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var run = endpoint.RunAsync((handle, _, transition) =>
        {
            if (transition.EventKind == QuicConnectionEventKind.LocalDatagramSizeRejected)
            {
                observed.TrySetResult(handle);
            }
        }, cancellationToken: stopping.Token);
        Assert.Equal(owner, await observed.Task.WaitAsync(stopping.Token));
        await stopping.CancelAsync();
        try
        {
            await run;
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested)
        {
        }

        Assert.Equal(1200UL, first.ActivePath!.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
        Assert.Equal(1472UL, second.ActivePath!.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
    }

    [Theory]
    [InlineData(-1, false)]
    [InlineData(0, false)]
    [InlineData(1201, true)]
    [InlineData(1449, true)]
    [InlineData(1450, true)]
    [InlineData(1451, false)]
    [InlineData(int.MaxValue, false)]
    [Requirement("REQ-QUIC-CRT-0908")]
    [Requirement("REQ-QUIC-CRT-0909")]
    [Requirement("REQ-QUIC-CRT-0911")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void LocalDatagramSizeRejectionRespectsConfirmedRange(int length, bool applies)
    {
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath();
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(1450));
        var path = runtime.ActivePath!.Value.Identity;
        runtime.TrackApplicationPacket(12, new byte[400], streamId: 0);
        var controller = runtime.SendRuntime.FlowController.CongestionControlState;
        ulong flight = controller.BytesInFlightBytes;
        ulong window = controller.CongestionWindowBytes;
        Assert.NotEqual(0UL, flight);
        var feedback = new QuicConnectionLocalDatagramSizeRejectedEvent(20, path, length);
        var result = runtime.Transition(feedback, nowTicks: 20);
        Assert.Equal(applies, result.StateChanged);
        Assert.Equal(flight, controller.BytesInFlightBytes);
        Assert.Equal(window, controller.CongestionWindowBytes);
        Assert.Equal(applies, runtime.ActivePath.Value.MaximumDatagramSizeState.IsProvisional);
        ulong expected = applies ? 1200UL : 1450UL;
        Assert.Equal(expected, runtime.ActivePath.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
        Assert.Equal(expected, runtime.SendRuntime.FlowController.CongestionControlState.MaxDatagramSizeBytes);
        Assert.False(runtime.Transition(feedback, nowTicks: 21).StateChanged);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0907")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void LocalDatagramSizeRejectionIgnoresOtherPathsAndTerminalConnections()
    {
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath();
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(1450));
        var path = runtime.ActivePath!.Value.Identity;
        var feedback = new QuicConnectionLocalDatagramSizeRejectedEvent(20, path, 1450);
        long stale = runtime.ActivePath.Value.ActivatedAtTicks - 1;
        Assert.False(runtime.Transition(feedback with { ObservedAtTicks = stale }, 20).StateChanged);
        var other = path with { RemotePort = path.RemotePort == 443 ? 444 : 443 };
        Assert.False(runtime.Transition(feedback with { PathIdentity = other }, nowTicks: 20).StateChanged);
        Assert.Equal(1450UL, runtime.ActivePath.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);

        var close = new QuicConnectionCloseMetadata(
            TransportErrorCode: QuicTransportErrorCode.ProtocolViolation,
            ApplicationErrorCode: null,
            TriggeringFrameType: 0x1c,
            ReasonPhrase: null);
        runtime.Transition(new QuicConnectionLocalCloseRequestedEvent(21, close), nowTicks: 21);
        Assert.NotNull(runtime.TerminalState);
        Assert.False(runtime.Transition(feedback, nowTicks: 22).StateChanged);
        Assert.Equal(1450UL, runtime.ActivePath.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0909")]
    [Requirement("REQ-QUIC-CRT-0913")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void LocalDatagramSizeRejectionFuzzesPathAndCeiling()
    {
        var path = new QuicConnectionPathIdentity("203.0.113.10", RemotePort: 443);
        using var runtime = QuicPathMigrationRecoveryTestSupport.CreateRuntimeWithConfirmedHandshakeAndActivePath(path, new Diagnostics());
        var alternate = path with { LocalPort = path.LocalPort == 12345 ? 12346 : 12345 };
        Random random = new(353);
        for (int i = 0; i < 256; i++)
        {
            int maximum = random.Next(1200, 1473);
            Assert.True(runtime.TrySetActivePathMaximumDatagramSize((ulong)maximum));
            int length = random.Next(1201, 1500);
            var selected = i % 3 == 0 ? alternate : path;
            var rejected = new QuicConnectionLocalDatagramSizeRejectedEvent(100 + i, selected, length);
            bool applies = selected == path && length > 1200 && length <= maximum;
            var result = runtime.Transition(rejected, nowTicks: 100 + i);
            Assert.Equal(applies, result.StateChanged);
            var changes = result.Effects.OfType<QuicConnectionEmitDiagnosticEffect>()
                .Select(effect => effect.Diagnostic).Where(d => d.Name == "pmtu-updated").ToArray();
            if (applies)
            {
                var change = Assert.Single(changes);
                Assert.Equal(path, change.PathIdentity);
                Assert.Equal(1200UL, change.MaximumDatagramSizeBytes);
                Assert.True(change.IsProvisional);
            }
            else
            {
                Assert.Empty(changes);
            }

            var duplicate = runtime.Transition(rejected, nowTicks: 100 + i);
            Assert.False(duplicate.StateChanged);
            Assert.DoesNotContain(duplicate.Effects.OfType<QuicConnectionEmitDiagnosticEffect>(), e => e.Diagnostic.Name == "pmtu-updated");
            ulong expected = applies ? 1200UL : (ulong)maximum;
            Assert.Equal(expected, runtime.ActivePath!.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
            Assert.Equal(expected, runtime.SendRuntime.FlowController.CongestionControlState.MaxDatagramSizeBytes);
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(1199)]
    [InlineData(1200)]
    [Requirement("REQ-QUIC-CRT-0910")]
    [Requirement("RFC9000-S14-2-P4-S1-R01")]
    [Requirement("RFC9000-S14-2-P4-S2-R01")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void MinimumRejectionDiscardsOnlyAffectedConnection(int size)
    {
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(
            maximumRecentlyValidatedPaths: 1);
        var failed = runtime.ActivePath!.Value.Identity;
        Assert.Equal(failed, Assert.Single(runtime.RecentlyValidatedPaths).Key);
        var rejection = new QuicConnectionLocalDatagramSizeRejectedEvent(20, failed, size);
        var result = runtime.Transition(rejection, 20);
        Assert.Equal(QuicConnectionPhase.Discarded, runtime.Phase);
        Assert.Equal(QuicTransportErrorCode.NoViablePath, runtime.TerminalState!.Value.Close.TransportErrorCode);
        Assert.Empty(result.Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.Single(result.Effects.OfType<QuicConnectionDiscardConnectionStateEffect>());
        Assert.False(runtime.Transition(rejection, 21).StateChanged);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0910")]
    [Requirement("RFC9000-S14-2-P4-S1-R01")]
    [Requirement("RFC9000-S14-2-P4-S2-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void MinimumRejectionUsesValidatedFallback()
    {
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath();
        var original = runtime.ActivePath!.Value.Identity;
        var candidate = new QuicConnectionPathIdentity("203.0.113.119", RemotePort: 443);
        Support.StartCandidatePath(runtime, candidate, 20);
        var response = runtime.CandidatePaths[candidate].Validation.ChallengePayload.ToArray();
        Support.ReceiveProtectedPathResponse(runtime, candidate, response, 0x61, 21);
        Assert.Equal(candidate, runtime.ActivePath!.Value.Identity);
        var rejected = new QuicConnectionLocalDatagramSizeRejectedEvent(22, candidate, 1200);
        var result = runtime.Transition(rejected, 22);
        Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
        Assert.Equal(original, runtime.ActivePath!.Value.Identity);
        Assert.Equal(original, Assert.Single(result.Effects.OfType<QuicConnectionPromoteActivePathEffect>()).PathIdentity);
        Assert.DoesNotContain(candidate, runtime.RecentlyValidatedPaths.Keys);
        Assert.False(runtime.Transition(rejected, 23).StateChanged);
    }

    private sealed class Diagnostics : IQuicDiagnosticsSink
    {
        public bool IsEnabled => true;

        public void Emit(QuicDiagnosticEvent diagnosticEvent) => Assert.Fail("The connection must return a diagnostic effect to its owner.");
    }
}
