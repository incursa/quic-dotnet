// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicPathMtuTestSupport;
using static Incursa.Quic.Tests.REQ_QUIC_RFC9000_S14P3_0001;

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-RFC9000-S14-0006")]
public sealed class REQ_QUIC_RFC9000_S14_0006
{
    [Theory]
    [InlineData(1200, 1200)]
    [InlineData(1201, 1201)]
    [InlineData(1300, 1300)]
    [InlineData(1472, 1472)]
    [InlineData(65527, 1472)]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ProbeRespectsPeerCeiling(int maximum, int expected)
    {
        using var runtime = CreateServer(out var peer);
        var parameters = Assert.IsType<QuicTransportParameters>(runtime.TlsState.StagedPeerTransportParameters);
        parameters.MaxUdpPayloadSize = (ulong)maximum;
        Assert.True(runtime.TlsState.TryCommitPeerTransportParameters(parameters));
        runtime.TrackApplicationPacket(Reserve(runtime), new byte[100], streamId: 0);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, 2);
        var due = runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.PathMtuProbe);
        if (maximum == 1200)
        {
            Assert.Null(due);
        }
        else
        {
            long ticks = Assert.IsType<long>(due);
            var sent = Fire(runtime, QuicConnectionTimerKind.PathMtuProbe, ticks);
            var probe = Assert.Single(sent.Effects.OfType<QuicConnectionSendDatagramEffect>());
            Assert.Equal(expected, probe.Datagram.Length);
            AcknowledgeOutstandingApplicationPackets(runtime, peer, ticks + 1);
        }

        Assert.Equal((ulong)expected, runtime.ActivePath!.Value.MaximumDatagramSizeState.MaximumDatagramSizeBytes);
        Assert.False(runtime.ActivePath.Value.MaximumDatagramSizeState.CanSend((ulong)expected + 1, isProbePacket: false));
    }

    [Theory]
    [InlineData(1200)]
    [InlineData(1201)]
    [InlineData(1300)]
    [Requirement("REQ-QUIC-RFC9000-S14P2-0002")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task OrdinaryDataFitsPeerCeiling(int maximum)
    {
        const int size = 4096;
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(
            connectionSendLimit: size, localBidirectionalSendLimit: size, peerMaxStreamDataBidiRemote: size);
        runtime.TlsState.PeerTransportParameters!.MaxUdpPayloadSize = (ulong)maximum;
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize((ulong)maximum));
        var lengths = new List<int>();
        runtime.SetLocalApiEventDispatcher(evt =>
        {
            var result = runtime.Transition(evt, 20);
            lengths.AddRange(result.Effects.OfType<QuicConnectionSendDatagramEffect>().Select(e => e.Datagram.Length));
            return true;
        });
        await using var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        lengths.Clear();
        await stream.WriteAsync(new byte[size]).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(lengths.Count > 1);
        Assert.All(lengths, length => Assert.InRange(length, 1, maximum));
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot((ulong)stream.Id, out var snapshot));
        Assert.Equal((ulong)size, snapshot.UniqueBytesSent);
    }
}
