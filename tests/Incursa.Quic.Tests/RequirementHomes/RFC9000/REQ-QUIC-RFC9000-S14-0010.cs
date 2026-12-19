// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicPathMtuTestSupport;
using static Incursa.Quic.Tests.REQ_QUIC_RFC9000_S14P3_0001;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_RFC9000_S14_0010
{
    private const QuicConnectionTimerKind Discovery = QuicConnectionTimerKind.PathMtuProbe;
    private static readonly byte[] Destination = [0x51, 0x52, 0x53, 0x54];

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("REQ-QUIC-RFC9000-S14-0010")]
    [Requirement("REQ-QUIC-RFC9000-S14-0011")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void OversizeDatagramKeepsRoute(bool longHeader)
    {
        using var runtime = QuicPathMigrationRecoveryTestSupport.CreateRuntimeWithActivePath(QuicS14P2P1TestSupport.Path);
        using var endpoint = new QuicConnectionRuntimeEndpoint(2);
        var handle = Register(endpoint, runtime, 1200);
        ulong sequence = runtime.TransitionSequence;
        var rejected = endpoint.ReceiveDatagram(Build(1201, longHeader), QuicS14P2P1TestSupport.Path);
        Assert.Equal(QuicConnectionIngressDisposition.Dropped, rejected.Disposition);
        Assert.Equal(handle, rejected.Handle);
        Assert.Null(runtime.TerminalState);
        Assert.Equal(sequence, runtime.TransitionSequence);
        var accepted = endpoint.ReceiveDatagram(Build(1200, longHeader), QuicS14P2P1TestSupport.Path);
        Assert.Equal(QuicConnectionIngressDisposition.RoutedToConnection, accepted.Disposition);
        Assert.Equal(handle, accepted.Handle);
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-RFC9000-S14-0010")]
    [Requirement("REQ-QUIC-RFC9000-S14-0011")]
    [Requirement("REQ-QUIC-RFC9000-S14-0002")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void CoalescingDoesNotBypassTheReceiveLimit()
    {
        using var runtime = QuicPathMigrationRecoveryTestSupport.CreateRuntimeWithActivePath(QuicS14P2P1TestSupport.Path);
        using var endpoint = new QuicConnectionRuntimeEndpoint(2);
        var handle = Register(endpoint, runtime, 1200);
        byte[] first = Build(1180, true);
        byte[] second = Build(21, false);
        byte[] joined = [.. first, .. second];
        var result = endpoint.ReceiveDatagram(joined, QuicS14P2P1TestSupport.Path);
        Assert.Equal(QuicConnectionIngressDisposition.Dropped, result.Disposition);
        Assert.Equal(handle, result.Handle);
        Assert.Null(runtime.TerminalState);
        Assert.True(endpoint.ReceiveDatagram(first, QuicS14P2P1TestSupport.Path).RoutedToConnection);
    }

    [Fact]
    [Requirement("REQ-QUIC-RFC9000-S14-0010")]
    [Requirement("REQ-QUIC-RFC9000-S14-0011")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ChangedRouteLimitTakesEffectWithoutClosing()
    {
        using var runtime = QuicPathMigrationRecoveryTestSupport.CreateRuntimeWithActivePath(QuicS14P2P1TestSupport.Path);
        using var endpoint = new QuicConnectionRuntimeEndpoint(2);
        var handle = Register(endpoint, runtime, 1200);
        var bytes = Build(1201, false);
        Assert.Equal(QuicConnectionIngressDisposition.Dropped, endpoint.ReceiveDatagram(bytes, QuicS14P2P1TestSupport.Path).Disposition);
        Assert.True(endpoint.TryUpdateMaxUdpPayloadSize(handle, 1201));
        Assert.True(endpoint.ReceiveDatagram(bytes, QuicS14P2P1TestSupport.Path).RoutedToConnection);
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-RFC9000-S14-0010")]
    [Requirement("REQ-QUIC-RFC9000-S14-0011")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void MixedSizesKeepConnection()
    {
        using var runtime = QuicPathMigrationRecoveryTestSupport.CreateRuntimeWithActivePath(QuicS14P2P1TestSupport.Path);
        using var endpoint = new QuicConnectionRuntimeEndpoint(2);
        var handle = Register(endpoint, runtime, 1279);
        ulong sequence = runtime.TransitionSequence;
        var random = new Random(1400);
        for (int i = 0; i < 128; i++)
        {
            var bytes = Build(random.Next(1280, 2049), longHeader: i % 2 == 0);
            var ignored = endpoint.ReceiveDatagram(bytes, QuicS14P2P1TestSupport.Path);
            Assert.Equal(QuicConnectionIngressDisposition.Dropped, ignored.Disposition);
            Assert.Equal(handle, ignored.Handle);
            Assert.Null(runtime.TerminalState);
            Assert.Equal(sequence, runtime.TransitionSequence);
        }

        var valid = endpoint.ReceiveDatagram(Build(1279, false), QuicS14P2P1TestSupport.Path);
        Assert.Equal(QuicConnectionIngressDisposition.RoutedToConnection, valid.Disposition);
        Assert.Equal(handle, valid.Handle);
    }

    [Fact]
    [Requirement("REQ-QUIC-RFC9000-S14P3P2-0001")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void ConfirmedPathNeedsNoConfirmationTimer()
    {
        using var runtime = CreateServer(out var peer);
        StartDiscovery(runtime, peer);
        long due = Assert.IsType<long>(runtime.TimerState.GetDueTicks(Discovery));
        var outcome = Fire(runtime, Discovery, due);
        Assert.Single(outcome.Effects.OfType<QuicConnectionSendDatagramEffect>(), e => e.Datagram.Length == 1472);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, due + 1);
        var size = runtime.ActivePath!.Value.MaximumDatagramSizeState;
        Assert.Equal(1472UL, size.MaximumDatagramSizeBytes);
        Assert.False(size.IsDiscoveryDue(long.MaxValue));
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));

        var late = Fire(runtime, Discovery, due + System.Diagnostics.Stopwatch.Frequency * 601L);
        Assert.Empty(late.Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.Null(runtime.TimerState.GetDueTicks(Discovery));
        Assert.Equal(size, runtime.ActivePath!.Value.MaximumDatagramSizeState);
    }

    private static QuicConnectionHandle Register(QuicConnectionRuntimeEndpoint endpoint, QuicConnectionRuntime runtime, ulong maximum)
    {
        var handle = endpoint.AllocateConnectionHandle();
        Assert.True(endpoint.TryRegisterConnection(handle, runtime));
        Assert.True(endpoint.TryRegisterConnectionId(handle, Destination));
        Assert.True(endpoint.TryUpdateMaxUdpPayloadSize(handle, maximum));
        return handle;
    }

    private static byte[] Build(int length, bool longHeader)
    {
        if (longHeader)
        {
            var prefix = QuicHandshakePacketRequirementTestData.BuildHandshakePacket(
                destinationConnectionId: Destination, sourceConnectionId: [0x20], protectedPayload: new byte[128]);
            var packet = QuicHandshakePacketRequirementTestData.BuildHandshakePacket(
                destinationConnectionId: Destination, sourceConnectionId: [0x20],
                protectedPayload: new byte[length - prefix.Length + 128]);
            Assert.Equal(length, packet.Length);
            return packet;
        }

        byte[] datagram = new byte[length];
        datagram[0] = 0x40;
        Destination.CopyTo(datagram, 1);
        return datagram;
    }
}
