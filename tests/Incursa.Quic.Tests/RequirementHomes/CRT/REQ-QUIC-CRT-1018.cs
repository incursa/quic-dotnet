// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers.Binary;
using static Incursa.Quic.Tests.QuicPathMtuTestSupport;
using static Incursa.Quic.Tests.REQ_QUIC_RFC9000_S14P3_0001;
using Feedback = Incursa.Quic.Tests.QuicS14P2P1TestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_1018
{
    private const QuicConnectionTimerKind Discovery = QuicConnectionTimerKind.PathMtuProbe;
    private const ulong Before = 1400;
    private const ulong After = 1300;

    [Fact]
    [Requirement("REQ-QUIC-CRT-1018")]
    [Requirement("REQ-QUIC-CRT-1019")]
    [Requirement("REQ-QUIC-CRT-1025")]
    [Requirement("REQ-QUIC-CRT-1026")]
    [Requirement("REQ-QUIC-CRT-1028")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ValidQuotedHeader()
    {
        using var runtime = Ready();
        Assert.True(Apply(runtime, Feedback.BuildQuotedInitialPacket(runtime)));
        Verify(runtime, After, true);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1018")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void NoActivePath()
    {
        using var runtime = QuicPathMigrationRecoveryTestSupport.CreateRuntime();
        Assert.Null(runtime.ActivePath);
        Assert.False(runtime.TryApplyProvisionalIcmpMaximumDatagramSizeReduction(Feedback.Path, new byte[] { 0x40 }, After));
        Assert.Null(runtime.ActivePath);
    }

    [Requirement("REQ-QUIC-RFC9000-S14P3P3-0001")]
    [Fact]
    [Requirement("REQ-QUIC-CRT-1018")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void EndpointMismatch()
    {
        using var runtime = Ready();
        var path = Feedback.Path;
        byte[] quote = Short(runtime);
        QuicConnectionPathIdentity[] others =
        [
            path with { LocalAddress = "198.51.100.21" },
            path with { RemoteAddress = "203.0.113.9" },
            path with { LocalPort = 9999 },
            path with { RemotePort = 4433 },
            new(path.LocalAddress!, path.RemoteAddress, path.LocalPort, path.RemotePort),
        ];
        foreach (var other in others)
        {
            Assert.False(runtime.TryApplyProvisionalIcmpMaximumDatagramSizeReduction(other, quote, After));
            Verify(runtime, Before, false);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1019")]
    [Requirement("REQ-QUIC-RFC9000-S14P3P3-0001")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void IncompleteIdentity()
    {
        var path = Feedback.Path;
        QuicConnectionPathIdentity[] incomplete =
        [
            path with { LocalAddress = null },
            path with { RemoteAddress = "" },
            path with { LocalAddress = "0.0.0.0" },
            path with { RemoteAddress = "::" },
            path with { LocalPort = null },
            path with { RemotePort = null },
            path with { LocalPort = 0 },
            path with { RemotePort = -1 },
            path with { LocalPort = 65536 },
        ];
        foreach (var missing in incomplete)
        {
            using var runtime = QuicPathMigrationRecoveryTestSupport.CreateRuntimeWithActivePath(missing);
            Assert.True(runtime.TrySetHandshakeDestinationConnectionId([1, 2, 3, 4]));
            Assert.True(runtime.TrySetActivePathMaximumDatagramSize(Before));
            Assert.False(Apply(runtime, Short(runtime)));
            Verify(runtime, Before, false);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1020")]
    [Requirement("REQ-QUIC-CRT-1029")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void ActivationBoundary()
    {
        using var runtime = Ready();
        long activated = runtime.ActivePath!.Value.ActivatedAtTicks;
        var previous = new QuicConnectionIcmpMaximumDatagramSizeReductionEvent(
            activated - 1, Feedback.Path, Short(runtime), After);
        _ = runtime.Transition(previous, 20);
        Verify(runtime, Before, false);
        _ = runtime.Transition(previous with { ObservedAtTicks = activated }, 21);
        Verify(runtime, After, true);
    }

    [Requirement("REQ-QUIC-RFC9000-S14P3P3-0001")]
    [Fact]
    [Requirement("REQ-QUIC-CRT-1021")]
    [Requirement("REQ-QUIC-CRT-1022")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void ShortHeaderBoundaries()
    {
        using var runtime = Ready();
        byte[] quote = Short(runtime);
        Assert.True(quote.Length > 1);
        for (int i = 0; i < quote.Length; i++)
        {
            Assert.False(Apply(runtime, quote.AsMemory(0, i)));
        }

        for (int i = 1; i < quote.Length; i++)
        {
            for (int bit = 0; bit < 8; bit++)
            {
                byte[] altered = [.. quote, 0x41, 0x42];
                altered[i] ^= (byte)(1 << bit);
                Assert.False(Apply(runtime, altered));
            }
        }

        Verify(runtime, Before, false);
        Assert.True(Apply(runtime, quote));
        Verify(runtime, After, true);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1021")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void DestinationChanges()
    {
        using var runtime = QuicPathMigrationRecoveryTestSupport.CreateRuntimeWithActivePath(Feedback.Path);
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(Before));
        Assert.True(runtime.TrySetHandshakeDestinationConnectionId([1, 2, 3]));
        byte[] old = Short(runtime);
        Assert.True(runtime.TrySetHandshakeDestinationConnectionId([1, 2, 4]));
        Assert.False(Apply(runtime, old));
        Assert.True(Apply(runtime, Short(runtime)));
        Verify(runtime, After, true);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1022")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void MissingConnectionId()
    {
        using var runtime = Ready();
        runtime.TlsState.PeerTransportParameters!.InitialSourceConnectionId = [];
        Assert.True(runtime.CurrentPeerDestinationConnectionId.IsEmpty);
        Assert.False(Apply(runtime, new byte[] { 0x40, 0, 0, 0, 0 }));
        Verify(runtime, Before, false);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1023")]
    [Requirement("REQ-QUIC-CRT-1024")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void ProtectedFlags()
    {
        using var runtime = Ready();
        byte[] quote = Short(runtime);
        for (int flags = 0; flags < 64; flags++)
        {
            quote[0] = (byte)flags;
            Assert.False(Apply(runtime, quote));
            quote[0] |= 0x40;
            Assert.True(Apply(runtime, quote));
            Verify(runtime, After, true);
            Assert.True(runtime.TrySetActivePathMaximumDatagramSize(Before));
        }
    }

    [Requirement("REQ-QUIC-RFC9000-S14P3P3-0001")]
    [Fact]
    [Requirement("REQ-QUIC-CRT-1021")]
    [Requirement("REQ-QUIC-CRT-1023")]
    [Requirement("REQ-QUIC-CRT-1028")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ProtectedApplicationPacket()
    {
        using var runtime = Feedback.CreateRuntime();
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(Before));
        var coordinator = runtime.HandshakeFlowCoordinator;
        Assert.True(coordinator.TryBuildProtectedApplicationDataPacket(
            [0x01, 0, 0, 0, 0, 0],
            runtime.TlsState.OneRttProtectPacketProtectionMaterial!.Value,
            runtime.TlsState.CurrentOneRttKeyPhaseBit,
            spinBit: false,
            greaseQuicBit: false,
            out _,
            out byte[] packet));
        Assert.True(packet.AsSpan(1).StartsWith(runtime.CurrentPeerDestinationConnectionId.Span));
        Assert.True(Apply(runtime, packet));
        Verify(runtime, After, true);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1024")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void FixedBitPolicy()
    {
        using var runtime = Ready();
        byte[] quote = Short(runtime);
        quote[0] = 0x19;
        runtime.TlsState.PeerTransportParameters!.GreaseQuicBit = false;
        Assert.False(Apply(runtime, quote));
        runtime.TlsState.PeerTransportParameters!.GreaseQuicBit = true;
        Assert.True(Apply(runtime, quote));
        Verify(runtime, After, true);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1025")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void LongHeaderKind()
    {
        using var runtime = Ready();
        byte[] packet = Feedback.BuildQuotedInitialPacket(runtime);
        for (int i = 0; i < 7; i++)
        {
            Assert.False(Apply(runtime, packet.AsMemory(0, i)));
        }

        foreach (uint version in new uint[] { 0, 0x0a0a0a0a, 0x6b3343cf })
        {
            BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(1), version);
            Assert.False(Apply(runtime, packet));
        }

        Verify(runtime, Before, false);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1026")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void LongHeaderIds()
    {
        using var runtime = Ready();
        var destination = runtime.CurrentPeerDestinationConnectionId.ToArray();
        var source = runtime.CurrentHandshakeSourceConnectionId.ToArray();
        Assert.NotEmpty(destination);
        Assert.NotEmpty(source);
        foreach (var alternative in DifferentIds(destination))
        {
            Assert.False(Apply(runtime, Feedback.BuildQuotedInitialPacket(runtime, destinationConnectionId: alternative)));
        }

        foreach (var alternative in DifferentIds(source))
        {
            Assert.False(Apply(runtime, Feedback.BuildQuotedInitialPacket(runtime, sourceConnectionId: alternative)));
        }

        Verify(runtime, Before, false);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1027")]
    [Requirement("REQ-QUIC-CRT-1028")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void SizeBounds()
    {
        using var runtime = Ready();
        byte[] quote = Short(runtime);
        foreach (ulong size in new ulong[] { 0, 1, 1199, 1200, 1201, 1300, 1399, 1400, 1401, ulong.MaxValue })
        {
            Assert.True(runtime.TrySetActivePathMaximumDatagramSize(Before));
            bool eligible = size is >= 1200 and < Before;
            Assert.Equal(eligible, Apply(runtime, quote, size));
            Verify(runtime, eligible ? size : Before, eligible);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1027")]
    [Requirement("REQ-QUIC-CRT-1029")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void RepeatedReport()
    {
        using var runtime = Ready();
        byte[] quote = Short(runtime);
        Assert.True(Apply(runtime, quote));
        var before = runtime.ActivePath;
        Assert.False(Apply(runtime, quote));
        Assert.False(Apply(runtime, quote, Before));
        Assert.Equal(before, runtime.ActivePath);
    }

    [Requirement("REQ-QUIC-RFC9000-S14P3P3-0001")]
    [Fact]
    [Requirement("REQ-QUIC-CRT-1029")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void InvalidFeedbackDuringDiscovery()
    {
        using var runtime = CreateServer(out var peer);
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(Before));
        StartDiscovery(runtime, peer);
        byte[] wrong = Short(runtime);
        wrong[1] ^= 1;
        long scheduled = Assert.IsType<long>(runtime.TimerState.GetDueTicks(Discovery));
        Assert.False(Apply(runtime, wrong));
        Assert.Equal(scheduled, runtime.TimerState.GetDueTicks(Discovery));
        Assert.Single(Fire(runtime, Discovery, scheduled).Effects.OfType<QuicConnectionSendDatagramEffect>(),
            e => e.Datagram.Length == 1472);
        Assert.False(Apply(runtime, wrong));
        Verify(runtime, Before, false);
        AcknowledgeOutstandingApplicationPackets(runtime, peer, scheduled + 1);
        Verify(runtime, 1472, false);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1030")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ValidFeedbackDuringDiscovery()
    {
        using var runtime = CreateServer(out var peer);
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(Before));
        StartDiscovery(runtime, peer);
        long scheduled = Assert.IsType<long>(runtime.TimerState.GetDueTicks(Discovery));
        var sent = Fire(runtime, Discovery, scheduled);
        var probe = Assert.Single(sent.Effects.OfType<QuicConnectionSendDatagramEffect>(), e => e.Datagram.Length == 1472);
        Assert.True(Apply(runtime, probe.Datagram));
        AcknowledgeOutstandingApplicationPackets(runtime, peer, scheduled + 1);
        Verify(runtime, After, true);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-1031")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void DiagnosticDisposition(bool enabled)
    {
        using var runtime = Feedback.CreateRuntime(enabled ? new Diagnostics() : null);
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(Before));
        byte[] packet = Short(runtime);
        foreach (bool matching in new[] { false, true })
        {
            packet[1] ^= 1;
            var evt = new QuicConnectionIcmpMaximumDatagramSizeReductionEvent(
                matching ? 21 : 20, Feedback.Path, packet, After);
            var result = runtime.Transition(evt, evt.ObservedAtTicks);
            var reports = result.Effects.OfType<QuicConnectionEmitDiagnosticEffect>().Select(x => x.Diagnostic).ToArray();
            Verify(runtime, matching ? After : Before, matching);
            if (!enabled)
            {
                Assert.Empty(reports);
                continue;
            }

            var decision = Assert.Single(reports, d => d.Name == "icmp-packet-too-big-received");
            Assert.Equal(matching, decision.Accepted);
            Assert.Equal(Feedback.Path, decision.PathIdentity);
            Assert.Equal(After, decision.MaximumDatagramSizeBytes);
            var changes = reports.Where(d => d.Name == "pmtu-updated").ToArray();
            if (matching)
            {
                Assert.True(Assert.Single(changes).IsProvisional);
            }
            else
            {
                Assert.Empty(changes);
            }
        }
    }

    private static IEnumerable<byte[]> DifferentIds(byte[] id)
    {
        yield return [];
        yield return id[..^1];
        yield return [.. id, 0];
        for (int i = 0; i < id.Length; i++)
        {
            byte[] other = [.. id];
            other[i] ^= 1;
            yield return other;
        }
    }

    private static QuicConnectionRuntime Ready()
    {
        var runtime = Feedback.CreateRuntime();
        Assert.Equal(Feedback.Path, runtime.ActivePath!.Value.Identity);
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(Before));
        return runtime;
    }

    private static byte[] Short(QuicConnectionRuntime runtime)
        => QuicHeaderTestData.BuildShortHeader(0, runtime.CurrentPeerDestinationConnectionId.Span);

    private static bool Apply(QuicConnectionRuntime runtime, ReadOnlyMemory<byte> packet, ulong size = After)
        => runtime.TryApplyProvisionalIcmpMaximumDatagramSizeReduction(runtime.ActivePath!.Value.Identity, packet, size);

    private static void Verify(QuicConnectionRuntime runtime, ulong expected, bool provisional)
    {
        var state = runtime.ActivePath!.Value.MaximumDatagramSizeState;
        Assert.Equal(expected, state.MaximumDatagramSizeBytes);
        Assert.Equal(expected, runtime.SendRuntime.FlowController.CongestionControlState.MaxDatagramSizeBytes);
        Assert.Equal(provisional, state.IsProvisional);
        Assert.Null(runtime.TerminalState);
    }

    private sealed class Diagnostics : IQuicDiagnosticsSink
    {
        public bool IsEnabled => true;

        public void Emit(QuicDiagnosticEvent diagnosticEvent) => Assert.Fail("The connection must return diagnostics to the owner.");
    }
}
