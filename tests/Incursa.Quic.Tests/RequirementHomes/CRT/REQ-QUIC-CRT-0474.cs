// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0474
{
    private static readonly QuicConnectionPathIdentity Start = new("192.0.2.12", RemotePort: 443);
    private static readonly QuicConnectionPathIdentity Next = new("192.0.2.19", RemotePort: 443);

    private static QuicConnectionRuntime Runtime() => new(QuicConnectionStreamStateTestHelpers.CreateState());

    private static QuicConnectionHandle Register(
        QuicConnectionRuntimeEndpoint endpoint, QuicConnectionRuntime runtime, QuicConnectionPathIdentity path)
    {
        var handle = endpoint.AllocateConnectionHandle();
        Assert.True(endpoint.TryRegisterConnection(handle, runtime));
        Assert.True(endpoint.TryApplyEffect(handle, new QuicConnectionUpdateEndpointBindingsEffect(path)));
        return handle;
    }

    private static byte[] Token(byte seed) => QuicStatelessResetRequirementTestData.CreateToken(seed);

    private static QuicConnectionHandle? Lookup(
        QuicConnectionRuntimeEndpoint endpoint, QuicConnectionPathIdentity path, byte seed)
    {
        var datagram = QuicStatelessResetRequirementTestData.FormatDatagram(Token(seed));
        datagram[0] = 0x40;
        datagram[1] = 0xAA;
        datagram[2] = 0xBB;
        var result = endpoint.ReceiveDatagram(datagram, path);
        if (result.Handle.HasValue)
        {
            Assert.Equal(QuicConnectionEndpointHandlingKind.StatelessReset, result.HandlingKind);
        }

        return result.Handle;
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0474")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void SharedSequence()
    {
        using var endpoint = new QuicConnectionRuntimeEndpoint(2);
        using var first = Runtime();
        using var second = Runtime();
        var a = Register(endpoint, first, Start);
        var b = Register(endpoint, second, Start);
        Assert.True(endpoint.TryRegisterStatelessResetToken(a, 1, Token(11)));
        Assert.True(endpoint.TryRegisterStatelessResetToken(b, 1, Token(12)));
        Assert.Equal(a, Lookup(endpoint, Start, 11));
        Assert.Equal(b, Lookup(endpoint, Start, 12));
        Assert.True(endpoint.TryUnregisterConnection(a));
        Assert.Null(Lookup(endpoint, Start, 11));
        Assert.Equal(b, Lookup(endpoint, Start, 12));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0475")]
    [Requirement("REQ-QUIC-CRT-0476")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Duplicate()
    {
        using var endpoint = new QuicConnectionRuntimeEndpoint(2);
        using var first = Runtime();
        using var second = Runtime();
        var a = Register(endpoint, first, Start);
        var b = Register(endpoint, second, Start);
        Assert.True(endpoint.TryRegisterStatelessResetToken(a, 0, Token(1)));
        Assert.False(endpoint.TryRegisterStatelessResetToken(a, 0, Token(2)));
        Assert.False(endpoint.TryRegisterStatelessResetToken(b, 0, Token(1)));
        Assert.Equal(a, Lookup(endpoint, Start, 1));
        Assert.Null(Lookup(endpoint, Start, 2));
        Assert.True(endpoint.TryRegisterStatelessResetToken(b, 0, Token(2)));
        Assert.Equal(b, Lookup(endpoint, Start, 2));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0477")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Promotion()
    {
        using var endpoint = new QuicConnectionRuntimeEndpoint(2);
        using var first = Runtime();
        using var second = Runtime();
        var a = Register(endpoint, first, Start);
        var b = Register(endpoint, second, Start);
        Assert.True(endpoint.TryRegisterStatelessResetToken(a, 1, Token(21)));
        Assert.True(endpoint.TryRegisterStatelessResetToken(b, 1, Token(22)));
        Assert.True(endpoint.TryApplyEffect(a, new QuicConnectionPromoteActivePathEffect(Next)));
        Assert.Null(Lookup(endpoint, Start, 21));
        Assert.Equal(a, Lookup(endpoint, Next, 21));
        Assert.Equal(b, Lookup(endpoint, Start, 22));
        Assert.Null(Lookup(endpoint, Next, 22));

        var rebound = Next with { RemotePort = 444 };
        Assert.True(endpoint.TryUpdateEndpointBinding(a, rebound));
        Assert.Equal(rebound, endpoint.TryCreateStatelessResetDatagram(a, 1, 100, false).PathIdentity);
        Assert.Equal(Start, endpoint.TryCreateStatelessResetDatagram(b, 1, 100, false).PathIdentity);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0478")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void FailedMove()
    {
        foreach (byte conflict in new byte[] { 1, 2, 3 })
        {
            using var endpoint = new QuicConnectionRuntimeEndpoint(2);
            using var first = Runtime();
            using var second = Runtime();
            var a = Register(endpoint, first, Start);
            var b = Register(endpoint, second, Next);
            for (byte id = 1; id <= 3; id++)
            {
                Assert.True(endpoint.TryRegisterStatelessResetToken(a, id, Token(id)));
            }

            Assert.True(endpoint.TryRegisterStatelessResetToken(b, conflict, Token(conflict)));
            Assert.False(endpoint.TryApplyEffect(a, new QuicConnectionPromoteActivePathEffect(Next)));
            for (byte id = 1; id <= 3; id++)
            {
                Assert.Equal(a, Lookup(endpoint, Start, id));
                Assert.Equal(id == conflict ? b : (QuicConnectionHandle?)null, Lookup(endpoint, Next, id));
            }

            Assert.True(endpoint.TryRetireStatelessResetToken(b, conflict));
            Assert.True(endpoint.TryUpdateEndpointBinding(a, Next));
            for (byte id = 1; id <= 3; id++)
            {
                Assert.Equal(a, Lookup(endpoint, Next, id));
                Assert.Null(Lookup(endpoint, Start, id));
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0479")]
    [Requirement("REQ-QUIC-CRT-0481")]
    [Requirement("REQ-QUIC-CRT-0016")]
    [Requirement("REQ-QUIC-CRT-0086")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Retirement()
    {
        using var endpoint = new QuicConnectionRuntimeEndpoint(2);
        using var first = Runtime();
        using var second = Runtime();
        var a = Register(endpoint, first, Start);
        var b = Register(endpoint, second, Start);
        byte[] route = [0x10, 0x11];
        var datagram = QuicHeaderTestData.BuildShortHeader(0, [.. route, 0x22]);
        var issued = first.Transition(new QuicConnectionConnectionIdIssuedEvent(1, 1, Token(31), route), 1);
        Assert.Null(endpoint.ReceiveDatagram(datagram, Start).Handle);
        Assert.Null(Lookup(endpoint, Start, 31));
        Assert.Collection(issued.Effects,
            e => Assert.IsType<QuicConnectionRegisterConnectionIdRouteEffect>(e),
            e => Assert.IsType<QuicConnectionRegisterStatelessResetTokenEffect>(e));
        foreach (var effect in issued.Effects)
        {
            Assert.True(endpoint.TryApplyEffect(a, effect));
        }

        Assert.True(endpoint.TryRegisterStatelessResetToken(b, 1, Token(32)));
        var retired = first.Transition(new QuicConnectionConnectionIdRetiredEvent(2, 1), 2);
        Assert.Equal(a, endpoint.ReceiveDatagram(datagram, Start).Handle);
        Assert.Equal(a, Lookup(endpoint, Start, 31));
        Assert.Collection(retired.Effects,
            e => Assert.IsType<QuicConnectionRetireConnectionIdRouteEffect>(e),
            e => Assert.IsType<QuicConnectionRetireStatelessResetTokenEffect>(e));
        foreach (var effect in retired.Effects)
        {
            Assert.True(endpoint.TryApplyEffect(a, effect));
        }

        Assert.Null(endpoint.ReceiveDatagram(datagram, Start).Handle);
        Assert.Null(Lookup(endpoint, Start, 31));
        Assert.False(endpoint.TryRetireStatelessResetToken(a, 1));
        Assert.Equal(b, Lookup(endpoint, Start, 32));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0480")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void RetainedRoute()
    {
        using var endpoint = new QuicConnectionRuntimeEndpoint(2);
        using var first = Runtime();
        using var second = Runtime();
        var a = Register(endpoint, first, Start);
        var b = Register(endpoint, second, Start);
        Assert.True(endpoint.TryRegisterConnectionId(a, [0x10, 0x11], 1));
        Assert.True(endpoint.TryRegisterStatelessResetToken(a, 1, Token(33)));
        Assert.True(endpoint.TryUnregisterConnection(a, preserveStatelessResetEmissionState: true));
        Assert.True(endpoint.TryRegisterStatelessResetToken(b, 1, Token(34)));
        Assert.True(endpoint.TryRetireStatelessResetToken(b, 1));
        Assert.Null(Lookup(endpoint, Start, 33));
        byte[] trigger = [0x40, 0x10, 0x11, .. new byte[80]];
        var response = endpoint.TryCreateStatelessResetDatagramForPacket(trigger, Start, false);
        Assert.True(response.Emitted);
        Assert.True(response.Datagram.Span.EndsWith(Token(33)));
        Assert.False(endpoint.TryCreateStatelessResetDatagram(b, 1, 100, false).Emitted);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0482")]
    [Requirement("REQ-QUIC-CRT-0036")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void TerminalEffects()
    {
        using var runtime = QuicStreamLifecycleTestSupport.Create();
        QuicPostHandshakeTicketTestSupport.ReceiveProtectedHandshakeDonePacket(runtime, 20);
        var close = runtime.Transition(new QuicConnectionLocalCloseRequestedEvent(
            30, new(QuicTransportErrorCode.NoError, null, 0, "Done")), 30);
        Assert.Equal(QuicConnectionPhase.Closing, close.CurrentPhase);
        var effects = close.Effects.ToList();
        int notification = effects.FindIndex(e => e is QuicConnectionNotifyStreamsOfTerminalStateEffect);
        int send = effects.FindIndex(e => e is QuicConnectionSendDatagramEffect);
        int timer = effects.FindIndex(e => e is QuicConnectionArmTimerEffect { TimerKind: QuicConnectionTimerKind.CloseLifetime });
        Assert.True(notification >= 0 && send > notification && timer > send);
        Assert.DoesNotContain(effects, e => e is QuicConnectionDiscardConnectionStateEffect);
        var arm = Assert.IsType<QuicConnectionArmTimerEffect>(effects[timer]);
        long deadline = runtime.TimerState.GetDueTicks(arm.TimerKind)!.Value;
        var final = runtime.Transition(new QuicConnectionTimerExpiredEvent(deadline, arm.TimerKind, arm.Generation), deadline);
        Assert.Equal(QuicConnectionPhase.Discarded, final.CurrentPhase);
        Assert.Single(final.Effects.OfType<QuicConnectionDiscardConnectionStateEffect>());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0483")]
    [Requirement("REQ-QUIC-CRT-0003")]
    [Requirement("REQ-QUIC-CRT-0038")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Gate()
    {
        using var runtime = QuicStreamLifecycleTestSupport.Create();
        var original = runtime.ActivePath!.Value.Identity;
        QuicHandshakeFlowCoordinator sender = new(new byte[] { 0x0A, 0x0B, 0x0C });
        sender.ContinueApplicationSequence(runtime);
        Assert.True(sender.TryBuildProtectedApplicationDataPacket(
            QuicStreamTestData.BuildStreamFrame(0x0A, 1, [7]),
            runtime.TlsState.OneRttOpenPacketProtectionMaterial!.Value, out byte[] packet));
        var draining = runtime.Transition(new QuicConnectionAcceptedStatelessResetEvent(20, original, 0), 20);
        Assert.Equal(QuicConnectionPhase.Draining, draining.CurrentPhase);
        var deadline = runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.DrainLifetime);
        foreach (var path in new[] { Next, original })
        {
            var ignored = runtime.Transition(new QuicConnectionPacketReceivedEvent(30, path, packet), 30);
            Assert.False(ignored.StateChanged);
            Assert.Empty(ignored.Effects);
            Assert.Empty(runtime.CandidatePaths);
            Assert.False(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(1, out _));
            Assert.Equal(deadline, runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.DrainLifetime));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0484")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Interleaved()
    {
        using var endpoint = new QuicConnectionRuntimeEndpoint(4);
        using var first = Runtime();
        using var second = Runtime();
        var a = Register(endpoint, first, Start);
        var b = Register(endpoint, second, Start);
        Parallel.ForEach(new[] { a, b }, owner =>
        {
            byte seed = owner == a ? (byte)41 : (byte)42;
            Random order = new(seed);
            for (int i = 0; i < 48; i++)
            {
                ulong id = (ulong)order.Next(3);
                byte[] route = [seed, (byte)i];
                Assert.True(endpoint.TryRegisterConnectionId(owner, route, id));
                Assert.True(endpoint.TryRegisterStatelessResetToken(owner, id, Token(seed)));
                Assert.Equal(owner, Lookup(endpoint, Start, seed));
                Assert.Equal(owner, endpoint.ReceiveDatagram(QuicHeaderTestData.BuildShortHeader(0, [.. route, 0x23]), Start).Handle);
                Assert.True(endpoint.TryRetireConnectionId(owner, route));
                Assert.True(endpoint.TryRetireStatelessResetToken(owner, id));
            }
        });
        Assert.Empty(endpoint.StatelessResetBindingsByMatchKey);
        Assert.Empty(endpoint.StatelessResetBindingsByConnectionId);
        Assert.Empty(endpoint.RouteIdsByHandle);
    }
}
