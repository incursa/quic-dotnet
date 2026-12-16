// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;
using Application = Incursa.Quic.Tests.QuicS13AckPiggybackTestSupport;
using Paths = Incursa.Quic.Tests.QuicS8P2PathValidationTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0563
{
    private static readonly QuicConnectionPathIdentity Next = new("203.0.113.123", RemotePort: 443);
    private const long SendTicks = 20;
    private const QuicConnectionTimerKind Recovery = QuicConnectionTimerKind.Recovery;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0563")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Promote()
    {
        using var runtime = await Prepare();
        var moved = Move(runtime);
        var effects = moved.Effects.ToList();
        var promotion = Assert.Single(effects.OfType<QuicConnectionPromoteActivePathEffect>());
        Assert.Equal(Next, promotion.PathIdentity);
        Assert.False(promotion.RestoreSavedState);
        var sends = Repairs(runtime, moved);
        Assert.NotEmpty(sends);
        Assert.All(sends, send =>
        {
            Assert.Equal(Next, send.PathIdentity);
            Assert.True(effects.IndexOf(promotion) < effects.IndexOf(send));
        });
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0564")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Rebind()
    {
        using var runtime = await Prepare();
        var source = Source(runtime);
        var moved = Move(runtime, runtime.ActivePath!.Value.Identity with { RemotePort = 8443 });
        Assert.True(Assert.Single(moved.Effects.OfType<QuicConnectionPromoteActivePathEffect>()).RestoreSavedState);
        Assert.Empty(Repairs(runtime, moved));
        Assert.Equal(source.PacketNumber, Source(runtime).PacketNumber);
        Ack(runtime, source.PacketNumber);
        Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0565")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Failed()
    {
        using var runtime = await Prepare();
        var oldPath = runtime.ActivePath!.Value.Identity;
        ulong source = Source(runtime).PacketNumber;
        Paths.StartCandidatePath(runtime, Next, 30);
        var failed = runtime.Transition(new QuicConnectionPathValidationFailedEvent(40, Next, true), 40);
        Assert.Equal(oldPath, runtime.ActivePath!.Value.Identity);
        Assert.DoesNotContain(failed.Effects, e => e is QuicConnectionSendDatagramEffect send && send.PathIdentity == Next);
        Assert.Equal(source, Source(runtime).PacketNumber);
        Ack(runtime, source);
        Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0566")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Split()
    {
        using var runtime = await Prepare();
        CheckSplit(runtime, Repairs(runtime, Move(runtime)), 1330);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0567")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Continuity()
    {
        using var runtime = await Prepare();
        ulong previous = Source(runtime).PacketNumber;
        var repairs = Repairs(runtime, Move(runtime));
        Assert.NotEmpty(repairs);
        foreach (var repair in repairs)
        {
            ulong number = Number(runtime, repair);
            Assert.True(number > previous);
            previous = number;
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0568")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task OldAck()
    {
        using var runtime = await Prepare();
        ulong old = Source(runtime).PacketNumber;
        CheckSplit(runtime, Repairs(runtime, Move(runtime)), 1330);
        var before = runtime.SendRuntime.CapturePathRecoverySnapshot();
        Assert.True(before.BytesInFlightBytes > 0);
        Ack(runtime, old);
        Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime));
        Assert.Equal(before, runtime.SendRuntime.CapturePathRecoverySnapshot());
        Assert.Equal(0, runtime.SendRuntime.PendingRetransmissionCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0569")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Flight()
    {
        using var runtime = await Prepare();
        var sender = runtime.SendRuntime;
        ulong source = Source(runtime).PacketNumber;
        var replacements = Repairs(runtime, Move(runtime)).Select(send => Number(runtime, send)).ToArray();
        Assert.Equal(2, replacements.Length);
        Ack(runtime, source);
        foreach (ulong packet in replacements)
        {
            var current = sender.SentPackets[new(App, packet)];
            Assert.False(current.Retransmittable);
            ulong flight = sender.CapturePathRecoverySnapshot().BytesInFlightBytes;
            Assert.True(sender.TryRegisterLoss(App, packet));
            Assert.Equal(flight - current.PayloadBytes, sender.CapturePathRecoverySnapshot().BytesInFlightBytes);
            Assert.Equal(0, sender.PendingRetransmissionCount);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0575")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Timer()
    {
        using var runtime = await Prepare();
        var stale = runtime.TimerState.GetGeneration(Recovery);
        long due = runtime.TimerState.GetDueTicks(Recovery)!.Value;
        // Recovery tracks microseconds. A few raw stopwatch ticks can represent
        // the same send time on a high-frequency clock.
        const ulong promotedAtMicros = 1_000;
        long promotedAt = QuicCrtLifecycleRequirementTestSupport.MicrosecondsToTicks(promotedAtMicros);
        Paths.StartCandidatePath(runtime, Next, 30);
        var moved = QuicPathMigrationRecoveryTestSupport.ValidatePath(runtime, Next, promotedAt);
        var generation = runtime.TimerState.GetGeneration(Recovery);
        long current = runtime.TimerState.GetDueTicks(Recovery)!.Value;
        Assert.NotEmpty(Repairs(runtime, moved));
        Assert.Equal(QuicCrtLifecycleRequirementTestSupport.MicrosecondsToTicks(
            promotedAtMicros + runtime.CurrentProbeTimeoutMicros), current);
        Assert.True(current > due);
        Assert.NotEqual(stale, generation);
        Assert.Contains(moved.Effects, e => e is QuicConnectionArmTimerEffect timer
            && timer.TimerKind == Recovery && timer.Generation == generation && timer.Priority.DueTicks == current);
        var ignored = runtime.Transition(new QuicConnectionTimerExpiredEvent(due, Recovery, stale), due);
        Assert.DoesNotContain(ignored.Effects, e => e is QuicConnectionSendDatagramEffect);
        Assert.Equal(current, runtime.TimerState.GetDueTicks(Recovery));
        Assert.Equal(generation, runtime.TimerState.GetGeneration(Recovery));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0575")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task CoincidentDeadline()
    {
        using var runtime = await Prepare();
        var generation = runtime.TimerState.GetGeneration(Recovery);
        long due = runtime.TimerState.GetDueTicks(Recovery)!.Value;
        Paths.StartCandidatePath(runtime, Next, SendTicks);
        var moved = QuicPathMigrationRecoveryTestSupport.ValidatePath(runtime, Next, SendTicks);
        Assert.NotEmpty(Repairs(runtime, moved));
        Assert.Equal(due, runtime.TimerState.GetDueTicks(Recovery));
        Assert.Equal(generation, runtime.TimerState.GetGeneration(Recovery));
        Assert.DoesNotContain(moved.Effects, e => e is QuicConnectionArmTimerEffect { TimerKind: Recovery });

        var expiry = new QuicConnectionTimerExpiredEvent(due, Recovery, generation);
        var probes = runtime.Transition(expiry, due).Effects.OfType<QuicConnectionSendDatagramEffect>().ToArray();
        Assert.NotEmpty(probes);
        Assert.All(probes, probe => Assert.Equal(Next, probe.PathIdentity));
        Assert.DoesNotContain(runtime.Transition(expiry, due).Effects, e => e is QuicConnectionSendDatagramEffect);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0576")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Revisit()
    {
        using var runtime = await Prepare();
        var original = runtime.ActivePath!.Value.Identity;
        Move(runtime);
        QuicHandshakeFlowCoordinator peer = new(new byte[] { 0x0A, 0x0B, 0x0C });
        peer.ContinueApplicationSequence(runtime);
        Assert.True(peer.TryBuildProtectedApplicationDataPacket(
            [0x01], runtime.TlsState.OneRttOpenPacketProtectionMaterial!.Value, out var ping));
        var reused = runtime.Transition(new QuicConnectionPacketReceivedEvent(50, original, ping), 50);
        Assert.Equal(original, runtime.ActivePath!.Value.Identity);
        var repairs = Repairs(runtime, reused);
        Assert.NotEmpty(repairs);
        Assert.All(repairs, send => Assert.Equal(original, send.PathIdentity));
        Assert.Equal(0, runtime.SendRuntime.PendingRetransmissionCount);
        Assert.NotNull(runtime.TimerState.GetDueTicks(Recovery));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0570")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Partial()
    {
        await ExerciseLoss(1330, 1);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0571")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task CancelOther()
    {
        await ExerciseLoss(1279, 2);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0572")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Credit()
    {
        await ExerciseLoss(1345, 5);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0573")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task PendingRead()
    {
        await ExerciseLoss(1200, 8);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0574")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task Orderings()
    {
        foreach (int size in new[] { 1200, 1201, 1227, 1279, 1280, 1330, 1345, 1350 })
        {
            for (int mode = 0; mode < 16; mode++)
            {
                await ExerciseLoss(size, mode);
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0577")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Probe()
    {
        foreach (bool useProbe in new[] { false, true })
        {
            using var runtime = await Prepare(32);
            var sender = runtime.SendRuntime;
            ulong source = Source(runtime).PacketNumber;
            Assert.True(sender.TryQueueProbeCopy(new(App, source)));
            List<QuicConnectionEffect>? effects = [];
            Assert.True(runtime.TryFlushPendingRetransmissions(App, 25, true, ref effects));
            ulong probe = Number(runtime, Assert.Single(effects!.OfType<QuicConnectionSendDatagramEffect>()));
            var repair = Assert.Single(Repairs(runtime, Move(runtime)));
            ulong copy = Number(runtime, repair);
            Ack(runtime, useProbe ? probe : source);
            Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime));
            Assert.True(sender.TryRegisterLoss(App, copy));
            Assert.Equal(0, sender.PendingRetransmissionCount);
        }
    }

    private static async Task<QuicConnectionRuntime> Prepare(int count = 1330)
    {
        var runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath(
            connectionSendLimit: 8192, localBidirectionalSendLimit: 4096);
        runtime.SetLocalApiEventDispatcher(input =>
        {
            runtime.Transition(input, SendTicks);
            return true;
        });
        Assert.True(runtime.TrySetActivePathMaximumDatagramSize(1450));
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out var id, out _));
        await runtime.WriteFinalStreamAsync(id.Value, Data(count)).AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Null(runtime.TerminalState);
        Assert.Equal(QuicStreamSendState.DataSent, State(runtime));
        Assert.Equal((ulong)count, runtime.StreamRegistry.Bookkeeping.ConnectionUniqueBytesSent);
        Assert.True(Source(runtime).Retransmittable);
        return runtime;
    }

    private static byte[] Data(int count) => Enumerable.Range(0, count).Select(i => (byte)(i % 251)).ToArray();

    private static QuicStreamSendState State(QuicConnectionRuntime runtime, ulong id = 0)
    {
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(id, out var snapshot));
        return snapshot.SendState;
    }

    private static QuicConnectionSentPacket Source(QuicConnectionRuntime runtime)
        => Assert.Single(runtime.SendRuntime.SentPackets.Values, IsData);

    private static bool IsData(QuicConnectionSentPacket packet)
        => !packet.PlaintextPayload.IsEmpty && (packet.PlaintextPayload.Span[0] & 0xF8) == 0x08;

    private static QuicConnectionTransitionResult Move(QuicConnectionRuntime runtime, QuicConnectionPathIdentity? path = null)
    {
        var target = path ?? Next;
        Paths.StartCandidatePath(runtime, target, 30);
        Assert.True(runtime.CandidatePaths.ContainsKey(target));
        var promoted = QuicPathMigrationRecoveryTestSupport.ValidatePath(runtime, target, 40);
        Assert.Null(runtime.TerminalState);
        Assert.Equal(target, runtime.ActivePath!.Value.Identity);
        return promoted;
    }

    private static QuicConnectionSendDatagramEffect[] Repairs(
        QuicConnectionRuntime runtime, QuicConnectionTransitionResult turn)
        => turn.Effects.OfType<QuicConnectionSendDatagramEffect>()
            .Where(send => runtime.SendRuntime.SentPackets.Values.Any(packet =>
                IsData(packet) && packet.PacketBytes.Span.SequenceEqual(send.Datagram.Span)))
            .ToArray();

    private static ulong Number(QuicConnectionRuntime runtime, QuicConnectionSendDatagramEffect send)
        => Application.FindTrackedPacket(runtime, send.Datagram).Key.PacketNumber;

    private static void Ack(QuicConnectionRuntime runtime, ulong number, ulong sequence = 80)
    {
        _ = Application.ReceiveOneRttAckOnly(runtime, 20 + (long)sequence, sequence, number);
        Assert.Null(runtime.TerminalState);
    }

    private static void CheckSplit(QuicConnectionRuntime runtime, QuicConnectionSendDatagramEffect[] sends, int length)
    {
        Assert.Equal(2, sends.Length);
        int offset = 0;
        var data = Data(length);
        foreach (var send in sends)
        {
            Assert.Equal(Next, send.PathIdentity);
            Assert.InRange(send.Datagram.Length, 1, 1200);
            byte[] bytes = Application.OpenOutgoingApplicationPayload(runtime, send);
            Assert.True(QuicStreamParser.TryParseStreamFrame(bytes, out var frame));
            Assert.Equal(0UL, frame.StreamId.Value);
            Assert.Equal((ulong)offset, frame.Offset);
            Assert.True(frame.StreamDataLength > 0);
            Assert.True(frame.StreamData.SequenceEqual(data.AsSpan(offset, frame.StreamDataLength)));
            offset += frame.StreamDataLength;
            Assert.Equal(offset == length, frame.IsFin);
        }

        Assert.Equal(length, offset);
    }

    private static async Task ExerciseLoss(int length, int mode)
    {
        using var runtime = await Prepare(length);
        var sender = runtime.SendRuntime;
        var streams = runtime.StreamRegistry.Bookkeeping;
        ulong source = Source(runtime).PacketNumber;
        await using var stream = new QuicStream(streams, 0, runtime);
        var pending = stream.ReadAsync(new byte[1].AsMemory()).AsTask();
        Assert.False(pending.IsCompleted);
        var sends = Repairs(runtime, Move(runtime));
        CheckSplit(runtime, sends, length);
        int lost = mode & 1;
        var expected = Application.OpenOutgoingApplicationPayload(runtime, sends[lost]);
        ulong missing = Number(runtime, sends[lost]);
        ulong survivor = Number(runtime, sends[1 - lost]);
        Assert.True(streams.TryOpenLocalStream(true, out var other, out _));
        Assert.Equal(4UL, other.Value);
        await runtime.WriteFinalStreamAsync(4, new byte[11]);

        if ((mode & 2) == 0)
        {
            StopOther();
        }

        Assert.True(sender.TryRegisterLoss(App, missing));
        if ((mode & 2) != 0)
        {
            StopOther();
        }

        Ack(runtime, survivor);
        Assert.Equal(QuicStreamSendState.DataSent, State(runtime));
        if ((mode & 4) == 0)
        {
            Ack(runtime, source, 81);
        }
        else
        {
            var repair = Assert.Single(sender.SentPackets.Values, packet => packet.Retransmittable && IsData(packet));
            Assert.True(repair.PlaintextPayload.Span.SequenceEqual(expected));
            Ack(runtime, repair.PacketNumber, 81);
        }

        Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime));
        Ack(runtime, source, 82);
        Assert.Equal(QuicStreamSendState.DataRecvd, State(runtime));
        Assert.Equal(QuicStreamSendState.ResetSent, State(runtime, 4));
        Assert.Equal(0, sender.PendingRetransmissionCount);
        Assert.Equal((ulong)length + 11, streams.ConnectionUniqueBytesSent);
        Assert.Equal(streams.ConnectionUniqueBytesSent, streams.ConnectionAccountedBytesSent);
        Assert.False(pending.IsCompleted);

        bool local = (mode & 8) == 0;
        _ = local ? QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(runtime, 500)
            : QuicCrtLifecycleRequirementTestSupport.ReceivePeerClose(runtime, 500);
        var close = await Assert.ThrowsAsync<QuicException>(() => pending.WaitAsync(TimeSpan.FromSeconds(3)));
        Assert.Equal(QuicError.TransportError, close.QuicError);
        Assert.Equal(local ? 0 : 10, close.TransportErrorCode);

        void StopOther()
        {
            var reset = Assert.Single(Resets(runtime, Receive(runtime, Stop(4), 61)));
            Assert.Equal(4UL, reset.StreamId);
            Assert.Equal(11UL, reset.FinalSize);
            Assert.Equal(QuicStreamSendState.ResetSent, State(runtime, 4));
        }
    }
}
