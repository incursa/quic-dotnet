// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0311
{
    private const QuicPacketNumberSpace Initial = QuicPacketNumberSpace.Initial;
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;
    private const QuicConnectionTimerKind Recovery = QuicConnectionTimerKind.Recovery;

    [Fact]
    [Requirement("REQ-QUIC-CRT-0311")]
    [Requirement("REQ-QUIC-CRT-0321")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void GeneratedThresholdsRespectSpace()
    {
        var random = new Random(9002);
        for (int i = 0; i < 512; i++)
        {
            var controller = new QuicRecoveryController();
            ulong rtt = (ulong)random.Next(1, 4_000) * 8;
            ulong distance = (ulong)random.Next(1, 6);
            controller.RecordPacketSent(App, 0, 0);
            Assert.False(controller.TrySelectLossDetectionTimer(0, 25_000, false, false, true, false, out _, out _));
            controller.RecordPacketSent(Initial, 0, 0);
            controller.RecordPacketSent(Initial, distance, 0);
            Assert.True(controller.RecordAcknowledgment(Initial, distance, rtt, [distance]));

            ulong expected = distance >= 3 ? rtt : Math.Max(1_000UL, rtt * 9 / 8);
            Assert.True(controller.TrySelectLossDetectionTimer(rtt, 25_000, false, false, true, false, out ulong due, out var space));
            Assert.Equal(Initial, space);
            Assert.Equal(expected, due);
            if (distance < 3)
            {
                Assert.Empty(controller.DetectLostPackets(due - 1, out ulong? remaining, out _));
                Assert.Equal(due, remaining);
            }

            var loss = Assert.Single(controller.DetectLostPackets(due, out _, out _));
            Assert.Equal(Initial, loss.PacketNumberSpace);
            Assert.Equal(0UL, loss.PacketNumber);
            Assert.True(controller.HasAckElicitingPacketsInFlight(App));
            Assert.Empty(controller.DetectLostPackets(due, out _, out _));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0312")]
    [Requirement("REQ-QUIC-CRT-0313")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void LossExpiryIsNotPto()
    {
        using var runtime = QuicS17P2P5P2TestSupport.CreateBootstrappedClientRuntime();
        var original = Assert.Single(runtime.SendRuntime.SentPackets).Key;
        var controller = runtime.RecoveryController;
        controller.RecordPacketSent(Initial, original.PacketNumber + 1, 0);
        Assert.True(controller.RecordAcknowledgment(Initial, original.PacketNumber + 1, 8_000, [original.PacketNumber + 1]));
        controller.RecordProbeTimeoutExpired();
        Assert.True(runtime.TrySelectRecoveryTimer(Stopwatch.Frequency * 8 / 1_000, out ulong deadline, out var selected));
        Assert.Equal(9_000UL, deadline);
        Assert.Equal(Initial, selected);

        long due = Stopwatch.Frequency * 9 / 1_000;
        _ = runtime.SetTimerDeadline(Recovery, due);
        ulong generation = runtime.TimerState.GetGeneration(Recovery);
        var result = runtime.Transition(new QuicConnectionTimerExpiredEvent(due, Recovery, generation), due);
        Assert.True(result.StateChanged);
        Assert.False(runtime.SendRuntime.SentPackets.ContainsKey(original));
        Assert.DoesNotContain(runtime.SendRuntime.SentPackets.Values, p => p.ProbePacket);
        Assert.Equal(1, controller.ProbeTimeoutBackoffCount);
        Assert.True(runtime.TimerState.GetDueTicks(Recovery) > due);
        Assert.Empty(runtime.Transition(new QuicConnectionTimerExpiredEvent(due, Recovery, generation), due)
            .Effects.OfType<QuicConnectionSendDatagramEffect>());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0320")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void EarlyRecoveryDoesNotSend()
    {
        using var runtime = QuicS17P2P5P2TestSupport.CreateBootstrappedClientRuntime();
        long due = runtime.TimerState.GetDueTicks(Recovery)!.Value;
        ulong generation = runtime.TimerState.GetGeneration(Recovery);
        var result = runtime.Transition(new QuicConnectionTimerExpiredEvent(due - 1, Recovery, generation), due - 1);
        Assert.Empty(result.Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.Equal(0, runtime.RecoveryController.ProbeTimeoutBackoffCount);
        Assert.Equal(generation, runtime.TimerState.GetGeneration(Recovery));
        Assert.Equal(due, runtime.TimerState.GetDueTicks(Recovery));
    }
}
