// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Numerics;

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-CRT-0101")]
public sealed class REQ_QUIC_CRT_0101
{
    [Theory]
    [InlineData(1UL)]
    [InlineData(1_000_000_000_000UL)]
    [InlineData(ulong.MaxValue)]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void DeadlineUsesThreePtosWithoutIntermediateOverflow(ulong ptoMicros)
    {
        QuicConnectionLifecycleTimerState timer = new();
        timer.UpdateTerminalEndTicks(7, ptoMicros, preserveTerminalEndTicks: false);
        Assert.Equal(ExpectedDeadline(7, ptoMicros), timer.TerminalEndTicks);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Fuzz_DeadlineRoundsUpAndSaturatesAtTheClockLimit()
    {
        Random random = new(101);
        QuicConnectionLifecycleTimerState timer = new();
        for (int i = 0; i < 128; i++)
        {
            long start = i % 2 == 0 ? random.Next() : long.MaxValue - random.Next();
            ulong pto = (ulong)random.NextInt64(1, i % 3 == 0 ? 1_000_000_000_000_000L : 10_000L);
            timer.UpdateTerminalEndTicks(start, pto, preserveTerminalEndTicks: false);
            long expected = ExpectedDeadline(start, pto);
            Assert.Equal(expected, timer.TerminalEndTicks);
            timer.UpdateTerminalEndTicks(start, 1, preserveTerminalEndTicks: true);
            Assert.Equal(expected, timer.TerminalEndTicks);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void EarlyLifetimeNotificationCannotConsumeTheArmedTimer(bool drain)
    {
        using QuicConnectionRuntime runtime = QuicCrtLifecycleRequirementTestSupport.CreateRuntime(new(0));
        QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(runtime);
        if (drain)
        {
            QuicCrtLifecycleRequirementTestSupport.ReceivePeerClose(runtime, 3);
        }

        var kind = drain ? QuicConnectionTimerKind.DrainLifetime : QuicConnectionTimerKind.CloseLifetime;
        long due = runtime.TimerState.GetDueTicks(kind)!.Value;
        ulong generation = runtime.TimerState.GetGeneration(kind);
        var early = runtime.Transition(new QuicConnectionTimerExpiredEvent(due - 1, kind, generation), due - 1);
        Assert.False(early.StateChanged);
        Assert.Empty(early.Effects);
        Assert.Equal(due, runtime.TimerState.GetDueTicks(kind));
        Assert.Equal(generation, runtime.TimerState.GetGeneration(kind));
        runtime.Transition(new QuicConnectionTimerExpiredEvent(due, kind, generation), due);
        Assert.Equal(QuicConnectionPhase.Discarded, runtime.Phase);
    }

    private static long ExpectedDeadline(long start, ulong pto)
    {
        BigInteger numerator = new BigInteger(pto) * 3 * Stopwatch.Frequency;
        BigInteger ticks = BigInteger.DivRem(numerator, 1_000_000, out BigInteger remainder);
        return (long)BigInteger.Min(long.MaxValue, start + ticks + (remainder.IsZero ? 0 : 1));
    }
}
