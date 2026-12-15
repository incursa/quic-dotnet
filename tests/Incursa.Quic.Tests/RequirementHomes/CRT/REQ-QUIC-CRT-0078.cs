// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-CRT-0078")]
public sealed class REQ_QUIC_CRT_0078
{
    [Fact]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void DrainingAfterClosingPreservesTheExistingTerminalEndTime()
    {
        QuicCrtLifecycleClock clock = new(0);
        using QuicConnectionRuntime runtime = QuicCrtLifecycleRequirementTestSupport.CreateRuntime(clock);

        QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(
            runtime,
            QuicCrtLifecycleRequirementTestSupport.MicrosecondsToTicks(75));

        long closeDueTicks = runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.CloseLifetime)!.Value;

        QuicConnectionTransitionResult result = QuicCrtLifecycleRequirementTestSupport.ReceivePeerClose(
            runtime,
            QuicCrtLifecycleRequirementTestSupport.MicrosecondsToTicks(100));

        Assert.Equal(QuicConnectionPhase.Draining, runtime.Phase);
        Assert.Null(runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.CloseLifetime));
        Assert.Equal(closeDueTicks, runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.DrainLifetime));
        Assert.DoesNotContain(result.Effects, effect => effect is QuicConnectionSendDatagramEffect);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void RepeatedPeerCloseCannotReplaceTheDrainDeadline()
    {
        using QuicConnectionRuntime runtime = QuicCrtLifecycleRequirementTestSupport.CreateRuntime(new QuicCrtLifecycleClock(0));
        QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(runtime, 1);
        long deadline = runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.CloseLifetime)!.Value;
        QuicCrtLifecycleRequirementTestSupport.ReceivePeerClose(runtime, 2);
        ulong generation = runtime.TimerState.GetGeneration(QuicConnectionTimerKind.DrainLifetime);

        QuicConnectionTransitionResult duplicate = QuicCrtLifecycleRequirementTestSupport.ReceivePeerClose(runtime, deadline - 1);

        Assert.Equal(QuicConnectionPhase.Draining, runtime.Phase);
        Assert.Equal(deadline, runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.DrainLifetime));
        Assert.Equal(generation, runtime.TimerState.GetGeneration(QuicConnectionTimerKind.DrainLifetime));
        Assert.DoesNotContain(duplicate.Effects, effect => effect is QuicConnectionSendDatagramEffect);
        QuicCrtLifecycleRequirementTestSupport.ExpireDrainLifetime(runtime);
        Assert.Equal(QuicConnectionPhase.Discarded, runtime.Phase);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Fuzz_PeerCloseInheritsDeadlineAcrossArrivalTimes()
    {
        Random random = new(9000);
        for (int iteration = 0; iteration < 64; iteration++)
        {
            using QuicConnectionRuntime runtime = QuicCrtLifecycleRequirementTestSupport.CreateRuntime(new QuicCrtLifecycleClock(0));
            long start = random.Next(1, 1000);
            QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(runtime, start);
            long deadline = runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.CloseLifetime)!.Value;
            long arrival = iteration switch
            {
                0 => start,
                1 => deadline - 1,
                _ => random.NextInt64(start, deadline),
            };

            QuicConnectionTransitionResult result = QuicCrtLifecycleRequirementTestSupport.ReceivePeerClose(runtime, arrival);

            Assert.Equal(QuicConnectionPhase.Draining, runtime.Phase);
            Assert.Equal(arrival, runtime.TerminalState?.EnteredAtTicks);
            Assert.Null(runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.CloseLifetime));
            Assert.Equal(deadline, runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.DrainLifetime));
            Assert.DoesNotContain(result.Effects, effect => effect is QuicConnectionSendDatagramEffect);
            QuicCrtLifecycleRequirementTestSupport.ExpireDrainLifetime(runtime);
            Assert.Equal(QuicConnectionPhase.Discarded, runtime.Phase);
        }
    }
}
