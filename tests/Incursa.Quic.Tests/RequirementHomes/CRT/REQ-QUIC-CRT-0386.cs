// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics;
using Support = Incursa.Quic.Tests.QuicS8P2PathValidationTestSupport;
using RuntimeFactory = Incursa.Quic.Tests.QuicS13ApplicationSendDelayTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0386
{
    private const QuicConnectionTimerKind Timer = QuicConnectionTimerKind.PathValidation;
    private static readonly QuicConnectionPathIdentity Candidate = new("203.0.113.119", RemotePort: 443);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0386")]
    [Requirement("REQ-QUIC-CRT-0391")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Window()
    {
        var random = new Random(386);
        foreach (ulong current in new ulong[] { 1, 998999, 999000, 1023999, 1024000, 1024001, 6000000, ulong.MaxValue })
        {
            for (int i = 0; i < 64; i++)
            {
                long start = i == 0 ? 0 : random.NextInt64(long.MaxValue);
                ulong delay = i % 2 == 0 ? 25000UL : 0UL;
                var schedule = QuicPathProbeSchedule.Start(start, current, delay);
                ulong basis = Math.Max(current, 999000 + delay);
                Assert.Equal(basis, schedule.IntervalMicros);
                Assert.Equal(Due(start, basis, 3), schedule.ExpiresAt);
                Assert.Equal(Due(start, basis, 1), schedule.Next(start, 1, current));
                Assert.Equal(schedule.ExpiresAt, schedule.Next(start, 3, current));
                Assert.Equal(schedule.ExpiresAt, schedule.Next(start, 2, ulong.MaxValue));
            }
        }

        static long Due(long start, ulong basis, int count)
        {
            decimal result = start + decimal.Ceiling((decimal)basis * count / 1_000_000 * Stopwatch.Frequency);
            return result >= long.MaxValue ? long.MaxValue : (long)result;
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0387")]
    [Requirement("REQ-QUIC-CRT-0388")]
    [Requirement("REQ-QUIC-CRT-0102")]
    [Requirement("RFC9000-S8-2-4-P2-R01")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Cadence()
    {
        using var runtime = RuntimeFactory.CreateFinishedClientRuntimeWithValidatedActivePath();
        Support.StartCandidatePath(runtime, Candidate, 20);
        var initial = runtime.CandidatePaths[Candidate].Validation;
        long expiry = initial.Schedule!.Value.ExpiresAt;
        Assert.True(initial.ValidationDeadlineTicks < expiry);
        foreach (ulong count in new ulong[] { 2, 3 })
        {
            long due = runtime.TimerState.GetDueTicks(Timer)!.Value;
            ulong generation = runtime.TimerState.GetGeneration(Timer);
            Assert.False(Fire(runtime, due - 1).StateChanged);
            Assert.Equal(due, runtime.TimerState.GetDueTicks(Timer));
            Assert.Equal(generation, runtime.TimerState.GetGeneration(Timer));
            var result = Fire(runtime, due);
            Assert.Single(result.Effects.OfType<QuicConnectionSendDatagramEffect>(), d => d.PathIdentity == Candidate);
            var probe = runtime.CandidatePaths[Candidate].Validation;
            Assert.Equal(count, probe.ChallengeSendCount);
            Assert.Equal(expiry, probe.Schedule!.Value.ExpiresAt);
            Assert.False(probe.ChallengePayload.Span.SequenceEqual(probe.PreviousChallengePayload.Span));
        }

        Assert.Equal(expiry, runtime.TimerState.GetDueTicks(Timer));
        Assert.Empty(Fire(runtime, expiry).Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.True(runtime.CandidatePaths[Candidate].Validation.IsAbandoned);
        Assert.Null(runtime.TimerState.GetDueTicks(Timer));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0389")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Refusal()
    {
        using var runtime = RuntimeFactory.CreateFinishedClientRuntimeWithValidatedActivePath();
        Support.StartCandidatePath(runtime, Candidate, 20, receivedPayloadBytes: 16);
        var first = runtime.CandidatePaths[Candidate];
        Assert.Equal(1UL, first.Validation.ChallengeSendCount);
        Assert.True(first.AmplificationState.SentPayloadBytes > 24);
        var retry = Fire(runtime, first.Validation.ValidationDeadlineTicks!.Value);
        Assert.Empty(retry.Effects.OfType<QuicConnectionSendDatagramEffect>());
        var refused = runtime.CandidatePaths[Candidate];
        Assert.Equal(first.Validation.Schedule, refused.Validation.Schedule);
        Assert.Equal(first.Validation.ChallengePayload, refused.Validation.ChallengePayload);
        Assert.Equal(first.AmplificationState, refused.AmplificationState);
        Assert.Equal(1UL, refused.Validation.ChallengeSendCount);
        Assert.True(refused.Validation.ValidationDeadlineTicks > first.Validation.ValidationDeadlineTicks);
        Fire(runtime, first.Validation.Schedule!.Value.ExpiresAt);
        Assert.True(runtime.CandidatePaths[Candidate].Validation.IsAbandoned);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0390")]
    [Requirement("REQ-QUIC-CRT-0072")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Fallback()
    {
        using var runtime = RuntimeFactory.CreateFinishedClientRuntimeWithValidatedActivePath();
        var active = runtime.ActivePath!.Value.Identity;
        Support.StartCandidatePath(runtime, Candidate, 20);
        long expiry = runtime.CandidatePaths[Candidate].Validation.Schedule!.Value.ExpiresAt;
        var failure = Fire(runtime, expiry + 1);
        Assert.True(runtime.CandidatePaths[Candidate].Validation.IsAbandoned);
        Assert.Equal(active, runtime.ActivePath!.Value.Identity);
        Assert.True(runtime.HasValidatedPath);
        Assert.Empty(failure.Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.Null(runtime.TimerState.GetDueTicks(Timer));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0073")]
    [Requirement("REQ-QUIC-RFC9000-S8P2P4-0003")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void LastPath()
    {
        var (runtime, _, candidate) = QuicS8P2P4NoViablePathTestSupport.CreateRuntimeWithCandidatePath(
            "203.0.113.40", "203.0.113.41", validateActivePath: false);
        using (runtime)
        {
            var failure = Fire(runtime, runtime.CandidatePaths[candidate].Validation.Schedule!.Value.ExpiresAt);
            Assert.Equal(QuicConnectionPhase.Discarded, runtime.Phase);
            Assert.Single(failure.Effects.OfType<QuicConnectionDiscardConnectionStateEffect>());
            Assert.Null(runtime.TimerState.GetDueTicks(Timer));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0392")]
    [Requirement("REQ-QUIC-CRT-0071")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void ReturnPath()
    {
        using var runtime = RuntimeFactory.CreateFinishedClientRuntimeWithValidatedActivePath();
        var other = new QuicConnectionPathIdentity("203.0.113.120", RemotePort: 443);
        Support.StartCandidatePath(runtime, Candidate, 20);
        Support.StartCandidatePath(runtime, other, 21);
        byte[] response = runtime.CandidatePaths[Candidate].Validation.ChallengePayload.ToArray();
        var validated = Support.ReceiveProtectedPathResponse(runtime, other, response, 0x61, 22);
        var promotion = Assert.Single(validated.Effects.OfType<QuicConnectionPromoteActivePathEffect>());
        Assert.Equal(Candidate, promotion.PathIdentity);
        Assert.Equal(Candidate, runtime.ActivePath!.Value.Identity);
        Assert.False(runtime.CandidatePaths[other].Validation.IsValidated);
        Assert.Equal(runtime.CandidatePaths[other].Validation.ValidationDeadlineTicks, runtime.TimerState.GetDueTicks(Timer));
        var duplicate = Support.ReceiveProtectedPathResponse(runtime, other, response, 0x62, 23);
        Assert.Empty(duplicate.Effects.OfType<QuicConnectionPromoteActivePathEffect>());
        Assert.False(runtime.CandidatePaths[other].Validation.IsValidated);
        Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0393")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void OldestResponse()
    {
        using var runtime = RuntimeFactory.CreateFinishedClientRuntimeWithValidatedActivePath();
        byte[] response = SendThree(runtime);
        var probe = runtime.CandidatePaths[Candidate].Validation;
        Assert.True(probe.OldestChallengePayload.Span.SequenceEqual(response));
        Support.ReceiveProtectedPathResponse(runtime, Candidate, response, 0x61, probe.ChallengeSentAtTicks!.Value + 1);
        Assert.Equal(Candidate, runtime.ActivePath!.Value.Identity);
        Assert.Null(runtime.TimerState.GetDueTicks(Timer));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0394")]
    [Requirement("REQ-QUIC-CRT-0395")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void TimerRace()
    {
        foreach (bool timerFirst in new[] { false, true })
        {
            using var runtime = RuntimeFactory.CreateFinishedClientRuntimeWithValidatedActivePath();
            var original = runtime.ActivePath!.Value.Identity;
            byte[] response = SendThree(runtime);
            long deadline = runtime.TimerState.GetDueTicks(Timer)!.Value;
            var timer = new QuicConnectionTimerExpiredEvent(deadline, Timer, runtime.TimerState.GetGeneration(Timer));
            if (timerFirst)
            {
                Assert.True(runtime.Transition(timer, deadline).StateChanged);
            }

            var result = Support.ReceiveProtectedPathResponse(runtime, original, response, 0x62, deadline);
            Assert.Equal(timerFirst ? original : Candidate, runtime.ActivePath!.Value.Identity);
            Assert.Equal(!timerFirst, result.Effects.OfType<QuicConnectionPromoteActivePathEffect>().Any());
            Assert.False(runtime.Transition(timer, deadline).StateChanged);
            Assert.Null(runtime.TimerState.GetDueTicks(Timer));
        }
    }

    private static byte[] SendThree(QuicConnectionRuntime runtime)
    {
        Support.StartCandidatePath(runtime, Candidate, 20);
        byte[] response = runtime.CandidatePaths[Candidate].Validation.ChallengePayload.ToArray();
        Fire(runtime, runtime.TimerState.GetDueTicks(Timer)!.Value);
        Fire(runtime, runtime.TimerState.GetDueTicks(Timer)!.Value);
        Assert.Equal(3UL, runtime.CandidatePaths[Candidate].Validation.ChallengeSendCount);
        return response;
    }

    private static QuicConnectionTransitionResult Fire(QuicConnectionRuntime runtime, long ticks)
        => runtime.Transition(new QuicConnectionTimerExpiredEvent(ticks, Timer, runtime.TimerState.GetGeneration(Timer)), ticks);
}
