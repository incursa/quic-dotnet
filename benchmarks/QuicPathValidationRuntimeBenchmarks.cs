// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measures the bounds and response lookup used for candidate paths.</summary>
[MemoryDiagnoser]
public class QuicPathValidationRuntimeBenchmarks
{
    private readonly QuicConnectionPathAmplificationState budget = new(400, 0, false);
    private readonly byte[] first = [1, 2, 3, 4, 5, 6, 7, 8];
    private readonly QuicConnectionPathValidationState validation = new(
        3, false, false, 3, 2, 3, new byte[8], new byte[8])
    {
        OldestChallengePayload = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 },
        ExpandedProbes = 7,
    };

    /// <summary>Credit an attributed datagram and reserve the exact path allowance.</summary>
    [Benchmark]
    public ulong ReserveAmplificationBudget()
    {
        budget.TryRegisterReceivedDatagramPayloadBytes(400, true, out var credited);
        credited.TryConsumeSendBudget(2400, out var reserved);
        return reserved.RemainingSendBudget;
    }

    /// <summary>Reject one excess byte on an unvalidated path.</summary>
    [Benchmark]
    public bool RejectAmplificationExcess() => budget.TryConsumeSendBudget(1201, out _);

    /// <summary>Choose a protected payload length at the expansion boundary.</summary>
    [Benchmark]
    public int ValidationPayload() => QuicConnectionRuntime.GetValidationPayloadLength(budget, 9, 29);

    /// <summary>Compare the estimated and measured timeouts and arm a retry.</summary>
    [Benchmark]
    public long RetryDeadline() => QuicPathProbeSchedule.Start(10, 20000, 25000).Next(10, 1, 20000);

    /// <summary>Look up the earliest outstanding probe after two retries.</summary>
    [Benchmark]
    public bool MatchFirstChallenge() => validation.TryMatch(first, out bool expanded) && expanded;
}
