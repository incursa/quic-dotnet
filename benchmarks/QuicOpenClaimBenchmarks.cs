// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measure stream-open selection and the ordered retry pass.</summary>
[MemoryDiagnoser]
public class QuicOpenClaimBenchmarks
{
    private readonly QuicPendingRequests<QuicStreamType, object> pending = new();
    private readonly object completion = new();

    /// <summary>Number of blocked opens to inspect during credit processing.</summary>
    [Params(1, 32)]
    public int Count { get; set; }

    /// <summary>Install waiting stream opens in reverse request order.</summary>
    [GlobalSetup]
    public void Setup()
    {
        for (int i = Count; i > 0; i--)
        {
            pending.TryRegister(i, QuicStreamType.Bidirectional, completion);
        }
    }

    /// <summary>Capture ordered request numbers without touching completion objects.</summary>
    [Benchmark]
    public int Snapshot() => pending.Snapshot().Length;

    /// <summary>Register and claim one additional unidirectional open.</summary>
    [Benchmark]
    public bool Claim() => pending.TryRegister(0, QuicStreamType.Unidirectional, completion)
        && pending.TryClaim(0, QuicStreamType.Unidirectional, out var claimed)
        && ReferenceEquals(completion, claimed);
}
