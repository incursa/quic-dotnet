// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measure matching an outbound DATAGRAM while validating the submitted payload range.</summary>
[MemoryDiagnoser]
public class QuicDatagramClaimBenchmarks
{
    private readonly QuicPendingRequests<ReadOnlyMemory<byte>, object> pending = new();
    private readonly ReadOnlyMemory<byte> data = new byte[1200];
    private readonly object completion = new();

    /// <summary>Register an array-backed slice and consume its exact event.</summary>
    [Benchmark]
    public bool Claim() => pending.TryRegister(1, data, completion)
        && pending.TryClaim(1, data, out var claimed)
        && ReferenceEquals(completion, claimed);
}
