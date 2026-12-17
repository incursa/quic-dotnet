// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measure registration, rejected selection and exact removal of stream controls.</summary>
[MemoryDiagnoser]
public class QuicStreamControlClaimBenchmarks
{
    private readonly QuicStreamControlRequests requests = new();
    private readonly QuicConnectionStreamActionEvent reset = new(
        0, 1, QuicConnectionStreamActionKind.Reset, StreamId: 0, ApplicationErrorCode: 42);
    private readonly QuicConnectionStreamActionEvent stop = new(
        0, 1, QuicConnectionStreamActionKind.StopSending, StreamId: 0, ApplicationErrorCode: 42);

    /// <summary>Register and claim a single operation.</summary>
    [Benchmark]
    public bool Claim()
    {
        var source = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        return requests.TryRegister(reset, source) && requests.TryClaim(reset, out var found)
            && ReferenceEquals(source, found);
    }

    /// <summary>Discard a conflicting control before taking the original request.</summary>
    [Benchmark]
    public bool Conflict()
    {
        var source = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        return requests.TryRegister(reset, source) && !requests.TryClaim(stop, out _)
            && requests.TryClaim(reset, out var found) && ReferenceEquals(source, found);
    }
}
