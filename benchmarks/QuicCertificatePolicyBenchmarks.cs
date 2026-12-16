// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Isolate certificate policy dispatch bookkeeping from platform chain building.</summary>
[MemoryDiagnoser]
public class QuicCertificatePolicyBenchmarks
{
    /// <summary>Transfer one decision to the connection event queue boundary.</summary>
    [Benchmark]
    public bool Accept()
    {
        QuicCertificatePolicyRequest request = new(static () => true);
        var effect = new QuicConnectionEvaluateCertificatePolicyEffect(request);
        var result = new QuicConnectionCertificatePolicyCompletedEvent(1, effect.Request.Evaluate()!);
        return result.Decision.Accepted && ReferenceEquals(result.Decision.Request, request);
    }

    /// <summary>Discard queued work after connection shutdown.</summary>
    [Benchmark]
    public bool Cancel()
    {
        QuicCertificatePolicyRequest request = new(static () => true);
        var effect = new QuicConnectionEvaluateCertificatePolicyEffect(request);
        request.Cancel();
        return effect.Request.Evaluate() is null;
    }
}
