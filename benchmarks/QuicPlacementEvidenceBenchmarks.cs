// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Exercise host registration and the optional placement evidence handoff.</summary>
[MemoryDiagnoser]
public class QuicPlacementEvidenceBenchmarks
{
    private readonly QuicConnectionShardPlacementDecision decision = QuicConnectionShardPlacementPolicy.Evaluate(
        QuicConnectionShardPlacementObservationMode.ObserveOnly, null, 11, 4, 2, 1, false);
    private readonly Sink sink = new();

    /// <summary>Register a route without an observation sink.</summary>
    [Benchmark]
    public bool Register()
    {
        var state = new QuicConnectionShardPlacementEvidence();
        return state.TryReserve(in decision) && state.TryConfirm(in decision);
    }

    /// <summary>Publish the confirmed choice to an already attached sink.</summary>
    [Benchmark]
    public bool Publish()
    {
        var state = new QuicConnectionShardPlacementEvidence();
        state.Attach(sink);
        return state.TryReserve(in decision) && state.TryConfirm(in decision);
    }

    private sealed class Sink : IQuicConnectionShardPlacementEvidenceSink
    {
        public bool TryPublish(in QuicConnectionShardPlacementDecision placement) =>
            placement.AppliedShardIndex >= 0;
    }
}
