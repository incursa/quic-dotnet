// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Exercise uncontended admission to the optional packet-plan collectors.</summary>
[MemoryDiagnoser]
public class QuicAdaptiveAdmissionBenchmarks
{
    private readonly QuicAdaptiveRuntimeStage1EvidenceAccumulator stage = new(default);
    private readonly QuicAdaptiveRuntimeUnifiedEpochEvidenceAccumulator unified = new(default, new Sink());
    private readonly QuicApplicationSendBatchEvidence sample = new();

    /// <summary>Record one application batch decision in an independent collector.</summary>
    [Benchmark]
    public bool StageOne() => stage.TryPublish(in sample);

    /// <summary>Record one application batch decision through the unified collector.</summary>
    [Benchmark]
    public bool Unified() => unified.TryPublish(in sample);

    private sealed class Sink : IQuicAdaptiveRuntimeUnifiedEpochEvidenceSink
    {
        public bool TryPublish(in QuicAdaptiveRuntimeUnifiedEpochEvidence evidence) => true;
    }
}
