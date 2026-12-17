// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measure optional ACK selection with sparse receipt history at the path limit.</summary>
[MemoryDiagnoser]
public class QuicApplicationAckFitBenchmarks
{
    private readonly byte[] payload = new byte[1379];
    private QuicSenderFlowController flow = null!;

    /// <summary>One range, a near-full history, or a prefix larger than the admission allowance.</summary>
    [Params(1, 30, 32)]
    public int RangeCount { get; set; }

    /// <summary>Prepare discontiguous packet receipts without running the delayed ACK scheduler.</summary>
    [GlobalSetup]
    public void Setup()
    {
        flow = new QuicSenderFlowController();
        for (ulong i = 1; i <= (ulong)RangeCount; i++)
        {
            flow.RecordIncomingPacket(QuicPacketNumberSpace.ApplicationData, 2 * i, true, 0);
        }
    }

    /// <summary>Return the accepted prefix size, or zero when the ACK must remain pending.</summary>
    [Benchmark]
    public int SelectPrefix()
    {
        if (!QuicConnectionAckHelpers.TryBuildApplicationAckPiggybackFrame(
            payload, flow, 0, 1443, out int size, out var ack))
        {
            return 0;
        }

        ack.Dispose();
        return size;
    }
}
