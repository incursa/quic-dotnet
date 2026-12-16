// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Exercises flight accounting, cross-space loss and queued admission.</summary>
[MemoryDiagnoser]
public class QuicPathCongestionBenchmarks
{
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;
    private readonly QuicCongestionControlState state = new();
    private readonly QuicRecoveryController path = new();
    private readonly QuicSendPolicySnapshot snapshot = new(true, true, 1_280, 1_200,
        64_000, 5_120, 0, false, 24_000, false, true, true, 50, 12, 1_280);

    /// <summary>Seed the shared estimator.</summary>
    [GlobalSetup]
    public void Setup()
    {
        path.RecordPacketSent(App, 0, 0);
        path.RecordAcknowledgment(App, 0, 1_000, [0]);
    }

    /// <summary>Compute the maximum queued datagram burst.</summary>
    [Benchmark]
    public int AdmitBurst() => QuicSendPolicy.ComputeQueuedApplicationSendBudget(snapshot).MaxDatagrams;

    /// <summary>Retire a full flight in one ACK.</summary>
    [Benchmark]
    public ulong RetireFlight()
    {
        state.Reset();
        state.RegisterPacketSent(12_000);
        bool full = state.IsWindowFullyUsed;
        for (ulong i = 0; i < 10; i++)
        {
            state.TryRegisterAcknowledgedPacket(1_200, i, pacingLimited: full, ackReceivedAtMicros: 100);
        }

        return state.CongestionWindowBytes;
    }

    /// <summary>Evaluate loss among reordered ACKs in a bounded history.</summary>
    [Benchmark]
    public bool ReorderedLoss()
    {
        for (ulong i = 0; i < 32; i++)
        {
            path.RecordCongestionOutcome(App, i, 5_000 + i, i % 4 != 0);
        }

        path.RecordLateAcknowledgment(App, 4);
        return path.TryApplyPersistentCongestion(state, 6_000, 25_000);
    }
}
