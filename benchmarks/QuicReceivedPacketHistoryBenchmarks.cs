// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measures steady-state receipt checks in one packet number space.</summary>
[MemoryDiagnoser]
public class QuicReceivedPacketHistoryBenchmarks
{
    private QuicReceivedPacketHistory history;

    /// <summary>Populates the window before measuring its rollover.</summary>
    [GlobalSetup]
    public void Setup()
    {
        history = default;
        for (ulong number = 0; number < QuicReceivedPacketHistory.Capacity; number++)
        {
            history.Record(number);
        }
    }

    /// <summary>Processes consecutive numbers across bitmap word boundaries.</summary>
    [Benchmark(OperationsPerInvoke = 256)]
    public ulong Sequential()
    {
        ulong start = history.Expected;
        for (ulong number = start; number < start + 256; number++)
        {
            if (history.IsNew(number))
            {
                history.Record(number);
            }
        }

        return history.Expected;
    }

    /// <summary>Fills one gap and checks one duplicate for each new high number.</summary>
    [Benchmark(OperationsPerInvoke = 256)]
    public int DuplicateAndReordered()
    {
        int accepted = 0;
        for (int i = 0; i < 256; i++)
        {
            ulong gap = history.Expected;
            if (history.IsNew(gap + 1))
            {
                history.Record(gap + 1);
                accepted++;
            }

            if (history.IsNew(gap))
            {
                history.Record(gap);
                accepted++;
            }

            if (history.IsNew(gap + 1))
            {
                accepted++;
            }
        }

        return accepted;
    }
}
