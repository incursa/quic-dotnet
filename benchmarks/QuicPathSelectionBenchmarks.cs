// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measure peer path selection separately from packet decryption and ACK history.</summary>
[MemoryDiagnoser]
public class QuicPathSelectionBenchmarks
{
    /// <summary>Observe in-order data interspersed with later probing packets and duplicate delivery.</summary>
    [Benchmark(OperationsPerInvoke = 256)]
    public int InterleavedPackets()
    {
        QuicNonProbingPacketHistory history = default;
        int changes = 0;
        for (ulong number = 0; number < 256; number += 4)
        {
            changes += history.TryAdvance(number + 3, probingOnly: true) ? 1 : 0;
            changes += history.TryAdvance(number + 1, probingOnly: false) ? 1 : 0;
            changes += history.TryAdvance(number, probingOnly: false) ? 1 : 0;
            changes += history.TryAdvance(number + 2, probingOnly: false) ? 1 : 0;
        }

        return changes;
    }
}
