// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.


using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Reserve a single local write at and across the peer's current stream limit.</summary>
[MemoryDiagnoser]
public class QuicPublicWriteWindowBenchmarks
{
    private const int Window = 16 * 1024;
    private const int Count = 16;
    private QuicConnectionStreamState streams = null!;

    /// <summary>Include both sides of the window and the local chunk boundary.</summary>
    [Params(Window, Window + 1, 24_000, 32 * 1024)]
    public int Length { get; set; }

    /// <summary>Start with one untouched window for each peer-readable stream.</summary>
    [IterationSetup]
    public void Setup()
    {
        streams = new(new QuicConnectionStreamStateOptions(
            false, Count * Window, Count * Window, Count, Count, Count, Count,
            Window, Window, Window, Window, Window, Window));
        for (int i = 0; i < Count; i++)
        {
            if (!streams.TryOpenLocalStream(true, out _, out _))
            {
                throw new InvalidOperationException();
            }
        }
    }

    /// <summary>Reserve exactly the available bytes even when the final write spans more credit.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int ReservePrefix()
    {
        const ulong stride = 4;
        int total = 0;
        for (ulong i = 0; i < Count; i++)
        {
            if (streams.PrepareStreamWrite(i * stride, Length, true, out var range,
                    out _, out _, out _, out _, allowPartial: true) != QuicConnectionStreamWritePreparationStatus.Reserved
                || range.ReservedLength != Window)
            {
                throw new InvalidOperationException();
            }

            total += range.ReservedLength;
        }

        return total;
    }
}
