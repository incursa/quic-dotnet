// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measures first contact, cancellation and replay on peer bidirectional streams.</summary>
[MemoryDiagnoser]
public class QuicStreamControlRuntimeBenchmarks
{
    private const int Count = 64;
    private readonly byte[] payload = new byte[32];
    private QuicConnectionStreamState streams = null!;

    /// <summary>Start each batch with a fresh peer stream allowance.</summary>
    [IterationSetup]
    public void Setup() => streams = new(new QuicConnectionStreamStateOptions(
        false, 4096, 4096, Count, Count, Count, Count, 64, 64, 64, 64, 64, 64));

    /// <summary>Open peer streams on credit and publish each only once.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int CreditBeforeData()
    {
        int accepted = 0;
        for (ulong id = 1; id < Count * 4; id += 4)
        {
            streams.TryApplyMaxStreamDataFrame(new(id, 128), out _);
            if (streams.TryMarkPeerAcceptQueued(id))
            {
                accepted++;
            }
        }

        return accepted;
    }

    /// <summary>Commit a reset, format the control and handle a delayed second request.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int ResetAndReplay()
    {
        int bytes = 0;
        for (ulong id = 1; id < Count * 4; id += 4)
        {
            if (streams.TryReceiveStopSendingFrame(new(id, 42), out var reset, out _)
                && QuicFrameCodec.TryFormatResetStreamFrame(reset, payload, out int written))
            {
                bytes += written;
            }

            streams.TryReceiveStopSendingFrame(new(id, 99), out _, out _);
        }

        return bytes;
    }
}
