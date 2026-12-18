// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measure lookup and send progress publication on established streams.</summary>
[MemoryDiagnoser]
public class QuicSendStorageBenchmarks
{
    private const int Count = 32;
    private const int Size = 1024;
    private const ulong Credit = Count * Size;
    private const ulong Stride = 4;
    private QuicConnectionStreamState book = null!;

    /// <summary>Create independent bidirectional streams sharing connection credit.</summary>
    [GlobalSetup]
    public void Setup()
    {
        book = new(new QuicConnectionStreamStateOptions(
            false, Credit, Credit, Count, Count, Count, Count, Size, Size, Size, Size, Size, Size));
        for (int i = 0; i < Count; i++)
        {
            if (!book.TryOpenLocalStream(true, out _, out _))
            {
                throw new InvalidOperationException();
            }
        }
    }

    /// <summary>Resolve priorities without accessing receive buffers.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int Priority()
    {
        int total = 0;
        for (ulong i = 0; i < Count; i++)
        {
            if (!book.TryGetStreamPriority(i * Stride, out var priority))
            {
                throw new InvalidOperationException();
            }

            total += priority;
        }

        return total;
    }

    /// <summary>Reserve a full window, sample progress and undo before commitment.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public ulong ReserveAndRestore()
    {
        ulong total = 0;
        for (ulong i = 0; i < Count; i++)
        {
            ulong id = i * Stride;
            if (book.PrepareStreamWrite(id, Size, true, out var pending, out _, out _, out _)
                    != QuicConnectionStreamWritePreparationStatus.Reserved
                || !book.TryGetStreamSnapshot(id, out var stream)
                || !book.TryRestoreSendState(pending.SendStateBeforeWrite))
            {
                throw new InvalidOperationException();
            }

            total += stream.UniqueBytesSent;
        }

        return total;
    }
}
