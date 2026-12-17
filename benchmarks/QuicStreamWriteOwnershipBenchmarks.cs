// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Exercise write reservation, blocked notice selection and pending request ownership.</summary>
[MemoryDiagnoser]
public class QuicStreamWriteOwnershipBenchmarks
{
    private const int Count = 16;
    private const int Window = 1024;
    private const int Chunk = 32 * 1024;
    private const ulong Stride = 4;
    private readonly byte[] payload = new byte[Window];
    private readonly PendingApplicationSendRequest[] consecutive = new PendingApplicationSendRequest[2];
    private QuicConnectionStreamState streams = null!;
    private QuicApplicationSendQueue queue = null!;
    private QuicConnectionRuntime runtime = null!;

    /// <summary>Give independent bidirectional streams the same credit and a queued range each.</summary>
    [IterationSetup]
    public void Setup()
    {
        streams = new(new QuicConnectionStreamStateOptions(
            false, Count * Window, Count * Window, Count, Count, Count, Count,
            Window, Window, Window, Window, Window, Window));
        runtime = new QuicConnectionRuntime(streams, tlsRole: QuicTlsRole.Client);
        runtime.SetStreamWriteDispatcher(static (_, _, _, _, _) => true);
        queue = new();
        const int tail = 6;
        consecutive[0] = new(0, 0, 0, payload, tail, ContainsRawStreamData: true);
        consecutive[1] = new(1, 0, 0, payload, Window, ContainsRawStreamData: true, StreamOffset: tail);
        for (int i = 0; i < Count; i++)
        {
            if (!streams.TryOpenLocalStream(true, out var id, out _))
            {
                throw new InvalidOperationException();
            }

            queue.EnqueueRawStreamData(id.Value, 0,
                QuicBufferPool.RentBytes(Window, QuicBufferPoolOwner.QueuedRawStreamData), Window, 0, false);
        }
    }

    /// <summary>Return all owned buffers and release the connection.</summary>
    [IterationCleanup]
    public void Cleanup()
    {
        queue.Clear();
        runtime.Dispose();
    }

    /// <summary>Reserve a final range that fits exactly.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int WholeRange() => Reserve(Window);

    /// <summary>Limit each nonfinal prefix to the remaining stream credit.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int PartialRange() => Reserve(Chunk);

    /// <summary>Look up queued work for each stream before issuing a blocked notice.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int CheckQueuedScopes()
    {
        int queued = 0;
        for (ulong i = 0; i < Count; i++)
        {
            if (queue.HasPendingWritesForStream(i * Stride))
            {
                queued++;
            }
        }

        return queued;
    }

    /// <summary>Size one queued tail and the next raw prefix across different packet budgets.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int JoinRawRanges()
    {
        if (!consecutive[0].TryGetStreamFrame(out var first))
        {
            throw new InvalidOperationException();
        }

        int bytes = 0;
        for (int i = 0; i < Count; i++)
        {
            bytes += QuicApplicationSendScheduler.GetContiguousRawSuffixLength(
                consecutive, first, Window - i, QuicApplicationSendBatchPolicyMode.LegacyCurrent);
        }

        return bytes;
    }

    /// <summary>Cancel a posted request before the reducer claims the completion source.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public async Task<int> CancelPendingWrites()
    {
        int canceled = 0;
        for (ulong i = 0; i < Count; i++)
        {
            using var source = new CancellationTokenSource();
            var write = runtime.WriteStreamAsync(i * Stride, payload, source.Token);
            source.Cancel();
            try
            {
                await write.ConfigureAwait(false);
            }
            catch (OperationCanceledException ex) when (ex.CancellationToken == source.Token)
            {
                canceled++;
            }
        }

        return canceled;
    }

    private int Reserve(int length)
    {
        int total = 0;
        for (ulong i = 0; i < Count; i++)
        {
            if (streams.PrepareStreamWrite(i * Stride, length, true, out var range,
                    out _, out _, out _, out _, allowPartial: true) != QuicConnectionStreamWritePreparationStatus.Reserved)
            {
                throw new InvalidOperationException();
            }

            total += range.ReservedLength;
        }

        return total;
    }
}
