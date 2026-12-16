// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measures peer control dispatch into stream state across distinct identifier gaps.</summary>
[MemoryDiagnoser]
public class QuicPeerStreamOpeningBenchmarks
{
    private const int Count = 64;
    private QuicConnectionStreamState streams = null!;

    /// <summary>Distance in streams between successive references of the same direction.</summary>
    [Params(1, 1024)]
    public int Stride { get; set; }

    /// <summary>Keep the same advertised limit across both input distributions.</summary>
    [IterationSetup]
    public void Setup() => streams = new(new QuicConnectionStreamStateOptions(
        false, 4096, 4096, 65536, 65536, Count, Count, 64, 64, 64, 64, 64, 64));

    /// <summary>Open peer streams from blocked indications and offer each one for acceptance.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int BlockedFirst()
    {
        int accepted = 0;
        for (int i = 0; i < Count; i++)
        {
            ulong id = 1 + ((ulong)(i * Stride) << 2);
            if (streams.TryReceiveStreamDataBlockedFrame(new(id, 64), out _) && streams.TryMarkPeerAcceptQueued(id))
            {
                accepted++;
            }
        }

        return accepted;
    }

    /// <summary>Receive reset before data on one-way streams, including credit and completion.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int ResetFirst()
    {
        int completed = 0;
        for (int i = 0; i < Count; i++)
        {
            ulong id = 3 + ((ulong)(i * Stride) << 2);
            if (streams.TryReceiveResetStreamFrame(new(id, 7, 4), out _, out _)
                && streams.TryMarkPeerAcceptQueued(id)
                && streams.TryAcknowledgeReset(id))
            {
                completed++;
            }
        }

        return completed;
    }

    /// <summary>Touch lower stream identifiers after opening the top of the permitted range.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int LowerLookups()
    {
        streams.TryReceiveStreamDataBlockedFrame(new(262141, 64), out _);
        int available = 0;
        for (int i = 0; i < Count; i++)
        {
            if (streams.TryGetStreamSnapshot(1 + ((ulong)(i * Stride) << 2), out _))
            {
                available++;
            }
        }

        return available;
    }
}
