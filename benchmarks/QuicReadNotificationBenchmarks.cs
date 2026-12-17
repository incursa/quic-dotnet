// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Immutable;
using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measure published read limits and disposal batches at the application and connection boundary.</summary>
[MemoryDiagnoser]
public class QuicReadNotificationBenchmarks
{
    private readonly QuicReadNotificationQueue<QuicReadCredit> credits = new(QuicReadCredit.Empty);
    private readonly QuicReadNotificationQueue<ImmutableHashSet<ulong>> capacity = new([]);

    /// <summary>Number of application notifications coalesced before one owner drain.</summary>
    [Params(1, 16)]
    public int Count { get; set; }

    /// <summary>Raise flow-control limits across four streams and detach the result.</summary>
    [Benchmark]
    public ulong Credit()
    {
        for (ulong i = 0; i < (ulong)Count; i++)
        {
            credits.Submit(i, static (batch, n) => batch.Merge(
                new QuicMaxDataFrame(n), new QuicMaxStreamDataFrame(n % 4, n)));
        }

        return credits.Drain().Connection!.Value.MaximumData;
    }

    /// <summary>Publish stream releases and detach the accumulated stream identifiers.</summary>
    [Benchmark]
    public int Capacity()
    {
        for (ulong i = 0; i < (ulong)Count; i++)
        {
            capacity.Submit(i, static (ids, id) => ids.Add(id));
        }

        return capacity.Drain().Count;
    }
}
