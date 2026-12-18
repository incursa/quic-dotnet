// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;
using Source = Incursa.Quic.QuicConnectionRuntime.StreamActionRequestCompletionSource;

namespace Incursa.Quic.Benchmarks;

/// <summary>Exercise publication and removal at different numbers of pending writes.</summary>
[MemoryDiagnoser]
public class QuicPendingWriteBenchmarks
{
    private const ulong Credit = 65536;
    private QuicConnectionRuntime runtime = null!;
    private QuicPendingWrites writes = null!;
    private Source source = null!;

    /// <summary>Number of unrelated writes that remain pending throughout each operation.</summary>
    [Params(0, 16, 128)]
    public int Pending { get; set; }

    /// <summary>Seed a mix of posted requests and flow control retries.</summary>
    [GlobalSetup]
    public void Setup()
    {
        var book = new QuicConnectionStreamState(new QuicConnectionStreamStateOptions(
            false, Credit, Credit, 1, 1, 1, 1, Credit, Credit, Credit, Credit, Credit, Credit));
        runtime = new QuicConnectionRuntime(book, tlsRole: QuicTlsRole.Client);
        writes = new();
        source = CreateSource();
        for (int i = 1; i <= Pending; i++)
        {
            if (!writes.TryPublish(i, new(CreateSource()), retry: (i & 1) == 0))
            {
                throw new InvalidOperationException();
            }
        }
    }

    /// <summary>Release the runtime used by the synthetic completion sources.</summary>
    [GlobalCleanup]
    public void Cleanup() => runtime.Dispose();

    /// <summary>Publish and select one matching event.</summary>
    [Benchmark]
    public bool Select()
        => writes.TryPublish(0, new(source), retry: false)
            && writes.TryClaim(0, 0, QuicConnectionStreamActionKind.Write, out _);

    /// <summary>Publish and withdraw a specific retry.</summary>
    [Benchmark]
    public bool Retry()
    {
        var offer = new QuicPendingWrites.Publication(source);
        return writes.TryPublish(0, offer, retry: true) && writes.TryWithdraw(0, offer);
    }

    /// <summary>Cancel a posted write before its event arrives.</summary>
    [Benchmark]
    public bool Cancel()
        => writes.TryPublish(0, new(source), retry: false) && writes.TryCancel(0, out _);

    private Source CreateSource()
    {
        var result = new Source(runtime);
        result.Prepare();
        result.ConfigureWrite(QuicConnectionStreamActionKind.Write, 0, 1);
        return result;
    }
}
