// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Exercise targeted delivery, terminal broadcast and changes to observer membership.</summary>
[MemoryDiagnoser]
public class QuicStreamObserverSnapshotBenchmarks
{
    private static readonly QuicStreamNotification Data = new(QuicStreamNotificationKind.DataAvailable, null);
    private static readonly QuicStreamNotification Terminal = new(QuicStreamNotificationKind.ConnectionTerminated, null);
    private readonly QuicStreamObserverDirectory directory = new();
    private int received;

    /// <summary>Streams with one live observer each.</summary>
    [Params(1, 64)]
    public int Streams { get; set; }

    /// <summary>Register the common one-observer case.</summary>
    [GlobalSetup]
    public void Setup()
    {
        for (int i = 0; i < Streams; i++)
        {
            directory.TryAdd((ulong)i * 4, 1, Receive);
        }
    }

    /// <summary>Signal a single stream.</summary>
    [Benchmark]
    public bool Notify() => directory.Notify(0, Data);

    /// <summary>Deliver terminal state to all current streams.</summary>
    [Benchmark]
    public int Broadcast()
    {
        directory.NotifyAll(Terminal);
        return received;
    }

    /// <summary>Add and remove a second observer on one stream.</summary>
    [Benchmark]
    public bool Churn() =>
        directory.TryAdd(0, 2, static _ => { }) && directory.TryRemove(0, 2);

    private void Receive(QuicStreamNotification notification) => received++;
}
