// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Exercise a shared read notification and contended write cancellation.</summary>
[MemoryDiagnoser]
public class QuicStreamWaiterBenchmarks
{
    private const ulong Credit = 1024;
    private readonly byte[] payload = new byte[16];
    private QuicConnectionStreamState book = null!;
    private QuicConnectionRuntime runtime = null!;
    private QuicStream stream = null!;

    /// <summary>Applications waiting on the same stream.</summary>
    [Params(1, 8)]
    public int Count { get; set; }

    /// <summary>Hold posted writes until canceled by the application.</summary>
    [IterationSetup]
    public void Setup()
    {
        book = new(new QuicConnectionStreamStateOptions(
            false, Credit, Credit, 1, 1, 1, 1, Credit, Credit, Credit, Credit, Credit, Credit));
        runtime = new QuicConnectionRuntime(book, tlsRole: QuicTlsRole.Client);
        runtime.SetStreamWriteDispatcher(static (_, _, _, _, _) => true);
        if (!book.TryOpenLocalStream(true, out _, out _))
        {
            throw new InvalidOperationException();
        }

        stream = new(book, 0, runtime);
    }

    /// <summary>Release the stream after the dispatcher stops accepting work.</summary>
    [IterationCleanup]
    public void Cleanup()
    {
        runtime.Dispose();
        stream.Dispose();
    }

    /// <summary>Wake one generation of readers with a single frame.</summary>
    [Benchmark]
    public async Task Read()
    {
        byte[] destination = new byte[Count];
        var tasks = new Task<int>[Count];
        for (int i = 0; i < Count; i++)
        {
            tasks[i] = stream.ReadAsync(destination.AsMemory(i, 1)).AsTask();
        }

        Deliver();
        await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    /// <summary>Cancel queued requests before the owner relinquishes its turn.</summary>
    [Benchmark]
    public async Task CancelWrites()
    {
        using var stop = new CancellationTokenSource();
        var tasks = new Task[Count];
        for (int i = 0; i < Count; i++)
        {
            tasks[i] = stream.WriteAsync(payload.AsMemory(i, 1), stop.Token).AsTask();
        }

        stop.Cancel();
        try
        {
            await Task.WhenAll(tasks).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            // Each canceled operation must return before cleanup.
        }
    }

    private void Deliver()
    {
        var frame = new QuicStreamFrame(0x0a, new(0), false, 0, true, (ulong)Count,
            false, payload.AsSpan(0, Count), Count + 3);
        if (!book.TryReceiveStreamFrame(frame, out _))
        {
            throw new InvalidOperationException();
        }

        stream.HandleRuntimeNotification(new(QuicStreamNotificationKind.DataAvailable, null));
    }
}
