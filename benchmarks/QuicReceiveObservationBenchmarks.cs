// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Exercise receive ownership transfer with and without copy evidence.</summary>
[MemoryDiagnoser]
public class QuicReceiveObservationBenchmarks
{
    private const int Count = 16;
    private const int Length = 1536;
    private const ulong Credit = Count * Length;
    private readonly byte[] payload = new byte[Length];
    private readonly byte[] destination = new byte[Length];
    private QuicConnectionStreamState book = null!;

    /// <summary>Enable lifetime tracking for the same receive operations.</summary>
    [Params(false, true)]
    public bool Observe { get; set; }

    /// <summary>Start with fresh offsets and optionally track terminal release.</summary>
    [IterationSetup]
    public void Setup()
    {
        book = new(new QuicConnectionStreamStateOptions(
            false, Credit, Credit, 1, 1, 1, 1, Credit, Credit, Credit, Credit, Credit, Credit));
        if (Observe)
        {
            book.ConfigureBufferCopyOperationObserver(new Observer());
        }
    }

    /// <summary>Transfer contiguous segments individually to the application.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int Deliver()
    {
        int total = 0;
        for (int i = 0; i < Count; i++)
        {
            Insert(i);
            if (!book.TryReadStreamData(1, destination, out int read, out _, out _, out _, out _))
            {
                throw new InvalidOperationException();
            }

            total += read;
        }

        return total;
    }

    /// <summary>Stage a batch of releases after out-of-order insertion.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public ulong Reset()
    {
        for (int i = Count - 1; i >= 0; i--)
        {
            Insert(i);
        }

        if (!book.TryReceiveResetStreamFrame(new(1, 0, Credit), out var credit, out _))
        {
            throw new InvalidOperationException();
        }

        return credit.MaximumData;
    }

    private void Insert(int index)
    {
        var frame = new QuicStreamFrame(0x0e, new(1), true, (ulong)(index * Length),
            true, Length, false, payload, Length + 6);
        if (!book.TryReceiveStreamFrame(frame, out _))
        {
            throw new InvalidOperationException();
        }
    }

    private sealed class Observer : IQuicBufferCopyOperationObserver
    {
        private ulong sequence;

        public QuicBufferCopyLifetimeToken ObserveBufferCopy(
            QuicBufferCopyPath path, QuicBufferCopyOperation operation, QuicBufferCopyDecisionBoundary decisionBoundary,
            long? joinOperationSequence, int logicalBytes, int copiedBytes, int sourceSegmentCount,
            int requestedCapacityBytes, int retainedCapacityBytes, bool trackTerminalRelease)
            => trackTerminalRelease ? new(++sequence, path, 1, (ulong)retainedCapacityBytes) : default;

        public void ObserveBufferRelease(in QuicBufferCopyLifetimeToken token, QuicBufferReleaseReason reason,
            int releasedCapacityBytes)
        {
            if ((ulong)releasedCapacityBytes != token.RetainedCapacityBytes)
            {
                throw new InvalidOperationException();
            }
        }
    }
}
