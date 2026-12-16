// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measures stream delivery bookkeeping and retirement with a fixed number of outstanding writes.</summary>
[MemoryDiagnoser]
public class QuicStreamDeliveryBenchmarks
{
    // Keep all test stream IDs inside the one-byte QUIC integer range.
    private const int Count = 16;
    private readonly byte[][] first = new byte[Count][];
    private readonly byte[][] last = new byte[Count][];
    private QuicConnectionStreamState streams = null!;

    /// <summary>Prepare a prefix and a suffix carrying FIN for each outgoing stream.</summary>
    [IterationSetup]
    public void Setup()
    {
        streams = new(new QuicConnectionStreamStateOptions(
            false, 4096, 4096, Count, Count, Count, Count, 64, 64, 64, 64, 64, 64));
        for (int i = 0; i < Count; i++)
        {
            if (!streams.TryOpenLocalStream(false, out var id, out _)
                || !streams.TryReserveSendCapacity(id.Value, 0, 4, true, out _, out _, out _))
            {
                throw new InvalidOperationException();
            }

            first[i] = [0x0A, (byte)id.Value, 2, 1, 2];
            last[i] = [0x0F, (byte)id.Value, 2, 2, 3, 4];
            streams.ReleaseApplicationStream(id.Value);
        }
    }

    /// <summary>Apply two consecutive ACKs and retire the completed send half.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int Consecutive() => Deliver(first, last);

    /// <summary>Acknowledge the final range before its prefix.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int FinFirst() => Deliver(last, first);

    /// <summary>Commit peer capacity after a reset and check a duplicate after retirement.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int RetiredReset()
    {
        for (ulong i = 0; i < Count; i++)
        {
            ulong id = 3 + (i * 4);
            QuicResetStreamFrame reset = new(id, 7, 1);
            if (!streams.TryReceiveResetStreamFrame(reset, out _, out _)
                || !streams.TryAcknowledgeReset(id)
                || !streams.TryPeekPeerStreamCapacityRelease(id, out var release)
                || !streams.TryCommitPeerStreamCapacityRelease(id, release))
            {
                throw new InvalidOperationException();
            }

            streams.ReleaseApplicationStream(id);
            streams.TryReceiveResetStreamFrame(reset, out _, out _);
        }

        return streams.CaptureStreamStorage().FinalSizes;
    }

    /// <summary>Discard subsequent STREAM bytes and settle the unread extent after a stop.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public ulong AbandonedRead()
    {
        Span<byte> bytes = stackalloc byte[] { 0x0B, 3, 2, 1, 2 };
        for (ulong i = 0; i < Count; i++)
        {
            ulong id = 3 + (i * 4);
            bytes[1] = (byte)id;
            if (!streams.TryReceiveStreamDataBlockedFrame(new(id, 8), out _)
                || !streams.TryMarkLocalStopSendingFrameSent(id, out _)
                || streams.TrySettleAbandonedRead(id, abandon: true, out _)
                || !QuicStreamParser.TryParseStreamFrame(bytes, out var frame)
                || !streams.TryReceiveStreamFrame(frame, out _)
                || !streams.TrySettleAbandonedRead(id, abandon: false, out _))
            {
                throw new InvalidOperationException();
            }
        }

        return streams.ConnectionReceiveLimit;
    }

    /// <summary>Publish the first peer stop arriving after delivery of a bidirectional request.</summary>
    [Benchmark(OperationsPerInvoke = Count)]
    public int DeliveredStop()
    {
        int notices = 0;
        for (int i = 0; i < Count; i++)
        {
            if (!streams.TryOpenLocalStream(true, out var id, out _)
                || !streams.TryReserveSendCapacity(id.Value, 0, 0, true, out _, out _, out _)
                || !streams.TryAcknowledgeSendCompletion(id.Value))
            {
                throw new InvalidOperationException();
            }

            streams.TryReceiveStopSendingFrame(new(id.Value, 1), out _, out _, out bool notify);
            if (notify)
            {
                notices++;
            }
        }

        return notices;
    }

    private int Deliver(byte[][] earlier, byte[][] later)
    {
        for (int i = 0; i < Count; i++)
        {
            streams.AcknowledgeStreamFrames(earlier[i]);
            streams.AcknowledgeStreamFrames(later[i]);
        }

        return streams.CaptureStreamStorage().Live;
    }
}
