// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measures the sender operations used by repair, pacing and flow control.</summary>
[MemoryDiagnoser]
public class QuicTransportSchedulingBenchmarks
{
    private static readonly QuicConnectionPathIdentity Path = new("192.0.2.1");
    private readonly byte[] payload;

    /// <summary>Prepares a mixed repair with a variable-width offset and a second stream's FIN.</summary>
    public QuicTransportSchedulingBenchmarks()
    {
        byte[] buffer = new byte[1400];
        if (!QuicFrameCodec.TryFormatStreamFrame(0x0F, 4, 61, new byte[1330], buffer, out int written)
            || !QuicFrameCodec.TryFormatStreamFrame(0x0B, 8, 0, [], buffer.AsSpan(written), out int tail))
        {
            throw new InvalidOperationException();
        }

        payload = buffer[..(written + tail)];
    }

    /// <summary>Reframe oversized data at a smaller path payload limit.</summary>
    [Benchmark]
    public int SplitStreamRepair()
        => QuicRepairPayload.TryPartition(payload, 1150, out var head, out var tail) ? head.Length + tail.Length : 0;

    /// <summary>Keep the surviving stream when the other stream is reset.</summary>
    [Benchmark]
    public int RemoveResetStream()
        => QuicRepairPayload.TryFilter(payload, 4, out var kept, out _) ? kept.Length : 0;

    /// <summary>Charge an initial burst and compute the next pacing deadline.</summary>
    [Benchmark]
    public ulong PacingDelay()
    {
        QuicApplicationPacer pacer = default;
        pacer.GetDelayMicros(Path, 0, 1200, 12000, 80000);
        pacer.RecordSend(12000);
        return pacer.GetDelayMicros(Path, 3200, 1200, 12000, 80000);
    }

    /// <summary>Reserve sparse data and fill the gap without a second connection charge.</summary>
    [Benchmark]
    public ulong FillStreamGap()
    {
        var state = new QuicConnectionStreamState(new QuicConnectionStreamStateOptions(
            false, 64, 64, 4, 4, 4, 4, 64, 64, 64, 64, 64, 64));
        state.TryOpenLocalStream(true, out var stream, out _);
        state.TryReserveSendCapacity(stream.Value, 31, 1, false, out _, out _, out _);
        state.TryReserveSendCapacity(stream.Value, 0, 31, false, out _, out _, out _);
        return state.ConnectionAccountedBytesSent;
    }
}
