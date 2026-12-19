// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measures the sender operations used by repair, pacing and flow control.</summary>
[MemoryDiagnoser]
public class QuicTransportSchedulingBenchmarks
{
    private static readonly QuicConnectionPathIdentity Path = new("192.0.2.1");
    private readonly QuicRecoveryController recovery = new();
    private readonly QuicConnectionSendRuntime flight = new();
    private readonly QuicConnectionActivePathRecord active = new(Path, 0, 0, true, null)
    {
        AmplificationState = default(QuicConnectionPathAmplificationState).MarkAddressValidated(),
        MaximumDatagramSizeState = new QuicConnectionPathMaximumDatagramSizeState(1472) { HasDiscoveryProbeBeenSent = true },
    };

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
        const QuicPacketNumberSpace space = QuicPacketNumberSpace.ApplicationData;
        recovery.GetRttEstimator(space).TryUpdateFromAck(0, 80000, true, true);
        for (ulong i = 0; i < 32; i++)
        {
            flight.TrackSentPacket(new(space, i, i == 31 ? 1472UL : 64UL, i + 1, StreamId: 4));
        }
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
        const QuicPacketNumberSpace space = QuicPacketNumberSpace.ApplicationData;
        pacer.GetDelayMicros(Path, 0, 1200, 12000, recovery.GetRttEstimator(space).SmoothedRttMicros);
        pacer.RecordSend(12000);
        return pacer.GetDelayMicros(Path, 3200, 1200, 12000, recovery.GetRttEstimator(space).SmoothedRttMicros);
    }

    /// <summary>Check a first timeout and a backed-off timeout with a large packet at the end of the flight.</summary>
    [Benchmark]
    [Arguments(0)]
    [Arguments(2)]
    public bool SmallerProbeEligibility(int priorTimeouts)
        => QuicConnectionRuntime.CanTrySmallerPackets(QuicPacketNumberSpace.ApplicationData, priorTimeouts, true, active, false)
            && flight.HasOutstandingLargeStreamPacket();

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
