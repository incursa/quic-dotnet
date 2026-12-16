// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measures ACK encoding and timer selection over stable packet histories.</summary>
[MemoryDiagnoser]
public class QuicRecoveryDispatchBenchmarks
{
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;
    private readonly QuicSenderFlowController flow = new();
    private readonly QuicRecoveryController loss = new();
    private readonly QuicRecoveryController probe = new();

    /// <summary>Prepare a reordered flight and an unacknowledged flight.</summary>
    [GlobalSetup]
    public void Setup()
    {
        for (ulong i = 0; i < 32; i++)
        {
            flow.AckGenerationState.RecordProcessedPacket(App, 2 * i, true, i);
            probe.RecordPacketSent(App, i, i);
        }

        loss.RecordPacketSent(App, 0, 0);
        loss.RecordPacketSent(App, 1, 1);
        loss.RecordAcknowledgment(App, 1, 8_001, [1]);
    }

    /// <summary>Build and encode a sparse acknowledgment.</summary>
    [Benchmark]
    public int EncodeAck()
    {
        Span<byte> payload = stackalloc byte[512];
        if (!flow.TryBuildWireAckFrame(App, 10_000, out var ack))
        {
            throw new InvalidOperationException();
        }

        using (ack)
        {
            return QuicFrameCodec.TryFormatAckFrame(ack, payload, out int written)
                ? written : throw new InvalidOperationException();
        }
    }

    /// <summary>Select the time threshold for a reordered packet.</summary>
    [Benchmark]
    public ulong LossDeadline() => Select(loss);

    /// <summary>Select the application PTO with outstanding data.</summary>
    [Benchmark]
    public ulong ProbeDeadline() => Select(probe);

    private static ulong Select(QuicRecoveryController controller) =>
        controller.TrySelectLossDetectionTimer(8_001, 25_000, true, false, true, false, out ulong deadline, out _)
            ? deadline : throw new InvalidOperationException();
}
