// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measures the sender's exact-copy delivery bookkeeping.</summary>
[MemoryDiagnoser]
public class QuicPacketDeliveryBenchmarks
{
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;
    private readonly QuicConnectionSendRuntime sender = new();

    /// <summary>Deliver one of two outstanding packets and retire its lost sibling.</summary>
    [Benchmark]
    public int ProbeAcknowledged()
    {
        sender.TrackSentPacket(new(App, 0, 100, 1, StreamId: 4));
        sender.TrackSentPacket(new(App, 1, 100, 2, StreamId: 4));
        sender.RegisterRebuiltPacket(new(App, 0, 100, 1), 1);
        sender.FlowController.TryRegisterExternallyRetainedAcknowledgment(sender.SentPackets[new(App, 1)], 3);
        sender.TryAcknowledgePacket(App, 1);
        sender.TryRegisterLoss(App, 0);
        return sender.PendingRetransmissionCount;
    }

    /// <summary>Deliver the original after repeated losses have queued a repair.</summary>
    [Benchmark]
    public int LateOriginal()
    {
        sender.TrackSentPacket(new(App, 0, 100, 1, StreamId: 4));
        for (ulong i = 1; i < 8; i++)
        {
            sender.TryRegisterLoss(App, i - 1);
            if (!sender.TryDequeueRetransmission(out var plan))
            {
                throw new InvalidOperationException();
            }

            sender.TrackSentPacket(new(App, i, 100, i + 1, StreamId: 4));
            sender.RegisterRebuiltPacket(plan, i);
        }

        sender.TryRegisterLoss(App, 7);
        sender.TryAcknowledgePacket(App, 0);
        return sender.PendingRetransmissionCount;
    }
}
