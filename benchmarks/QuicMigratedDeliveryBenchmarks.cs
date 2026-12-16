// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Transfer retained application data to a new path and process old receipts.</summary>
[MemoryDiagnoser]
public class QuicMigratedDeliveryBenchmarks
{
    private const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;
    private QuicConnectionSendRuntime sender = null!;

    /// <summary>Number of independent STREAM packets on the former path.</summary>
    [Params(1, 32)]
    public int Count { get; set; }

    /// <summary>Retain each source and one exact probe copy.</summary>
    [IterationSetup]
    public void Setup()
    {
        sender = new();
        for (ulong i = 0; i < (ulong)Count; i++)
        {
            ulong id = 2 * i;
            var data = new byte[] { 0x0E, 0, (byte)i, 1, 42 };
            sender.TrackSentPacket(new(App, id, 100, id + 1, StreamId: 0, PlaintextPayload: data));
            sender.TrackSentPacket(new(App, id + 1, 100, id + 2, StreamId: 0, PlaintextPayload: data));
            sender.RegisterRebuiltPacket(new(App, id, 100, id + 1), id + 1);
        }
    }

    /// <summary>Reconcile old delivery identities with the new repair queue.</summary>
    [Benchmark]
    public int PromoteAndAcknowledge()
    {
        sender.ResetPathRecoveryState();
        sender.TryDiscardPacketNumberSpaceForPathMigration(App);
        int retained = sender.PendingRetransmissionCount;
        for (ulong i = 0; i < (ulong)Count; i++)
        {
            sender.TryAcknowledgePacket(App, 2 * i + 1);
        }

        if (retained != Count || sender.PendingRetransmissionCount != 0)
        {
            throw new InvalidOperationException("Unexpected number of retained repairs.");
        }

        return retained;
    }
}
