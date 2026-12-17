// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics.Metrics;
using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measures producer cost for a connection turn with a batch size observation.</summary>
[MemoryDiagnoser]
public class QuicMetricDeliveryBenchmarks
{
    private QuicConnectionRuntime runtime = null!;
    private MeterListener listener = null!;

    /// <summary>Controls subscription to the application send histogram.</summary>
    [Params(false, true)]
    public bool Enabled { get; set; }

    /// <summary>Configures the connection and an optional consumer.</summary>
    [GlobalSetup]
    public void Setup()
    {
        runtime = new QuicConnectionRuntime(CreateState());
        listener = new MeterListener();
        if (Enabled)
        {
            listener.InstrumentPublished = static (instrument, owner) =>
            {
                if (instrument.Name == "incursa.quic.runtime.application_send.batch_streams")
                {
                    owner.EnableMeasurementEvents(instrument);
                }
            };
            listener.SetMeasurementEventCallback<long>(static (_, _, _, _) => { });
            listener.Start();
        }
    }

    /// <summary>Records one sample as the connection owner.</summary>
    [Benchmark]
    public void RecordSendTurn()
    {
        using var scope = QuicMetricDelivery.Enter(runtime);
        QuicMetrics.RecordApplicationSendBatchStreams(QuicTlsRole.Client, 2, combinedWrite: true);
    }

    /// <summary>Stops collection and releases the connection.</summary>
    [GlobalCleanup]
    public void Cleanup()
    {
        listener.Dispose();
        runtime.Dispose();
    }

    private static QuicConnectionStreamState CreateState()
    {
        return new QuicConnectionStreamState(
            new QuicConnectionStreamStateOptions(
                IsServer: false,
                InitialConnectionReceiveLimit: 4096,
                InitialConnectionSendLimit: 4096,
                InitialIncomingBidirectionalStreamLimit: 16,
                InitialIncomingUnidirectionalStreamLimit: 16,
                InitialPeerBidirectionalStreamLimit: 16,
                InitialPeerUnidirectionalStreamLimit: 16,
                InitialLocalBidirectionalReceiveLimit: 4096,
                InitialPeerBidirectionalReceiveLimit: 4096,
                InitialPeerUnidirectionalReceiveLimit: 4096,
                InitialLocalBidirectionalSendLimit: 4096,
                InitialLocalUnidirectionalSendLimit: 4096,
                InitialPeerBidirectionalSendLimit: 4096));
    }
}
