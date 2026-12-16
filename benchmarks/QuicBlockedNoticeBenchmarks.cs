// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics.Metrics;
using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Exercise a blocked writer's shared reminder schedule under repeated feedback.</summary>
[MemoryDiagnoser]
public class QuicBlockedNoticeBenchmarks
{
    private readonly MeterListener listener = new();

    /// <summary>Enable the blocked instruments without collecting on the producer.</summary>
    [GlobalSetup(Target = nameof(CountAttempts))]
    public void Enable()
    {
        listener.InstrumentPublished = static (instrument, owner) =>
        {
            if (instrument.Meter.Name == QuicMetrics.MeterName
                && instrument.Name is "incursa.quic.flow_control.blocked" or "incursa.quic.stream_limit.blocked")
            {
                owner.EnableMeasurementEvents(instrument);
            }
        };
        listener.Start();
    }

    /// <summary>Stop observation outside the measured loop.</summary>
    [GlobalCleanup(Target = nameof(CountAttempts))]
    public void Stop() => listener.Dispose();

    /// <summary>Record attempts with observation enabled.</summary>
    [Benchmark]
    public void CountAttempts()
    {
        for (int i = 0; i < Acknowledgments; i++)
        {
            QuicMetrics.RecordFlowControlBlocked(QuicTlsRole.Client);
            QuicMetrics.RecordStreamLimitBlocked(QuicTlsRole.Server, (i & 1) == 0);
        }
    }

    private const QuicConnectionTimerKind Kind = QuicConnectionTimerKind.FlowControlBlocked;
    private readonly QuicConnectionLifecycleTimerState timers = new();

    /// <summary>Number of reports for the same connection deadline.</summary>
    [Params(1, 64)]
    public int Acknowledgments { get; set; }

    /// <summary>Arm once, coalesce later reports and consume exactly the current wakeup.</summary>
    [Benchmark]
    public bool BlockedUntilCredit()
    {
        int arms = 0;
        for (int i = 0; i < Acknowledgments; i++)
        {
            if (timers.TrySetTimerDeadline(Kind, 10_000, out _))
            {
                arms++;
            }
        }

        ulong generation = timers.TimerState.GetGeneration(Kind);
        return arms == 1 && timers.TryConsumeTimerExpiration(Kind, generation)
            && !timers.TryConsumeTimerExpiration(Kind, generation);
    }
}
