// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>
/// Benchmarks shard deadline scheduler shapes that are sensitive to timer re-arm churn.
/// </summary>
[MemoryDiagnoser]
public class QuicDeadlineSchedulerBenchmarks
{
    /// <summary>Check a configured keep-alive interval while confirmation is pending.</summary>
    [Benchmark(OperationsPerInvoke = 128)]
    public int RecheckKeepAlive()
    {
        using var runtime = CreateRuntime();
        runtime.ConfigureKeepAlive(TimeSpan.FromSeconds(10));
        int count = 0;
        for (int i = 0; i < 128; i++)
        {
            count += runtime.RecomputeLifecycleTimerEffects().Length;
        }

        return count;
    }

    /// <summary>Record successful receipt and the first eligible send, then replace the idle deadline.</summary>
    [Benchmark(OperationsPerInvoke = 128)]
    public int RepeatedIdleActivity()
    {
        using var runtime = CreateRuntime();
        QuicConnectionRuntimeDeadlineScheduler scheduler = new();
        QuicConnectionHandle handle = new(1);
        QuicIdleTimeoutState idle = new(10_000);
        for (ulong i = 0; i < 128; i++)
        {
            idle.RecordPeerPacketProcessed(i * 10);
            idle.RecordAckElicitingPacketSent(i * 10 + 1);
            idle.RecordAckElicitingPacketSent(i * 10 + 2);
            foreach (var effect in runtime.SetTimerDeadline(
                QuicConnectionTimerKind.IdleTimeout, (long)idle.IdleTimeoutDeadlineMicros * 10))
            {
                scheduler.Apply(handle, runtime, effect);
            }
        }

        return scheduler.ScheduledEntryCount;
    }

    /// <summary>
    /// Measures repeated re-arming of one timer, where old heap entries become stale.
    /// </summary>
    [Benchmark]
    public int RepeatedRecoveryTimerRearms()
    {
        using QuicConnectionRuntime runtime = CreateRuntime();
        QuicConnectionRuntimeDeadlineScheduler scheduler = new();
        QuicConnectionHandle handle = new(1);

        ApplyRecoveryRearms(runtime, scheduler, handle, count: 384);

        return scheduler.RegistrationCount ^ scheduler.ScheduledEntryCount;
    }

    /// <summary>
    /// Measures stale-entry pruning when a shard asks how long to wait for the latest re-armed timer.
    /// </summary>
    [Benchmark]
    public long GetNextWaitAfterRecoveryTimerRearms()
    {
        using QuicConnectionRuntime runtime = CreateRuntime();
        QuicConnectionRuntimeDeadlineScheduler scheduler = new();
        QuicConnectionHandle handle = new(2);

        ApplyRecoveryRearms(runtime, scheduler, handle, count: 384);

        return scheduler.TryGetNextWait(1_000, out TimeSpan wait)
            ? wait.Ticks ^ scheduler.ScheduledEntryCount
            : 0;
    }

    /// <summary>
    /// Measures dequeuing the newest recovery timer after earlier re-arm heap entries became stale.
    /// </summary>
    [Benchmark]
    public long DequeueLatestRecoveryTimerAfterRearms()
    {
        using QuicConnectionRuntime runtime = CreateRuntime();
        QuicConnectionRuntimeDeadlineScheduler scheduler = new();
        QuicConnectionHandle handle = new(3);

        ApplyRecoveryRearms(runtime, scheduler, handle, count: 384);

        return scheduler.TryDequeueDueEntry(1_383, out QuicConnectionRuntimeScheduledTimerEntry entry)
            ? entry.DueTicks ^ scheduler.RegistrationCount ^ scheduler.ScheduledEntryCount
            : 0;
    }

    private static void ApplyRecoveryRearms(
        QuicConnectionRuntime runtime,
        QuicConnectionRuntimeDeadlineScheduler scheduler,
        QuicConnectionHandle handle,
        int count)
    {
        for (int index = 0; index < count; index++)
        {
            foreach (QuicConnectionEffect effect in runtime.SetTimerDeadline(QuicConnectionTimerKind.Recovery, 1_000 + index))
            {
                scheduler.Apply(handle, runtime, effect);
            }
        }
    }

    private static QuicConnectionRuntime CreateRuntime()
        => new(CreateState(), new FixedMonotonicClock(0));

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

    private sealed class FixedMonotonicClock(long ticks) : IMonotonicClock
    {
        public long Ticks { get; } = ticks;

        public double Seconds => 0;
    }
}
