// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics;

namespace Incursa.Quic;

/// <summary>Monotonic deadlines for a single candidate validation attempt.</summary>
internal readonly record struct QuicPathProbeSchedule(long ExpiresAt, ulong IntervalMicros)
{
    internal const int ProbeLimit = 3;

    internal static QuicPathProbeSchedule Start(long now, ulong currentPtoMicros, ulong maxAckDelayMicros)
    {
        const ulong initial = QuicRttEstimator.DefaultInitialRttMicros;
        const ulong initialVariance = initial / 2;
        QuicRecoveryTiming.TryComputeProbeTimeoutMicros(
            QuicPacketNumberSpace.ApplicationData, initial, initialVariance, maxAckDelayMicros,
            handshakeConfirmed: true, out ulong newPathPto);
        ulong interval = Math.Max(currentPtoMicros, newPathPto);
        return new(AddIntervals(now, interval, ProbeLimit), interval);
    }

    internal long Next(long now, ulong sent, ulong currentPtoMicros)
        => sent >= ProbeLimit ? ExpiresAt : Math.Min(ExpiresAt, AddIntervals(now, Math.Max(IntervalMicros, currentPtoMicros), 1));

    private static long AddIntervals(long now, ulong micros, int count)
    {
        Int128 ticks = ((Int128)micros * count * Stopwatch.Frequency + 999_999) / 1_000_000;
        Int128 due = ticks + now;
        return due >= long.MaxValue ? long.MaxValue : (long)due;
    }
}
