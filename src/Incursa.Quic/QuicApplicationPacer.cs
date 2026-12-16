// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

/// <summary>Shared byte credit for ordinary queued application sends on one path.</summary>
internal struct QuicApplicationPacer
{
    private QuicConnectionPathIdentity? path;
    private ulong updatedAtMicros;
    private ulong availableBytes;
    private UInt128 fractionalCredit;
    private UInt128 rate;
    private UInt128 denominator;

    internal readonly ulong AvailableBytes => availableBytes;

    internal ulong GetDelayMicros(
        QuicConnectionPathIdentity selectedPath,
        ulong nowMicros,
        ulong maximumDatagramBytes,
        ulong congestionWindowBytes,
        ulong smoothedRttMicros)
    {
        // Packet buffers have integral lengths. This bound also keeps scaled byte counts
        // representable even for an RTT at the limit of the clock's range.
        ulong datagram = Math.Clamp(maximumDatagramBytes, 1UL, int.MaxValue);
        ulong capacity = QuicCongestionControlState.ComputeInitialCongestionWindowBytes(datagram);
        if (path != selectedPath)
        {
            path = selectedPath;
            updatedAtMicros = nowMicros;
            availableBytes = capacity;
            fractionalCredit = 0;
        }
        else
        {
            availableBytes = Math.Min(availableBytes, capacity);
            if (nowMicros > updatedAtMicros)
            {
                Refill(nowMicros - updatedAtMicros, capacity);
                updatedAtMicros = nowMicros;
            }
        }

        // Price elapsed time at the previous rate. A new RTT cannot retroactively
        // grant credit. Discard less than one byte when the denominator changes.
        rate = (UInt128)Math.Max(1UL, congestionWindowBytes) * QuicCongestionControlState.RecommendedPacingGainNumerator;
        UInt128 newDenominator = (UInt128)Math.Max(1UL, smoothedRttMicros)
            * QuicCongestionControlState.RecommendedPacingGainDenominator;
        if (denominator != newDenominator || availableBytes == capacity)
        {
            fractionalCredit = 0;
            denominator = newDenominator;
        }

        if (availableBytes >= datagram)
        {
            return 0;
        }

        UInt128 deficit = (datagram - availableBytes) * denominator - fractionalCredit;
        UInt128 delay = (deficit + rate - 1) / rate;
        return delay > ulong.MaxValue ? ulong.MaxValue : (ulong)delay;
    }

    internal void RecordSend(int protectedBytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(protectedBytes);
        availableBytes -= Math.Min(availableBytes, (ulong)protectedBytes);
    }

    private void Refill(ulong elapsed, ulong capacity)
    {
        // Check for a full bucket before multiplying two potentially large inputs.
        UInt128 missing = (capacity - availableBytes) * denominator;
        if (missing <= fractionalCredit || elapsed >= (missing - fractionalCredit + rate - 1) / rate)
        {
            availableBytes = capacity;
            fractionalCredit = 0;
            return;
        }

        UInt128 earned = fractionalCredit + elapsed * rate;
        availableBytes += (ulong)(earned / denominator);
        fractionalCredit = earned % denominator;
    }
}
