// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics;

namespace Incursa.Quic;

internal sealed partial class QuicConnectionRuntime
{
    private static readonly byte[] KeepAlivePayload = CreateKeepAlivePayload();
    private long keepAliveIntervalTicks;
    private long? keepAliveEligibleTicks;

    private static byte[] CreateKeepAlivePayload()
    {
        byte[] payload = new byte[ApplicationMinimumProtectedPayloadLength];
        if (!QuicFrameCodec.TryFormatPingFrame(payload, out _))
        {
            throw new InvalidOperationException("The minimum protected payload cannot hold a PING.");
        }

        return payload;
    }

    internal void ConfigureKeepAlive(TimeSpan interval)
    {
        // Convert once, rounding up even for large intervals on high-frequency clocks.
        long ticks = Math.Max(interval.Ticks, TimeSpan.TicksPerMillisecond);
        Int128 scaled = ((Int128)ticks * Stopwatch.Frequency + TimeSpan.TicksPerSecond - 1) / TimeSpan.TicksPerSecond;
        keepAliveIntervalTicks = interval <= TimeSpan.Zero ? 0 : long.CreateSaturating(scaled);
        keepAliveEligibleTicks = null;
    }

    private void RecordAckElicitingActivity(ulong sentAtMicros)
    {
        idleTimeoutState?.RecordAckElicitingPacketSent(sentAtMicros);
        DeferKeepAlive(lastTransitionTicks);
    }

    private void DeferKeepAlive(long nowTicks)
    {
        if (keepAliveIntervalTicks != 0 && keepAliveEligibleTicks.HasValue)
        {
            keepAliveEligibleTicks = SaturatingAdd(nowTicks, keepAliveIntervalTicks);
        }
    }

    private long? GetKeepAliveDeadline()
    {
        if (keepAliveIntervalTicks == 0 || phase != QuicConnectionPhase.Active
            || !HandshakeConfirmed || !tlsState.OneRttKeysAvailable || lastTransitionTicks == long.MaxValue)
        {
            keepAliveEligibleTicks = null;
            return null;
        }

        // Do not churn the scheduler per packet. An existing wake-up rechecks the latest activity.
        keepAliveEligibleTicks ??= SaturatingAdd(lastTransitionTicks, keepAliveIntervalTicks);
        return TimerState.KeepAlive.DueTicks ?? keepAliveEligibleTicks;
    }

    private bool HandleKeepAliveExpired(long nowTicks, ref QuicConnectionEffectAccumulator effects)
    {
        if (TimerState.IdleTimeout.DueTicks is long idle && nowTicks >= idle)
        {
            return HandleIdleTimeoutExpired(nowTicks, ref effects);
        }

        if (keepAliveEligibleTicks is long eligible && nowTicks >= eligible)
        {
            DeferKeepAlive(nowTicks);
            if (phase == QuicConnectionPhase.Active && HandshakeConfirmed && tlsState.OneRttKeysAvailable
                && CanSendOrdinaryPackets && activePath.HasValue
                && TryProtectAndAccountApplicationPayload(
                    KeepAlivePayload,
                    "The connection could not protect the keep-alive PING.",
                    "The current path cannot send the keep-alive PING.",
                    probePacket: false,
                    ackOnlyPacket: false,
                    streamIds: null,
                    retainPlaintextPayload: false,
                    ref effects,
                    out QuicConnectionActivePathRecord path,
                    out QuicConnectionPathAmplificationState amplification,
                    out ReadOnlyMemory<byte> packet,
                    out _,
                    keepAlive: true))
            {
                activePath = path with { AmplificationState = amplification };
                AppendSendDatagramEffect(ref effects, path.Identity, packet);
            }
        }

        AppendLifecycleTimerEffects(ref effects);
        return true;
    }
}
