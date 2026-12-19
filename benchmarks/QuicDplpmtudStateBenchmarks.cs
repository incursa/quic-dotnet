// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>
/// Benchmarks representative DPLPMTUD probe-tracking helper paths.
/// </summary>
[MemoryDiagnoser]
public class QuicDplpmtudStateBenchmarks
{
    private readonly QuicConnectionPathMaximumDatagramSizeState reduced =
        QuicConnectionPathMaximumDatagramSizeState.CreateInitial().WithDiscoveryProbeSent(0);
    private readonly QuicConnectionPathMaximumDatagramSizeState confirmed =
        QuicConnectionPathMaximumDatagramSizeState.CreateInitial().WithDiscoveryProbeSent(0).WithMaximumDatagramSize(1472);

    private static readonly QuicConnectionPathIdentity ActivePath = new(
        "203.0.113.20",
        "192.0.2.20",
        443,
        55555);

    private static readonly QuicConnectionPathIdentity AlternatePath = new(
        "203.0.113.21",
        "192.0.2.20",
        443,
        55555);

    /// <summary>
    /// Checks whether acknowledged stream data can prompt an upward search.
    /// </summary>
    [Benchmark]
    [Arguments(false, 1L)]
    [Arguments(false, long.MaxValue)]
    [Arguments(true, long.MaxValue)]
    public bool CheckDiscoveryOnProgress(bool atTarget, long nowTicks)
    {
        var state = atTarget ? confirmed : reduced;
        return state.IsDiscoveryDue(nowTicks) && state.CanSend(1472, isProbePacket: true);
    }

    /// <summary>
    /// Measures tracking a padding-based probe and applying an acknowledgment.
    /// </summary>
    [Benchmark]
    public ulong TrackAndAcknowledgePaddingProbe()
    {
        QuicDplpmtudState state = new();
        state.TryTrackPaddingProbe(
            ActivePath,
            packetNumber: 1,
            probeSizeBytes: 1_300,
            ackElicitingPayloadSizeBytes: 37,
            out _);
        state.TryRegisterProbeAcknowledged(ActivePath, packetNumber: 1);
        return state.GetPathSnapshot(ActivePath).MaximumPacketSizeBytes;
    }

    /// <summary>
    /// Measures tracking a padding-based probe and applying a loss outcome.
    /// </summary>
    [Benchmark]
    public ulong TrackAndLosePaddingProbe()
    {
        QuicDplpmtudState state = new();
        state.TryTrackPaddingProbe(
            ActivePath,
            packetNumber: 1,
            probeSizeBytes: 1_300,
            ackElicitingPayloadSizeBytes: 37,
            out _);
        state.TryRegisterProbeLost(ActivePath, packetNumber: 1);
        return state.GetPathSnapshot(ActivePath).MaximumPacketSizeBytes;
    }

    /// <summary>
    /// Measures independent per-address-pair probe tracking and lookup.
    /// </summary>
    [Benchmark]
    public ulong TrackIndependentPathProbes()
    {
        QuicDplpmtudState state = new();
        state.TryTrackProbe(ActivePath, packetNumber: 1, probeSizeBytes: 1_300);
        state.TryTrackProbe(AlternatePath, packetNumber: 1, probeSizeBytes: 1_450);
        state.TryRegisterProbeAcknowledged(AlternatePath, packetNumber: 1);

        QuicDplpmtudPathSnapshot activeSnapshot = state.GetPathSnapshot(ActivePath);
        QuicDplpmtudPathSnapshot alternateSnapshot = state.GetPathSnapshot(AlternatePath);
        return activeSnapshot.MaximumPacketSizeBytes
            + alternateSnapshot.MaximumPacketSizeBytes
            + (ulong)activeSnapshot.OutstandingProbeCount;
    }
}
