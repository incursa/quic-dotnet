// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

/// <summary>
/// Tracks the terminal connection lifecycle states that do not depend on stream scheduling.
/// </summary>
internal sealed class QuicConnectionLifecycleState
{
    private QuicConnectionPhase phase = QuicConnectionPhase.Active;

    /// <summary>
    /// Initializes a new connection lifecycle state tracker.
    /// </summary>
    internal QuicConnectionLifecycleState()
    {
    }

    /// <summary>
    /// Gets whether the connection is in the closing state.
    /// </summary>
    internal bool IsClosing => phase == QuicConnectionPhase.Closing;

    /// <summary>
    /// Gets whether the connection is in the draining state.
    /// </summary>
    internal bool IsDraining => phase == QuicConnectionPhase.Draining;

    /// <summary>
    /// Gets whether the connection can still send ordinary packets.
    /// </summary>
    internal bool CanSendPackets => GetSendingMode(phase) == QuicConnectionSendingMode.Ordinary;

    internal static QuicConnectionSendingMode GetSendingMode(QuicConnectionPhase phase) => phase switch
    {
        QuicConnectionPhase.Establishing => QuicConnectionSendingMode.Ordinary,
        QuicConnectionPhase.Active => QuicConnectionSendingMode.Ordinary,
        QuicConnectionPhase.Closing => QuicConnectionSendingMode.CloseOnly,
        QuicConnectionPhase.Draining => QuicConnectionSendingMode.None,
        QuicConnectionPhase.Discarded => QuicConnectionSendingMode.None,
        _ => throw new InvalidOperationException($"Unknown connection phase {phase}."),
    };

    /// <summary>
    /// Attempts to enter the closing state.
    /// </summary>
    internal bool TryEnterClosingState()
    {
        if (!CanSendPackets)
        {
            return false;
        }

        phase = QuicConnectionPhase.Closing;
        return true;
    }

    /// <summary>
    /// Attempts to enter the draining state.
    /// </summary>
    internal bool TryEnterDrainingState()
    {
        if (IsDraining)
        {
            return false;
        }

        phase = QuicConnectionPhase.Draining;
        return true;
    }

    /// <summary>
    /// Detects a potential Stateless Reset and enters the draining state when the trailing token matches.
    /// </summary>
    // CONTEXT: Draining is a terminal receive-side state that only begins after a real stateless
    // reset token match; once entered, later packets are intentionally ignored instead of being
    // reclassified.
    // SEE: QuicStatelessReset and TryEnterDrainingState
    internal bool TryHandlePotentialStatelessReset(ReadOnlySpan<byte> datagram, ReadOnlySpan<byte> candidateTokens)
    {
        if (IsDraining
            || !QuicStatelessReset.IsPotentialStatelessReset(datagram)
            || !QuicStatelessReset.MatchesAnyStatelessResetToken(datagram, candidateTokens))
        {
            return false;
        }

        return TryEnterDrainingState();
    }
}
