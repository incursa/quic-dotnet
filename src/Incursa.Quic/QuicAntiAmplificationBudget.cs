// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

// CONTEXT: The budget is saturating and counts only uniquely attributable datagrams because
// amplification protection must not wrap or double-count ambiguous ingress.
// SEE: QuicConnectionRuntime
/// <summary>
/// Tracks the RFC 9000 anti-amplification budget for an unvalidated peer address.
/// </summary>
internal sealed class QuicAntiAmplificationBudget
{
    private QuicConnectionPathAmplificationState state;

    /// <summary>
    /// Gets the total payload bytes received in datagrams uniquely attributable to a single connection.
    /// </summary>
    internal ulong ReceivedPayloadBytes => state.ReceivedPayloadBytes;

    /// <summary>
    /// Gets the total payload bytes sent while this budget has been in force.
    /// </summary>
    internal ulong SentPayloadBytes => state.SentPayloadBytes;

    /// <summary>
    /// Gets whether the peer address has been validated.
    /// </summary>
    internal bool IsAddressValidated => state.IsAddressValidated;

    /// <summary>
    /// Gets the remaining bytes that may be sent before the amplification limit is reached.
    /// </summary>
    internal ulong RemainingSendBudget => state.RemainingSendBudget;

    /// <summary>
    /// Marks the peer address as validated, which removes the amplification cap.
    /// </summary>
    internal void MarkAddressValidated()
    {
        state = state.MarkAddressValidated();
    }

    /// <summary>
    /// Registers payload bytes received from a datagram.
    /// </summary>
    /// <remarks>
    /// Only payload bytes from datagrams uniquely attributable to a single connection are counted.
    /// </remarks>
    internal bool TryRegisterReceivedDatagramPayloadBytes(int payloadBytes, bool uniquelyAttributedToSingleConnection)
    {
        bool accepted = state.TryRegisterReceivedDatagramPayloadBytes(
            payloadBytes,
            uniquelyAttributedToSingleConnection,
            out var updated);
        state = updated;
        return accepted;
    }

    /// <summary>
    /// Determines whether the requested payload bytes may be sent without exceeding the amplification limit.
    /// </summary>
    internal bool CanSend(int payloadBytes) => state.CanSend(payloadBytes);

    /// <summary>
    /// Consumes send budget for the requested payload bytes.
    /// </summary>
    internal bool TryConsumeSendBudget(int payloadBytes)
    {
        bool accepted = state.TryConsumeSendBudget(payloadBytes, out var updated);
        state = updated;
        return accepted;
    }
}
