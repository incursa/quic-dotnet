// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

internal sealed partial class QuicConnectionRuntime
{
    private const int MinimumProtectedBody = QuicInitialPacketProtection.HeaderProtectionSampleOffset
        + QuicInitialPacketProtection.HeaderProtectionSampleLength;
    private readonly bool canDeferEarlyData;
    private bool earlyReadRetired;
    private bool handshakeReadRetired;
    private bool oneRttReadRetired;
    private List<DeferredPacket>? deferredEarlyData;
    private List<DeferredPacket>? deferredOneRtt;

    internal int DeferredApplicationPacketCount => (deferredEarlyData?.Count ?? 0) + (deferredOneRtt?.Count ?? 0);

    private bool HasDeferredPackets => bufferedEstablishmentHandshakePackets.Count != 0 || DeferredApplicationPacketCount != 0;

    private void DeferShortPacket(QuicConnectionPacketReceivedContext packet)
    {
        ReadOnlySpan<byte> bytes = packet.Datagram.Span;
        ReadOnlySpan<byte> destination = CurrentHandshakeSourceConnectionId.Span;
        if (tlsState.IsTerminal || oneRttReadRetired
            || bytes.Length < 1 + destination.Length + MinimumProtectedBody
            || (bytes[0] & QuicPacketHeaderBits.HeaderFormBitMask) != 0
            || (!CanReceiveGreasedQuicBitPackets && (bytes[0] & QuicPacketHeaderBits.FixedBitMask) == 0)
            || !bytes[1..].StartsWith(destination))
        {
            return;
        }

        RetainPacket(deferredOneRtt ??= new(MaximumPendingPacketsPerLevel), packet, default);
    }

    private void DeferEarlyPacket(QuicConnectionPacketReceivedContext packet)
    {
        if (tlsState.IsTerminal || tlsState.PeerEarlyDataDisposition == QuicTlsEarlyDataDisposition.Rejected
            || !QuicPacketParser.TryParseLongHeader(packet.Datagram.Span, out var header)
            || header.Version != versionProfile.SelectedVersion
            || !QuicVariableLengthInteger.TryParse(header.VersionSpecificData, out ulong length, out _)
            || length < MinimumProtectedBody)
        {
            return;
        }

        RetainPacket(deferredEarlyData ??= new(MaximumPendingPacketsPerLevel), packet, default);
    }

    private static void RetainPacket(
        List<DeferredPacket> queue,
        QuicConnectionPacketReceivedContext packet,
        ReadOnlyMemory<byte> source)
    {
        foreach (DeferredPacket buffered in queue)
        {
            if (buffered.Datagram.Span.SequenceEqual(packet.Datagram.Span))
            {
                return;
            }
        }

        if (queue.Count == MaximumPendingPacketsPerLevel)
        {
            queue[0].Dispose();
            queue.RemoveAt(0);
        }

        byte[]? sourceOwner = source.IsEmpty ? null : QuicBufferPool.RentBytes(source.Length, QuicBufferPoolOwner.InboundDatagram);
        if (sourceOwner is not null)
        {
            source.CopyTo(sourceOwner);
        }

        byte[] datagram = QuicBufferPool.RentBytes(packet.Datagram.Length, QuicBufferPoolOwner.InboundDatagram);
        packet.Datagram.CopyTo(datagram);
        queue.Add(new DeferredPacket(packet.PathIdentity, sourceOwner, source.Length, datagram,
            packet.Datagram.Length, packet.EcnCounts, packet.RoutedLocallyIssuedConnectionId));
    }

    // Dispatch only after the triggering packet or TLS update has finished. Re-entering
    // endpoint routing here would count bytes twice and could renew path state.
    private bool ReplayReadyPackets(long nowTicks, ref QuicConnectionEffectAccumulator effects)
    {
        if (!HasDeferredPackets || terminalState.HasValue || effects.PendingPeerClose is not null)
        {
            return false;
        }

        bool changed = false;
        if (deferredEarlyData is { Count: > 0 } && IsEarlyDataAdmissionOpen)
        {
            changed |= ReplayApplicationPackets(deferredEarlyData, nowTicks, ref effects);
        }

        if (tlsState.Role == QuicTlsRole.Server && phase == QuicConnectionPhase.Establishing)
        {
            changed |= TryReplayBufferedEstablishmentHandshakePackets(default, nowTicks, ref effects);
        }

        if (deferredOneRtt is { Count: > 0 } && tlsState.OneRttReceiveAuthorized)
        {
            changed |= ReplayApplicationPackets(deferredOneRtt, nowTicks, ref effects);
        }

        return changed;
    }

    private bool ReplayApplicationPackets(
        List<DeferredPacket> queue,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        bool changed = false;
        while (queue.Count != 0 && effects.PendingPeerClose is null && !terminalState.HasValue)
        {
            using DeferredPacket packet = queue[0];
            queue.RemoveAt(0);
            changed |= TryHandleApplicationPacketReceived(
                new QuicConnectionPacketReceivedContext(nowTicks, packet.PathIdentity, packet.Datagram,
                    packet.RoutedConnectionId, packet.EcnCounts),
                nowTicks, deferApplicationAckFinalization: false, ref effects);
        }

        return changed;
    }

    private void ClearDeferredPackets()
    {
        CancelPendingCertificatePolicy();
        ClearBufferedEstablishmentHandshakePackets();
        ReleaseDeferred(deferredEarlyData);
        ReleaseDeferred(deferredOneRtt);
    }

    private static void ReleaseDeferred(List<DeferredPacket>? queue)
    {
        if (queue is null)
        {
            return;
        }

        foreach (DeferredPacket packet in queue)
        {
            packet.Dispose();
        }

        queue.Clear();
    }
}
