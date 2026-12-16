// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

/// <summary>Path selection follows non-probing packets independently of ACK and duplicate history.</summary>
internal struct QuicNonProbingPacketHistory
{
    // QUIC packet numbers are at most 62 bits, so the next number fits in ulong.
    private ulong next;

    internal readonly bool IsHighest(ulong number) => next != 0 && number == next - 1;

    internal bool TryAdvance(ulong number, bool probingOnly)
    {
        if (probingOnly || number < next)
        {
            return false;
        }

        next = number + 1;
        return true;
    }
}
