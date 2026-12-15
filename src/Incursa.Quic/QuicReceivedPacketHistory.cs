// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

// ACK ranges can be retired independently. RFC 9000 §12.3 requires a conservative
// lower bound once it is no longer possible to tell whether a packet was processed.
internal struct QuicReceivedPacketHistory
{
    internal const int Capacity = 4096;
    private const int WordBits = 64;

    // One extra word keeps the two partially covered ends of the window distinct.
    private const int WordCount = (Capacity / WordBits) + 1;
    private ulong[]? words;

    internal ulong Expected { get; private set; }

    internal readonly bool IsNew(ulong number)
    {
        if (number > QuicVariableLengthInteger.MaxValue)
        {
            return false;
        }

        return number >= Expected
            || (Expected - number <= Capacity
                && (words![(number / WordBits) % WordCount] & (1UL << (int)(number % WordBits))) == 0);
    }

    // Commit only after processing. A failed open or a deferred packet owns no bit.
    internal void Record(ulong number)
    {
        ulong word = number / WordBits;
        if (words is null)
        {
            words = new ulong[WordCount];
        }
        else if (number >= Expected)
        {
            ulong previous = (Expected - 1) / WordBits;
            if (word - previous >= WordCount)
            {
                Array.Clear(words);
            }
            else
            {
                for (ulong next = previous + 1; next <= word; next++)
                {
                    words[next % WordCount] = 0;
                }
            }
        }

        words[word % WordCount] |= 1UL << (int)(number % WordBits);
        Expected = Math.Max(Expected, number + 1);
    }
}
