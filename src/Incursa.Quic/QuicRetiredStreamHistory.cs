// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

// Accessed under the stream-state lock. The number of runs follows gaps in
// retirement order. A long run of sequential completions costs one interval.
internal sealed class QuicRetiredStreamHistory
{
    internal const int FinalSizeCapacity = 256;
    private const int StreamTypeBits = 2;
    private const int TypeCount = 1 << StreamTypeBits;
    private const ulong TypeMask = TypeCount - 1;
    private readonly QuicByteRangeSet[] ordinals = new QuicByteRangeSet[TypeCount];
    private readonly long[] releases = new long[TypeCount];
    private readonly Dictionary<ulong, ulong> finalSizes = [];
    private readonly Queue<ulong> receiveOrder = new();

    internal bool Contains(ulong id)
    {
        ulong index = id >> StreamTypeBits;
        return ordinals[id & TypeMask].MeasureAdditionalCoverage(index, index + 1) == 0;
    }

    internal bool TryGetFinalSize(ulong id, out ulong size) => finalSizes.TryGetValue(id, out size);

    internal long Count(ulong type) => (long)ordinals[type & TypeMask].TotalLength;

    internal long Reported(ulong type) => releases[type & TypeMask];

    internal void Add(ulong id, ulong? receiveFinalSize, bool capacityReported)
    {
        ulong index = id >> StreamTypeBits;
        if (ordinals[id & TypeMask].Add(index, index + 1) == 0)
        {
            return;
        }

        if (capacityReported)
        {
            releases[id & TypeMask]++;
        }

        if (receiveFinalSize.HasValue)
        {
            // Section 4.5 permits limiting the memory used to detect late size conflicts.
            if (receiveOrder.Count == FinalSizeCapacity)
            {
                finalSizes.Remove(receiveOrder.Dequeue());
            }

            receiveOrder.Enqueue(id);
            finalSizes.Add(id, receiveFinalSize.Value);
        }
    }

    internal int RunCount => ordinals.Sum(set => set.RangeCount);

    internal int FinalSizeCount => finalSizes.Count;
}
