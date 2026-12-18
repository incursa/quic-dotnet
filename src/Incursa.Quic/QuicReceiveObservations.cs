// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

/// <summary>
/// One storage operation stages scalar evidence until the receive monitor is
/// released. No pooled array or caller-owned span escapes with the evidence.
/// </summary>
internal struct QuicReceiveObservations
{
    private Lifetime? first;
    private List<Lifetime>? rest;

    internal Lifetime? Copy(
        IQuicBufferCopyOperationObserver? observer,
        int length,
        int requested,
        int capacity,
        bool reused = false)
    {
        if (observer is null)
        {
            return null;
        }

        var item = new Lifetime(observer, length, requested, capacity, reused);
        Add(item);
        return item;
    }

    internal void Add(Lifetime item)
    {
        if (first is null)
        {
            first = item;
        }
        else
        {
            (rest ??= []).Add(item);
        }
    }

    internal readonly void Publish(QuicBufferReleaseReason? release = null)
    {
        first?.Publish(release);
        if (rest is not null)
        {
            foreach (var item in rest)
            {
                item.Publish(release);
            }
        }
    }

    internal sealed class Lifetime(
        IQuicBufferCopyOperationObserver observer, int length, int requested, int capacity, bool reused)
    {
        private const int CopyAndReturn = 2;
        private QuicBufferCopyLifetimeToken token;
        private QuicBufferReleaseReason reason;
        private int arrivals;

        internal void Publish(QuicBufferReleaseReason? release)
        {
            if (release is { } terminal)
            {
                reason = terminal;
            }
            else
            {
                try
                {
                    token = observer.ObserveBufferCopy(
                        QuicBufferCopyPath.ReceiveSegment,
                        reused ? QuicBufferCopyOperation.ReuseAndCopy : QuicBufferCopyOperation.Copy,
                        QuicBufferCopyDecisionBoundary.ReceiveSegmentInsertion,
                        joinOperationSequence: null,
                        logicalBytes: length,
                        copiedBytes: length,
                        sourceSegmentCount: 1,
                        requested,
                        capacity,
                        trackTerminalRelease: !reused);
                }
                catch (Exception)
                {
                    // A failed copy observation has no release token.
                    return;
                }

                if (reused || token.IsEmpty)
                {
                    return;
                }
            }

            // Copy and terminal return can finish in either order, including a
            // read inside the copy observer. The second arrival sees both fields.
            if (Interlocked.Increment(ref arrivals) == CopyAndReturn)
            {
                try
                {
                    observer.ObserveBufferRelease(in token, reason, capacity);
                }
                catch (Exception)
                {
                    // The pool has already accepted the buffer. Continue the batch.
                }
            }
        }
    }
}
