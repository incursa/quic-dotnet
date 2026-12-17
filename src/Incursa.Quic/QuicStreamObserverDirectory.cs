// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Immutable;

namespace Incursa.Quic;

internal sealed class QuicStreamObserverDirectory
{
    // Only registration and removal retry a conflicting update. A notification
    // reads the published directory once, including for a terminal broadcast.
    private ImmutableDictionary<ulong, ObserverSlot> registrations = ImmutableDictionary<ulong, ObserverSlot>.Empty;

    internal bool IsEmpty => Volatile.Read(ref registrations).IsEmpty;

    internal int DistinctStreamCount => Volatile.Read(ref registrations).Count;

    internal bool TryAdd(
        ulong streamId,
        long observerId,
        Action<QuicStreamNotification> observer)
    {
        ArgumentNullException.ThrowIfNull(observer);
        return TryAdd(streamId, new ObserverEntry(observerId, observer, null));
    }

    internal bool TryAdd(
        ulong streamId,
        long observerId,
        IQuicStreamNotificationObserver observer)
    {
        ArgumentNullException.ThrowIfNull(observer);
        return TryAdd(streamId, new ObserverEntry(observerId, null, observer));
    }

    private bool TryAdd(ulong streamId, ObserverEntry entry)
    {
        while (true)
        {
            var snapshot = Volatile.Read(ref registrations);
            ObserverSlot updated;
            if (snapshot.TryGetValue(streamId, out var current))
            {
                if (current.First.Id == entry.Id || current.FindAdditional(entry.Id) >= 0)
                {
                    return false;
                }

                updated = new ObserverSlot(current.First, current.Additional.Add(entry));
            }
            else
            {
                updated = new ObserverSlot(entry, []);
            }

            if (TryPublish(snapshot, snapshot.SetItem(streamId, updated)))
            {
                return true;
            }
        }
    }

    internal bool TryRemove(ulong streamId, long observerId)
    {
        while (true)
        {
            var snapshot = Volatile.Read(ref registrations);
            if (!snapshot.TryGetValue(streamId, out var current))
            {
                return false;
            }

            ImmutableDictionary<ulong, ObserverSlot> next;
            if (current.First.Id == observerId)
            {
                next = current.Additional.IsEmpty
                    ? snapshot.Remove(streamId)
                    : snapshot.SetItem(streamId, new ObserverSlot(current.Additional[0], current.Additional.RemoveAt(0)));
            }
            else
            {
                int index = current.FindAdditional(observerId);
                if (index < 0)
                {
                    return false;
                }

                next = snapshot.SetItem(streamId, new ObserverSlot(current.First, current.Additional.RemoveAt(index)));
            }

            if (TryPublish(snapshot, next))
            {
                return true;
            }
        }
    }

    private bool TryPublish(
        ImmutableDictionary<ulong, ObserverSlot> snapshot,
        ImmutableDictionary<ulong, ObserverSlot> next)
        => ReferenceEquals(Interlocked.CompareExchange(ref registrations, next, snapshot), snapshot);

    internal bool Notify(ulong streamId, QuicStreamNotification notification)
    {
        if (!Volatile.Read(ref registrations).TryGetValue(streamId, out var slot))
        {
            return false;
        }

        slot.Notify(notification);
        return true;
    }

    internal void NotifyAll(QuicStreamNotification notification)
    {
        var snapshot = Volatile.Read(ref registrations);
        foreach (var registration in snapshot)
        {
            registration.Value.Notify(notification);
        }
    }

    // The common single registration stays inline. Multiple observers retain
    // their registration order when the first observer is removed.
    private readonly record struct ObserverSlot(ObserverEntry First, ImmutableArray<ObserverEntry> Additional)
    {
        internal int FindAdditional(long id)
        {
            for (int i = 0; i < Additional.Length; i++)
            {
                if (Additional[i].Id == id)
                {
                    return i;
                }
            }

            return -1;
        }

        internal void Notify(QuicStreamNotification notification)
        {
            First.Notify(notification);
            foreach (var observer in Additional)
            {
                observer.Notify(notification);
            }
        }
    }

    private readonly record struct ObserverEntry(
        long Id,
        Action<QuicStreamNotification>? Callback,
        IQuicStreamNotificationObserver? Target)
    {
        internal void Notify(QuicStreamNotification notification)
        {
            try
            {
                if (Callback is not null)
                {
                    Callback(notification);
                }
                else
                {
                    Target!.OnStreamNotification(notification);
                }
            }
            catch
            {
                // A failed observer must not suppress delivery to the other recipients.
            }
        }
    }
}
