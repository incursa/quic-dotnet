// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Immutable;

namespace Incursa.Quic;

/// <summary>
/// Producers replace an immutable batch. Only the producer starting a reservation posts a wakeup.
/// The connection owner takes all published work with one exchange, even during a delayed post.
/// </summary>
internal sealed class QuicReadNotificationQueue<T>(T empty)
{
    private Batch? current;

    internal sealed class Batch(T value, object? reservation)
    {
        internal T Value { get; } = value;

        internal object? Reservation { get; } = reservation;
    }

    internal Batch? Submit<TUpdate>(TUpdate update, Func<T, TUpdate, T> merge)
    {
        while (true)
        {
            Batch? before = Volatile.Read(ref current);
            T value = merge(before is null ? empty : before.Value, update);
            object? reservation = before?.Reservation;
            var after = new Batch(value, reservation ?? new object());
            if (ReferenceEquals(Interlocked.CompareExchange(ref current, after, before), before))
            {
                return reservation is null ? after : null;
            }
        }
    }

    internal Batch? Rejected(Batch attempt)
    {
        while (true)
        {
            Batch? before = Volatile.Read(ref current);
            if (before is null || !ReferenceEquals(before.Reservation, attempt.Reservation))
            {
                return null;
            }

            // Another producer relied on the post we just lost. Take responsibility for its wakeup.
            bool retry = !ReferenceEquals(before, attempt);
            var after = new Batch(before.Value, retry ? new object() : null);
            if (ReferenceEquals(Interlocked.CompareExchange(ref current, after, before), before))
            {
                return retry ? after : null;
            }
        }
    }

    internal T Drain() => Interlocked.Exchange(ref current, null) is { } batch ? batch.Value : empty;

    internal void Remove(ulong id, Func<T, ulong, T> remove)
    {
        while (Volatile.Read(ref current) is { } before)
        {
            T value = remove(before.Value, id);
            if (ReferenceEquals(before.Value, value))
            {
                return;
            }

            var after = new Batch(value, before.Reservation);
            if (ReferenceEquals(Interlocked.CompareExchange(ref current, after, before), before))
            {
                return;
            }
        }
    }
}

internal readonly record struct QuicReadCredit(
    QuicMaxDataFrame? Connection,
    ImmutableDictionary<ulong, QuicMaxStreamDataFrame> Streams)
{
    internal static QuicReadCredit Empty => new(null, ImmutableDictionary<ulong, QuicMaxStreamDataFrame>.Empty);

    internal QuicReadCredit Merge(QuicMaxDataFrame? connection, QuicMaxStreamDataFrame? stream)
    {
        var maximum = Connection;
        if (connection is { } credit && (!maximum.HasValue || credit.MaximumData > maximum.Value.MaximumData))
        {
            maximum = credit;
        }

        var streams = Streams;
        if (stream is { } update && (!streams.TryGetValue(update.StreamId, out var previous)
            || update.MaximumStreamData > previous.MaximumStreamData))
        {
            streams = streams.SetItem(update.StreamId, update);
        }

        return new QuicReadCredit(maximum, streams);
    }
}
