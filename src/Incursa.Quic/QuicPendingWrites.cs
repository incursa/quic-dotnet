// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using Completion = Incursa.Quic.QuicConnectionRuntime.StreamActionRequestCompletionSource;
using Kind = Incursa.Quic.QuicConnectionStreamActionKind;

namespace Incursa.Quic;

/// <summary>
/// Each publication owns one offer of a logical write. Reusing the request ID or
/// its pooled completion does not give an earlier dispatcher rights to a later offer.
/// </summary>
internal sealed class QuicPendingWrites
{
    private State state = State.Empty;

    internal sealed class Publication(Completion completion)
    {
        internal Completion Source { get; } = completion;
        internal ulong StreamId { get; } = completion.StreamId;
        internal Kind Action { get; } = completion.ActionKind;
    }

    private sealed record State(
        ImmutableSortedDictionary<long, Publication> Posted,
        ImmutableSortedDictionary<long, Publication> Retries,
        Exception? Terminal)
    {
        internal static readonly State Empty = new(
            ImmutableSortedDictionary<long, Publication>.Empty,
            ImmutableSortedDictionary<long, Publication>.Empty,
            null);
    }

    internal ImmutableSortedDictionary<long, Publication> Posted => Volatile.Read(ref state).Posted;

    internal ImmutableSortedDictionary<long, Publication> Retries => Volatile.Read(ref state).Retries;

    internal Exception? Terminal => Volatile.Read(ref state).Terminal;

    internal bool TryPublish(long id, Publication offer, bool retry)
    {
        while (true)
        {
            var snapshot = Volatile.Read(ref state);
            if (snapshot.Terminal is not null || snapshot.Posted.ContainsKey(id) || snapshot.Retries.ContainsKey(id))
            {
                return false;
            }

            var next = retry
                ? snapshot with { Retries = snapshot.Retries.Add(id, offer) }
                : snapshot with { Posted = snapshot.Posted.Add(id, offer) };
            if (Replace(snapshot, next))
            {
                return true;
            }
        }
    }

    internal bool TryClaim(long id, ulong streamId, Kind action, [NotNullWhen(true)] out Completion? completion)
    {
        // Inspect only immutable metadata. The source can have been recycled by a
        // competing cancellation before we obtain the right to dereference it.
        if (Posted.TryGetValue(id, out var offer)
            && offer.StreamId == streamId && offer.Action == action && TryWithdraw(id, offer))
        {
            completion = offer.Source;
            return true;
        }

        completion = null;
        return false;
    }

    internal bool TryWithdraw(long id, Publication expected) => TryRemove(id, expected, out _);

    internal bool TryCancel(long id, [NotNullWhen(true)] out Completion? completion)
        => TryRemove(id, null, out completion);

    private bool TryRemove(long id, Publication? expected, [NotNullWhen(true)] out Completion? completion)
    {
        while (true)
        {
            var snapshot = Volatile.Read(ref state);
            bool posted = snapshot.Posted.TryGetValue(id, out var offer);
            if ((!posted && !snapshot.Retries.TryGetValue(id, out offer))
                || (expected is not null && !ReferenceEquals(expected, offer)))
            {
                completion = null;
                return false;
            }

            var next = posted
                ? snapshot with { Posted = snapshot.Posted.Remove(id) }
                : snapshot with { Retries = snapshot.Retries.Remove(id) };
            if (Replace(snapshot, next))
            {
                completion = offer!.Source;
                return true;
            }
        }
    }

    internal void FailStream(ulong streamId, Exception error)
    {
        while (true)
        {
            var snapshot = Volatile.Read(ref state);
            List<Publication>? removed = null;
            var posted = Detach(snapshot.Posted, streamId, ref removed);
            var retries = Detach(snapshot.Retries, streamId, ref removed);
            if (removed is null)
            {
                return;
            }

            if (Replace(snapshot, snapshot with { Posted = posted, Retries = retries }))
            {
                foreach (var offer in removed)
                {
                    offer.Source.TrySetException(error);
                }

                return;
            }
        }
    }

    internal void Close(Exception error)
    {
        var closed = State.Empty with { Terminal = error };
        while (Volatile.Read(ref state) is { Terminal: null } snapshot)
        {
            if (Replace(snapshot, closed))
            {
                foreach (var entry in snapshot.Posted)
                {
                    entry.Value.Source.TrySetTerminalException(error);
                }

                foreach (var entry in snapshot.Retries)
                {
                    entry.Value.Source.TrySetTerminalException(error);
                }

                return;
            }
        }
    }

    private bool Replace(State previous, State next) =>
        ReferenceEquals(Interlocked.CompareExchange(ref state, next, previous), previous);

    private static ImmutableSortedDictionary<long, Publication> Detach(
        ImmutableSortedDictionary<long, Publication> offers,
        ulong streamId,
        ref List<Publication>? removed)
    {
        var retained = offers;
        foreach (var entry in offers)
        {
            if (entry.Value.StreamId == streamId)
            {
                retained = retained.Remove(entry.Key);
                (removed ??= []).Add(entry.Value);
            }
        }

        return retained;
    }
}
