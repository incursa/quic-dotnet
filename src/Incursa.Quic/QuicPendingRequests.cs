// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;

namespace Incursa.Quic;

/// <summary>
/// Publish immutable request metadata across the caller and connection boundary.
/// Only a successful removal or terminal drain may touch the completion, which can be pooled.
/// </summary>
internal sealed class QuicPendingRequests<TIdentity, TCompletion>
    where TIdentity : struct
    where TCompletion : class
{
    private ImmutableSortedDictionary<long, Entry>? pending = ImmutableSortedDictionary<long, Entry>.Empty;

    internal bool IsEmpty => Volatile.Read(ref pending) is not { IsEmpty: false };

    internal bool TryRegister(long requestId, TIdentity identity, TCompletion completion)
    {
        var entry = new Entry(identity, completion);
        while (Volatile.Read(ref pending) is { } snapshot && !snapshot.ContainsKey(requestId))
        {
            var next = snapshot.Add(requestId, entry);
            if (ReferenceEquals(Interlocked.CompareExchange(ref pending, next, snapshot), snapshot))
            {
                return true;
            }
        }

        return false;
    }

    internal bool Matches(long requestId, TIdentity identity) =>
        Volatile.Read(ref pending) is { } snapshot
        && snapshot.TryGetValue(requestId, out var entry)
        && EqualityComparer<TIdentity>.Default.Equals(entry.Identity, identity);

    internal bool TryClaim(long requestId, TIdentity identity, [NotNullWhen(true)] out TCompletion? completion)
        => TryTake(requestId, identity, out completion);

    internal bool TryRemove(long requestId, [NotNullWhen(true)] out TCompletion? completion)
        => TryTake(requestId, null, out completion);

    private bool TryTake(long requestId, TIdentity? identity, [NotNullWhen(true)] out TCompletion? completion)
    {
        while (Volatile.Read(ref pending) is { } snapshot
            && snapshot.TryGetValue(requestId, out var entry)
            && (!identity.HasValue || EqualityComparer<TIdentity>.Default.Equals(entry.Identity, identity.Value)))
        {
            var next = snapshot.Remove(requestId);
            if (ReferenceEquals(Interlocked.CompareExchange(ref pending, next, snapshot), snapshot))
            {
                completion = entry.Completion;
                return true;
            }
        }

        completion = null;
        return false;
    }

    internal (long RequestId, TIdentity Identity)[] Snapshot()
    {
        if (Volatile.Read(ref pending) is not { IsEmpty: false } snapshot)
        {
            return [];
        }

        var identities = new (long, TIdentity)[snapshot.Count];
        int index = 0;
        foreach (var item in snapshot)
        {
            identities[index++] = (item.Key, item.Value.Identity);
        }

        return identities;
    }

    internal void Close(Exception error, Action<TCompletion, Exception> complete)
    {
        // A null directory closes admission before any terminal completion runs.
        var snapshot = Interlocked.Exchange(ref pending, null);
        if (snapshot is not { IsEmpty: false })
        {
            return;
        }

        foreach (var pair in snapshot)
        {
            complete(pair.Value.Completion, error);
        }
    }

    private readonly record struct Entry(TIdentity Identity, TCompletion Completion);
}
