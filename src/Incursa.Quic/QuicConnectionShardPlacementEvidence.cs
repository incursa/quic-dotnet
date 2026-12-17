// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Decision = Incursa.Quic.QuicConnectionShardPlacementDecision;

namespace Incursa.Quic;

/// <summary>Joins route confirmation with an optional evidence sink in either arrival order.</summary>
internal sealed class QuicConnectionShardPlacementEvidence
{
    private State state = State.Empty;

    internal bool TryReserve(in Decision decision)
    {
        while (true)
        {
            var snapshot = Volatile.Read(ref state);
            if (snapshot.Stage != Stage.Empty)
            {
                return false;
            }

            if (TryReplace(snapshot, snapshot with { Stage = Stage.Reserved, Decision = decision }))
            {
                return true;
            }
        }
    }

    internal bool TryClear(in Decision decision)
    {
        while (true)
        {
            var snapshot = Volatile.Read(ref state);
            if (snapshot.Stage != Stage.Reserved || !snapshot.Decision.Equals(decision))
            {
                return false;
            }

            if (TryReplace(snapshot, snapshot with { Stage = Stage.Empty, Decision = default }))
            {
                return true;
            }
        }
    }

    internal bool TryConfirm(in Decision decision)
    {
        while (true)
        {
            var snapshot = Volatile.Read(ref state);
            if (snapshot.Stage == Stage.Empty || !snapshot.Decision.Equals(decision))
            {
                return false;
            }

            if (snapshot.Stage is Stage.Publishing or Stage.Published
                || (snapshot.Stage == Stage.Confirmed && snapshot.Sink is null))
            {
                return true;
            }

            var next = snapshot with { Stage = snapshot.Sink is null ? Stage.Confirmed : Stage.Publishing };
            if (TryReplace(snapshot, next))
            {
                PublishIfClaimed(next);
                return true;
            }
        }
    }

    internal void Attach(IQuicConnectionShardPlacementEvidenceSink sink)
    {
        ArgumentNullException.ThrowIfNull(sink);
        while (true)
        {
            var snapshot = Volatile.Read(ref state);
            if (snapshot.Sink is not null)
            {
                throw new InvalidOperationException("The connection shard placement evidence sink has already been configured.");
            }

            var next = snapshot with
            {
                Sink = sink,
                Stage = snapshot.Stage == Stage.Confirmed ? Stage.Publishing : snapshot.Stage,
            };
            if (TryReplace(snapshot, next))
            {
                PublishIfClaimed(next);
                return;
            }
        }
    }

    private bool TryReplace(State snapshot, State next)
        => ReferenceEquals(Interlocked.CompareExchange(ref state, next, snapshot), snapshot);

    private void PublishIfClaimed(State snapshot)
    {
        if (snapshot.Stage != Stage.Publishing)
        {
            return;
        }

        bool accepted = false;
        try
        {
            accepted = snapshot.Sink!.TryPublish(snapshot.Decision);
        }
        catch (Exception)
        {
            // A diagnostic failure cannot roll back an established route.
        }
        finally
        {
            // While publishing, every other operation observes the confirmed
            // decision without changing it or recursively invoking the sink.
            Volatile.Write(ref state, snapshot with { Stage = accepted ? Stage.Published : Stage.Confirmed });
        }
    }

    private enum Stage
    {
        Empty,
        Reserved,
        Confirmed,
        Publishing,
        Published,
    }

    private sealed record State(
        Stage Stage,
        Decision Decision,
        IQuicConnectionShardPlacementEvidenceSink? Sink)
    {
        internal static readonly State Empty = new(Stage.Empty, default, null);
    }
}
