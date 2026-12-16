// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using PacketKey = Incursa.Quic.QuicConnectionSentPacketKey;

namespace Incursa.Quic;

/// <summary>
/// Associates exact retransmissions after a successful rebuild. No packet or buffer
/// owners are retained here. A lost packet number can still prove delivery.
/// </summary>
internal sealed class QuicPacketDeliveryHistory
{
    internal const int RetiredCapacity = 256;
    private readonly Dictionary<PacketKey, Entry> entries = [];
    private readonly LinkedList<PacketKey> retired = new();

    internal int Count => entries.Count;

    internal HashSet<PacketKey>? Copies(PacketKey key)
        => entries.TryGetValue(key, out Entry? entry) ? entry.Group.Members : null;

    internal void Link(
        in QuicConnectionRetransmissionPlan source,
        in QuicConnectionSentPacket copy,
        bool originalInFlight,
        QuicRetransmissionQueue queue)
    {
        PacketKey original = new(source.PacketNumberSpace, source.PacketNumber);
        PacketKey rebuilt = new(copy.PacketNumberSpace, copy.PacketNumber);
        if (original == rebuilt || original.PacketNumberSpace != rebuilt.PacketNumberSpace)
        {
            throw new InvalidOperationException("A rebuilt packet needs a distinct number in the same space.");
        }

        if (!entries.TryGetValue(original, out Entry? entry))
        {
            entry = new Entry(new Group(original), source.PacketProtectionLevel, source.OneRttKeyPhase);
            entries.Add(original, entry);
        }

        // An original covers all of its parts. The converse is false even for the last part.
        Group group = entry.Group;
        if (source.IsFragment)
        {
            group = group.AddChild(rebuilt);
        }
        else
        {
            group.Members.Add(rebuilt);
        }

        entries.Add(rebuilt, new Entry(group, copy.PacketProtectionLevel, copy.OneRttKeyPhase));
        if (!originalInFlight)
        {
            Retire(original);
            Trim(queue);
        }
    }

    internal void Retire(PacketKey key)
    {
        if (entries.TryGetValue(key, out Entry? entry))
        {
            entry.Retired ??= retired.AddLast(key);
        }
    }

    internal void Trim(QuicRetransmissionQueue queue)
    {
        // A queued repair still needs its key until sent or canceled.
        var node = retired.First;
        while (retired.Count > RetiredCapacity && node is not null)
        {
            PacketKey key = node.Value;
            node = node.Next;
            if (!queue.Contains(key))
            {
                Forget(key);
            }
        }
    }

    internal HashSet<PacketKey>? TakeDelivery(PacketKey key)
    {
        if (!entries.TryGetValue(key, out Entry? entry))
        {
            return null;
        }

        var members = entry.Group.TakeMembersAndDescendants();
        foreach (PacketKey member in members)
        {
            RemoveEntry(member);
        }

        return members;
    }

    internal void Forget(PacketKey key)
    {
        RemoveEntry(key)?.Group.Forget(key);
    }

    internal void DiscardSpace(QuicPacketNumberSpace space, bool migrate)
    {
        foreach (PacketKey key in entries.Keys)
        {
            if (key.PacketNumberSpace != space)
            {
                continue;
            }

            if (migrate)
            {
                Retire(key);
            }
            else
            {
                Forget(key);
            }
        }
    }

    internal void DiscardKeys(QuicTlsEncryptionLevel level, ulong? phase = null)
    {
        foreach (var (key, entry) in entries)
        {
            if (entry.Level == level && (!phase.HasValue || entry.Phase == phase))
            {
                Forget(key);
            }
        }
    }

    private Entry? RemoveEntry(PacketKey key)
    {
        if (!entries.Remove(key, out Entry? entry))
        {
            return null;
        }

        if (entry.Retired is not null)
        {
            retired.Remove(entry.Retired);
        }

        return entry;
    }

    private sealed class Group(PacketKey key)
    {
        private Group? parent;
        private List<Group>? children;

        internal HashSet<PacketKey> Members { get; } = [key];

        internal Group AddChild(PacketKey member)
        {
            Group child = new(member) { parent = this };
            (children ??= []).Add(child);
            return child;
        }

        internal HashSet<PacketKey> TakeMembersAndDescendants()
        {
            parent?.children?.Remove(this);
            if (children is not null)
            {
                foreach (Group child in children)
                {
                    child.parent = null;
                    Members.UnionWith(child.TakeMembersAndDescendants());
                }
            }

            return Members;
        }

        internal void Forget(PacketKey member)
        {
            Members.Remove(member);
            if (Members.Count != 0)
            {
                return;
            }

            // Evicting an intermediate number must preserve a retained ancestor's coverage.
            parent?.children?.Remove(this);
            if (children is not null)
            {
                foreach (Group child in children)
                {
                    child.parent = parent;
                    parent?.children?.Add(child);
                }
            }
        }
    }

    private sealed record Entry(Group Group, QuicTlsEncryptionLevel? Level, ulong? Phase)
    {
        internal LinkedListNode<PacketKey>? Retired { get; set; }
    }
}
