// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0810
{
    private static readonly QuicStreamNotification Data = new(QuicStreamNotificationKind.DataAvailable, null);
    private static readonly QuicStreamNotification Terminal = new(QuicStreamNotificationKind.ConnectionTerminated, null);
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(8);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0810")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Duplicate()
    {
        var directory = new QuicStreamObserverDirectory();
        var original = new Receiver();
        var replacement = new Receiver();
        Assert.True(directory.TryAdd(4, 7, original));
        Assert.False(directory.TryAdd(4, 7, replacement));
        Assert.True(directory.Notify(4, Data));
        Assert.Equal(Data, Assert.Single(original.Received));
        Assert.Empty(replacement.Received);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0811")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Remove()
    {
        var directory = new QuicStreamObserverDirectory();
        var receiver = new Receiver();
        Assert.True(directory.TryAdd(4, 2, receiver));
        Assert.True(directory.TryAdd(8, 2, receiver));
        Assert.False(directory.TryRemove(4, 1));
        Assert.True(directory.TryRemove(4, 2));
        Assert.False(directory.TryRemove(4, 2));
        Assert.False(directory.Notify(4, Data));
        Assert.True(directory.Notify(8, Terminal));
        Assert.Equal(Terminal, Assert.Single(receiver.Received));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0812")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Count()
    {
        var directory = new QuicStreamObserverDirectory();
        Assert.True(directory.IsEmpty);
        var observer = new Receiver();
        Assert.True(directory.TryAdd(0, 1, observer));
        Assert.True(directory.TryAdd(0, 2, observer));
        Assert.True(directory.TryAdd(4, 1, observer));
        Assert.Equal(2, directory.DistinctStreamCount);
        Assert.True(directory.TryRemove(0, 1));
        Assert.Equal(2, directory.DistinctStreamCount);
        Assert.True(directory.TryRemove(0, 2));
        Assert.Equal(1, directory.DistinctStreamCount);
        Assert.True(directory.TryRemove(4, 1));
        Assert.True(directory.IsEmpty);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0813")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Dispatch()
    {
        var directory = new QuicStreamObserverDirectory();
        var seen = new List<int>();
        Assert.True(directory.TryAdd(4, 1, _ =>
        {
            seen.Add(1);
            directory.TryRemove(4, 2);
            directory.TryAdd(4, 4, _ => seen.Add(4));
        }));
        Assert.True(directory.TryAdd(4, 2, _ => seen.Add(2)));
        Assert.True(directory.TryAdd(4, 3, _ => seen.Add(3)));
        Assert.True(directory.Notify(4, Data));
        Assert.Equal([1, 2, 3], seen);
        seen.Clear();
        Assert.True(directory.Notify(4, Data));
        Assert.Equal([1, 3, 4], seen);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0814")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Broadcast()
    {
        var directory = new QuicStreamObserverDirectory();
        var seen = new List<ulong>();
        foreach (ulong id in new ulong[] { 0, 4, 8 })
        {
            Assert.True(directory.TryAdd(id, 1, _ =>
            {
                seen.Add(id);
                directory.TryRemove(0, 1);
                directory.TryRemove(4, 1);
                directory.TryRemove(8, 1);
                directory.TryAdd(12, 1, _ => seen.Add(12));
            }));
        }

        directory.NotifyAll(Terminal);
        Assert.Equal(new ulong[] { 0, 4, 8 }, seen.Order());
        seen.Clear();
        directory.NotifyAll(Terminal);
        Assert.Equal(12UL, Assert.Single(seen));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0815")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Independent()
    {
        var directory = new QuicStreamObserverDirectory();
        using var release = new ManualResetEventSlim();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var receiver = new Receiver();
        Assert.True(directory.TryAdd(0, 1, _ =>
        {
            started.TrySetResult();
            release.Wait(Limit);
        }));
        var pending = Task.Run(() => directory.Notify(0, Data));
        try
        {
            await started.Task.WaitAsync(Limit);
            await Task.Run(() =>
            {
                Assert.True(directory.TryRemove(0, 1));
                Assert.True(directory.TryAdd(0, 1, receiver));
                Assert.True(directory.Notify(0, Terminal));
            }).WaitAsync(Limit);
            Assert.Equal(Terminal, Assert.Single(receiver.Received));
            Assert.False(pending.IsCompleted);
        }
        finally
        {
            release.Set();
            await pending.WaitAsync(Limit);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0816")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Failure()
    {
        var directory = new QuicStreamObserverDirectory();
        var receiver = new Receiver();
        Assert.True(directory.TryAdd(4, 1, static _ => throw new InvalidOperationException()));
        Assert.True(directory.TryAdd(4, 2, receiver));
        Assert.True(directory.Notify(4, Data));
        directory.NotifyAll(Terminal);
        Assert.Equal([Data, Terminal], receiver.Received);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0817")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Concurrent()
    {
        var directory = new QuicStreamObserverDirectory();
        var received = new int[64];
        Parallel.For(0, received.Length, i =>
        {
            Assert.True(directory.TryAdd(8, i, _ => Interlocked.Increment(ref received[i])));
            if (i % 2 == 0)
            {
                Assert.True(directory.TryRemove(8, i));
            }
        });
        Assert.True(directory.Notify(8, Data));
        Assert.Equal(Enumerable.Range(0, received.Length).Select(i => i % 2), received);
        Assert.Equal(1, directory.DistinctStreamCount);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0818")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void FuzzMembership()
    {
        var random = new Random(810);
        var directory = new QuicStreamObserverDirectory();
        var members = new List<(ulong Stream, long Id)>();
        var seen = new List<(ulong Stream, long Id)>();
        for (int n = 0; n < 512; n++)
        {
            ulong stream = (ulong)random.Next(5) * 4;
            long id = random.Next(8);
            var pair = (stream, id);
            if (random.Next(2) == 0)
            {
                bool add = !members.Contains(pair);
                Assert.Equal(add, directory.TryAdd(stream, id, _ => seen.Add(pair)));
                if (add)
                {
                    members.Add(pair);
                }
            }
            else
            {
                Assert.Equal(members.Remove(pair), directory.TryRemove(stream, id));
            }

            seen.Clear();
            var expected = members.Where(entry => entry.Stream == stream).ToArray();
            Assert.Equal(expected.Length != 0, directory.Notify(stream, Data));
            Assert.Equal(expected, seen);
            Assert.Equal(members.Select(entry => entry.Stream).Distinct().Count(), directory.DistinctStreamCount);
        }
    }

    private sealed class Receiver : IQuicStreamNotificationObserver
    {
        internal List<QuicStreamNotification> Received { get; } = [];

        public void OnStreamNotification(QuicStreamNotification notification) => Received.Add(notification);
    }
}
