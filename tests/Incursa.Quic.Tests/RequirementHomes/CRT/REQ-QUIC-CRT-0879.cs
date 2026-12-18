// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Runtime.CompilerServices;
using Token = Incursa.Quic.QuicBufferCopyLifetimeToken;
using Reason = Incursa.Quic.QuicBufferReleaseReason;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0879
{
    private const ulong Credit = 65536;
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0879")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Insert()
    {
        var probe = new Probe();
        probe.Put(0, [1, 2, 3], true);
        var copy = Assert.Single(probe.Copies);
        Assert.False(copy.Locked);
        Assert.True(copy.Stream.HasContiguousReadableBytes);
        Assert.Equal(3, copy.Stream.BufferedReadableBytes);
        Assert.Equal(3UL, copy.Stream.FinalSize);
        Assert.Equal(QuicStreamReceiveState.DataRecvd, copy.Stream.ReceiveState);
        probe.Drain(3);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0880")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Reuse()
    {
        var probe = new Probe();
        probe.Put(0, new byte[1024], false);
        probe.Put(1024, new byte[256], true);
        Assert.Equal(2, probe.Copies.Count);
        var append = probe.Copies[1];
        Assert.Equal(QuicBufferCopyOperation.ReuseAndCopy, append.Kind);
        Assert.False(append.Tracked);
        Assert.False(append.Locked);
        Assert.Equal(1280, append.Stream.BufferedReadableBytes);
        probe.Drain(1280);
        Assert.Equal(1UL, Assert.Single(probe.Releases).Token.OperationSequence);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0881")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Deliver()
    {
        var probe = new Probe();
        probe.Put(0, [4, 5, 6], true);
        Assert.Equal(new byte[] { 4, 5, 6 }, probe.Drain(3));
        var item = Assert.Single(probe.Releases);
        Assert.False(item.Locked);
        Assert.Equal(Reason.Delivered, item.Reason);
        Assert.Equal(Credit + 3, item.Credit);
        Assert.Equal(3UL, item.Stream.ReadOffset);
        Assert.Equal(0, item.Stream.BufferedReadableBytes);
        Assert.True(item.Empty);
        Assert.Equal(QuicStreamReceiveState.DataRead, item.Stream.ReceiveState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0882")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Reset()
    {
        var probe = new Probe();
        probe.Put(7, [2, 3], false);
        Assert.True(probe.Book.TryReceiveResetStreamFrame(new(1, 87, 12), out var update, out _));
        Assert.Equal(Credit + 12, update.MaximumData);
        var item = Assert.Single(probe.Releases);
        Assert.False(item.Locked);
        Assert.Equal(Reason.Reset, item.Reason);
        Assert.True(item.Empty);
        Assert.Equal(12UL, item.Stream.FinalSize);
        Assert.Equal(87UL, item.Stream.ReceiveAbortErrorCode);
        Assert.Equal(QuicStreamReceiveState.ResetRecvd, item.Stream.ReceiveState);
        Assert.True(probe.Book.TryReceiveResetStreamFrame(new(1, 87, 12), out _, out _));
        Assert.Single(probe.Releases);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0883")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Abandon()
    {
        var probe = new Probe();
        probe.Put(2, [3, 4], true);
        probe.Put(0, [1, 2], false);
        Assert.True(probe.Book.TrySettleAbandonedRead(1, true, out var update));
        Assert.Equal(Credit + 4, update.MaximumData);
        Assert.Equal(2, probe.Releases.Count);
        Assert.All(probe.Releases, item =>
        {
            Assert.True(item.Empty);
            Assert.False(item.Locked);
            Assert.Equal(0, item.Stream.BufferedReadableBytes);
            Assert.Equal(Credit + 4, item.Credit);
        });
        Assert.False(probe.Book.TrySettleAbandonedRead(1, true, out _));
        Assert.Equal(Credit + 4, probe.Book.ConnectionReceiveLimit);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("REQ-QUIC-CRT-0884")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Race(bool reset)
    {
        using var resume = new ManualResetEventSlim();
        var paused = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var probe = new Probe
        {
            OnCopy = () =>
            {
                paused.SetResult();
                if (!resume.Wait(Limit + Limit))
                {
                    throw new TimeoutException();
                }
            },
        };
        var owner = Task.Run(() => probe.Put(0, [1, 2, 3], false));
        await paused.Task.WaitAsync(Limit);
        var consumer = Task.Run(() =>
        {
            if (reset)
            {
                Assert.True(probe.Book.TryReceiveResetStreamFrame(new(1, 5, 3), out _, out _));
            }
            else
            {
                Assert.Equal(new byte[] { 1, 2, 3 }, probe.Drain(3));
            }

            Assert.Equal(default, probe.Book.CaptureReceiveRetentionSnapshot());
            Assert.True(probe.Book.TryOpenLocalStream(true, out _, out _));
        });
        try
        {
            await consumer.WaitAsync(Limit);
            Assert.Empty(probe.Releases);
        }
        finally
        {
            resume.Set();
            await Task.WhenAll(owner, consumer).WaitAsync(Limit);
        }

        var release = Assert.Single(probe.Releases);
        Assert.Equal(reset ? Reason.Reset : Reason.Delivered, release.Reason);
        Assert.Equal(1UL, release.Token.OperationSequence);
        Assert.Equal((ulong)release.Capacity, release.Token.RetainedCapacityBytes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0885")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Correlation()
    {
        var probe = new Probe();
        byte[] read = new byte[4];
        int seen = 0;
        probe.OnCopy = () => probe.Book.TryReadStreamData(1, read, out seen, out _, out _, out _, out _);
        probe.Put(0, [10, 20, 30, 40], true);
        Assert.Equal(4, seen);
        Assert.Equal(new byte[] { 10, 20, 30, 40 }, read);
        var release = Assert.Single(probe.Releases);
        Assert.Equal(1UL, release.Token.OperationSequence);
        Assert.Equal(Reason.Delivered, release.Reason);
        Assert.Equal((ulong)release.Capacity, release.Token.RetainedCapacityBytes);
        Assert.Equal(default, probe.Book.CaptureReceiveRetentionSnapshot());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("REQ-QUIC-CRT-0886")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Declined(bool throws)
    {
        var probe = new Probe { Decline = true };
        if (throws)
        {
            probe.OnCopy = () => throw new InvalidOperationException();
        }

        probe.Put(0, [1, 2], true);
        Assert.Equal(new byte[] { 1, 2 }, probe.Drain(2));
        Assert.Empty(probe.Releases);
        Assert.Equal(default, probe.Book.CaptureReceiveRetentionSnapshot());
        Assert.Equal(Credit + 2, probe.Book.ConnectionReceiveLimit);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0887")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Fault()
    {
        var probe = new Probe { ThrowOnRelease = true };
        probe.Put(4, [5, 6], true);
        probe.Put(2, [3, 4], false);
        probe.Put(0, [1, 2], false);
        Assert.Equal(new byte[] { 1, 2, 3, 4, 5, 6 }, probe.Drain(6));
        Assert.Equal(new ulong[] { 3, 2, 1 }, probe.Releases.Select(item => item.Token.OperationSequence));
        Assert.All(probe.Releases, item => Assert.True(item.Empty));
        Assert.Equal(Credit + 6, probe.Book.ConnectionReceiveLimit);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0888")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void History()
    {
        var random = new Random(888);
        for (int trial = 0; trial < 128; trial++)
        {
            var probe = new Probe();
            byte[] expected = new byte[257];
            random.NextBytes(expected);
            int[] offsets = Enumerable.Range(0, 17).Select(i => i * 16).ToArray();
            random.Shuffle(offsets);
            foreach (int offset in offsets)
            {
                byte[] part = expected.AsSpan(offset, Math.Min(16, expected.Length - offset)).ToArray();
                probe.Put((ulong)offset, part, offset == 256);
                probe.Put((ulong)offset, part, offset == 256);
            }

            int consumed = 0;
            int target = (trial & 1) == 0 ? expected.Length : random.Next(expected.Length);
            while (consumed < target)
            {
                int size = Math.Min(target - consumed, random.Next(1, 32));
                Assert.Equal(expected.AsSpan(consumed, size).ToArray(), probe.Drain(size));
                consumed += size;
            }

            if (target < expected.Length)
            {
                Assert.True(probe.Book.TryReceiveResetStreamFrame(new(1, 9, (ulong)expected.Length), out _, out _));
            }

            Assert.Equal(probe.Copies.Where(c => c.Tracked).Select(c => c.Id),
                probe.Releases.Select(item => item.Token.OperationSequence).Order());
            Assert.Equal(default, probe.Book.CaptureReceiveRetentionSnapshot());
            Assert.Equal(Credit + (ulong)expected.Length, probe.Book.ConnectionReceiveLimit);
        }
    }

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "syncRoot")]
    private static extern ref object Storage(QuicConnectionStreamState book);

    private sealed class Probe : IQuicBufferCopyOperationObserver
    {
        internal QuicConnectionStreamState Book { get; } = new(new QuicConnectionStreamStateOptions(
            false, Credit, Credit, 8, 8, 8, 8, Credit, Credit, Credit, Credit, Credit, Credit));
        internal List<Copy> Copies { get; } = [];
        internal List<Release> Releases { get; } = [];
        internal Action? OnCopy { get; set; }
        internal bool Decline { get; init; }
        internal bool ThrowOnRelease { get; init; }

        internal Probe() => Book.ConfigureBufferCopyOperationObserver(this);

        internal void Put(ulong offset, byte[] data, bool fin)
        {
            var bytes = QuicStreamTestData.BuildStreamFrame(fin ? (byte)0x0f : (byte)0x0e, 1, data, offset);
            Assert.True(QuicStreamParser.TryParseStreamFrame(bytes, out var frame));
            Assert.True(Book.TryReceiveStreamFrame(frame, out _));
        }

        internal byte[] Drain(int count)
        {
            byte[] bytes = new byte[count];
            Assert.True(Book.TryReadStreamData(1, bytes, out int written, out _, out _, out _, out _));
            Assert.Equal(count, written);
            return bytes;
        }

        public Token ObserveBufferCopy(
            QuicBufferCopyPath path, QuicBufferCopyOperation operation, QuicBufferCopyDecisionBoundary decisionBoundary,
            long? joinOperationSequence, int logicalBytes, int copiedBytes, int sourceSegmentCount,
            int requestedCapacityBytes, int retainedCapacityBytes, bool trackTerminalRelease)
        {
            ulong id = (ulong)Copies.Count + 1;
            Book.TryGetStreamSnapshot(1, out var stream);
            Copies.Add(new(id, operation, trackTerminalRelease, Monitor.IsEntered(Storage(Book)), stream));
            OnCopy?.Invoke();
            return Decline || !trackTerminalRelease ? default : new(id, path, 1, (ulong)retainedCapacityBytes);
        }

        public void ObserveBufferRelease(in Token token, Reason reason, int releasedCapacityBytes)
        {
            Book.TryGetStreamSnapshot(1, out var stream);
            Releases.Add(new(token, reason, releasedCapacityBytes, Monitor.IsEntered(Storage(Book)),
                Book.CaptureReceiveRetentionSnapshot() == default, Book.ConnectionReceiveLimit, stream));
            if (ThrowOnRelease)
            {
                throw new InvalidOperationException();
            }
        }
    }

    private sealed record Copy(ulong Id, QuicBufferCopyOperation Kind, bool Tracked, bool Locked,
        QuicConnectionStreamSnapshot Stream);

    private sealed record Release(Token Token, Reason Reason, int Capacity, bool Locked, bool Empty, ulong Credit,
        QuicConnectionStreamSnapshot Stream);
}
