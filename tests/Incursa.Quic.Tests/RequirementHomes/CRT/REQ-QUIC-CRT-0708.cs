// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Runtime.CompilerServices;
using System.Threading.Channels;
using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;
using Write = Incursa.Quic.QuicConnectionStreamActionEvent;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0708
{
    private const int Chunk = 32 * 1024;
    private const int Length = Chunk + 19;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0708")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task StreamPrefix()
    {
        using var test = new Window(1);
        using var cancel = new CancellationTokenSource();
        var pending = test.Begin(cancel.Token);
        await test.Turn();
        test.VerifyPrefix(1);
        test.Stream(101);
        test.VerifyPrefix(101);
        Assert.False(pending.IsCompleted);
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending.WaitAsync(Timeout));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0709")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task ConnectionPrefix()
    {
        using var test = new Window(Length, 113);
        Assert.True(test.Book.TryOpenLocalStream(true, out var other, out _));
        var first = test.Runtime.WriteStreamAsync(other.Value, new byte[57]).AsTask();
        await test.Turn();
        await first.WaitAsync(Timeout);
        using var cancel = new CancellationTokenSource();
        var pending = test.Begin(cancel.Token);
        await test.Turn();
        Assert.Equal(56UL, test.Snapshot.UniqueBytesSent);
        Assert.Equal(113UL, test.Book.ConnectionUniqueBytesSent);
        Assert.False(test.Snapshot.HasFinalSize);
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending.WaitAsync(Timeout));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0710")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Final()
    {
        using var test = new Window(Chunk + 3);
        var pending = test.Begin();
        await test.Turn();
        await test.Turn();
        Assert.False(test.Snapshot.HasFinalSize);
        Assert.Equal(Chunk + 3UL, test.Snapshot.UniqueBytesSent);
        Assert.False(pending.IsCompleted);
        test.Stream(Length);
        await pending.WaitAsync(Timeout);
        test.VerifyPrefix(Length);
        Assert.True(test.Snapshot.HasFinalSize);
        Assert.Equal((ulong)Length, test.Snapshot.FinalSize);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0711")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Limit()
    {
        using var test = new Window(11, 0);
        using var cancel = new CancellationTokenSource();
        var pending = test.Begin(cancel.Token);
        await test.Turn();
        var packet = Assert.Single(test.Runtime.SendRuntime.SentPackets.Values, p => p.AckEliciting);
        Assert.True(QuicFrameCodec.TryParseDataBlockedFrame(packet.PlaintextPayload.Span, out var blocked, out _));
        Assert.Equal(0UL, blocked.MaximumData);
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending.WaitAsync(Timeout));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0712")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Zero()
    {
        using var test = new Window(0);
        using var cancel = new CancellationTokenSource();
        var pending = test.Begin(cancel.Token);
        await test.Turn();
        Assert.False(pending.IsCompleted);
        Assert.Equal(0UL, test.Snapshot.UniqueBytesSent);
        Assert.False(test.Snapshot.HasFinalSize);
        test.Stream(5);
        Assert.Equal(5UL, test.Snapshot.UniqueBytesSent);
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending.WaitAsync(Timeout));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0713")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Stale()
    {
        using var test = new Window(1, 2);
        using var cancel = new CancellationTokenSource();
        var pending = test.Begin(cancel.Token);
        await test.Turn();
        test.Stream(7);
        test.Connection(6);
        test.Stream(7);
        test.Stream(2);
        test.Connection(5);
        test.Connection(6);
        test.VerifyPrefix(6);
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending.WaitAsync(Timeout));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0714")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Cancel()
    {
        using var test = new Window(201);
        await test.CancelPrefix();
        test.Stream(Length);
        test.VerifyPrefix(201);
        Assert.False(test.Snapshot.HasFinalSize);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0715")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Follow()
    {
        using var test = new Window(201);
        await test.CancelPrefix();
        test.Stream(202);
        var follow = test.Runtime.WriteFinalStreamAsync(0, test.Source.AsMemory(201, 1)).AsTask();
        await test.Turn();
        await follow.WaitAsync(Timeout);
        Assert.True(test.Snapshot.HasFinalSize);
        Assert.Equal(202UL, test.Snapshot.FinalSize);
        test.VerifyPrefix(202);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0716")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Small()
    {
        foreach (bool segmented in new[] { true, false })
        {
            using var test = new Window(1);
            var write = segmented
                ? test.Runtime.TryWriteStreamSequenceAsync(0, test.Source.AsMemory(0, 2),
                    test.Source.AsMemory(2, 2), static _ => { }).AsTask()
                : test.Runtime.TryWriteStreamAsync(0, test.Source.AsMemory(0, 4)).AsTask();
            await test.Turn();
            Assert.Equal(0UL, test.Book.ConnectionUniqueBytesSent);
            Assert.False(write.IsCompleted);
            test.Stream(4);
            Assert.True(await write.WaitAsync(Timeout));
            test.VerifyPrefix(4);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0717")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Boundary()
    {
        using var test = new Window(8);
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            test.Book.PrepareStreamWrite(0, -1, true, out _, out _, out _, out _, out _, allowPartial: true));
        Assert.Equal(0UL, test.Book.ConnectionUniqueBytesSent);
        Assert.Equal(0UL, test.Snapshot.UniqueBytesSent);
        Assert.False(test.Snapshot.HasFinalSize);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0718")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Multiplex()
    {
        using var test = new Window(11, multiplex: true);
        var write = test.Begin();
        await test.Turn();
        test.VerifyPrefix(11);
        test.Stream(Chunk + 2);
        Assert.False(write.IsCompleted);
        Assert.Equal(Chunk + 2UL, test.Snapshot.UniqueBytesSent);
        test.Stream(Length);
        await write.WaitAsync(Timeout);
        test.VerifyPrefix(Length);
        Assert.Equal((ulong)Length, test.Snapshot.FinalSize);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0719")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Grants()
    {
        var random = new Random(708);
        for (int trial = 0; trial < 12; trial++)
        {
            using var test = new Window(0, 0, multiplex: true);
            var write = test.Begin();
            await test.Turn();
            int stream = 0;
            int connection = 0;
            while (stream < Length || connection < Length)
            {
                bool grantStream = stream < Length && (connection >= Length || random.Next(2) == 0);
                int prior = grantStream ? stream : connection;
                int next = Math.Min(Length, prior + random.Next(1, 4096));
                if (grantStream)
                {
                    test.Stream(stream = next);
                    test.Stream(prior);
                }
                else
                {
                    test.Connection(connection = next);
                    test.Connection(prior);
                }

                int expected = Math.Min(stream, connection);
                Assert.Equal((ulong)expected, test.Book.ConnectionUniqueBytesSent);
                Assert.Equal(expected == Length, test.Snapshot.HasFinalSize);
            }

            await write.WaitAsync(Timeout);
            test.VerifyPrefix(Length);
        }
    }

    internal sealed class Window : IDisposable
    {
        private readonly Channel<Write> posts = Channel.CreateUnbounded<Write>();
        private long ticks = 100;

        internal Window(ulong stream, ulong connection = Length, bool multiplex = false)
        {
            Runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(
                connectionSendLimit: connection, peerInitialMaxData: connection,
                localBidirectionalSendLimit: stream, peerMaxStreamDataBidiRemote: stream);
            foreach (var key in Runtime.SendRuntime.SentPackets.Keys.ToArray())
            {
                Runtime.SendRuntime.TryAcknowledgePacket(key.PacketNumberSpace, key.PacketNumber);
            }

            Runtime.SetStreamWriteDispatcher((id, kind, sid, bytes, suffix) =>
                posts.Writer.TryWrite(new(20, id, kind, StreamId: sid, StreamData: bytes, StreamDataSuffix: suffix)));
            if (multiplex)
            {
                for (int i = 0; i < 16; i++)
                {
                    _ = Runtime.RegisterStreamObserver((ulong)(4 * i), static _ => { });
                }
            }

            Assert.True(Book.TryOpenLocalStream(true, out _, out _));
            new Random(708).NextBytes(Source);
        }

        internal QuicConnectionRuntime Runtime { get; }
        internal QuicConnectionStreamState Book => Runtime.StreamRegistry.Bookkeeping;
        internal byte[] Source { get; } = new byte[Length];
        internal QuicConnectionStreamSnapshot Snapshot
        {
            get
            {
                Assert.True(Book.TryGetStreamSnapshot(0, out var stream));
                return stream;
            }
        }

        internal Task Begin(CancellationToken token = default) => Runtime.WriteFinalStreamAsync(0, Source, token).AsTask();

        internal async Task Turn()
        {
            var input = await posts.Reader.ReadAsync().AsTask().WaitAsync(Timeout);
            Runtime.Transition(input, ticks++);
        }

        internal void Stream(int value) => Receive(Runtime, Credit(0, (ulong)value), ticks++);

        internal void Connection(int value)
            => Receive(Runtime, QuicFrameTestData.BuildMaxDataFrame(new((ulong)value)), ticks++);

        internal async Task CancelPrefix()
        {
            using var cancel = new CancellationTokenSource();
            var pending = Begin(cancel.Token);
            await Turn();
            Assert.Equal(201UL, Snapshot.UniqueBytesSent);
            cancel.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending.WaitAsync(Timeout));
        }

        internal void VerifyPrefix(int length)
        {
            Assert.Equal((ulong)length, Book.ConnectionUniqueBytesSent);
            Assert.Equal((ulong)length, Snapshot.UniqueBytesSent);
            var seen = new bool[length];
            foreach (var packet in Runtime.SendRuntime.SentPackets.Values)
            {
                var data = packet.PlaintextPayload.Span;
                while (!data.IsEmpty)
                {
                    if (QuicFrameCodec.TryConsumeAckFrame(data, out int consumed)
                        || QuicFrameCodec.TryParsePaddingFrame(data, out consumed))
                    {
                        Assert.True(consumed > 0);
                        data = data[consumed..];
                        continue;
                    }

                    if (!QuicStreamParser.TryParseStreamFrame(data, out var frame))
                    {
                        break;
                    }

                    Check(frame, seen);
                    data = data[frame.ConsumedLength..];
                }
            }

            var queued = SendQueue(Runtime).RentSortedQueuedWrites(out int count);
            try
            {
                foreach (var item in queued.AsSpan(0, count))
                {
                    Assert.True(item.TryGetStreamFrame(out var frame));
                    Check(frame, seen);
                }
            }
            finally
            {
                QuicApplicationSendQueue.ReturnRentedQueuedWrites(queued);
            }

            Assert.DoesNotContain(false, seen);
        }

        private void Check(QuicStreamFrame frame, bool[] seen)
        {
            Assert.Equal(0UL, frame.StreamId.Value);
            int start = checked((int)frame.Offset);
            Assert.True(frame.StreamData.SequenceEqual(Source.AsSpan(start, frame.StreamDataLength)));
            var slice = seen.AsSpan(start, frame.StreamDataLength);
            Assert.False(slice.Contains(true));
            slice.Fill(true);
            if (frame.IsFin)
            {
                Assert.Equal(seen.Length, start + slice.Length);
                Assert.True(Snapshot.HasFinalSize);
            }
        }

        public void Dispose() => Runtime.Dispose();
    }

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "applicationSendQueue")]
    private static extern ref QuicApplicationSendQueue SendQueue(QuicConnectionRuntime runtime);
}
