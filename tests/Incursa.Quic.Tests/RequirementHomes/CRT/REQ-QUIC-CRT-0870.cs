// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Runtime.CompilerServices;
using Status = Incursa.Quic.QuicConnectionStreamWritePreparationStatus;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0870
{
    private const ulong Credit = 32 * 1024;
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0870")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Local()
    {
        using var window = new REQ_QUIC_CRT_0708.Window(Credit + 19);
        var done = window.Begin();
        await DuringRead(window.Book, async () =>
        {
            await window.Turn();
            await window.Turn();
            await done.WaitAsync(Limit);
        });
        window.VerifyPrefix(window.Source.Length);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0871")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Peer()
    {
        var book = Create();
        OpenPeer(book, 1);
        await DuringRead(book, () =>
        {
            Assert.True(book.TryReserveSendCapacity(1, 0, 5, false, out _, out _, out _));
            Assert.True(book.TryCaptureSendState(1, out var checkpoint));
            Assert.Equal(5UL, checkpoint.HighestSentOffset);
            Assert.Equal(5UL, Reserve(book, 1, 3, true).WriteOffset);
            return Task.CompletedTask;
        });
        Assert.True(book.TryGetStreamSnapshot(1, out var stream));
        Assert.Equal(8UL, stream.UniqueBytesSent);
        Assert.Equal(1UL, stream.UniqueBytesReceived);
        Assert.Equal(1, stream.BufferedReadableBytes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0872")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Priority()
    {
        var book = Create();
        OpenPeer(book, 1);
        await DuringRead(book, () =>
        {
            Assert.True(book.TrySetStreamPriority(1, -17));
            Assert.True(book.TryGetStreamPriority(1, out var priority));
            Assert.Equal(-17, priority);
            return Task.CompletedTask;
        });
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-0873")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Blocked(bool byStream)
    {
        var book = Create(byStream ? Credit : 0, byStream ? 0 : Credit);
        Assert.True(book.TryOpenLocalStream(true, out _, out _));
        await DuringRead(book, () =>
        {
            Assert.Equal(Status.Blocked, book.PrepareStreamWrite(0, 2, true, out _, out _, out _,
                out var error, out bool stream, allowPartial: true));
            Assert.Equal(default, error);
            Assert.Equal(byStream, stream);
            return Task.CompletedTask;
        });
        Assert.True(book.TryCaptureSendState(0, out var checkpoint));
        Assert.Equal(0UL, checkpoint.HighestSentOffset);
        Assert.Null(checkpoint.SendFinalSize);
        Assert.Equal(0UL, book.ConnectionAccountedBytesSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0874")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Undo()
    {
        var book = Create();
        Reserve(book, 0, 12, false);
        var pending = Reserve(book, 0, 7, true);
        Reserve(book, 4, 23, false);
        await DuringRead(book, () =>
        {
            Assert.True(book.TryRestoreSendState(pending.SendStateBeforeWrite));
            return Task.CompletedTask;
        });
        Assert.Equal(35UL, book.ConnectionAccountedBytesSent);
        Assert.Equal(35UL, book.ConnectionUniqueBytesSent);
        Assert.True(book.TryGetStreamSnapshot(0, out var first));
        Assert.False(first.HasFinalSize);
        Assert.Equal(12UL, first.UniqueBytesSent);
        Assert.Equal(QuicStreamSendState.Send, first.SendState);
        Assert.Equal(12UL, Reserve(book, 0, 3, true).WriteOffset);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0875")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Snapshot()
    {
        var book = Create();
        Reserve(book, 0, 17, false);
        using var start = new ManualResetEventSlim();
        var producer = Task.Run(() =>
        {
            Assert.True(start.Wait(Limit));
            for (var i = 0; i < 4096; i++)
            {
                var pending = Reserve(book, 0, 19, true);
                Assert.True(book.TryRestoreSendState(pending.SendStateBeforeWrite));
            }

            Reserve(book, 0, 19, true);
        });
        start.Set();
        for (var i = 0; i < 8192; i++)
        {
            Assert.True(book.TryGetStreamSnapshot(0, out var stream));
            if (stream.HasFinalSize)
            {
                Assert.Equal(QuicStreamSendState.DataSent, stream.SendState);
                Assert.Equal(36UL, stream.UniqueBytesSent);
                Assert.Equal(36UL, stream.FinalSize);
            }
            else
            {
                Assert.Equal(QuicStreamSendState.Send, stream.SendState);
                Assert.Equal(17UL, stream.UniqueBytesSent);
            }
        }

        await producer.WaitAsync(Limit);
        Assert.True(book.TryGetStreamSnapshot(0, out var final));
        Assert.Equal(36UL, final.FinalSize);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0876")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Lifetime()
    {
        var book = Create();
        var saved = Reserve(book, 2, 4, true);
        Assert.True(book.TryAcknowledgeSendCompletion(2));
        book.ReleaseApplicationStream(2);
        Assert.Equal(0, book.CaptureStreamStorage().Live);
        Assert.False(book.TrySetStreamPriority(2, -1));
        Assert.False(book.TryGetStreamPriority(2, out _));
        Assert.False(book.TryRestoreSendState(saved.SendStateBeforeWrite));
        Assert.Equal(Status.Unavailable, book.PrepareStreamWrite(2, 1, false, out _, out _, out _, out _));
        Assert.Equal(4UL, book.ConnectionAccountedBytesSent);
        Assert.Equal(0, book.CaptureStreamStorage().Live);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0877")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Opening()
    {
        var book = Create();
        Assert.Equal(Status.Unavailable, book.PrepareStreamWrite(4, 2, false, out _, out _, out _, out _));
        Assert.Equal(Status.Unavailable, book.PrepareStreamWrite(1, 2, false, out _, out _, out _, out _));
        OpenPeer(book, 3);
        Assert.Equal(Status.NotWritable, book.PrepareStreamWrite(3, 2, false, out _, out _, out _, out _));
        Assert.False(book.TryReserveSendCapacity(3, 0, 2, false, out _, out _, out var error));
        Assert.Equal(QuicTransportErrorCode.StreamStateError, error);
        OpenPeer(book, 9);
        Assert.Equal(2, book.CaptureStreamStorage().Live);
        Assert.Equal(0UL, Reserve(book, 1, 2, false).WriteOffset);
        Assert.Equal(0UL, Reserve(book, 0, 3, false).WriteOffset);
        Assert.Equal(4, book.CaptureStreamStorage().Live);
        Assert.Equal(5UL, book.ConnectionUniqueBytesSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0878")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void History()
    {
        var random = new Random(878);
        var book = Create();
        var offsets = new ulong[8];
        for (int i = 0; i < offsets.Length; i++)
        {
            Assert.True(book.TryOpenLocalStream(true, out _, out _));
        }

        ulong total = 0;
        for (int i = 0; i < 2048; i++)
        {
            int index = random.Next(offsets.Length);
            ulong id = (ulong)index * 4;
            int length = random.Next(1, 24);
            bool undo = random.Next(3) == 0;
            var item = Reserve(book, id, length, undo);
            Assert.Equal(offsets[index], item.WriteOffset);
            if (undo)
            {
                Assert.True(book.TryRestoreSendState(item.SendStateBeforeWrite));
            }
            else
            {
                offsets[index] += (ulong)length;
                total += (ulong)length;
            }

            Assert.True(book.TryGetStreamSnapshot(id, out var observed));
            Assert.Equal(offsets[index], observed.UniqueBytesSent);
            Assert.False(observed.HasFinalSize);
            Assert.Equal(total, book.ConnectionAccountedBytesSent);
            Assert.Equal(total, book.ConnectionUniqueBytesSent);
        }
    }

    private static QuicConnectionStreamState Create(ulong connection = Credit, ulong stream = Credit)
        => new(new QuicConnectionStreamStateOptions(
            false, Credit, connection, 8, 8, 8, 8, Credit, Credit, Credit, stream, stream, stream));

    private static void OpenPeer(QuicConnectionStreamState book, ulong id)
    {
        var bytes = QuicStreamTestData.BuildStreamFrame(0x0a, id, new byte[] { 42 });
        Assert.True(QuicStreamParser.TryParseStreamFrame(bytes, out var frame));
        Assert.True(book.TryReceiveStreamFrame(frame, out _));
    }

    private static QuicConnectionStreamWritePreparation Reserve(
        QuicConnectionStreamState book, ulong id, int length, bool final)
    {
        Assert.Equal(Status.Reserved, book.PrepareStreamWrite(id, length, final, out var item, out _, out _, out _));
        return item;
    }

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "syncRoot")]
    private static extern ref object ReceiveGate(QuicConnectionStreamState book);

    internal static async Task DuringRead(QuicConnectionStreamState book, Func<Task> work)
    {
        using var release = new ManualResetEventSlim();
        var held = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var reader = Task.Factory.StartNew(() =>
        {
            lock (ReceiveGate(book))
            {
                held.SetResult();
                Assert.True(release.Wait(Limit + Limit));
            }
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

        await held.Task.WaitAsync(Limit);
        var owner = Task.Run(work);
        try
        {
            await owner.WaitAsync(Limit);
        }
        finally
        {
            release.Set();
            await Task.WhenAll(reader, owner).WaitAsync(Limit);
        }
    }
}
