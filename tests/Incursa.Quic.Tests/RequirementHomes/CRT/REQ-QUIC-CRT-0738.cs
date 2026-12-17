// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Runtime.CompilerServices;
using AppPackets = Incursa.Quic.Tests.QuicS13AckPiggybackTestSupport;
using Mode = Incursa.Quic.QuicApplicationSendBatchPolicyMode;
using Entry = Incursa.Quic.PendingApplicationSendRequest;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0738
{
    private const int PacketBudget = 100;
    private const int Capacity = 4096;
    private static readonly byte[] Source = Enumerable.Range(0, Capacity).Select(i => (byte)(i % 251)).ToArray();

    [Fact]
    [Requirement("REQ-QUIC-CRT-0738")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Contiguous()
    {
        Entry first = Raw(0, 6);
        Entry next = Raw(6, 120);
        Assert.Equal(90, Plan([first, next]));
        Assert.Equal(20, Plan([first, Raw(6, 20)]));
        Assert.Equal(0, Plan([first, next], budget: 9));
        Assert.Equal(0, Plan([first]));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0739")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Isolation()
    {
        Entry first = Raw(0, 6);
        Entry next = Raw(6, 50);
        Assert.Equal(0, Plan([first with { IsFinal = true }, next]));
        Assert.Equal(0, Plan([first, next with { StreamId = 4 }, next]));
        Assert.Equal(0, Plan([first, next with { Priority = 1 }]));
        Assert.Equal(0, Plan([first, next with { ContainsRawStreamData = false }]));
        Assert.Equal(0, Plan([first, next with { StreamOffset = 7 }]));
        Assert.Equal(0, Plan([first, next with { StreamOffset = 5 }]));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0740")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Single()
    {
        Assert.Equal(0, Plan([Raw(0, 6), Raw(6, 48)], mode: Mode.SingleEligible));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0741")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Budget()
    {
        ulong[] boundaries = [0, 1, 63, 64, 16383, 16384, (1UL << 30) - 1, 1UL << 30];
        var random = new Random(741);
        for (int i = 0; i < 1024; i++)
        {
            ulong id = boundaries[random.Next(boundaries.Length)];
            ulong offset = boundaries[random.Next(boundaries.Length)];
            int length = random.Next(1, 80);
            int next = random.Next(1, 1400);
            int budget = random.Next(1, 1490);
            int result = Plan([Raw(offset, length, id), Raw(offset + (ulong)length, next, id)], budget);
            int header = 1 + Width(id) + (offset == 0 ? 0 : Width(offset));
            int size = length + result;
            Assert.InRange(result, 0, next);
            Assert.True(result == 0 || header + Width((ulong)size) + size <= budget);
            Assert.True(result == next || header + Width((ulong)size + 1) + size + 1 > budget);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0742")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Residual()
    {
        using var runtime = Ready(126);
        Enqueue(runtime, 0, 6);
        byte[] tail = Enqueue(runtime, 6, 120, true);
        var sent = Send(runtime);
        Assert.Equal(Source[..96], sent.Bytes);
        Assert.False(sent.Fin);
        Assert.True(Queue(runtime).TryGetOnlyQueuedWrite(out var remainder));
        Assert.Same(tail, remainder.StreamPayload);
        Assert.Equal(96UL, remainder.StreamOffset);
        Assert.Equal(90, remainder.StreamPayloadOffset);
        Assert.Equal(30, remainder.StreamPayloadLength);
        Assert.True(remainder.IsFinal);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0743")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Final()
    {
        foreach (bool fin in new[] { true, false })
        {
            using var runtime = Ready(40, fin);
            Enqueue(runtime, 0, 6);
            Enqueue(runtime, 6, 34, fin);
            var sent = Send(runtime);
            Assert.Equal(Source[..40], sent.Bytes);
            Assert.Equal(fin, sent.Fin);
            Assert.Equal(0, Queue(runtime).Count);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0744")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Unsent()
    {
        using var runtime = new QuicConnectionRuntime(new QuicConnectionStreamState(
            new QuicConnectionStreamStateOptions(false, Capacity, Capacity, 8, 8, 8, 8, 64, 64, 64, 64, 64, 64)));
        var first = Enqueue(runtime, 0, 6);
        var second = Enqueue(runtime, 6, 120, true);
        for (int i = 0; i < 2; i++)
        {
            QuicConnectionEffectAccumulator effects = default;
            Assert.False(Flush(runtime, 20, false, QuicQueuedApplicationSendBudget.AllowSingleDatagram(PacketBudget),
                false, ref effects, out var error));
            Assert.NotNull(error);
            var entries = Queue(runtime).RentSortedQueuedWrites(out var count);
            try
            {
                Assert.Equal(2, count);
                Assert.Same(first, entries[0].StreamPayload);
                Assert.Same(second, entries[1].StreamPayload);
                Assert.Equal(0UL, entries[0].StreamOffset);
                Assert.Equal(6UL, entries[1].StreamOffset);
                Assert.Equal(0, entries[1].StreamPayloadOffset);
                Assert.Equal(120, entries[1].StreamPayloadLength);
            }
            finally
            {
                QuicApplicationSendQueue.ReturnRentedQueuedWrites(entries);
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0745")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Delivery()
    {
        int[] sizes = [4, 111, 132, 98, 102, 6, 93, 140, 32];
        int total = sizes.Sum();
        using var runtime = Ready(total);
        int position = 0;
        foreach (int size in sizes)
        {
            Enqueue(runtime, position, size, position + size == total);
            position += size;
        }

        int received = 0;
        while (Queue(runtime).Count > 0)
        {
            var sent = Send(runtime, 20 + received * 1000L);
            Assert.Equal((ulong)received, sent.Offset);
            Assert.NotEmpty(sent.Bytes);
            Assert.Equal(Source.AsSpan(received, sent.Bytes.Length).ToArray(), sent.Bytes);
            received += sent.Bytes.Length;
            Assert.Equal(received == total, sent.Fin);
        }

        Assert.Equal(total, received);
        Assert.Equal((ulong)total, runtime.StreamRegistry.Bookkeeping.ConnectionUniqueBytesSent);
    }

    private static int Width(ulong n) => n switch
    {
        < 64 => 1,
        < 16384 => 2,
        < 1073741824 => 4,
        _ => 8,
    };

    private static Entry Raw(ulong offset, int length, ulong id = 0)
        => new((long)offset, id, 0, Source, length, ContainsRawStreamData: true, StreamOffset: offset);

    private static int Plan(Entry[] entries, int budget = PacketBudget, Mode mode = Mode.LegacyCurrent)
    {
        Assert.True(entries[0].TryGetStreamFrame(out var first));
        return QuicApplicationSendScheduler.GetContiguousRawSuffixLength(entries, first, budget, mode);
    }

    private static QuicConnectionRuntime Ready(int length, bool fin = true)
    {
        var runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath(
            connectionSendLimit: Capacity, localBidirectionalSendLimit: Capacity);
        var streams = runtime.StreamRegistry.Bookkeeping;
        Assert.True(streams.TryOpenLocalStream(true, out var id, out _));
        Assert.Equal(0UL, id.Value);
        Assert.True(streams.TryReserveSendCapacity(0, 0, length, fin, out _, out _, out _));
        return runtime;
    }

    private static byte[] Enqueue(QuicConnectionRuntime runtime, int offset, int count, bool fin = false)
    {
        var owner = QuicBufferPool.RentBytes(count, QuicBufferPoolOwner.QueuedRawStreamData);
        Source.AsSpan(offset, count).CopyTo(owner);
        Queue(runtime).EnqueueRawStreamData(0, 0, owner, count, (ulong)offset, fin);
        return owner;
    }

    private static (ulong Offset, byte[] Bytes, bool Fin) Send(QuicConnectionRuntime runtime, long now = 20)
    {
        List<QuicConnectionEffect> output = [];
        var effects = QuicConnectionEffectAccumulator.FromList(output);
        Assert.True(Flush(runtime, now, false, QuicQueuedApplicationSendBudget.AllowSingleDatagram(PacketBudget),
            false, ref effects, out var error), error?.Message);
        var sent = Assert.Single(output.OfType<QuicConnectionSendDatagramEffect>());
        ReadOnlySpan<byte> payload = AppPackets.OpenOutgoingApplicationPayload(runtime, sent);
        while (QuicFrameCodec.TryConsumeAckFrame(payload, out int used)
            || QuicFrameCodec.TryParsePaddingFrame(payload, out used))
        {
            payload = payload[used..];
        }

        Assert.True(QuicStreamParser.TryParseStreamFrame(payload, out var frame));
        Assert.Equal(frame.ConsumedLength, payload.Length);
        Assert.InRange(frame.ConsumedLength, 1, PacketBudget);
        Assert.Equal(0UL, frame.StreamId.Value);
        return (frame.Offset, frame.StreamData.ToArray(), frame.IsFin);
    }

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "applicationSendQueue")]
    private static extern ref QuicApplicationSendQueue Queue(QuicConnectionRuntime runtime);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "FlushPendingApplicationSends")]
    private static extern bool Flush(QuicConnectionRuntime runtime, long now, bool probe,
        QuicQueuedApplicationSendBudget budget, bool observe,
        ref QuicConnectionEffectAccumulator effects, out Exception? error);
}
