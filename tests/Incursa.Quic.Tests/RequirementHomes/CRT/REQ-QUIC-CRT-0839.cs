// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers;
using Send = Incursa.Quic.QuicConnectionDatagramSendRequestedEvent;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0839
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(8);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0839")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Detach()
    {
        using var test = new Fixture();
        using var manager = new Guarded([1, 2, 3, 4, 5]);
        var task = test.Runtime.SendDatagramAsync(manager.Memory.Slice(1, 3)).AsTask();
        var input = test.Next();
        Assert.False(QuicStreamMemory.HasManager(input.DatagramData));
        manager.Blocked = true;
        Assert.Equal(new byte[] { 2, 3, 4 }, test.Deliver(input));
        await task.WaitAsync(Limit);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0840")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task ArraySlice()
    {
        using var test = new Fixture();
        byte[] bytes = [9, 8, 7, 6];
        ReadOnlyMemory<byte> slice = bytes.AsMemory(1, 2);
        var task = test.Runtime.SendDatagramAsync(slice).AsTask();
        var input = test.Next();
        Assert.Equal(slice, input.DatagramData);
        Assert.Equal(new byte[] { 8, 7 }, test.Deliver(input));
        await task.WaitAsync(Limit);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0841")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Fault()
    {
        using var test = new Fixture();
        using var manager = new Guarded([1, 2, 3]);
        var source = manager.Memory;
        manager.Blocked = true;
        var task = test.Runtime.SendDatagramAsync(source).AsTask();
        Assert.Empty(test.Posts);
        await Assert.ThrowsAsync<InvalidOperationException>(() => task.WaitAsync(Limit));
        var next = test.Runtime.SendDatagramAsync(new byte[] { 7 }).AsTask();
        Assert.Equal(new byte[] { 7 }, test.Deliver(test.Next()));
        await next.WaitAsync(Limit);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0842")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Identity()
    {
        using var test = new Fixture();
        byte[] bytes = [3, 4, 3, 4];
        var task = test.Runtime.SendDatagramAsync(bytes.AsMemory(0, 2)).AsTask();
        var input = test.Next();
        Assert.Empty(test.Run(input with { DatagramData = bytes.AsMemory(2, 2) }));
        Assert.Empty(test.Run(input with { DatagramData = new byte[] { 3, 4 } }));
        Assert.False(task.IsCompleted);
        Assert.Equal(new byte[] { 3, 4 }, test.Deliver(input));
        await task.WaitAsync(Limit);
        Assert.Empty(test.Run(input));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0843")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Canceled()
    {
        using var test = new Fixture();
        using var cancel = new CancellationTokenSource();
        byte[] bytes = [12, 34];
        var first = test.Runtime.SendDatagramAsync(bytes, cancel.Token).AsTask();
        var stale = test.Next();
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(Limit));
        var next = test.Runtime.SendDatagramAsync(bytes).AsTask();
        Assert.Empty(test.Run(stale));
        Assert.False(next.IsCompleted);
        Assert.Equal(bytes, test.Deliver(test.Next()));
        await next.WaitAsync(Limit);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0844")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Teardown()
    {
        using var test = new Fixture();
        var pending = test.Runtime.SendDatagramAsync(new byte[] { 9 }).AsTask();
        test.Runtime.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => pending.WaitAsync(Limit));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => test.Runtime.SendDatagramAsync(default).AsTask());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0845")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task FuzzSlice()
    {
        var random = new Random(839);
        foreach (int length in new[] { 0, 1, 2, 31, 63, 64, 127, 128, 511, 1024 })
        {
            using var test = new Fixture();
            var bytes = new byte[length + 16];
            random.NextBytes(bytes);
            int start = random.Next(0, 16);
            using var manager = new Guarded(bytes);
            var task = test.Runtime.SendDatagramAsync(manager.Memory.Slice(start, length)).AsTask();
            manager.Blocked = true;
            Assert.Equal(bytes.AsSpan(start, length).ToArray(), test.Deliver(test.Next()));
            await task.WaitAsync(Limit);
        }
    }

    private sealed class Guarded(byte[] bytes) : MemoryManager<byte>
    {
        internal bool Blocked { get; set; }

        public override Span<byte> GetSpan() =>
            Blocked ? throw new InvalidOperationException("Source access after submission.") : bytes;

        public override MemoryHandle Pin(int elementIndex = 0) => throw new NotSupportedException();

        public override void Unpin() => throw new NotSupportedException();

        protected override void Dispose(bool disposing) => Blocked = true;
    }

    private sealed class Fixture : IDisposable
    {
        internal Fixture()
        {
            Runtime = QuicDatagramRuntimeTestSupport.CreateFinishedRuntime(peerMaxDatagramFrameSize: 1200);
            Runtime.SetLocalApiEventDispatcher(input =>
            {
                Posts.Enqueue(Assert.IsType<Send>(input));
                return true;
            });
        }

        internal Queue<Send> Posts { get; } = new();

        internal QuicConnectionRuntime Runtime { get; }

        internal Send Next() => Posts.Dequeue();

        internal QuicConnectionSendDatagramEffect[] Run(Send input) =>
            Runtime.Transition(input).Effects.OfType<QuicConnectionSendDatagramEffect>().ToArray();

        internal byte[] Deliver(Send input) =>
            QuicDatagramRuntimeTestSupport.ParseFirstOutgoingDatagramFrame(Runtime, Assert.Single(Run(input)))
                .DatagramData.ToArray();

        public void Dispose() => Runtime.Dispose();
    }
}
