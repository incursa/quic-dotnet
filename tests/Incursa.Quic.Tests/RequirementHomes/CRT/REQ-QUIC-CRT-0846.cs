// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Open = Incursa.Quic.QuicConnectionStreamActionEvent;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0846
{
    private const QuicStreamType Bidi = QuicStreamType.Bidirectional;
    private const QuicStreamType Uni = QuicStreamType.Unidirectional;
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(8);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0846")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Direction()
    {
        using var test = new Fixture();
        var open = test.Runtime.OpenOutboundStreamAsync(Bidi).AsTask();
        var input = test.Events.Dequeue();
        Assert.False(test.Run(input with { StreamType = Uni }));
        Assert.False(open.IsCompleted);
        Assert.True(test.Run(input));
        var stream = await open.WaitAsync(Limit);
        Assert.Equal(0L, stream.Id);
        Assert.False(test.Run(input));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0847")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Recycled()
    {
        using var test = new Fixture();
        using var cancel = new CancellationTokenSource();
        var first = test.Runtime.OpenOutboundStreamAsync(Bidi, cancel.Token).AsTask();
        var stale = test.Events.Dequeue();
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(Limit));
        var next = test.Runtime.OpenOutboundStreamAsync(Uni).AsTask();
        Assert.False(test.Run(stale));
        Assert.False(next.IsCompleted);
        Assert.True(test.Run(test.Events.Dequeue()));
        var stream = await next.WaitAsync(Limit);
        Assert.Equal(2L, stream.Id);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0849")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Winner()
    {
        using var test = new Fixture();
        test.Runtime.SetLocalApiEventDispatcher(input =>
        {
            test.Run(Assert.IsType<Open>(input));
            return false;
        });
        var stream = await test.Runtime.OpenOutboundStreamAsync(Bidi).AsTask().WaitAsync(Limit);
        Assert.Equal(0L, stream.Id);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0850")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Rejected()
    {
        using var test = new Fixture();
        var error = new InvalidOperationException("Posting failed.");
        test.Runtime.SetLocalApiEventDispatcher(input =>
        {
            test.Events.Enqueue(Assert.IsType<Open>(input));
            throw error;
        });
        var failure = await Assert.ThrowsAsync<InvalidOperationException>(
            () => test.Runtime.OpenOutboundStreamAsync(Bidi).AsTask());
        Assert.Same(error, failure);
        Assert.False(test.Run(test.Events.Dequeue()));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0851")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Terminal()
    {
        using var test = new Fixture();
        var first = test.Runtime.OpenOutboundStreamAsync(Bidi).AsTask();
        var second = test.Runtime.OpenOutboundStreamAsync(Uni).AsTask();
        test.Runtime.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => first.WaitAsync(Limit));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => second.WaitAsync(Limit));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => test.Runtime.OpenOutboundStreamAsync(Bidi).AsTask());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0848")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Order()
    {
        var requests = new QuicPendingRequests<QuicStreamType, object>();
        var completion = new object();
        Assert.True(requests.TryRegister(8, Bidi, completion));
        Assert.True(requests.TryRegister(3, Uni, new object()));
        Assert.True(requests.TryRegister(5, Bidi, new object()));
        var snapshot = requests.Snapshot();
        Assert.True(requests.TryRemove(8, out var recycled));
        Assert.Same(completion, recycled);
        Assert.True(requests.TryRegister(9, Uni, recycled));
        Assert.Equal(new[] { (3L, Uni), (5L, Bidi), (8L, Bidi) }, snapshot);
        Assert.False(requests.TryClaim(8, Bidi, out _));
        Assert.True(requests.TryClaim(9, Uni, out var current));
        Assert.Same(completion, current);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0852")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void FuzzOpen()
    {
        for (int round = 0; round < 32; round++)
        {
            var requests = new QuicPendingRequests<QuicStreamType, object>();
            var owners = new int[32];
            for (int i = 0; i < owners.Length; i++)
            {
                Assert.True(requests.TryRegister(i, (i % 2 == 0) ? Bidi : Uni, i));
            }

            void Take(bool cancel)
            {
                foreach (var (id, type) in requests.Snapshot())
                {
                    object? target;
                    bool won = cancel ? requests.TryRemove(id, out target) : requests.TryClaim(id, type, out target);
                    if (won)
                    {
                        Interlocked.Increment(ref owners[(int)target!]);
                    }
                }
            }

            Parallel.Invoke(
                () => Take(true),
                () => Take(false),
                () => requests.Close(new ObjectDisposedException("stream"), (value, _) => Interlocked.Increment(ref owners[(int)value])));
            Assert.All(owners, n => Assert.Equal(1, n));
            Assert.True(requests.IsEmpty);
            Assert.False(requests.TryRegister(40, Bidi, completion: new object()));
        }
    }

    private sealed class Fixture : IDisposable
    {
        internal Fixture()
        {
            Runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath();
            Runtime.SetLocalApiEventDispatcher(input =>
            {
                Events.Enqueue(Assert.IsType<Open>(input));
                return true;
            });
        }

        internal Queue<Open> Events { get; } = new();

        internal QuicConnectionRuntime Runtime { get; }

        internal bool Run(Open input) =>
            Runtime.Transition(input).Effects.OfType<QuicConnectionSendDatagramEffect>().Any();

        public void Dispose() => Runtime.Dispose();
    }
}
