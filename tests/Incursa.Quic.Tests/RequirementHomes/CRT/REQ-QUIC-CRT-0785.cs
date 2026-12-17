// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Releases = Incursa.Quic.QuicReadNotificationQueue<System.Collections.Immutable.ImmutableHashSet<ulong>>;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0785
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(8);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0785")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Detach()
    {
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath();
        using var hold = new ManualResetEventSlim();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int calls = 0;
        runtime.SetFlowControlCreditUpdateDispatcher(() =>
        {
            if (Interlocked.Increment(ref calls) == 1)
            {
                started.TrySetResult();
                return hold.Wait(Limit);
            }

            return true;
        });
        var producer = Task.Run(() => runtime.TryQueueFlowControlCreditUpdate(new QuicMaxDataFrame(64), null));
        try
        {
            await started.Task.WaitAsync(Limit);
            runtime.TryQueueFlowControlCreditUpdate(new QuicMaxDataFrame(128), null);
            runtime.Transition(new QuicConnectionFlowControlCreditUpdatedEvent(10), 10);
            runtime.TryQueueFlowControlCreditUpdate(new QuicMaxDataFrame(256), null);
            Assert.Equal(2, calls);
            Assert.False(producer.IsCompleted);
        }
        finally
        {
            hold.Set();
            await producer;
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0786")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Capacity()
    {
        using var runtime = new QuicConnectionRuntime(QuicConnectionStreamStateTestHelpers.CreateState());
        var posted = new TaskCompletionSource<QuicConnectionEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var hold = new ManualResetEventSlim();
        int count = 0;
        runtime.SetLocalApiEventDispatcher(input =>
        {
            if (Interlocked.Increment(ref count) == 1)
            {
                posted.TrySetResult(input);
                return hold.Wait(Limit);
            }

            return true;
        });
        var producer = Task.Run(() => runtime.TryQueueStreamCapacityRelease(1));
        try
        {
            var input = await posted.Task.WaitAsync(Limit);
            runtime.TryQueueStreamCapacityRelease(5);
            runtime.Transition(input, 10);
            runtime.TryQueueStreamCapacityRelease(9);
            Assert.Equal(2, count);
            Assert.False(producer.IsCompleted);
        }
        finally
        {
            hold.Set();
            await producer;
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0787")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Maxima()
    {
        var queue = new QuicReadNotificationQueue<QuicReadCredit>(QuicReadCredit.Empty);
        Assert.NotNull(Credit(queue, 1, 80, 100));
        Assert.Null(Credit(queue, 5, 70, 300));
        Assert.Null(Credit(queue, 1, 30, 250));
        var data = queue.Drain();
        Assert.Equal(300UL, data.Connection!.Value.MaximumData);
        Assert.Equal(80UL, data.Streams[1].MaximumStreamData);
        Assert.Equal(70UL, data.Streams[5].MaximumStreamData);
        Assert.Null(queue.Drain().Connection);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0788")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Coalesce()
    {
        var queue = new Releases([]);
        Assert.NotNull(Add(queue, 1));
        Assert.Null(Add(queue, 5));
        Assert.Null(Add(queue, 1));
        Assert.True(queue.Drain().SetEquals([1UL, 5UL]));
        Assert.Empty(queue.Drain());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0789")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Recovery()
    {
        var queue = new Releases([]);
        Add(queue, 1);
        Add(queue, 5);
        queue.Remove(1, static (set, id) => set.Remove(id));
        Assert.Equal(5UL, Assert.Single(queue.Drain()));
        Add(queue, 9);
        queue.Remove(9, static (set, id) => set.Remove(id));
        Assert.Empty(queue.Drain());
        Assert.NotNull(Add(queue, 13));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0790")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Rejected()
    {
        var queue = new Releases([]);
        Assert.Null(queue.Rejected(Add(queue, 1)!));
        Assert.NotNull(Add(queue, 5));
        Assert.True(queue.Drain().SetEquals([1UL, 5UL]));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0791")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Race()
    {
        foreach (bool capacity in new[] { false, true })
        {
            using var runtime = new QuicConnectionRuntime(QuicConnectionStreamStateTestHelpers.CreateState());
            using var hold = new ManualResetEventSlim();
            var posted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            int calls = 0;
            runtime.SetLocalApiEventDispatcher(_ =>
            {
                if (Interlocked.Increment(ref calls) > 1)
                {
                    return true;
                }

                posted.TrySetResult();
                Assert.True(hold.Wait(Limit));
                return false;
            });

            void Submit(ulong id)
            {
                if (capacity)
                {
                    runtime.TryQueueStreamCapacityRelease(id);
                }
                else
                {
                    runtime.TryQueueFlowControlCreditUpdate(new QuicMaxDataFrame(id), null);
                }
            }

            var producer = Task.Run(() => Submit(1));
            try
            {
                await posted.Task.WaitAsync(Limit);
                Submit(5);
                Assert.Equal(1, calls);
            }
            finally
            {
                hold.Set();
                await producer;
            }

            Assert.Equal(2, calls);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0792")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Stale()
    {
        var queue = new Releases([]);
        var attempt = Add(queue, 1);
        Assert.Equal(1UL, Assert.Single(queue.Drain()));
        Assert.NotNull(Add(queue, 5));
        Assert.Null(queue.Rejected(attempt!));
        Assert.Null(Add(queue, 9));
        Assert.True(queue.Drain().SetEquals([5UL, 9UL]));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0793")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Successor()
    {
        var queue = new QuicReadNotificationQueue<QuicReadCredit>(QuicReadCredit.Empty);
        Credit(queue, 1, 128, 512);
        var prior = queue.Drain();
        Assert.NotNull(Credit(queue, 1, 256, 1024));
        Assert.Equal(128UL, prior.Streams[1].MaximumStreamData);
        Assert.Equal(256UL, queue.Drain().Streams[1].MaximumStreamData);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0794")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task History()
    {
        var queue = new QuicReadNotificationQueue<QuicReadCredit>(QuicReadCredit.Empty);
        var capacity = new Releases([]);
        var releases = new HashSet<ulong>();
        var collected = QuicReadCredit.Empty;
        void Drain()
        {
            var batch = queue.Drain();
            foreach (var frame in batch.Streams.Values)
            {
                collected = collected.Merge(batch.Connection, frame);
            }

            releases.UnionWith(capacity.Drain());
        }

        const int iterations = 1024;
        var producers = Task.WhenAll(Enumerable.Range(0, 4).Select(index => Task.Run(() =>
        {
            for (ulong n = (ulong)index; n < iterations; n += 4)
            {
                Credit(queue, n % 16, n, n);
                Add(capacity, n);
            }
        })));
        for (int i = 0; i < 64 && !producers.IsCompleted; i++)
        {
            Drain();
            await Task.Yield();
        }

        await producers.WaitAsync(Limit);
        Drain();
        Assert.Equal(iterations, releases.Count);
        Assert.Equal((ulong)iterations - 1, collected.Connection!.Value.MaximumData);
        for (ulong id = 0; id < 16; id++)
        {
            Assert.Equal(iterations - 16 + id, collected.Streams[id].MaximumStreamData);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0795")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Stopped()
    {
        var runtime = new QuicConnectionRuntime(QuicConnectionStreamStateTestHelpers.CreateState());
        int calls = 0;
        runtime.SetLocalApiEventDispatcher(_ => ++calls > 0);
        runtime.Dispose();
        runtime.TryQueueFlowControlCreditUpdate(new QuicMaxDataFrame(1), null);
        runtime.TryQueueStreamCapacityRelease(1);
        Assert.Equal(0, calls);
    }

    private static Releases.Batch? Add(Releases queue, ulong streamId) =>
        queue.Submit(streamId, static (all, value) => all.Add(value));

    private static QuicReadNotificationQueue<QuicReadCredit>.Batch? Credit(
        QuicReadNotificationQueue<QuicReadCredit> queue, ulong id, ulong limit, ulong connection) =>
        queue.Submit((id, limit, connection), static (batch, update) => batch.Merge(
            new QuicMaxDataFrame(update.connection), new QuicMaxStreamDataFrame(update.id, update.limit)));
}
