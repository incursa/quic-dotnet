// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Decision = Incursa.Quic.QuicConnectionShardPlacementDecision;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0819
{
    private static readonly Decision First = Choose(11);
    private static readonly Decision Second = Choose(12);
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(8);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0819")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Reserve()
    {
        using var runtime = Create();
        Assert.True(runtime.TrySetConnectionShardPlacementDecision(First));
        Assert.False(runtime.TrySetConnectionShardPlacementDecision(Second));
        Assert.True(runtime.TryConfirmConnectionShardPlacementDecision(First));
        Assert.False(runtime.TrySetConnectionShardPlacementDecision(First));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0820")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Confirm()
    {
        using var runtime = Create();
        Assert.False(runtime.TryConfirmConnectionShardPlacementDecision(First));
        Assert.True(runtime.TrySetConnectionShardPlacementDecision(First));
        Assert.False(runtime.TryConfirmConnectionShardPlacementDecision(Second));
        Assert.True(runtime.TryConfirmConnectionShardPlacementDecision(First));
        Assert.False(runtime.TryClearUnconfirmedConnectionShardPlacementDecision(First));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0821")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Rollback()
    {
        using var runtime = Create();
        var sink = new Sink();
        Attach(runtime, sink);
        Assert.True(runtime.TrySetConnectionShardPlacementDecision(First));
        Assert.False(runtime.TryClearUnconfirmedConnectionShardPlacementDecision(Second));
        Assert.True(runtime.TryClearUnconfirmedConnectionShardPlacementDecision(First));
        Assert.False(runtime.TryClearUnconfirmedConnectionShardPlacementDecision(First));
        Assert.True(runtime.TrySetConnectionShardPlacementDecision(Second));
        Assert.True(runtime.TryConfirmConnectionShardPlacementDecision(Second));
        Assert.Equal(Second, Assert.Single(sink.Decisions));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0822")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Provisional()
    {
        using var runtime = Create();
        Assert.True(runtime.TrySetConnectionShardPlacementDecision(First));
        var sink = new Sink();
        Attach(runtime, sink);
        Assert.Empty(sink.Decisions);
        Assert.True(runtime.TryClearUnconfirmedConnectionShardPlacementDecision(First));
        Assert.Empty(sink.Decisions);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0823")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Late()
    {
        using var runtime = Create();
        Assert.True(runtime.TrySetConnectionShardPlacementDecision(First));
        Assert.True(runtime.TryConfirmConnectionShardPlacementDecision(First));
        var sink = new Sink();
        Attach(runtime, sink);
        Assert.Equal(First, Assert.Single(sink.Decisions));
        Assert.Throws<InvalidOperationException>(() => Attach(runtime, new Sink()));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0824")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Busy()
    {
        using var runtime = Create();
        using var release = new ManualResetEventSlim();
        var started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var sink = new Sink(attempt =>
        {
            if (attempt == 1)
            {
                started.TrySetResult(runtime.TryConfirmConnectionShardPlacementDecision(First));
                return release.Wait(Limit);
            }

            return false;
        });
        Attach(runtime, sink);
        Assert.True(runtime.TrySetConnectionShardPlacementDecision(First));
        var publication = Task.Run(() => runtime.TryConfirmConnectionShardPlacementDecision(First));
        try
        {
            Assert.True(await started.Task.WaitAsync(Limit));
            var repeated = Task.Run(() => runtime.TryConfirmConnectionShardPlacementDecision(First));
            Assert.True(await repeated.WaitAsync(Limit));
            Assert.False(runtime.TryClearUnconfirmedConnectionShardPlacementDecision(First));
            Assert.Equal(First, Assert.Single(sink.Decisions));
        }
        finally
        {
            release.Set();
            await publication.WaitAsync(Limit);
        }

        Assert.True(await publication);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("REQ-QUIC-CRT-0825")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Rejected(bool throws)
    {
        using var runtime = Create();
        var sink = new Sink(attempt => attempt > 1 || (throws ? throw new InvalidOperationException() : false));
        Attach(runtime, sink);
        Assert.True(runtime.TrySetConnectionShardPlacementDecision(First));
        Assert.True(runtime.TryConfirmConnectionShardPlacementDecision(First));
        Assert.False(runtime.TryClearUnconfirmedConnectionShardPlacementDecision(First));
        Assert.True(runtime.TryConfirmConnectionShardPlacementDecision(First));
        Assert.True(runtime.TryConfirmConnectionShardPlacementDecision(First));
        Assert.Equal(new[] { First, First }, sink.Decisions);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0826")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Published()
    {
        using var runtime = Create();
        var sink = new Sink();
        Attach(runtime, sink);
        Assert.True(runtime.TrySetConnectionShardPlacementDecision(First));
        for (int i = 0; i < 3; i++)
        {
            Assert.True(runtime.TryConfirmConnectionShardPlacementDecision(First));
        }

        Assert.Equal(First, Assert.Single(sink.Decisions));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0827")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task Race()
    {
        for (ulong handle = 1; handle <= 32; handle++)
        {
            using var runtime = Create();
            var decision = Choose(handle);
            var sink = new Sink();
            Assert.True(runtime.TrySetConnectionShardPlacementDecision(decision));
            var attach = Task.Run(() => Attach(runtime, sink));
            var confirm = Task.Run(() => runtime.TryConfirmConnectionShardPlacementDecision(decision));
            await Task.WhenAll(attach, confirm).WaitAsync(Limit);
            Assert.True(await confirm);
            Assert.Equal(decision, Assert.Single(sink.Decisions));
            Assert.False(runtime.TryClearUnconfirmedConnectionShardPlacementDecision(decision));
        }
    }

    private static QuicConnectionRuntime Create() =>
        new(QuicConnectionStreamStateTestHelpers.CreateState());

    private static Decision Choose(ulong handle) =>
        QuicConnectionShardPlacementPolicy.Evaluate(
            QuicConnectionShardPlacementObservationMode.ObserveOnly, null, handle, 4, 2, 1, false);

    private static void Attach(QuicConnectionRuntime runtime, Sink sink) =>
        runtime.ConfigureAdaptiveRuntimePolicy(new QuicClientConnectionOptions
        {
            ConnectionShardPlacementEvidenceSink = sink,
        });

    private sealed class Sink(Func<int, bool>? accept = null) : IQuicConnectionShardPlacementEvidenceSink
    {
        internal System.Collections.Concurrent.ConcurrentQueue<Decision> Decisions { get; } = new();

        public bool TryPublish(in Decision decision)
        {
            Decisions.Enqueue(decision);
            return accept?.Invoke(Decisions.Count) ?? true;
        }
    }
}
