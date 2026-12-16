// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0007
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0007")]
    [Requirement("REQ-QUIC-CRT-0042")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task InboxOrder()
    {
        var clock = new FakeMonotonicClock(500);
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(clock);
        var network = new QuicConnectionPacketReceivedEvent(100, runtime.ActivePath!.Value.Identity, ReadOnlyMemory<byte>.Empty);
        var timer = new QuicConnectionTimerExpiredEvent(12, QuicConnectionTimerKind.PathValidation, 999);
        var api = new QuicConnectionFlowControlCreditUpdatedEvent(5);
        ulong initial = runtime.TransitionSequence;
        Assert.True(runtime.TryPostNetworkEvent(network));
        Assert.True(runtime.TryPostTimerEvent(timer));
        Assert.True(runtime.TryPostLocalApiEvent(api));
        Assert.Equal(initial, runtime.TransitionSequence);
        List<QuicConnectionTransitionResult> observed = [];
        using var stop = new CancellationTokenSource();
        var pump = runtime.RunAsync(observed.Add, cancellationToken: stop.Token);
        var second = Record.Exception(() => { _ = runtime.RunAsync(); });
        Assert.IsType<InvalidOperationException>(second);
        await stop.CancelAsync();
        await pump.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(new[] { network.Kind, timer.Kind, api.Kind }, observed.Select(r => r.EventKind));
        Assert.Equal(new[] { initial + 1, initial + 2, initial + 3 }, observed.Select(r => r.Sequence));
        Assert.False(runtime.TryPostTimerEvent(timer));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0019")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task ApiAdmission()
    {
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath();
        List<QuicConnectionEvent> pending = [];
        runtime.SetLocalApiEventDispatcher(e =>
        {
            pending.Add(e);
            return true;
        });
        ulong before = runtime.TransitionSequence;
        var open = runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        Assert.False(open.IsCompleted);
        Assert.Equal(before, runtime.TransitionSequence);
        Assert.False(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(0, out _));
        var result = runtime.Transition(Assert.Single(pending), 100);
        Assert.True(result.StateChanged);
        Assert.Equal(before + 1, result.Sequence);
        Assert.Equal(0L, (await open).Id);
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(0, out _));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0037")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void ExplicitTicks()
    {
        var clock = new FakeMonotonicClock(100);
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(clock);
        QuicConnectionPathIdentity path = new("203.0.113.125", RemotePort: 443);
        QuicS8P2PathValidationTestSupport.StartCandidatePath(runtime, path, 100);
        const QuicConnectionTimerKind kind = QuicConnectionTimerKind.PathValidation;
        long deadline = runtime.TimerState.GetDueTicks(kind)!.Value;
        ulong generation = runtime.TimerState.GetGeneration(kind);
        var random = new Random(37);
        for (int i = 0; i < 64; i++)
        {
            long early = deadline - 64 + i;
            var timer = new QuicConnectionTimerExpiredEvent(deadline + random.Next(1, 4096), kind, generation);
            Assert.False(runtime.Transition(timer, early).StateChanged);
            Assert.Equal(deadline, runtime.TimerState.GetDueTicks(kind));
        }

        Assert.True(runtime.Transition(new QuicConnectionTimerExpiredEvent(0, kind, generation), deadline).StateChanged);
        Assert.Equal(2UL, runtime.CandidatePaths[path].Validation.ChallengeSendCount);
        Assert.False(runtime.Transition(new QuicConnectionTimerExpiredEvent(0, kind, generation), deadline).StateChanged);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0046")]
    [Requirement("REQ-QUIC-CRT-0058")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void MonotonicDeadline()
    {
        var clock = new FakeMonotonicClock(1000);
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(clock);
        runtime.Transition(new QuicConnectionLocalCloseRequestedEvent(0,
            new(QuicTransportErrorCode.NoError, null, 0, "Done")));
        const QuicConnectionTimerKind timer = QuicConnectionTimerKind.CloseLifetime;
        long deadline = runtime.TimerState.GetDueTicks(timer)!.Value;
        var expiry = new QuicConnectionTimerExpiredEvent(deadline, timer, runtime.TimerState.GetGeneration(timer));
        clock.Advance(deadline - clock.Ticks - 1);
        Assert.False(runtime.Transition(expiry).StateChanged);
        Assert.Equal(QuicConnectionPhase.Closing, runtime.Phase);
        clock.Advance(1);
        Assert.True(runtime.Transition(expiry).StateChanged);
        Assert.Equal(QuicConnectionPhase.Discarded, runtime.Phase);
    }
}
