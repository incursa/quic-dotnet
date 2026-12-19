// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0980
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0980")]
    [Requirement("REQ-QUIC-CRT-0982")]
    [Requirement("REQ-QUIC-CRT-0983")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task FirstTerminalResultSurvivesDiscard()
    {
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath();
        Task<QuicConnectionTerminalState?> first = runtime.TerminalCompletion;
        Assert.False(first.IsCompleted);
        Assert.True(first.CreationOptions.HasFlag(TaskCreationOptions.RunContinuationsAsynchronously));
        var close = new QuicConnectionCloseMetadata(null, 12, null, "finished");
        runtime.Transition(new QuicConnectionLocalCloseRequestedEvent(50, close), 50);

        QuicConnectionTerminalState original = Assert.IsType<QuicConnectionTerminalState>(
            await first.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.Equal(QuicConnectionPhase.Closing, original.Phase);
        Assert.Equal(close, original.Close);
        Assert.False(runtime.WaitForDiscardedAsync(CancellationToken.None).IsCompleted);

        const QuicConnectionTimerKind timer = QuicConnectionTimerKind.CloseLifetime;
        long due = runtime.TimerState.GetDueTicks(timer)!.Value;
        runtime.Transition(new QuicConnectionTimerExpiredEvent(due, timer, runtime.TimerState.GetGeneration(timer)), due);

        Assert.Equal(QuicConnectionPhase.Discarded, runtime.Phase);
        Assert.True(runtime.WaitForDiscardedAsync(CancellationToken.None).IsCompletedSuccessfully);
        Assert.Same(first, runtime.TerminalCompletion);
        Assert.Equal(original, await runtime.TerminalCompletion);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0980")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task DiscardWithoutClosingPublishesTerminalResult()
    {
        using var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(
            maximumRecentlyValidatedPaths: 1);
        var path = runtime.ActivePath!.Value.Identity;
        var rejection = new QuicConnectionLocalDatagramSizeRejectedEvent(20, path, 1200);
        Assert.Equal(path, Assert.Single(runtime.RecentlyValidatedPaths).Key);
        runtime.Transition(rejection, 20);
        Assert.Equal(QuicConnectionPhase.Discarded, runtime.Phase);
        QuicConnectionTerminalState result = Assert.IsType<QuicConnectionTerminalState>(
            await runtime.TerminalCompletion.WaitAsync(TimeSpan.FromSeconds(2)));

        Assert.Equal(QuicConnectionPhase.Discarded, result.Phase);
        Assert.Equal(QuicConnectionCloseOrigin.Local, result.Origin);
        Assert.Equal(QuicTransportErrorCode.NoViablePath, result.Close.TransportErrorCode);
        Assert.Null(result.Close.ApplicationErrorCode);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0981")]
    [Requirement("REQ-QUIC-CRT-0983")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task DisposeReleasesTerminalObservers()
    {
        var runtime = new QuicConnectionRuntime(QuicConnectionStreamStateTestHelpers.CreateState());
        Task<QuicConnectionTerminalState?>[] observers = Enumerable.Range(0, 32)
            .Select(_ => runtime.TerminalCompletion.WaitAsync(TimeSpan.FromSeconds(5)))
            .ToArray();
        Assert.All(observers, task => Assert.False(task.IsCompleted));
        await runtime.DisposeAsync();
        Assert.All(await Task.WhenAll(observers), item => Assert.Null(item));
        Assert.Null(await runtime.TerminalCompletion);
    }
}
