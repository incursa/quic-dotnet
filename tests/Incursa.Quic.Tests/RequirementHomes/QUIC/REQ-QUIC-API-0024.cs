// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-API-0024")]
public sealed class REQ_QUIC_API_0024
{
    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task DisposalWaitsForInFlightShardWork()
    {
        HostedCloseTestSupport host = new();
        await using QuicConnectionRuntimeShard shard = host.Shard;
        using ManualResetEventSlim release = new();
        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        _ = shard.RunAsync(transitionObserver: (_, _) =>
        {
            entered.TrySetResult();
            if (!release.Wait(HostedCloseTestSupport.Timeout))
            {
                throw new TimeoutException();
            }
        });

        Assert.True(shard.TryPost(new QuicConnectionHandle(1), host.Runtime, new QuicConnectionFlowControlCreditUpdatedEvent(0)));
        await entered.Task.WaitAsync(HostedCloseTestSupport.Timeout);
        Task dispose = host.Connection.DisposeAsync().AsTask();
        try
        {
            Assert.False(dispose.IsCompleted);
            Assert.Equal(0, host.Releases);
            Assert.False(shard.TryPost(new QuicConnectionHandle(1), host.Runtime, new QuicConnectionFlowControlCreditUpdatedEvent(1)));
        }
        finally
        {
            release.Set();
        }

        await dispose.WaitAsync(HostedCloseTestSupport.Timeout);
        Assert.Equal(0, host.Requests);
        Assert.Equal(1, host.Releases);
    }
}
