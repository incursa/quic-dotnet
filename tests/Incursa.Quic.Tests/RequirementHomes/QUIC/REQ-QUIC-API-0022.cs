// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-API-0022")]
public sealed class REQ_QUIC_API_0022
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task FailedDispatchDoesNotStrandWaiters(bool reject)
    {
        HostedCloseTestSupport host = new();
        if (reject)
        {
            await host.Shard.DisposeAsync();
        }

        Task close = host.Connection.CloseAsync(42).AsTask();
        Task repeated = host.Connection.CloseAsync(43).AsTask();
        await host.Shard.DisposeAsync();
        await Assert.ThrowsAsync<InvalidOperationException>(() => close.WaitAsync(HostedCloseTestSupport.Timeout));
        await Assert.ThrowsAsync<InvalidOperationException>(() => repeated.WaitAsync(HostedCloseTestSupport.Timeout));
        await Assert.ThrowsAsync<InvalidOperationException>(() => host.Connection.DisposeAsync().AsTask());
        Assert.Equal(1, host.Requests);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task FaultedConsumerFailsQueuedCloseAndRejectsFurtherWork()
    {
        HostedCloseTestSupport host = new();
        QuicConnectionHandle handle = new(1);
        QuicConnectionLocalCloseRequestedEvent earlier = new(
            host.Runtime.Clock.Ticks,
            new QuicConnectionCloseMetadata(null, 12, null, null));
        Assert.True(host.Shard.TryPost(handle, host.Runtime, earlier));
        Task close = host.Connection.CloseAsync(42).AsTask();
        Task consumer = host.Shard.RunAsync(transitionObserver: (_, _) => throw new InvalidOperationException("Fault before close."));

        await Assert.ThrowsAsync<InvalidOperationException>(() => consumer.WaitAsync(HostedCloseTestSupport.Timeout));
        await Assert.ThrowsAsync<InvalidOperationException>(() => close.WaitAsync(HostedCloseTestSupport.Timeout));
        Assert.False(host.Shard.TryPost(handle, host.Runtime, earlier));
        await Assert.ThrowsAsync<InvalidOperationException>(() => host.Connection.DisposeAsync().AsTask());
        await Assert.ThrowsAsync<InvalidOperationException>(() => host.Shard.DisposeAsync().AsTask());
        Assert.Equal(1, host.Releases);
    }
}
