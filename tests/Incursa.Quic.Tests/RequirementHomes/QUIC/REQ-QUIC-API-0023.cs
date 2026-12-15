// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-API-0023")]
public sealed class REQ_QUIC_API_0023
{
    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task FailedDispatchStillReleasesOwner()
    {
        HostedCloseTestSupport host = new(defaultCode: 17);
        InvalidOperationException fault = new("Close observer failed.");
        Task consumer = host.Shard.RunAsync(effectObserver: (_, _) => throw fault);
        Task dispose = host.Connection.DisposeAsync().AsTask();
        Assert.Same(fault, await Assert.ThrowsAsync<InvalidOperationException>(
            () => dispose.WaitAsync(HostedCloseTestSupport.Timeout)));
        Assert.Same(fault, await Assert.ThrowsAsync<InvalidOperationException>(() => consumer));
        Assert.Same(fault, await Assert.ThrowsAsync<InvalidOperationException>(() => host.Shard.DisposeAsync().AsTask()));
        Assert.True(host.Runtime.IsDisposed);
        Assert.Equal(1, host.Releases);
    }
}
