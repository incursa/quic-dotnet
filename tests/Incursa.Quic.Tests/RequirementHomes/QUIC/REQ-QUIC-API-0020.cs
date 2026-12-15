// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-API-0020")]
public sealed class REQ_QUIC_API_0020
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task DisposeWaitsForDispatch(bool explicitClose)
    {
        HostedCloseTestSupport host = new(defaultCode: 17);
        await using QuicConnectionRuntimeShard shard = host.Shard;
        Task close = explicitClose ? host.Connection.CloseAsync(42).AsTask() : Task.CompletedTask;
        Task dispose = host.Connection.DisposeAsync().AsTask();
        Task repeated = host.Connection.DisposeAsync().AsTask();
        Assert.False(dispose.IsCompleted);
        Assert.False(repeated.IsCompleted);
        Assert.False(host.Runtime.IsDisposed);
        Assert.Equal(0, host.Releases);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await host.Connection.CloseAsync(33));

        _ = shard.RunAsync();
        await Task.WhenAll(close, dispose, repeated).WaitAsync(HostedCloseTestSupport.Timeout);
        Assert.Equal(explicitClose ? 42UL : 17UL, host.Runtime.TerminalState?.Close.ApplicationErrorCode);
        Assert.Equal(1, host.Requests);
        Assert.Equal(1, host.Releases);
    }
}
