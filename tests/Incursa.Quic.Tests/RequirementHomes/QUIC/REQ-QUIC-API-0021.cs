// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-API-0021")]
public sealed class REQ_QUIC_API_0021
{
    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task CancellationDoesNotWithdrawClose()
    {
        HostedCloseTestSupport host = new();
        await using QuicConnection connection = host.Connection;
        await using QuicConnectionRuntimeShard shard = host.Shard;
        using CancellationTokenSource cancellation = new();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await connection.CloseAsync(11, new CancellationToken(canceled: true)));
        Assert.Equal(0, host.Requests);

        Task canceled = connection.CloseAsync(42, cancellation.Token).AsTask();
        Task remaining = connection.CloseAsync(17).AsTask();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled.WaitAsync(HostedCloseTestSupport.Timeout));
        Assert.False(remaining.IsCompleted);
        _ = shard.RunAsync();
        await remaining.WaitAsync(HostedCloseTestSupport.Timeout);
        Assert.Equal(1, host.Requests);
        Assert.Equal(42UL, host.Runtime.TerminalState?.Close.ApplicationErrorCode);
    }
}
