// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-API-0018")]
public sealed class REQ_QUIC_API_0018
{
    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task HostedCloseWaitsForEffects()
    {
        HostedCloseTestSupport host = new();
        await using QuicConnectionRuntimeShard shard = host.Shard;
        await using QuicConnection connection = host.Connection;
        using ManualResetEventSlim release = new();
        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        _ = shard.RunAsync(effectObserver: (_, _) =>
        {
            entered.TrySetResult();
            if (!release.Wait(HostedCloseTestSupport.Timeout))
            {
                throw new TimeoutException();
            }
        });

        Task close = connection.CloseAsync(42).AsTask();
        try
        {
            await entered.Task.WaitAsync(HostedCloseTestSupport.Timeout);
            Assert.False(close.IsCompleted);
            Assert.False(host.Runtime.IsDisposed);
        }
        finally
        {
            release.Set();
        }

        await close.WaitAsync(HostedCloseTestSupport.Timeout);
        Assert.Equal(42UL, host.Runtime.TerminalState?.Close.ApplicationErrorCode);
    }
}
