// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-API-0019")]
public sealed class REQ_QUIC_API_0019
{
    [Fact]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task RepeatedCallsKeepFirstCode()
    {
        HostedCloseTestSupport host = new();
        await using QuicConnection connection = host.Connection;
        await using QuicConnectionRuntimeShard shard = host.Shard;
        Task first = connection.CloseAsync(42).AsTask();
        Task[] callers = Enumerable.Range(1, 8).Select(code => Task.Run(async () =>
        {
            await connection.CloseAsync(code);
        })).ToArray();
        Assert.False(first.IsCompleted);
        _ = shard.RunAsync();
        await Task.WhenAll(callers.Append(first)).WaitAsync(HostedCloseTestSupport.Timeout);
        await connection.CloseAsync(17);

        Assert.Equal(1, host.Requests);
        Assert.Equal(42UL, host.Runtime.TerminalState?.Close.ApplicationErrorCode);
    }

    [Fact]
    [Requirement("REQ-QUIC-API-0020")]
    [Requirement("REQ-QUIC-API-0021")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task Fuzz_CloseCancellationAndDisposalOrdering()
    {
        Random random = new(19247);
        for (int iteration = 0; iteration < 64; iteration++)
        {
            HostedCloseTestSupport host = new(defaultCode: 7);
            await using QuicConnectionRuntimeShard shard = host.Shard;
            using CancellationTokenSource cancellation = new();
            int count = random.Next(1, 10);
            int start = random.Next(count + 2);
            List<Task> pending = [];
            for (int index = 0; index < count; index++)
            {
                if (index == start)
                {
                    _ = shard.RunAsync();
                }

                pending.Add(host.Connection.CloseAsync(index, random.Next(2) == 0 ? cancellation.Token : default).AsTask());
            }

            cancellation.Cancel();
            Task disposal = host.Connection.DisposeAsync().AsTask();
            if (start >= count)
            {
                _ = shard.RunAsync();
            }

            await disposal.WaitAsync(HostedCloseTestSupport.Timeout);
            foreach (Task wait in pending)
            {
                if (!wait.IsCanceled)
                {
                    await wait.WaitAsync(HostedCloseTestSupport.Timeout);
                }
            }

            Assert.Equal(0UL, host.Runtime.TerminalState?.Close.ApplicationErrorCode);
            Assert.Equal(1, host.Requests);
            Assert.Equal(1, host.Releases);
        }
    }
}
