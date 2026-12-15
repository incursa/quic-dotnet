// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

[Requirement("REQ-QUIC-API-0020")]
public sealed class REQ_QUIC_API_0020
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task StoppedHostCannotPreventDisposal(bool explicitClose)
    {
        HostedCloseTestSupport host = new(defaultCode: 17);
        await using QuicConnectionRuntimeShard shard = host.Shard;
        await using QuicConnectionRuntimeHost dispatcher = new(1);
        var handle = dispatcher.AllocateConnectionHandle();
        Assert.True(dispatcher.TryRegisterConnection(handle, host.Runtime));
        host.Runtime.SetLocalApiEventDispatcher(e => dispatcher.TryPostEvent(handle, e), dispatcher);
        await dispatcher.DisposeAsync();

        if (explicitClose)
        {
            await Assert.ThrowsAsync<ObjectDisposedException>(async () => await host.Connection.CloseAsync(42));
        }

        await host.Connection.DisposeAsync();
        await host.Connection.DisposeAsync();
        Assert.Null(host.Runtime.TerminalState);
        Assert.Equal(1, host.Releases);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task LiveRejectionIsNotHostShutdown()
    {
        HostedCloseTestSupport host = new(defaultCode: 17);
        await using QuicConnectionRuntimeShard shard = host.Shard;
        host.Runtime.SetLocalApiEventDispatcher(_ => false);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await host.Connection.DisposeAsync());
        Assert.Equal(1, host.Releases);
    }

    [Fact]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task AdmittedDispatchFailureRemainsObservable()
    {
        HostedCloseTestSupport host = new(defaultCode: 17);
        await using QuicConnectionRuntimeShard shard = host.Shard;
        var failure = new ObjectDisposedException("send");
        host.Runtime.SetLocalApiEventDispatcher(e =>
        {
            Assert.IsType<QuicConnectionLocalCloseRequestedEvent>(e).DispatchCompletion!.SetException(failure);
            return true;
        });
        Assert.Same(failure, await Assert.ThrowsAsync<ObjectDisposedException>(async () => await host.Connection.CloseAsync(42)));
        Assert.Same(failure, await Assert.ThrowsAsync<ObjectDisposedException>(async () => await host.Connection.DisposeAsync()));
        Assert.Equal(1, host.Releases);
    }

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
