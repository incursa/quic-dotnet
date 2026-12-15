// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

internal sealed class HostedCloseTestSupport : IAsyncDisposable
{
    private int requests;

    public HostedCloseTestSupport(long defaultCode = -1)
    {
        Connection = new QuicConnection(Runtime, new Options { DefaultCloseErrorCode = defaultCode }, this);
        Runtime.SetLocalApiEventDispatcher(connectionEvent =>
        {
            Interlocked.Increment(ref requests);
            return Shard.TryPost(new QuicConnectionHandle(1), Runtime, connectionEvent);
        });
    }

    public static TimeSpan Timeout => TimeSpan.FromSeconds(10);

    public QuicConnectionRuntime Runtime { get; } = new(QuicConnectionStreamStateTestHelpers.CreateState());

    public QuicConnectionRuntimeShard Shard { get; } = new(0);

    public QuicConnection Connection { get; }

    public int Requests => requests;

    public int Releases { get; private set; }

    public ValueTask DisposeAsync()
    {
        Assert.True(Runtime.IsDisposed);
        Releases++;
        return ValueTask.CompletedTask;
    }

    private sealed class Options : QuicConnectionOptions
    {
    }
}
