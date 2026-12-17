// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Security.Cryptography.X509Certificates;
using static Incursa.Quic.Tests.QuicIdentityTestSupport;
using static Incursa.Quic.Tests.QuicLoopbackEstablishmentTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0796
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0796")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Before()
    {
        using var server = Identity();
        var address = GetUnusedLoopbackEndPoint();
        using var startup = new CancellationTokenSource();
        await startup.CancelAsync();
        var options = CreateOptions(address, server);
        var error = await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            QuicListener.ListenAsync(options, startup.Token).AsTask());
        Assert.Equal(startup.Token, error.CancellationToken);
        await using var listener = await QuicListener.ListenAsync(options);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0797")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task After()
    {
        using var server = Identity();
        var address = GetUnusedLoopbackEndPoint();
        using var startup = new CancellationTokenSource();
        using var timeout = new CancellationTokenSource(QuicIdentityTestSupport.Timeout);
        await using var listener = await QuicListener.ListenAsync(CreateOptions(address, server), startup.Token);
        await startup.CancelAsync();
        for (int i = 0; i < 2; i++)
        {
            await using var client = await QuicConnection.ConnectAsync(Client(address, server), timeout.Token);
            await using var accepted = await listener.AcceptConnectionAsync(timeout.Token);
            Assert.Equal(Entry, accepted.NegotiatedApplicationProtocol);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0798")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Session()
    {
        using var server = Identity();
        var address = GetUnusedLoopbackEndPoint();
        using var startup = new CancellationTokenSource();
        using var timeout = new CancellationTokenSource(QuicIdentityTestSupport.Timeout);
        await using var listener = await QuicListener.ListenAsync(CreateOptions(address, server), startup.Token);
        await using var client = await QuicConnection.ConnectAsync(Client(address, server), timeout.Token);
        await using var accepted = await listener.AcceptConnectionAsync(timeout.Token);
        await startup.CancelAsync();
        await Exchange(client, accepted, address);
        await accepted.CloseAsync(0, timeout.Token);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0799")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Options()
    {
        using var server = Identity();
        var address = GetUnusedLoopbackEndPoint();
        using var startup = new CancellationTokenSource();
        using var timeout = new CancellationTokenSource(QuicIdentityTestSupport.Timeout);
        var entered = new TaskCompletionSource<CancellationToken>(TaskCreationOptions.RunContinuationsAsynchronously);
        var options = CreateOptions(address, server);
        options.ConnectionOptionsCallback = async (_, _, token) =>
        {
            entered.TrySetResult(token);
            await Task.Delay(System.Threading.Timeout.InfiniteTimeSpan, token);
            throw new InvalidOperationException("Expected listener shutdown.");
        };
        await using var listener = await QuicListener.ListenAsync(options, startup.Token);
        var dial = QuicConnection.ConnectAsync(Client(address, server), timeout.Token).AsTask();
        try
        {
            var callback = await entered.Task.WaitAsync(timeout.Token);
            await startup.CancelAsync();
            Assert.False(callback.IsCancellationRequested);
            await listener.DisposeAsync().AsTask().WaitAsync(timeout.Token);
            Assert.True(callback.IsCancellationRequested);
        }
        finally
        {
            await timeout.CancelAsync();
            try
            {
                await using var connection = await dial;
            }
            catch (Exception error) when (error is QuicException or OperationCanceledException)
            {
                // A connecting peer can observe either shutdown or its own cancellation.
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0800")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Accept()
    {
        using var server = Identity();
        var address = GetUnusedLoopbackEndPoint();
        using var cancellation = new CancellationTokenSource();
        using var timeout = new CancellationTokenSource(QuicIdentityTestSupport.Timeout);
        await using var listener = await QuicListener.ListenAsync(CreateOptions(address, server));
        var pending = listener.AcceptConnectionAsync(cancellation.Token).AsTask();
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        await using var client = await QuicConnection.ConnectAsync(Client(address, server), timeout.Token);
        await using var accepted = await listener.AcceptConnectionAsync(timeout.Token);
        Assert.Equal(Entry, accepted.NegotiatedApplicationProtocol);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0801")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Dispose()
    {
        using var server = Identity();
        var address = GetUnusedLoopbackEndPoint();
        using var startup = new CancellationTokenSource();
        await using var listener = await QuicListener.ListenAsync(CreateOptions(address, server), startup.Token);
        await startup.CancelAsync();
        await listener.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => listener.AcceptConnectionAsync().AsTask());
    }

    private static QuicListenerOptions CreateOptions(IPEndPoint address, X509Certificate2 certificate)
    {
        var options = CreateSupportedServerOptions(certificate);
        options.MaxInboundBidirectionalStreams = 4;
        options.ServerAuthenticationOptions.ApplicationProtocols = [Entry];
        return new QuicListenerOptions
        {
            ListenEndPoint = address,
            ApplicationProtocols = [Entry],
            ListenBacklog = 4,
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(options),
        };
    }
}
