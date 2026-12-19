// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using Support = Incursa.Quic.Tests.QuicLoopbackEstablishmentTestSupport;

namespace Incursa.Quic.Tests;

[Collection(QuicLoopbackNetworkTestCollection.Name)]
public sealed class REQ_QUIC_CRT_0990
{
    private const int Target = 4 * 1024 * 1024;

    [Theory]
    [InlineData(0, 256)]
    [InlineData(1, 8)]
    [InlineData(2, 0)]
    [InlineData(1024, 256)]
    [Requirement("REQ-QUIC-CRT-0990")]
    [Requirement("REQ-QUIC-CRT-0991")]
    [Requirement("REQ-QUIC-CRT-0995")]
    [Requirement("REQ-QUIC-CRT-0999")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task ClientUsesCapturedLimit(int bidirectional, int unidirectional)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var certificate = Support.CreateServerCertificate("localhost");
        var address = Support.GetUnusedLoopbackEndPoint();
        var serverOptions = Support.CreateSupportedServerOptions(certificate);
        await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
        {
            ListenEndPoint = address,
            ApplicationProtocols = [SslApplicationProtocol.Http3],
            ListenBacklog = 2,
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(serverOptions),
        }, timeout.Token);
        var options = Support.CreateSupportedClientOptions(address, trustedServerCertificate: certificate);
        options.MaxInboundBidirectionalStreams = bidirectional;
        options.MaxInboundUnidirectionalStreams = unidirectional;
        options.InitialReceiveWindowSizes.Connection = 1048576;
        options.InitialReceiveWindowSizes.RemotelyInitiatedBidirectionalStream = 16384;
        var settings = QuicClientConnectionOptionsValidator.Capture(options, nameof(options));
        options.MaxInboundBidirectionalStreams = bidirectional > 1 ? 0 : 2;
        await using var host = new QuicClientConnectionHost(settings);
        var accept = listener.AcceptConnectionAsync(timeout.Token);
        await using var client = await host.ConnectAsync(timeout.Token);
        await using var server = await accept;
        var peer = server.Runtime.TlsState.PeerTransportParameters!;
        Assert.Equal((ulong)bidirectional, peer.InitialMaxStreamsBidi);
        Assert.Equal((ulong)unidirectional, peer.InitialMaxStreamsUni);
        Assert.Equal(1048576UL, peer.InitialMaxData);
        Assert.Equal(16384UL, peer.InitialMaxStreamDataBidiRemote);
        Assert.Equal(ExpectedSize(bidirectional > 1), host.SocketReceiveBufferSize);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    [Requirement("REQ-QUIC-CRT-0992")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void RebindUsesSamePolicy(int limit)
    {
        using var endpoint = new QuicConnectionRuntimeEndpoint(1);
        using var host = CreateHost(endpoint, limit);
        var original = host.Socket;
        var replacement = Support.GetUnusedLoopbackEndPoint();
        var path = host.PeerPathIdentity with { LocalPort = replacement.Port };
        Assert.True(host.TryApplyEffect(new QuicConnectionPromoteActivePathEffect(path)));
        Assert.NotSame(original, host.Socket);
        Assert.True(original.SafeHandle.IsClosed);
        Assert.Equal(replacement, host.Socket.LocalEndPoint);
        Assert.Equal(ExpectedSize(limit > 1), host.Socket.ReceiveBufferSize);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0993")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void RetainedBindingIsNotRetuned()
    {
        using var endpoint = new QuicConnectionRuntimeEndpoint(1);
        using var host = CreateHost(endpoint, 2);
        var original = host.Socket;
        try
        {
            original.ReceiveBufferSize = 65536;
        }
        catch (Exception error) when (error is SocketException or NotSupportedException)
        {
            // Keep the platform value if it cannot be set explicitly.
        }

        int before = original.ReceiveBufferSize;
        var path = host.PeerPathIdentity with { LocalAddress = "127.0.0.2" };
        Assert.True(host.TryApplyEffect(new QuicConnectionPromoteActivePathEffect(path)));
        Assert.Same(original, host.Socket);
        Assert.Equal(before, host.Socket.ReceiveBufferSize);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0994")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void SuppliedSocketKeepsItsQueue()
    {
        using var endpoint = new QuicConnectionRuntimeEndpoint(1);
        using var supplied = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        int before = supplied.ReceiveBufferSize;
        using var host = new QuicConnectionEndpointHost(
            endpoint, supplied, new QuicConnectionPathIdentity("127.0.0.1"), maxInboundBidirectionalStreams: 100);
        Assert.Same(supplied, host.Socket);
        Assert.Equal(before, supplied.ReceiveBufferSize);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0990")]
    [Requirement("REQ-QUIC-CRT-0991")]
    [Requirement("REQ-QUIC-CRT-0995")]
    [Requirement("REQ-QUIC-CRT-0996")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void ReceiveCapacityBoundaries()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        var random = new Random(990);
        foreach (int limit in new[] { 0, 1, 2, 3, 1024, int.MaxValue })
        {
            foreach (int size in new[] { 0, 1, Target - 1, Target, Target + 1, int.MaxValue }
                .Concat(Enumerable.Range(0, 128).Select(_ => random.Next(Target * 2))))
            {
                int reads = 0;
                int writes = 0;
                QuicSocketReceiveBuffer.TryIncrease(
                    socket,
                    limit,
                    _ =>
                    {
                        reads++;
                        return size;
                    },
                    (target, requested) =>
                    {
                        Assert.Same(socket, target);
                        Assert.Equal(Target, requested);
                        writes++;
                    });
                Assert.Equal(limit > 1 ? 1 : 0, reads);
                Assert.Equal(limit > 1 && size < Target ? 1 : 0, writes);
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0995")]
    [Requirement("REQ-QUIC-CRT-0997")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void PlatformCapDoesNotCauseRetries()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        int capacity = 65536;
        int writes = 0;
        QuicSocketReceiveBuffer.TryIncrease(socket, 2, _ => capacity, (_, size) =>
        {
            Assert.Equal(Target, size);
            capacity = Math.Min(131072, size);
            writes++;
        });
        Assert.Equal(1, writes);
        Assert.Equal(131072, capacity);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [Requirement("REQ-QUIC-CRT-0997")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void CapacityOptionFailureIsNonfatal(bool failOnRead, bool unsupported)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        Exception error = unsupported
            ? new PlatformNotSupportedException()
            : new SocketException((int)SocketError.NoBufferSpaceAvailable);
        int reads = 0;
        int writes = 0;
        QuicSocketReceiveBuffer.TryIncrease(
            socket,
            2,
            _ =>
            {
                reads++;
                return failOnRead ? throw error : 0;
            },
            (_, _) =>
            {
                writes++;
                throw error;
            });
        Assert.Equal(1, reads);
        Assert.Equal(failOnRead ? 0 : 1, writes);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        Assert.True(socket.IsBound);
        Assert.Throws<InvalidOperationException>(() =>
            QuicSocketReceiveBuffer.TryIncrease(socket, 2, _ => throw new InvalidOperationException(), (_, _) => { }));
    }

    private static QuicConnectionEndpointHost CreateHost(QuicConnectionRuntimeEndpoint endpoint, int limit)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var address = (IPEndPoint)socket.LocalEndPoint!;
        var identity = new QuicConnectionPathIdentity("127.0.0.1", "127.0.0.1", 443, address.Port);
        return new QuicConnectionEndpointHost(endpoint, socket, identity, maxInboundBidirectionalStreams: limit);
    }

    private static int ExpectedSize(bool request)
    {
        using var control = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        if (request && control.ReceiveBufferSize < Target)
        {
            try
            {
                control.ReceiveBufferSize = Target;
            }
            catch (Exception error) when (error is SocketException or NotSupportedException)
            {
                // A system policy can refuse the optional request.
            }
        }

        control.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return control.ReceiveBufferSize;
    }
}
