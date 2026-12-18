// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Threading.Channels;
using static Incursa.Quic.Tests.QuicListenerHostSendResilienceTests;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0903
{
    [Theory]
    [InlineData(1200)]
    [InlineData(1201)]
    [InlineData(1452)]
    [InlineData(1472)]
    [Requirement("REQ-QUIC-CRT-0903")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void OversizeFailureLeavesSmallerListenerSendsUsable(int size)
    {
        int attempts = 0;
        using var host = CreateHost((bytes, _) =>
        {
            attempts++;
            if (attempts == 1)
            {
                throw new SocketException((int)SocketError.MessageSize);
            }

            return bytes.Length;
        });
        var ordinary = CreateDatagramEffect(host);
        host.SendDatagram(ordinary with { Datagram = new byte[size] });
        host.SendDatagram(ordinary with { Datagram = new byte[100] });
        Assert.Equal(2, attempts);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0903")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void OversizeFailureRuleDoesNotCatchUnrelatedErrors()
    {
        using var host = CreateHost((_, _) => throw new SocketException((int)SocketError.InvalidArgument));
        var packet = CreateDatagramEffect(host) with { Datagram = new byte[1472] };
        var error = Assert.Throws<SocketException>(() => host.SendDatagram(packet));
        Assert.Equal(SocketError.InvalidArgument, error.SocketErrorCode);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0903")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task OversizeFailureDoesNotStopLaterStreamsOrAnotherConnection()
    {
        using var certificate = QuicLoopbackEstablishmentTestSupport.CreateServerCertificate();
        var attempted = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        QuicListenerHost? listener = null;
        listener = new QuicListenerHost(
            new IPEndPoint(IPAddress.Loopback, 0),
            [SslApplicationProtocol.Http3],
            (_, _, _) => ValueTask.FromResult(
                QuicLoopbackEstablishmentTestSupport.CreateSupportedServerOptions(certificate)),
            listenBacklog: 2,
            runtimeShardCount: 1,
            datagramSender: (payload, destination) =>
            {
                if (payload.Length > 1200)
                {
                    attempted.TrySetResult(payload.Length);
                    throw new SocketException((int)SocketError.MessageSize);
                }

                return listener!.Socket.SendTo(payload.Span, SocketFlags.None, destination);
            });
        var timeout = TimeSpan.FromSeconds(5);
        Task running = listener.RunAsync();
        try
        {
            var endpoint = (IPEndPoint)listener.Socket.LocalEndPoint!;
            var accepting = listener.AcceptConnectionAsync().AsTask();
            await using var client = await QuicConnection.ConnectAsync(
                QuicLoopbackEstablishmentTestSupport.CreateSupportedClientOptions(endpoint)).AsTask().WaitAsync(timeout);
            await using var server = await accepting.WaitAsync(timeout);
            await AssertSimpleRoundTripAsync(client, server).WaitAsync(timeout);
            Assert.Equal(1472, await attempted.Task.WaitAsync(timeout));
            await AssertSimpleRoundTripAsync(client, server).WaitAsync(timeout);

            var next = listener.AcceptConnectionAsync().AsTask();
            await using var other = await QuicConnection.ConnectAsync(
                QuicLoopbackEstablishmentTestSupport.CreateSupportedClientOptions(endpoint)).AsTask().WaitAsync(timeout);
            await using var accepted = await next.WaitAsync(timeout);
            await AssertSimpleRoundTripAsync(other, accepted).WaitAsync(timeout);
            Assert.False(running.IsCompleted);
        }
        finally
        {
            await listener.DisposeAsync();
            await running.WaitAsync(timeout);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0906")]
    [Requirement("REQ-QUIC-CRT-0908")]
    [Requirement("REQ-QUIC-CRT-0913")]
    [Requirement("REQ-QUIC-CRT-0925")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public Task RejectedConfirmedPathResizesRetainedDataAndDeliversFin()
        => ExercisePathChangeAsync(localError: true, totalOutage: false);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("REQ-QUIC-CRT-0913")]
    [Requirement("REQ-QUIC-CRT-0914")]
    [Requirement("REQ-QUIC-CRT-0919")]
    [Requirement("REQ-QUIC-CRT-0924")]
    [Requirement("REQ-QUIC-CRT-0925")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public Task SilentLossTrialChecksDeliveryAndPathState(bool totalOutage)
        => ExercisePathChangeAsync(localError: false, totalOutage);

    private static async Task ExercisePathChangeAsync(bool localError, bool totalOutage)
    {
        using var certificate = QuicLoopbackEstablishmentTestSupport.CreateServerCertificate();
        PathUpdates updates = new();
        int limit = 1472;
        int rejected = 0;
        QuicListenerHost? listener = null;
        listener = new QuicListenerHost(
            new IPEndPoint(IPAddress.Loopback, 0),
            [SslApplicationProtocol.Http3],
            (_, _, _) => ValueTask.FromResult(
                QuicLoopbackEstablishmentTestSupport.CreateSupportedServerOptions(certificate)),
            listenBacklog: 2,
            diagnosticsSinkFactory: () => updates,
            runtimeShardCount: 1,
            datagramSender: (payload, destination) =>
            {
                if (payload.Length > Volatile.Read(ref limit))
                {
                    Interlocked.Increment(ref rejected);
                    if (localError)
                    {
                        throw new SocketException((int)SocketError.MessageSize);
                    }

                    return payload.Length;
                }

                return listener!.Socket.SendTo(payload.Span, SocketFlags.None, destination);
            });
        var timeout = TimeSpan.FromSeconds(12);
        Task running = listener.RunAsync();
        try
        {
            var endpoint = (IPEndPoint)listener.Socket.LocalEndPoint!;
            var accepting = listener.AcceptConnectionAsync().AsTask();
            await using var client = await QuicConnection.ConnectAsync(
                QuicLoopbackEstablishmentTestSupport.CreateSupportedClientOptions(endpoint)).AsTask().WaitAsync(timeout);
            await using var server = await accepting.WaitAsync(timeout);
            using var deadline = new CancellationTokenSource(timeout);
            await AssertSimpleRoundTripAsync(client, server).WaitAsync(timeout);
            var path = await updates.ExpectAsync(1472, provisional: false, deadline.Token);

            var inbound = server.AcceptInboundStreamAsync().AsTask();
            await using var reader = await client.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
            await using var writer = await inbound.WaitAsync(timeout);
            await reader.WriteAsync(new byte[] { 1 });
            await reader.CompleteWritesAsync();
            await ReadRequestToEofAsync(writer).WaitAsync(timeout);
            byte[] warmup = new byte[8193];
            new Random(314).NextBytes(warmup);
            await writer.WriteAsync(warmup, deadline.Token);
            byte[] received = new byte[warmup.Length];
            await reader.ReadExactlyAsync(received, deadline.Token);
            Assert.Equal(warmup, received);
            Assert.Equal(0, Volatile.Read(ref rejected));

            Volatile.Write(ref limit, totalOutage ? 0 : 1392);
            byte[] remaining = new byte[65537];
            new Random(315).NextBytes(remaining);
            byte[] repaired = new byte[remaining.Length];
            Task send = writer.WriteAsync(remaining, deadline.Token).AsTask();
            Task read = reader.ReadExactlyAsync(repaired, deadline.Token).AsTask();
            Assert.Equal(path, await updates.ExpectAsync(1200, provisional: true, deadline.Token));
            Assert.True(Volatile.Read(ref rejected) > 0);
            if (totalOutage)
            {
                // Restore only after the owner has actually selected the smaller limit.
                Volatile.Write(ref limit, 1472);
            }

            await send.WaitAsync(timeout);
            await writer.CompleteWritesAsync();
            await read;
            Assert.Equal(0, await reader.ReadAsync(new byte[1], deadline.Token));
            Assert.Equal(remaining, repaired);
            if (totalOutage)
            {
                Assert.Equal(path, await updates.ExpectAsync(1472, provisional: false, deadline.Token));
            }

            await AssertSimpleRoundTripAsync(client, server).WaitAsync(timeout);
            Assert.False(updates.HasPending);
        }
        finally
        {
            await listener.DisposeAsync();
            await running.WaitAsync(timeout);
        }
    }

    private sealed class PathUpdates : IQuicDiagnosticsSink
    {
        private readonly Channel<QuicDiagnosticEvent> changes = Channel.CreateUnbounded<QuicDiagnosticEvent>();

        public bool IsEnabled => true;

        public bool HasPending => changes.Reader.TryPeek(out _);

        public void Emit(QuicDiagnosticEvent diagnosticEvent)
        {
            if (diagnosticEvent.IsProvisional.HasValue)
            {
                changes.Writer.TryWrite(diagnosticEvent);
            }
        }

        internal async Task<QuicConnectionPathIdentity> ExpectAsync(ulong size, bool provisional, CancellationToken token)
        {
            var change = await changes.Reader.ReadAsync(token);
            Assert.Equal(size, change.MaximumDatagramSizeBytes);
            Assert.Equal(provisional, change.IsProvisional);
            Assert.True(change.PathIdentity.HasValue);
            return change.PathIdentity.Value;
        }
    }
}
