// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.


using System.Net.Security;
using static Incursa.Quic.Tests.QuicLoopbackEstablishmentTestSupport;
using CreditWindow = Incursa.Quic.Tests.REQ_QUIC_CRT_0708.Window;

namespace Incursa.Quic.Tests;

[Collection(QuicLoopbackNetworkTestCollection.Name)]
public sealed class REQ_QUIC_CRT_0853
{
    private const int Limit = 16 * 1024;
    private const int Length = 24_000;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    [Theory]
    [InlineData(0, Limit + 1)]
    [InlineData(0, Length)]
    [InlineData(0, 32 * 1024)]
    [InlineData(8692, Length)]
    [Requirement("REQ-QUIC-CRT-0853")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Window(int prior, int length)
    {
        using var test = new CreditWindow(Limit);
        var stream = new QuicStream(test.Book, 0, test.Runtime);
        if (prior > 0)
        {
            var prefix = stream.WriteAsync(test.Source.AsMemory(0, prior)).AsTask();
            await test.Turn();
            await prefix.WaitAsync(Timeout);
        }

        var write = stream.WriteAsync(test.Source.AsMemory(prior, length)).AsTask();
        await test.Turn();
        test.VerifyPrefix(Limit);
        Assert.False(write.IsCompleted);
        test.Stream(prior + length);
        await write.WaitAsync(Timeout);
        test.VerifyPrefix(prior + length);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0854")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Connection()
    {
        using var test = new CreditWindow(Length, 113);
        var stream = new QuicStream(test.Book, 0, test.Runtime);
        var write = stream.WriteAsync(test.Source.AsMemory(0, Length)).AsTask();
        await test.Turn();
        test.VerifyPrefix(113);
        test.Stream(Length + 1);
        test.VerifyPrefix(113);
        Assert.False(write.IsCompleted);
        test.Connection(Length);
        await write.WaitAsync(Timeout);
        test.VerifyPrefix(Length);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0855")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Resume()
    {
        using var test = new CreditWindow(0, 0);
        var stream = new QuicStream(test.Book, 0, test.Runtime);
        var write = stream.WriteAsync(test.Source.AsMemory(0, Length)).AsTask();
        await test.Turn();
        var random = new Random(855);
        int offset = 0;
        while (offset < Length)
        {
            int next = Math.Min(offset + random.Next(1, 2048), Length);
            test.Connection(next);
            test.VerifyPrefix(offset);
            test.Stream(next);
            test.Stream(offset);
            test.VerifyPrefix(next);
            offset = next;
        }

        await write.WaitAsync(Timeout);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0856")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Gate()
    {
        using var test = new CreditWindow(1);
        var stream = new QuicStream(test.Book, 0, test.Runtime);
        var first = stream.WriteAsync(test.Source.AsMemory(0, Length)).AsTask();
        await test.Turn();
        var second = stream.WriteAsync(test.Source.AsMemory(Length, 1)).AsTask();
        test.Stream(Length - 1);
        Assert.False(first.IsCompleted);
        Assert.False(second.IsCompleted);
        test.Stream(Length + 1);
        await first.WaitAsync(Timeout);
        test.VerifyPrefix(Length);
        await test.Turn();
        await second.WaitAsync(Timeout);
        test.VerifyPrefix(Length + 1);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0857")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Cancel()
    {
        using var test = new CreditWindow(201);
        using var stop = new CancellationTokenSource();
        var stream = new QuicStream(test.Book, 0, test.Runtime);
        var write = stream.WriteAsync(test.Source.AsMemory(0, Length), stop.Token).AsTask();
        await test.Turn();
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => write.WaitAsync(Timeout));
        test.Stream(Length);
        test.VerifyPrefix(201);
        var next = stream.WriteAsync(test.Source.AsMemory(201, 3)).AsTask();
        await test.Turn();
        await next.WaitAsync(Timeout);
        test.VerifyPrefix(204);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0858")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Fin()
    {
        using var test = new CreditWindow(Limit);
        var stream = new QuicStream(test.Book, 0, test.Runtime);
        var write = stream.WriteFinalAsync(test.Source.AsMemory(0, Length), CancellationToken.None).AsTask();
        await test.Turn();
        test.Stream(Length - 1);
        Assert.False(test.Snapshot.HasFinalSize);
        test.Stream(Length);
        await write.WaitAsync(Timeout);
        test.VerifyPrefix(Length);
        Assert.True(test.Snapshot.HasFinalSize);
        Assert.Equal((ulong)Length, test.Snapshot.FinalSize);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0859")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Loopback()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var token = stop.Token;
        var endpoint = GetUnusedLoopbackEndPoint();
        using var certificate = CreateServerCertificate("localhost");
        var options = CreateSupportedServerOptions(certificate);
        options.MaxInboundBidirectionalStreams = 1;
        options.InitialReceiveWindowSizes.RemotelyInitiatedBidirectionalStream = Limit;
        await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
        {
            ListenEndPoint = endpoint,
            ApplicationProtocols = [SslApplicationProtocol.Http3],
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(options),
        }, token);

        var connect = QuicConnection.ConnectAsync(CreateSupportedClientOptions(endpoint, "localhost", certificate), token);
        await using var server = await listener.AcceptConnectionAsync(token);
        await using var client = await connect;
        await using var sender = await client.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, token);
        int[] sizes = [Length, 4, 914, 94, 428, 96, 74, 8000, Length, Limit - 1, Limit, Limit + 1, 32768, 32769];
        byte[] expected = new byte[sizes.Sum()];
        new Random(859).NextBytes(expected);
        var receive = ReceiveAsync(server, expected.Length, token);
        int offset = 0;
        foreach (int size in sizes)
        {
            await sender.WriteAsync(expected.AsMemory(offset, size), token);
            offset += size;
        }

        await sender.CompleteWritesAsync(token);
        Assert.Equal(expected, await receive.WaitAsync(token));
    }

    private static async Task<byte[]> ReceiveAsync(QuicConnection connection, int length, CancellationToken token)
    {
        await using var receiver = await connection.AcceptInboundStreamAsync(token);
        byte[] actual = new byte[length];
        await receiver.ReadExactlyAsync(actual, token);
        Assert.Equal(0, await receiver.ReadAsync(new byte[1], token));
        return actual;
    }
}
