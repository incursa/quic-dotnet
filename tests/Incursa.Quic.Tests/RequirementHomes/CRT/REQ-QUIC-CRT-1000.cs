// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net.Security;
using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;
using AckSupport = Incursa.Quic.Tests.QuicS13AckPiggybackTestSupport;
using Network = Incursa.Quic.Tests.QuicLoopbackEstablishmentTestSupport;

namespace Incursa.Quic.Tests;

[Collection(QuicLoopbackNetworkTestCollection.Name)]
public sealed class REQ_QUIC_CRT_1000
{
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(5);

    [Fact]
    [Requirement("REQ-QUIC-CRT-1000")]
    [Requirement("REQ-QUIC-CRT-1001")]
    [Requirement("REQ-QUIC-CRT-1002")]
    [Requirement("REQ-QUIC-CRT-1004")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task FinAdmissionPrecedesDelivery()
    {
        using var runtime = Create();
        await using var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        Task receipt = stream.WritesClosed;
        await stream.WriteAsync(new byte[] { 1, 2, 3 });
        await stream.CompleteWritesAsync().AsTask().WaitAsync(Deadline);
        Assert.False(stream.CanWrite);
        Assert.False(receipt.IsCompleted);
        Assert.True(stream.CanRead);
        var packets = SentOn(runtime, stream);
        Assert.NotEmpty(packets);
        await stream.CompleteWritesAsync().AsTask().WaitAsync(Deadline);
        Assert.Equal(packets, SentOn(runtime, stream));
        await Assert.ThrowsAsync<InvalidOperationException>(() => stream.WriteAsync(new byte[1]).AsTask());
        for (int i = 0; i < packets.Length; i++)
        {
            Assert.False(receipt.IsCompleted);
            Ack(runtime, packets[i], (ulong)i + 1);
        }

        await receipt.WaitAsync(Deadline);
        Assert.True(stream.CanRead);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1000")]
    [Requirement("REQ-QUIC-CRT-1004")]
    [Requirement("REQ-QUIC-CRT-1005")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task EmptyFinRequiresAck()
    {
        using var runtime = Create();
        await using var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Unidirectional);
        await stream.CompleteWritesAsync().AsTask().WaitAsync(Deadline);
        Task receipt = stream.WritesClosed;
        Assert.False(receipt.IsCompleted);
        Ack(runtime, SentOn(runtime, stream)[^1]);
        await receipt.WaitAsync(Deadline);
        Assert.True(stream.WritesClosed.IsCompletedSuccessfully);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-1001")]
    [Requirement("REQ-QUIC-CRT-1005")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task FinalDataClosesAdmissionBeforeAck(bool tryWrite)
    {
        using var runtime = Create();
        await using var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        byte[] data = [0x11, 0x22, 0x33];
        if (tryWrite)
        {
            Assert.True(await stream.TryWriteFinalAsync(data, CancellationToken.None));
        }
        else
        {
            await stream.WriteFinalAsync(data, CancellationToken.None);
        }

        Assert.False(stream.CanWrite);
        Assert.False(stream.WritesClosed.IsCompleted);
        Ack(runtime, SentOn(runtime, stream)[^1]);
        await stream.WritesClosed.WaitAsync(Deadline);
        Assert.True(stream.CanRead);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1003")]
    [Requirement("REQ-QUIC-CRT-1005")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task FinWithHoleWaitsForData()
    {
        using var runtime = Create();
        await using var stream = Open(runtime, 4);
        Track(runtime, 11, 0, 0, 2);
        Track(runtime, 12, 0, 2, 2, true);
        Ack(runtime, 12);
        Assert.False(stream.WritesClosed.IsCompleted);
        Ack(runtime, 11, 2);
        await stream.WritesClosed.WaitAsync(Deadline);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1006")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task TwoStreamsKeepSeparateSignals()
    {
        using var runtime = Create();
        await using var first = Open(runtime, 4);
        await using var second = Open(runtime, 3);
        Track(runtime, 11, 0, 0, 4, true);
        Track(runtime, 12, 4, 0, 3, true);
        Ack(runtime, 12);
        Ack(runtime, 12, 2);
        await second.WritesClosed.WaitAsync(Deadline);
        Assert.False(first.WritesClosed.IsCompleted);
        Ack(runtime, 11, 3);
        await first.WritesClosed.WaitAsync(Deadline);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1017")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task RepairAcknowledgesFinalRange()
    {
        using var runtime = Create();
        await using var stream = Open(runtime, 4);
        var sender = runtime.SendRuntime;
        Track(runtime, 11, 0, 0, 4, true);
        Assert.True(sender.TryRegisterLoss(App, 11));
        Assert.True(sender.TryDequeueRetransmission(out var original));
        Track(runtime, 12, 0, 0, 4, true);
        sender.RegisterRebuiltPacket(original, 12);
        Assert.False(stream.WritesClosed.IsCompleted);
        Ack(runtime, 12);
        await stream.WritesClosed.WaitAsync(Deadline);
        Ack(runtime, 11, 2);
        Assert.True(stream.WritesClosed.IsCompletedSuccessfully);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1003")]
    [Requirement("REQ-QUIC-CRT-1004")]
    [Requirement("REQ-QUIC-CRT-1005")]
    [Requirement("REQ-QUIC-CRT-1006")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task AckOrderAndDuplicates()
    {
        var random = new Random(1003);
        for (int trial = 0; trial < 32; trial++)
        {
            using var runtime = Create();
            await using var stream = Open(runtime, 8);
            Task receipt = stream.WritesClosed;
            (int Start, int Length, bool Fin)[] ranges = [(0, 3, false), (2, 3, false), (5, 3, false), (8, 0, true)];
            int[] order = [0, 1, 2, 3, random.Next(4), random.Next(4)];
            random.Shuffle(order);
            bool[] covered = new bool[8];
            bool final = false;
            ulong sequence = 1;
            foreach (int item in order)
            {
                var (start, count, fin) = ranges[item];
                Track(runtime, 10 + sequence, 0, (ulong)start, count, fin);
                Ack(runtime, 10 + sequence, sequence);
                Array.Fill(covered, true, start, count);
                final |= fin;
                Assert.Equal(final && covered.All(value => value), receipt.IsCompletedSuccessfully);
                Assert.False(receipt.IsFaulted);
                sequence++;
            }

            await receipt.WaitAsync(Deadline);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-1007")]
    [Requirement("REQ-QUIC-CRT-1008")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task DisposedStreamRetainsReceipt(bool explicitFin)
    {
        using var runtime = Create();
        var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Unidirectional);
        Task early = stream.WritesClosed;
        if (explicitFin)
        {
            await stream.CompleteWritesAsync();
        }

        await stream.DisposeAsync();
        Task late = stream.WritesClosed;
        Assert.False(early.IsCompleted);
        Assert.False(late.IsCompleted);
        Ack(runtime, SentOn(runtime, stream)[^1]);
        await Task.WhenAll(early, late).WaitAsync(Deadline);
        Assert.True(stream.WritesClosed.IsCompletedSuccessfully);
        Assert.False(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot((ulong)stream.Id, out _));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-1007")]
    [Requirement("REQ-QUIC-CRT-1011")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task ConnectionCloseFaultsDetachedReceipt(bool dispose)
    {
        using var runtime = Create();
        await using var stream = Open(runtime, 2);
        Task pending = stream.WritesClosed;
        if (dispose)
        {
            await stream.DisposeAsync();
        }

        Close(runtime);
        await AssertError(pending, QuicError.ConnectionAborted, 16);
        await AssertError(stream.WritesClosed, QuicError.ConnectionAborted, 16);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1012")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task OwnerDisposalSettlesReceipts()
    {
        using var runtime = Create();
        var stream = Open(runtime, 2);
        Task pending = stream.WritesClosed;
        await stream.DisposeAsync();
        await runtime.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => pending.WaitAsync(Deadline));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => stream.WritesClosed.WaitAsync(Deadline));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-1009")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task PeerStopBeforeFinalAck(bool dispose)
    {
        using var runtime = Create();
        await using var stream = Open(runtime, 2);
        Task pending = stream.WritesClosed;
        if (dispose)
        {
            await stream.DisposeAsync();
        }

        Receive(runtime, Stop(0, 41));
        await AssertError(pending, QuicError.StreamAborted, 41);
        await AssertError(stream.WritesClosed, QuicError.StreamAborted, 41);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1010")]
    [Requirement("REQ-QUIC-CRT-1013")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task LocalAbortCannotDeliver()
    {
        using var runtime = Create();
        await using var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        Task pending = stream.WritesClosed;
        stream.Abort(QuicAbortDirection.Write, 47);
        await AssertError(pending, QuicError.OperationAborted, null);
        Assert.True(runtime.StreamRegistry.Bookkeeping.TryAcknowledgeSendCompletion((ulong)stream.Id, resetOnly: true));
        await AssertError(stream.WritesClosed, QuicError.OperationAborted, null);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1013")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task DeliveryWinsBeforeClose()
    {
        using var runtime = Create();
        await using var stream = Open(runtime, 2);
        Track(runtime, 11, 0, 0, 2, true);
        Ack(runtime, 11);
        Close(runtime);
        await stream.WritesClosed.WaitAsync(Deadline);
        Assert.True(stream.WritesClosed.IsCompletedSuccessfully);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1013")]
    [Requirement("REQ-QUIC-CRT-1015")]
    [Requirement("REQ-QUIC-CRT-1016")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task ConcurrentDeliveryObservers()
    {
        using var runtime = Create();
        await using var stream = Open(runtime, 2);
        Track(runtime, 11, 0, 0, 2, true);
        using var cancellation = new CancellationTokenSource();
        Task canceled = stream.WritesClosed.WaitAsync(cancellation.Token);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled);
        var published = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task[] observers = Enumerable.Range(0, 16).Select(async _ =>
        {
            await published.Task;
            await stream.WritesClosed;
        }).ToArray();
        var gate = new object();
        Task<bool> inline = stream.WritesClosed.ContinueWith(
            _ => Monitor.IsEntered(gate),
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
        published.SetResult();
        lock (gate)
        {
            Ack(runtime, 11);
        }

        await Task.WhenAll(observers).WaitAsync(Deadline);
        Assert.False(await inline.WaitAsync(Deadline));
        Assert.True(stream.WritesClosed.IsCompletedSuccessfully);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-1014")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task DelayedReplyAfterHalfClose(bool clientSendsLast)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        using var certificate = Network.CreateServerCertificate("localhost");
        var address = Network.GetUnusedLoopbackEndPoint();
        var serverOptions = Network.CreateSupportedServerOptions(certificate);
        await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
        {
            ListenEndPoint = address,
            ApplicationProtocols = [SslApplicationProtocol.Http3],
            ListenBacklog = 1,
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(serverOptions),
        }, token);
        var accept = listener.AcceptConnectionAsync(token);
        await using var client = await QuicConnection.ConnectAsync(
            Network.CreateSupportedClientOptions(address, trustedServerCertificate: certificate), token);
        await using var server = await accept;
        var acceptStream = server.AcceptInboundStreamAsync(token);
        await using var outbound = await client.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, token);
        await using var inbound = await acceptStream;
        var first = clientSendsLast ? inbound : outbound;
        var last = clientSendsLast ? outbound : inbound;
        await Deliver(first, last, 32773, token);
        Assert.True(last.CanWrite);
        Assert.True(first.CanRead);
        await Task.Yield();
        await Deliver(last, first, 524289, token);
    }

    private static async Task Deliver(QuicStream sender, QuicStream receiver, int length, CancellationToken token)
    {
        byte[] message = new byte[length];
        new Random(length).NextBytes(message);
        byte[] actual = new byte[length];
        var read = receiver.ReadExactlyAsync(actual, token);
        await sender.WriteAsync(message, token);
        await sender.CompleteWritesAsync(token);
        await sender.WritesClosed.WaitAsync(token);
        await read;
        Assert.Equal(message, actual);
        Assert.Equal(0, await receiver.ReadAsync(new byte[1], token));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-1005")]
    [Requirement("REQ-QUIC-CRT-1009")]
    [Requirement("REQ-QUIC-CRT-1013")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task DeliveryBeforeMaterialization(bool stop)
    {
        using var runtime = Create();
        var state = runtime.StreamRegistry.Bookkeeping;
        Assert.True(state.TryOpenLocalStream(true, out var id, out _));
        Assert.True(state.TryReserveSendCapacity(id.Value, 0, 2, true, out _, out _, out _));
        if (stop)
        {
            Receive(runtime, Stop(id.Value, 43));
        }
        else
        {
            Track(runtime, 11, id.Value, 0, 2, true);
            Ack(runtime, 11);
        }

        await using var stream = new QuicStream(state, id.Value, runtime);
        Assert.False(stream.CanWrite);
        Close(runtime);
        if (stop)
        {
            await AssertError(stream.WritesClosed, QuicError.StreamAborted, 43);
        }
        else
        {
            await stream.WritesClosed.WaitAsync(Deadline);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1012")]
    [Requirement("REQ-QUIC-CRT-1013")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task ShutdownWhileAttaching()
    {
        for (int iteration = 0; iteration < 64; iteration++)
        {
            var state = new QuicConnectionStreamState(new QuicConnectionStreamStateOptions(
                false, 4096, 4096, 1, 1, 1, 1, 64, 64, 64, 64, 64, 64));
            Assert.True(state.TryOpenLocalStream(true, out var id, out _));
            var failure = new ObjectDisposedException(nameof(QuicConnectionRuntime));
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var shutdown = Task.Run(async () =>
            {
                await release.Task;
                state.FailOutstandingWriteDeliveries(failure);
            });
            release.SetResult();
            var delivery = state.AttachWriteDelivery(id.Value);
            await shutdown.WaitAsync(Deadline);
            Assert.Same(delivery, state.AttachWriteDelivery(id.Value));
            Assert.Same(failure, await Assert.ThrowsAsync<ObjectDisposedException>(() => delivery.Completion.WaitAsync(Deadline)));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-1008")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task RejectedImplicitFinishIsNotDelivery()
    {
        using var runtime = Create();
        var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Unidirectional);
        Task receipt = stream.WritesClosed;
        runtime.SetLocalApiEventDispatcher(_ => false);
        await stream.DisposeAsync().AsTask().WaitAsync(Deadline);
        await Assert.ThrowsAsync<InvalidOperationException>(() => receipt.WaitAsync(Deadline));
        await Assert.ThrowsAsync<InvalidOperationException>(() => stream.WritesClosed.WaitAsync(Deadline));
    }

    private static QuicStream Open(QuicConnectionRuntime runtime, int length)
    {
        var state = runtime.StreamRegistry.Bookkeeping;
        Assert.True(state.TryOpenLocalStream(true, out var id, out _));
        Assert.True(state.TryReserveSendCapacity(id.Value, 0, length, true, out _, out _, out _));
        return new QuicStream(state, id.Value, runtime);
    }

    private static ulong[] SentOn(QuicConnectionRuntime runtime, QuicStream stream)
        => runtime.SendRuntime.SentPackets.Values
            .Where(packet => packet.StreamId == (ulong)stream.Id)
            .Select(packet => packet.PacketNumber)
            .Order().ToArray();

    private static void Track(QuicConnectionRuntime runtime, ulong number, ulong id, ulong offset, int size, bool fin = false)
    {
        byte[] frame = QuicStreamTestData.BuildStreamFrame(fin ? (byte)0x0F : (byte)0x0E, id, new byte[size], offset);
        runtime.SendRuntime.TrackSentPacket(new(App, number, 90, 10, StreamId: id, PlaintextPayload: frame));
    }

    private static void Ack(QuicConnectionRuntime runtime, ulong number, ulong sequence = 1)
    {
        _ = AckSupport.ReceiveOneRttAckOnly(runtime, 20 + (long)sequence, sequence, number);
        Assert.Null(runtime.TerminalState);
    }

    private static void Close(QuicConnectionRuntime runtime)
        => runtime.Transition(new QuicConnectionConnectionCloseFrameReceivedEvent(80, new(null, 16, null, null)), 80);

    private static async Task AssertError(Task task, QuicError kind, long? code)
    {
        var error = await Assert.ThrowsAsync<QuicException>(() => task.WaitAsync(Deadline));
        Assert.Equal(kind, error.QuicError);
        Assert.Equal(code, error.ApplicationErrorCode);
    }
}
