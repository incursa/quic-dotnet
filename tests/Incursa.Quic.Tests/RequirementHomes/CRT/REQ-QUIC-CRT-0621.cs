// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers;
using System.Runtime.InteropServices;
using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0621
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0621")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task PendingRead()
    {
        using var runtime = NewRuntime();
        using var stream = Open(runtime);
        using var memory = new CallerMemory(4);
        var read = stream.TryReadTerminalAsync(memory.Region.Slice(1, 2), CancellationToken.None);
        Assert.False(read.IsCompleted);
        memory.OwnerThread = Environment.CurrentManagedThreadId;
        try
        {
            Deliver(runtime);
        }
        finally
        {
            memory.OwnerThread = 0;
        }

        Assert.Equal(2, await read.AsTask().WaitAsync(Timeout));
        Assert.Equal(new byte[] { 0, 8, 9, 3 }, memory.Bytes);
        Assert.False(memory.OnOwner);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0622")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task CanceledRead()
    {
        using var runtime = NewRuntime();
        using var stream = Open(runtime);
        using var memory = new CallerMemory(2);
        using var source = new CancellationTokenSource();
        var canceled = stream.TryReadTerminalAsync(memory.Region, source.Token).AsTask();
        Assert.False(canceled.IsCompleted);
        source.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled.WaitAsync(Timeout));
        memory.Throw = true;
        Deliver(runtime);
        var next = new byte[2];
        Assert.Equal(2, await stream.ReadAsync(next).AsTask().WaitAsync(Timeout));
        Assert.Equal(new byte[] { 8, 9 }, next);
        Assert.Equal(new byte[] { 0, 1 }, memory.Bytes);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0623")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task DetachedWrite()
    {
        using var runtime = NewRuntime();
        using var stream = Open(runtime);
        using var memory = new CallerMemory(6);
        var posted = Capture(runtime, defer: true);
        var writing = stream.WriteAsync(memory.Region.Slice(1, 3)).AsTask();
        var input = Assert.Single(posted);
        bool completedEarly = writing.IsCompleted;
        memory.OwnerThread = Environment.CurrentManagedThreadId;
        try
        {
            _ = runtime.Transition(input, 20);
        }
        finally
        {
            memory.OwnerThread = 0;
        }

        await writing.WaitAsync(Timeout);
        Assert.False(completedEarly);
        Assert.False(memory.OnOwner);
        memory.Throw = true;
        AssertDetached(input.StreamData, memory.Bytes.AsSpan(1, 3));
        Assert.Equal(3UL, runtime.StreamRegistry.Bookkeeping.ConnectionUniqueBytesSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0624")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Segments()
    {
        using var runtime = NewRuntime();
        using var stream = Open(runtime);
        using var memory = new CallerMemory(10);
        var posted = Capture(runtime);
        ReadOnlyMemory<byte> array = new byte[] { 2, 5, 3, 4 }.AsMemory(1, 2);
        var chunk = memory.Region.Slice(2, 3);
        Assert.True(await stream.TryWriteSequenceAsync(array, chunk, default));
        Assert.True(await stream.TryWriteSequenceAsync(chunk, array, default));
        Assert.True(await stream.TryWriteSequenceAsync(chunk, chunk, default));
        Assert.Equal(3, posted.Count);
        Assert.Equal(array, posted[0].StreamData);
        AssertDetached(posted[0].StreamDataSuffix, chunk.Span);
        AssertDetached(posted[1].StreamData, chunk.Span);
        Assert.Equal(array, posted[1].StreamDataSuffix);
        AssertDetached(posted[2].StreamData, chunk.Span);
        AssertDetached(posted[2].StreamDataSuffix, chunk.Span);
        Assert.Equal(16UL, runtime.StreamRegistry.Bookkeeping.ConnectionUniqueBytesSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0625")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task LargeWrite()
    {
        using var runtime = NewRuntime();
        using var stream = Open(runtime);
        using var memory = new CallerMemory(65539);
        var posted = Capture(runtime);
        runtime.ConfigureAdaptiveRuntimePolicy(new QuicClientConnectionOptions
        {
            ForcedOversizedWriteAdmissionPolicyMode = QuicOversizedWriteAdmissionPolicyMode.BoundedMultiFragment,
        });
        Assert.True(await stream.TryWriteFinalAsync(memory.Region.Slice(1, 65537), default)
            .AsTask().WaitAsync(Timeout));
        Assert.Equal(new[] { 32768, 32768, 1 }, posted.Select(p => p.StreamData.Length));
        for (int i = 0; i < posted.Count; i++)
        {
            Assert.Equal(i == 2 ? QuicConnectionStreamActionKind.Finish : QuicConnectionStreamActionKind.Write,
                posted[i].ActionKind);
            AssertDetached(posted[i].StreamData, memory.Bytes.AsSpan(1 + (i * 32768), posted[i].StreamData.Length));
        }

        Assert.Equal(65537UL, runtime.StreamRegistry.Bookkeeping.ConnectionUniqueBytesSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0626")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task FailedWrite()
    {
        using var runtime = NewRuntime();
        using var stream = Open(runtime);
        using var memory = new CallerMemory(10) { Throw = true };
        var posted = Capture(runtime);
        await Assert.ThrowsAsync<InvalidDataException>(async () => await stream.WriteAsync(memory.Region));
        await Assert.ThrowsAsync<InvalidDataException>(async () =>
            await stream.TryWriteSequenceAsync(new byte[1], memory.Region, default));
        Assert.Empty(posted);
        await stream.WriteAsync(new byte[3]).AsTask().WaitAsync(Timeout);
        Assert.Single(posted);
        Assert.Equal(3UL, runtime.StreamRegistry.Bookkeeping.ConnectionUniqueBytesSent);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0627")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task Slices()
    {
        var random = new Random(621);
        for (int i = 0; i < 32; i++)
        {
            using var runtime = NewRuntime();
            using var stream = Open(runtime);
            using var memory = new CallerMemory(128);
            int offset = random.Next(129);
            int count = i % 4 == 0 ? 0 : random.Next(129 - offset);
            var posted = Capture(runtime);
            var slice = memory.Region.Slice(offset, count);
            bool finish = (i & 2) == 0;
            if (finish)
            {
                await stream.WriteFinalAsync(slice, default);
            }
            else
            {
                await stream.WriteAsync(slice);
            }

            if (count == 0 && !finish)
            {
                Assert.Empty(posted);
                continue;
            }

            var input = Assert.Single(posted);
            Assert.Equal(finish ? QuicConnectionStreamActionKind.Finish : QuicConnectionStreamActionKind.Write,
                input.ActionKind);
            AssertDetached(input.StreamData, memory.Bytes.AsSpan(offset, count));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0628")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task ReadyRead()
    {
        using var runtime = NewRuntime();
        using var stream = Open(runtime);
        using var memory = new CallerMemory(2);
        Deliver(runtime);
        var read = stream.TryReadTerminalAsync(memory.Region, default);
        Assert.True(read.IsCompletedSuccessfully);
        Assert.Equal(2, await read);
        Assert.Equal(new byte[] { 8, 9 }, memory.Bytes);
    }

    private static QuicConnectionRuntime NewRuntime()
    {
        var runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath(
            connectionSendLimit: 131072, localBidirectionalSendLimit: 131072);
        runtime.SetLocalApiEventDispatcher(e =>
        {
            _ = runtime.Transition(e, 20);
            return true;
        });
        return runtime;
    }

    private static QuicStream Open(QuicConnectionRuntime runtime)
    {
        var state = runtime.StreamRegistry.Bookkeeping;
        Assert.True(state.TryOpenLocalStream(true, out var id, out _));
        return new QuicStream(state, id.Value, runtime);
    }

    private static void Deliver(QuicConnectionRuntime runtime)
    {
        _ = Receive(runtime, QuicStreamTestData.BuildStreamFrame(0x0A, 0, [8, 9]));
        Assert.Null(runtime.TerminalState);
    }

    private static List<QuicConnectionStreamActionEvent> Capture(QuicConnectionRuntime runtime, bool defer = false)
    {
        List<QuicConnectionStreamActionEvent> posted = [];
        runtime.SetStreamWriteDispatcher((request, kind, stream, data, suffix) =>
        {
            var input = new QuicConnectionStreamActionEvent(20, request, kind, StreamId: stream,
                StreamData: data, StreamDataSuffix: suffix);
            posted.Add(input);
            if (!defer || (kind == QuicConnectionStreamActionKind.Finish && data.IsEmpty))
            {
                _ = runtime.Transition(input, 20);
            }

            return true;
        });
        return posted;
    }

    private static void AssertDetached(ReadOnlyMemory<byte> data, ReadOnlySpan<byte> expected)
    {
        Assert.False(MemoryMarshal.TryGetMemoryManager<byte, MemoryManager<byte>>(data, out _));
        Assert.True(data.Span.SequenceEqual(expected));
    }

    private sealed class CallerMemory(int length) : MemoryManager<byte>
    {
        internal readonly byte[] Bytes = Enumerable.Range(0, length).Select(i => (byte)(i % 251)).ToArray();
        internal volatile int OwnerThread;
        internal bool OnOwner;
        internal bool Throw;
        internal Memory<byte> Region => CreateMemory(length);

        public override Span<byte> GetSpan()
        {
            OnOwner |= Environment.CurrentManagedThreadId == OwnerThread;
            return Throw ? throw new InvalidDataException("Caller buffer is unavailable.") : Bytes;
        }

        public override MemoryHandle Pin(int elementIndex = 0) => throw new NotSupportedException();

        public override void Unpin() { }

        protected override void Dispose(bool disposing) { }
    }
}
