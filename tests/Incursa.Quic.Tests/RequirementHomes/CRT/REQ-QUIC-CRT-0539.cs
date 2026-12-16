// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0539
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0539")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Waiting()
    {
        using var runtime = Create();
        var stream = Delivered(runtime);
        Task waiting = stream.WaitForWriteAbortAsync();
        Assert.False(waiting.IsCompleted);
        Receive(runtime, Stop(0, 88));
        await ExpectStop(waiting, 88);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0540")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task LateWait()
    {
        using var runtime = Create();
        var stream = Delivered(runtime);
        Receive(runtime, Stop(0, 89));
        await ExpectStop(stream.WaitForWriteAbortAsync(), 89);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0541")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void NoReset()
    {
        using var runtime = Create();
        var stream = Delivered(runtime);
        var state = runtime.StreamRegistry.Bookkeeping;
        Assert.True(state.TryGetStreamSnapshot(0, out var before));
        var result = Receive(runtime, Stop(0, 90));
        Assert.Empty(Resets(runtime, result));
        Assert.True(state.TryGetStreamSnapshot(0, out var after));
        Assert.Equal(before, after);
        Assert.False(stream.CanWrite);
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0542")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task WritesClosed()
    {
        using var runtime = Create();
        var stream = Delivered(runtime);
        Task success = stream.WritesClosed;
        await success;
        Receive(runtime, Stop(0, 94));
        await ExpectStop(stream.WaitForWriteAbortAsync(), 94);
        Assert.True(success.IsCompletedSuccessfully);
        Assert.True(stream.WritesClosed.IsCompletedSuccessfully);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0543")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Repeated()
    {
        using var runtime = Create();
        var stream = Delivered(runtime);
        int count = 0;
        long registration = runtime.RegisterStreamObserver(0, notification =>
        {
            if (notification.Kind == QuicStreamNotificationKind.PeerStoppedReading)
            {
                count++;
            }
        });

        Receive(runtime, Stop(0, 91));
        Receive(runtime, Stop(0, 92), 200);
        await ExpectStop(stream.WaitForWriteAbortAsync(), 91);
        Assert.Equal(1, count);
        runtime.UnregisterStreamObserver(0, registration);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0544")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Opposite()
    {
        using var runtime = Create();
        var stream = Delivered(runtime);
        Receive(runtime, [.. Stop(0), .. QuicStreamTestData.BuildStreamFrame(0x0B, 0, [7, 8])]);
        byte[] response = new byte[2];
        await stream.ReadExactlyAsync(response).AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(new byte[] { 7, 8 }, response);
        Assert.Equal(0, await stream.ReadAsync(new byte[1]));
        await ExpectStop(stream.WaitForWriteAbortAsync(), 55);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0545")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task Race()
    {
        var random = new Random(539);
        for (int i = 0; i < 24; i++)
        {
            using var runtime = Create();
            var stream = Delivered(runtime);
            ulong code = (ulong)random.Next(10000);
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task waiting = Task.Run(async () =>
            {
                await start.Task;
                await stream.WaitForWriteAbortAsync();
            });
            if ((i & 1) == 0)
            {
                start.SetResult();
            }

            Receive(runtime, Stop(0, code));
            start.TrySetResult();
            await ExpectStop(waiting, (long)code);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0546")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Retired()
    {
        using var runtime = Create();
        var stream = Delivered(runtime);
        Receive(runtime, QuicStreamTestData.BuildStreamFrame(0x0B, 0, []));
        await stream.DisposeAsync();
        Assert.False(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(0, out _));
        int count = 0;
        long registration = runtime.RegisterStreamObserver(0, _ => count++);
        var result = Receive(runtime, Stop(0), 200);
        Assert.Empty(Resets(runtime, result));
        Assert.Equal(0, count);
        Assert.Null(runtime.TerminalState);
        runtime.UnregisterStreamObserver(0, registration);
    }

    private static QuicStream Delivered(QuicConnectionRuntime runtime)
    {
        var state = runtime.StreamRegistry.Bookkeeping;
        Assert.True(state.TryOpenLocalStream(true, out _, out _));
        Assert.True(state.TryReserveSendCapacity(0, 0, 2, true, out _, out _, out _));
        var stream = new QuicStream(state, 0, runtime);
        byte[] data = QuicStreamTestData.BuildStreamFrame(0x0B, 0, [2, 1]);
        runtime.SendRuntime.TrackSentPacket(new(App, 19, 90, 10, StreamId: 0, PlaintextPayload: data));
        _ = QuicS13AckPiggybackTestSupport.ReceiveOneRttAckOnly(runtime, 40, 2, 19);
        Assert.True(state.TryGetStreamSnapshot(0, out var snapshot));
        Assert.Equal(QuicStreamSendState.DataRecvd, snapshot.SendState);
        return stream;
    }

    private static async Task ExpectStop(Task waiting, long code)
    {
        var error = await Assert.ThrowsAsync<QuicException>(() => waiting.WaitAsync(TimeSpan.FromSeconds(3)));
        Assert.Equal(QuicError.StreamAborted, error.QuicError);
        Assert.Equal(code, error.ApplicationErrorCode);
    }
}
