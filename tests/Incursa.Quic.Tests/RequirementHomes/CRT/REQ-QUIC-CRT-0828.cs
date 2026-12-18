// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Control = Incursa.Quic.QuicConnectionStreamActionEvent;
using Kind = Incursa.Quic.QuicConnectionStreamActionKind;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0828
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(8);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-0828")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task WrongAction(bool reset)
    {
        using var test = new Fixture();
        var task = test.Begin(reset);
        var request = test.Next();
        Assert.Empty(test.Run(request with { ActionKind = reset ? Kind.StopSending : Kind.Reset }));
        Assert.False(task.IsCompleted);
        Assert.Single(test.Run(request));
        await task.WaitAsync(Limit);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-0829")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task WrongStream(bool reset)
    {
        using var test = new Fixture();
        var task = test.Begin(reset);
        var request = test.Next();
        Assert.Empty(test.Run(request with { StreamId = 4 }));
        Assert.False(task.IsCompleted);
        Assert.Single(test.Run(request));
        await task.WaitAsync(Limit);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-0830")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task WrongCode(bool reset)
    {
        using var test = new Fixture();
        var task = test.Begin(reset);
        var request = test.Next();
        Assert.Empty(test.Run(request with { ApplicationErrorCode = 0 }));
        Assert.False(task.IsCompleted);
        var packet = Assert.Single(test.Run(request));
        await task.WaitAsync(Limit);
        var payload = QuicS13AckPiggybackTestSupport.OpenOutgoingApplicationPayload(test.Runtime, packet);
        if (reset)
        {
            Assert.True(QuicFrameCodec.TryParseResetStreamFrame(payload, out var frame, out _));
            Assert.Equal(42UL, frame.ApplicationProtocolErrorCode);
        }
        else
        {
            Assert.True(QuicFrameCodec.TryParseStopSendingFrame(payload, out var frame, out _));
            Assert.Equal(42UL, frame.ApplicationProtocolErrorCode);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0831")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Write()
    {
        using var test = new Fixture();
        var write = test.Runtime.WriteFinalStreamAsync(0, new byte[] { 7, 9 }).AsTask();
        var request = test.Next();
        Assert.Empty(test.Run(request with { ActionKind = Kind.Reset, ApplicationErrorCode = 42 }));
        Assert.False(write.IsCompleted);
        Assert.Single(test.Run(request));
        await write.WaitAsync(Limit);
        Assert.Equal(2UL, test.Runtime.StreamRegistry.Bookkeeping.ConnectionUniqueBytesSent);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-0832")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Once(bool reset)
    {
        using var test = new Fixture();
        var task = test.Begin(reset);
        var request = test.Next();
        Assert.Single(test.Run(request));
        await task.WaitAsync(Limit);
        Assert.Empty(test.Run(request));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-0833")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Cancel(bool reset)
    {
        using var test = new Fixture();
        using var cancellation = new CancellationTokenSource();
        var task = test.Begin(reset, cancellation.Token);
        var request = test.Next();
        cancellation.Cancel();
        var error = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(Limit));
        Assert.Equal(cancellation.Token, error.CancellationToken);
        Assert.Empty(test.Run(request));
        var next = test.Begin(reset);
        Assert.Single(test.Run(test.Next()));
        await next.WaitAsync(Limit);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("REQ-QUIC-CRT-0834")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Selected(bool reset)
    {
        using var test = new Fixture();
        using var cancellation = new CancellationTokenSource();
        test.Runtime.RegisterStreamObserver(0, _ => cancellation.Cancel());
        var task = test.Begin(reset, cancellation.Token);
        Assert.Single(test.Run(test.Next()));
        Assert.True(cancellation.IsCancellationRequested);
        await task.WaitAsync(Limit);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0835")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Reject()
    {
        using var test = new Fixture();
        test.Accept = false;
        await Assert.ThrowsAsync<InvalidOperationException>(() => test.Begin(false));
        var stale = test.Next();
        test.Accept = true;
        var next = test.Begin(false);
        Assert.Empty(test.Run(stale));
        Assert.False(next.IsCompleted);
        Assert.Single(test.Run(test.Next()));
        await next.WaitAsync(Limit);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0836")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Close()
    {
        using var test = new Fixture();
        var reset = test.Begin(true);
        var stop = test.Begin(false);
        test.Runtime.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => reset.WaitAsync(Limit));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => stop.WaitAsync(Limit));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => test.Begin(true));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0837")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Independent()
    {
        using var test = new Fixture();
        using var hold = new ManualResetEventSlim();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var pending = new CancellationTokenSource();
        test.Runtime.SetStreamWriteDispatcher((_, _, _, _, _) =>
        {
            started.TrySetResult();
            return hold.Wait(Limit);
        });
        var owner = Task.Run(async () =>
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                test.Runtime.WriteStreamAsync(4, new byte[1], pending.Token).AsTask());
        });
        try
        {
            await started.Task.WaitAsync(Limit);
            await Task.Run(async () =>
            {
                using var cancel = new CancellationTokenSource();
                var first = test.Begin(true, cancel.Token);
                cancel.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
                Assert.Empty(test.Run(test.Next()));
                var stop = test.Begin(false);
                Assert.Single(test.Run(test.Next()));
                await stop;
            }).WaitAsync(Limit);
            Assert.False(owner.IsCompleted);
        }
        finally
        {
            pending.Cancel();
            hold.Set();
            await owner.WaitAsync(Limit);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0838")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void FuzzClaims()
    {
        for (int i = 0; i < 128; i++)
        {
            var controls = new QuicStreamControlRequests();
            var kind = i % 2 == 0 ? Kind.Reset : Kind.StopSending;
            var input = new Control(1, i, kind, StreamId: (ulong)i * 4, ApplicationErrorCode: (ulong)i);
            var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Assert.True(controls.TryRegister(input, completion));
            Assert.False(controls.TryRegister(input, completion));
            var terminal = new ObjectDisposedException(nameof(QuicConnectionRuntime));
            int claimed = 0;
            void Claim()
            {
                if (controls.TryClaim(input, out var winner))
                {
                    Interlocked.Increment(ref claimed);
                    Assert.Same(completion, winner);
                    Assert.True(winner.TrySetResult());
                }
            }

            Parallel.Invoke(Claim, Claim, Claim, () => controls.Close(terminal));
            Assert.False(controls.TryClaim(input, out _));
            Assert.False(controls.TryRegister(input, completion));
            Assert.True(completion.Task.IsCompleted);
            if (completion.Task.IsFaulted)
            {
                Assert.Same(terminal, completion.Task.Exception!.InnerException);
                Assert.Equal(0, claimed);
            }
            else
            {
                Assert.Equal(1, claimed);
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0835")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task ThrowingDispatcherRetiresTheRequest()
    {
        using var test = new Fixture();
        Control? captured = null;
        var error = new InvalidOperationException("Rejected stream control.");
        test.Runtime.SetLocalApiEventDispatcher(input =>
        {
            captured = Assert.IsType<Control>(input);
            throw error;
        });
        Assert.Same(error, await Assert.ThrowsAsync<InvalidOperationException>(() => test.Begin(true)));
        Assert.NotNull(captured);
        Assert.Empty(test.Run(captured));
    }

    private sealed class Fixture : IDisposable
    {
        private readonly Queue<Control> posts = new();

        internal Fixture()
        {
            Runtime = QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath();
            Runtime.SendRuntime.FlowController.TryDiscardAckGenerationState(QuicPacketNumberSpace.ApplicationData, true);
            Assert.True(Runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out _, out _));
            Assert.True(Runtime.StreamRegistry.Bookkeeping.TryOpenLocalStream(true, out _, out _));
            Runtime.SetLocalApiEventDispatcher(input =>
            {
                posts.Enqueue(Assert.IsType<Control>(input));
                return Accept;
            });
        }

        internal QuicConnectionRuntime Runtime { get; }

        internal bool Accept { get; set; } = true;

        internal Task Begin(bool reset, CancellationToken token = default) =>
            reset ? Runtime.AbortStreamWritesAsync(0, 42, token).AsTask()
                : Runtime.AbortStreamReadsAsync(0, 42, token).AsTask();

        internal Control Next() => posts.Dequeue();

        internal QuicConnectionSendDatagramEffect[] Run(Control input) =>
            Runtime.Transition(input, input.ObservedAtTicks).Effects.OfType<QuicConnectionSendDatagramEffect>().ToArray();

        public void Dispose() => Runtime.Dispose();
    }
}
