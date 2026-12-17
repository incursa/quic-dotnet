// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0614
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(8);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0614")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Commit()
    {
        var flight = QuicCoalescedPacketRuntimeTestSupport.CreateClientRuntimeWithCoalescedServerFlight(
            initialPeerStreamLimit: 20);
        using var server = flight.ServerRuntime;
        using var runtime = flight.ClientRuntime;
        var state = runtime.StreamRegistry.Bookkeeping;
        ulong bidi = state.PeerBidirectionalStreamLimit;
        ulong uni = state.PeerUnidirectionalStreamLimit;
        int received = 0;
        runtime.SetStreamCapacityObserver((_, _) => received++);
        var packet = new QuicConnectionPacketReceivedEvent(20, flight.PathIdentity, flight.CoalescedDatagram);
        var first = runtime.ReduceEvent(packet, 20);
        var work = Assert.Single(first.Effects.OfType<QuicConnectionEvaluateCertificatePolicyEffect>()).Request;
        var second = runtime.ReduceEvent(new QuicConnectionCertificatePolicyCompletedEvent(40, work.Evaluate()!), 40);
        var notice = Assert.Single(first.Effects.Concat(second.Effects).OfType<QuicConnectionStreamCapacityEffect>());
        Assert.Equal(0, received);
        Assert.Equal((int)(20 - bidi), notice.BidirectionalIncrement);
        Assert.Equal((int)(20 - uni), notice.UnidirectionalIncrement);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0615")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Growth()
    {
        using var runtime = Create();
        var state = runtime.StreamRegistry.Bookkeeping;
        var bidi = state.PeerBidirectionalStreamLimit;
        var uni = state.PeerUnidirectionalStreamLimit;
        int deliveries = 0;
        runtime.SetStreamCapacityObserver((_, _) => deliveries++);
        var payload = Frames(bidi + 1, uni + 3, bidi + 4);
        var notice = Assert.Single(Reduce(runtime, payload).Effects.OfType<QuicConnectionStreamCapacityEffect>());
        Assert.Equal(4, notice.BidirectionalIncrement);
        Assert.Equal(3, notice.UnidirectionalIncrement);
        Assert.Equal(0, deliveries);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0616")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Duplicate()
    {
        using var runtime = Create();
        runtime.SetStreamCapacityObserver((_, _) => throw new InvalidOperationException());
        _ = Reduce(runtime, Frames(12, 15, 12));
        Assert.Empty(Reduce(runtime, Frames(12, 14, 10)).Effects.OfType<QuicConnectionStreamCapacityEffect>());
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0617")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Reader()
    {
        await using var runtime = Create();
        using var release = new ManualResetEventSlim();
        using var stop = new CancellationTokenSource();
        var started = Signal();
        var finished = Signal();
        var closed = Signal();
        runtime.SetStreamCapacityObserver((_, _) =>
        {
            started.TrySetResult();
            release.Wait(Timeout);
            finished.TrySetResult();
        });
        var pump = runtime.RunAsync(turn =>
        {
            if (turn.EventKind == QuicConnectionEventKind.LocalCloseRequested)
            {
                closed.TrySetResult();
            }
        }, cancellationToken: stop.Token);
        try
        {
            Assert.True(runtime.TryPostNetworkEvent(Packet(runtime, Frames(21, 22, 23))));
            await started.Task.WaitAsync(Timeout);
            Assert.True(runtime.TryPostLocalApiEvent(new QuicConnectionLocalCloseRequestedEvent(
                30, QuicCrtLifecycleRequirementTestSupport.CreateLocalClose())));
            await closed.Task.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.False(finished.Task.IsCompleted);
        }
        finally
        {
            release.Set();
            await stop.CancelAsync();
            await pump.WaitAsync(Timeout);
            if (started.Task.IsCompleted)
            {
                await finished.Task.WaitAsync(Timeout);
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0618")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Failure()
    {
        using var runtime = Create();
        var first = Signal();
        var continued = Signal();
        int count = 0;
        runtime.SetStreamCapacityObserver((bidi, uni) =>
        {
            if (Interlocked.Increment(ref count) == 1)
            {
                first.TrySetResult();
                throw new InvalidOperationException("consumer");
            }

            if (bidi == 1 && uni == 2)
            {
                continued.TrySetResult();
            }
        });
        _ = runtime.Transition(Packet(runtime, Frames(12, 12, 12)), 20);
        await first.Task.WaitAsync(Timeout);
        _ = runtime.Transition(Packet(runtime, Frames(13, 14, 13)), 30);
        await continued.Task.WaitAsync(Timeout);
        Assert.Equal(2, count);
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0619")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Dispose()
    {
        int called = 0;
        var runtime = Create();
        var connection = new QuicConnection(runtime, new QuicClientConnectionOptions
        {
            StreamCapacityCallback = (_, _) => Interlocked.Increment(ref called),
        });
        var effect = Assert.Single(Reduce(runtime, Frames(12, 15, 12)).Effects.OfType<QuicConnectionStreamCapacityEffect>());
        await connection.DisposeAsync();
        await Task.Run(() => effect.Observer(effect.BidirectionalIncrement, effect.UnidirectionalIncrement));
        Assert.Equal(0, Volatile.Read(ref called));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0620")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Limits()
    {
        using var runtime = Create();
        var state = runtime.StreamRegistry.Bookkeeping;
        ulong bidi = state.PeerBidirectionalStreamLimit;
        ulong uni = state.PeerUnidirectionalStreamLimit;
        runtime.SetStreamCapacityObserver((_, _) => throw new InvalidOperationException());
        var random = new Random(620);
        for (int i = 0; i < 96; i++)
        {
            var a = (ulong)random.Next(8 + i);
            var b = (ulong)random.Next(8 + i);
            var c = (ulong)random.Next(8 + i);
            var turn = Reduce(runtime, Frames(a, b, c), 50 + i);
            ulong nextBidi = Math.Max(bidi, Math.Max(a, c));
            ulong nextUni = Math.Max(uni, b);
            var changes = turn.Effects.OfType<QuicConnectionStreamCapacityEffect>().ToArray();
            Assert.Equal(nextBidi == bidi && nextUni == uni ? 0 : 1, changes.Length);
            Assert.Equal((int)(nextBidi - bidi), changes.Sum(e => e.BidirectionalIncrement));
            Assert.Equal((int)(nextUni - uni), changes.Sum(e => e.UnidirectionalIncrement));
            Assert.Equal(nextBidi, state.PeerBidirectionalStreamLimit);
            Assert.Equal(nextUni, state.PeerUnidirectionalStreamLimit);
            bidi = nextBidi;
            uni = nextUni;
        }
    }

    private static QuicConnectionRuntime Create()
        => QuicS13ApplicationSendDelayTestSupport.CreateConfirmedClientRuntimeWithValidatedActivePath();

    private static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private static byte[] Frames(ulong bidi, ulong uni, ulong lastBidi) =>
    [
        .. QuicFrameTestData.BuildMaxStreamsFrame(new(true, bidi)),
        .. QuicFrameTestData.BuildMaxStreamsFrame(new(false, uni)),
        .. QuicFrameTestData.BuildMaxStreamsFrame(new(true, lastBidi)),
    ];

    private static QuicConnectionTransitionResult Reduce(QuicConnectionRuntime runtime, byte[] payload, long ticks = 20)
        => runtime.ReducePacketReceived(new(Packet(runtime, payload)), ticks, deferApplicationAckFinalization: false);

    private static QuicConnectionPacketReceivedEvent Packet(QuicConnectionRuntime runtime, byte[] payload)
    {
        QuicHandshakeFlowCoordinator peer = new(new byte[] { 0x0A, 0x0B, 0x0C });
        peer.ContinueApplicationSequence(runtime);
        Assert.True(peer.TryBuildProtectedApplicationDataPacket(
            payload, runtime.TlsState.OneRttOpenPacketProtectionMaterial!.Value, out var datagram));
        return new(20, runtime.ActivePath!.Value.Identity, datagram);
    }
}
