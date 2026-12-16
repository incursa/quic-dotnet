// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0433
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0433")]
    [Requirement("REQ-QUIC-CRT-0434")]
    [Requirement("REQ-QUIC-CRT-0008")]
    [Requirement("REQ-QUIC-CRT-0099")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public async Task ProtectedData()
    {
        await QuicOwnerReplay.Compare(async owner =>
        {
            var runtime = owner.Runtime;
            byte[] data = [6, 3, 9, 12, 7, 1, 8, 2];
            int[] offsets = Enumerable.Range(0, data.Length).ToArray();
            new Random(433).Shuffle(offsets);
            foreach (int offset in offsets)
            {
                var packet = owner.Protect(QuicStreamTestData.BuildStreamFrame(
                    (byte)(offset == data.Length - 1 ? 0x0F : 0x0E), 1, [data[offset]], (ulong)offset));
                await owner.Step(packet);
                await owner.Step(packet);
                owner.Advance(30);
            }

            var stream = await runtime.AcceptInboundStreamAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(1L, stream.Id);
            Assert.True(runtime.StreamRegistry.Bookkeeping.TryGetStreamSnapshot(1, out var snapshot));
            Assert.Equal((ulong)data.Length, snapshot.UniqueBytesReceived);
            Assert.Equal(QuicStreamReceiveState.DataRecvd, snapshot.ReceiveState);
            byte[] read = new byte[data.Length];
            await stream.ReadExactlyAsync(read).AsTask().WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(data, read);
            await QuicStreamLifecycleTestSupport.AssertNoDuplicate(runtime);
        });
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0435")]
    [Requirement("REQ-QUIC-CRT-0436")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task BlockedWrite()
    {
        await QuicOwnerReplay.Compare(async owner =>
        {
            var runtime = owner.Runtime;
            var stream = await runtime.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
            await owner.ObserveNext();
            var blocked = stream.WriteAsync([13, 9], 0, 2);
            await owner.ObserveNext();
            Assert.False(blocked.IsCompleted);
            var effects = await owner.Step(owner.Protect(QuicStreamLifecycleTestSupport.Stop(0, 65)));
            var error = await Assert.ThrowsAsync<QuicException>(() => blocked.WaitAsync(TimeSpan.FromSeconds(3)));
            Assert.Equal(QuicError.StreamAborted, error.QuicError);
            Assert.Equal(65L, error.ApplicationErrorCode);
            var send = Assert.Single(effects.OfType<QuicConnectionSendDatagramEffect>());
            Assert.Equal(owner.Active, send.PathIdentity);
            Assert.True(QuicStreamControlFrameTestSupport.TryFindProtectedResetStreamFrame(runtime, [send], out var reset));
            Assert.Equal(new QuicResetStreamFrame(0, 65, 0), reset);
        }, credit: 0);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0437")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task DirectionError()
    {
        await QuicOwnerReplay.Compare(async owner =>
        {
            var input = owner.Protect(QuicStreamLifecycleTestSupport.Stop(3));
            var effects = await owner.Step(input);
            QuicStreamLifecycleTestSupport.AssertClose(owner.Runtime, 5, QuicTransportErrorCode.StreamStateError);
            Assert.Equal(QuicConnectionPhase.Closing, owner.Runtime.Phase);
            Assert.Single(effects.OfType<QuicConnectionNotifyStreamsOfTerminalStateEffect>());
        });
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0438")]
    [Requirement("REQ-QUIC-CRT-0439")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Migration()
    {
        await QuicOwnerReplay.Compare(async owner =>
        {
            var runtime = owner.Runtime;
            var initial = owner.Active;
            QuicConnectionPathIdentity candidate = new("203.0.113.77", RemotePort: 8443);
            var start = await owner.Step(owner.Protect([0x01, .. new byte[1180]], candidate));
            Assert.Contains(start.OfType<QuicConnectionSendDatagramEffect>(), e => e.PathIdentity == candidate);
            const QuicConnectionTimerKind kind = QuicConnectionTimerKind.PathValidation;
            var stale = new QuicConnectionTimerExpiredEvent(
                runtime.TimerState.GetDueTicks(kind)!.Value, kind, runtime.TimerState.GetGeneration(kind));
            owner.Advance(10);
            var validated = await owner.Step(owner.Protect(owner.Echo(), initial));
            Assert.Equal(candidate, Assert.Single(validated.OfType<QuicConnectionPromoteActivePathEffect>()).PathIdentity);
            // The endpoint applies the promotion itself as its binding update.
            Assert.Equal(candidate, owner.Active);
            var generation = runtime.TimerState.GetGeneration(kind);
            var ack = await owner.Expire(QuicConnectionTimerKind.AckDelay);
            Assert.Single(ack.OfType<QuicConnectionSendDatagramEffect>());
            owner.Advance(stale.ObservedAtTicks - owner.Now);
            Assert.Empty(await owner.Step(stale));
            Assert.Equal(candidate, owner.Active);
            Assert.Equal(generation, runtime.TimerState.GetGeneration(kind));
        });
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0440")]
    [Requirement("REQ-QUIC-CRT-0044")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Lifecycle()
    {
        await QuicOwnerReplay.Compare(async owner =>
        {
            var runtime = owner.Runtime;
            var close = await owner.Step(new QuicConnectionLocalCloseRequestedEvent(
                owner.Now, new(QuicTransportErrorCode.NoError, null, 0, "Finished")));
            Assert.Equal(QuicConnectionPhase.Closing, runtime.Phase);
            Assert.Single(close.OfType<QuicConnectionNotifyStreamsOfTerminalStateEffect>());
            var timer = QuicConnectionTimerKind.CloseLifetime;
            var final = await owner.Expire(timer);
            Assert.Equal(QuicConnectionPhase.Discarded, runtime.Phase);
            Assert.Single(final.OfType<QuicConnectionDiscardConnectionStateEffect>());
        });
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0441")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Idle()
    {
        await QuicOwnerReplay.Compare(async owner =>
        {
            var runtime = owner.Runtime;
            await owner.Step(new QuicConnectionTransportParametersCommittedEvent(
                owner.Now, runtime.TransportFlags, 30_000_000, 30_000_000));
            const QuicConnectionTimerKind timer = QuicConnectionTimerKind.IdleTimeout;
            var first = runtime.TimerState.GetDueTicks(timer)!.Value;
            var old = runtime.TimerState.GetGeneration(timer);
            owner.Advance(20_000);
            await owner.Step(owner.Protect([0x01, 0x00, 0x00]));
            Assert.Equal(first + 20_000, runtime.TimerState.GetDueTicks(timer));
            Assert.True(runtime.TimerState.GetGeneration(timer) > old);
            Assert.Null(runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.AckDelay));
            owner.Advance(first - owner.Now);
            Assert.Empty(await owner.Step(new QuicConnectionTimerExpiredEvent(first, timer, old)));
            Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
        });
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0442")]
    [Requirement("REQ-QUIC-CRT-0100")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public async Task Retirement()
    {
        await QuicOwnerReplay.Compare(async owner =>
        {
            byte[] id = [5, 6, 7, 8];
            var issued = await owner.Step(new QuicConnectionConnectionIdIssuedEvent(owner.Now, 1, new byte[16], id));
            Assert.Single(issued.OfType<QuicConnectionRegisterConnectionIdRouteEffect>());
            var retired = await owner.Step(new QuicConnectionConnectionIdRetiredEvent(owner.Now, 1));
            Assert.Equal(id, Assert.Single(retired.OfType<QuicConnectionRetireConnectionIdRouteEffect>()).ConnectionIdBytes.ToArray());
            Assert.Equal(1UL, Assert.Single(retired.OfType<QuicConnectionRetireStatelessResetTokenEffect>()).ConnectionId);
            Assert.Empty(await owner.Step(new QuicConnectionConnectionIdRetiredEvent(owner.Now, 1)));
        });
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0443")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task SilentReset()
    {
        await QuicOwnerReplay.Compare(async owner =>
        {
            var effects = await owner.Step(new QuicConnectionAcceptedStatelessResetEvent(owner.Now, owner.Active, 0));
            Assert.Empty(effects.OfType<QuicConnectionSendDatagramEffect>());
            Assert.Equal(QuicConnectionPhase.Draining, owner.Runtime.Phase);
            Assert.NotNull(owner.Runtime.TimerState.GetDueTicks(QuicConnectionTimerKind.DrainLifetime));
        });
    }
}
