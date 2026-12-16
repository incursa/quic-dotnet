// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Threading.Channels;

namespace Incursa.Quic.Tests;

internal sealed class QuicOwnerReplay : IAsyncDisposable
{
    private readonly FakeMonotonicClock clock = new(1_000);
    private readonly QuicConnectionRuntimeShard? shard;
    private readonly QuicConnectionHandle handle = new(1);
    private readonly Channel<QuicConnectionEffect[]> turns = Channel.CreateUnbounded<QuicConnectionEffect[]>();
    private readonly List<object> trace = [];
    private readonly List<QuicConnectionEffect> effects = [];
    private readonly CancellationTokenSource stop = new();
    private readonly Task pump;
    private int remaining;
    private byte[]? challenge;

    private QuicOwnerReplay(bool shared, ulong credit)
    {
        Runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(
            clock, connectionSendLimit: credit);
        QuicPostHandshakeTicketTestSupport.ReceiveProtectedHandshakeDonePacket(Runtime, Now);
        Assert.True(Runtime.HandshakeConfirmed);
        if (shared)
        {
            shard = new QuicConnectionRuntimeShard(0, clock);
            Runtime.SetLocalApiEventDispatcher(Post);
            pump = shard.RunAsync((_, turn) => Observe(turn), (_, effect) => Capture(effect), cancellationToken: stop.Token);
        }
        else
        {
            pump = Runtime.RunAsync(Observe, Capture, stop.Token);
        }
    }

    internal QuicConnectionRuntime Runtime { get; }

    internal long Now => clock.Ticks;

    internal QuicConnectionPathIdentity Active => Runtime.ActivePath!.Value.Identity;

    internal static async Task Compare(Func<QuicOwnerReplay, Task> scenario, ulong credit = 64)
    {
        await using var reader = new QuicOwnerReplay(false, credit);
        await using var shard = new QuicOwnerReplay(true, credit);
        await scenario(reader);
        await scenario(shard);
        await reader.Finish();
        await shard.Finish();
        Assert.NotEmpty(reader.trace);
        Assert.Equal(reader.trace, shard.trace);
    }

    private async Task Finish()
    {
        await stop.CancelAsync();
        await pump.WaitAsync(TimeSpan.FromSeconds(5));
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await Finish();
        }
        finally
        {
            if (shard is not null)
            {
                await shard.DisposeAsync();
            }

            await Runtime.DisposeAsync();
            stop.Dispose();
        }
    }

    internal void Advance(long ticks) => clock.Advance(ticks);

    internal QuicConnectionPacketReceivedEvent Protect(byte[] bytes, QuicConnectionPathIdentity? path = null)
    {
        QuicHandshakeFlowCoordinator sender = new(new byte[] { 0x0A, 0x0B, 0x0C });
        sender.ContinueApplicationSequence(Runtime);
        Assert.True(sender.TryBuildProtectedApplicationDataPacket(
            bytes, Runtime.TlsState.OneRttOpenPacketProtectionMaterial!.Value, out byte[] packet));
        return new QuicConnectionPacketReceivedEvent(Now, path ?? Active, packet);
    }

    internal async Task<QuicConnectionEffect[]> Expire(QuicConnectionTimerKind timer)
    {
        var timers = Runtime.TimerState;
        long deadline = timers.GetDueTicks(timer)!.Value;
        var input = new QuicConnectionTimerExpiredEvent(deadline, timer, timers.GetGeneration(timer));
        Advance(deadline - Now);
        // The shard posts its own due events. Only the dedicated reader needs a timer source.
        return shard is null ? await Step(input) : await ObserveNext();
    }

    internal async Task<QuicConnectionEffect[]> Step(QuicConnectionEvent input)
    {
        Assert.True(Post(input));
        return await ObserveNext();
    }

    internal async Task<QuicConnectionEffect[]> ObserveNext()
    {
        Task<QuicConnectionEffect[]> turn = turns.Reader.ReadAsync().AsTask();
        if (await Task.WhenAny(turn, pump).WaitAsync(TimeSpan.FromSeconds(5)) == pump)
        {
            await pump;
            throw new InvalidOperationException("The owner stopped before completing a turn.");
        }

        return await turn;
    }

    private bool Post(QuicConnectionEvent input)
    {
        if (shard is null)
        {
            return input switch
            {
                QuicConnectionPacketReceivedEvent packet => Runtime.TryPostNetworkEvent(packet),
                QuicConnectionTimerExpiredEvent timer => Runtime.TryPostTimerEvent(timer),
                _ => Runtime.TryPostLocalApiEvent(input),
            };
        }

        return input switch
        {
            QuicConnectionPacketReceivedEvent packet =>
                shard.TryPostPacketReceived(handle, Runtime, new(packet), null, default),
            QuicConnectionStreamActionEvent { ActionKind: QuicConnectionStreamActionKind.Open } open =>
                shard.TryPostStreamOpen(handle, Runtime, open.RequestId, open.StreamType!.Value),
            QuicConnectionStreamActionEvent { ActionKind: QuicConnectionStreamActionKind.Write or QuicConnectionStreamActionKind.Finish } write =>
                shard.TryPostStreamWrite(handle, Runtime, write.RequestId, write.ActionKind,
                    write.StreamId!.Value, write.StreamData, write.StreamDataSuffix),
            _ => shard.TryPost(handle, Runtime, input),
        };
    }

    private void Observe(QuicConnectionTransitionResult result)
    {
        trace.Add((result.Sequence, result.ObservedAtTicks, result.EventKind,
            result.PreviousPhase, result.CurrentPhase, result.StateChanged, result.EffectCount));
        remaining = result.EffectCount;
        if (remaining == 0)
        {
            Publish();
        }
    }

    private void Capture(QuicConnectionEffect effect)
    {
        // The close reply can be handed off before the reader reports entry into Draining.
        effects.Add(effect is QuicConnectionSendDatagramEffect send
            ? send with { Datagram = send.Datagram.ToArray() }
            : effect);
        if (remaining > 0 && --remaining == 0)
        {
            Publish();
        }
    }

    private void Publish()
    {
        foreach (var effect in effects)
        {
            trace.Add(effect switch
            {
                QuicConnectionSendDatagramEffect send => Describe(send),
                QuicConnectionRegisterStatelessResetTokenEffect token =>
                    (token.Kind, token.ConnectionId, Convert.ToHexString(token.Token.Span)),
                QuicConnectionRegisterConnectionIdRouteEffect route =>
                    (route.Kind, route.ConnectionId, Convert.ToHexString(route.ConnectionIdBytes.Span)),
                QuicConnectionRetireConnectionIdRouteEffect route =>
                    (route.Kind, route.ConnectionId, Convert.ToHexString(route.ConnectionIdBytes.Span)),
                _ => (object)effect,
            });
        }

        trace.Add((Runtime.ActivePath?.Identity, Runtime.TerminalState, Runtime.StreamRegistry.Count));
        foreach (var kind in Enum.GetValues<QuicConnectionTimerKind>())
        {
            trace.Add((kind, Runtime.TimerState.GetGeneration(kind), Runtime.TimerState.GetDueTicks(kind)));
        }

        var result = effects.ToArray();
        effects.Clear();
        Assert.True(turns.Writer.TryWrite(result));
    }

    private object Describe(QuicConnectionSendDatagramEffect send)
    {
        byte[] bytes = QuicS13AckPiggybackTestSupport.OpenOutgoingApplicationPayload(Runtime, send);
        ulong number = QuicS13AckPiggybackTestSupport.ReadOutgoingApplicationPacketNumber(Runtime, send);
        int start = QuicFrameCodec.TryConsumeAckFrame(bytes, out int ackLength) ? ackLength : 0;
        if (QuicFrameCodec.TryParsePathChallengeFrame(bytes.AsSpan(start), out _, out int length))
        {
            // Each owner chose independent bytes. Assert their binding before normalizing only the nonce.
            var data = bytes.AsSpan(start + length - 8, 8);
            Assert.True(data.SequenceEqual(Runtime.CandidatePaths[send.PathIdentity].Validation.ChallengePayload.Span));
            challenge = data.ToArray();
            data.Clear();
        }

        return (send.Kind, send.PathIdentity, send.EcnMarking, send.Datagram.Length, number, Convert.ToHexString(bytes));
    }

    internal byte[] Echo()
    {
        Assert.NotNull(challenge);
        return QuicFrameTestData.BuildPathResponseFrame(new QuicPathResponseFrame(challenge));
    }
}
