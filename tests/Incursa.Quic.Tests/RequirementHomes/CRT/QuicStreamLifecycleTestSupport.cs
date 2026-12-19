// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Tests;

internal static class QuicStreamLifecycleTestSupport
{
    internal const QuicPacketNumberSpace App = QuicPacketNumberSpace.ApplicationData;

    internal static QuicConnectionRuntime Create(ulong credit = 64, List<QuicConnectionSendDatagramEffect>? sent = null)
    {
        var runtime = QuicS13ApplicationSendDelayTestSupport.CreateFinishedClientRuntimeWithValidatedActivePath(
            connectionSendLimit: credit);
        runtime.SetLocalApiEventDispatcher(e =>
        {
            var transition = runtime.Transition(e, 20);
            sent?.AddRange(transition.Effects.OfType<QuicConnectionSendDatagramEffect>());
            return true;
        });
        foreach (var key in runtime.SendRuntime.SentPackets.Keys.ToArray())
        {
            runtime.SendRuntime.TryAcknowledgePacket(key.PacketNumberSpace, key.PacketNumber);
        }

        return runtime;
    }

    internal static void AcknowledgeStreamPackets(QuicConnectionRuntime runtime, QuicStream stream)
    {
        var numbers = runtime.SendRuntime.SentPackets.Values
            .Where(packet => packet.PacketNumberSpace == App && packet.StreamId == (ulong)stream.Id)
            .Select(packet => packet.PacketNumber)
            .Order().ToArray();
        Assert.NotEmpty(numbers);
        for (int i = 0; i < numbers.Length; i++)
        {
            _ = QuicS13AckPiggybackTestSupport.ReceiveOneRttAckOnly(runtime, 200 + i, (ulong)i + 1, numbers[i]);
            Assert.Null(runtime.TerminalState);
        }
    }

    internal static byte[] Stop(ulong id, ulong code = 55) => QuicFrameTestData.BuildStopSendingFrame(new(id, code));

    internal static byte[] Credit(ulong id, ulong value = 0) => QuicFrameTestData.BuildMaxStreamDataFrame(new(id, value));

    internal static QuicConnectionTransitionResult Receive(QuicConnectionRuntime runtime, byte[] data, long ticks = 100)
        => QuicStreamControlFrameTestSupport.ReceiveProtectedApplicationPayload(runtime, data, ticks);

    internal static QuicResetStreamFrame[] Resets(QuicConnectionRuntime runtime, QuicConnectionTransitionResult result)
    {
        List<QuicResetStreamFrame> resets = [];
        foreach (var effect in result.Effects.OfType<QuicConnectionSendDatagramEffect>())
        {
            if (QuicStreamControlFrameTestSupport.TryFindProtectedResetStreamFrame(runtime, [effect], out var reset))
            {
                resets.Add(reset);
            }
        }

        return resets.ToArray();
    }

    internal static void AssertClose(QuicConnectionRuntime runtime, ulong type, QuicTransportErrorCode error)
    {
        Assert.Equal(error, runtime.TerminalState?.Close.TransportErrorCode);
        Assert.Equal(type, runtime.TerminalState?.Close.TriggeringFrameType);
    }

    internal static void Block(QuicConnectionRuntime runtime)
    {
        var sender = runtime.SendRuntime;
        sender.TrackSentPacket(new(App, 41, sender.FlowController.CongestionControlState.CongestionWindowBytes,
            10, Retransmittable: false));
    }

    internal static QuicConnectionTransitionResult Resume(QuicConnectionRuntime runtime)
    {
        // ACK the single packet occupying the congestion window through normal receive processing.
        return Receive(runtime, [0x02, 41, 0, 0, 0], 500);
    }

    internal static void TrackData(QuicConnectionRuntime runtime, ulong id, ulong number)
    {
        byte[] bytes = QuicStreamTestData.BuildStreamFrame(0x0A, id, [8, 9]);
        runtime.SendRuntime.TrackSentPacket(new(App, number, 90, 10, StreamId: id, PlaintextPayload: bytes));
    }

    internal static async Task AssertNoDuplicate(QuicConnectionRuntime runtime)
    {
        using var wait = new CancellationTokenSource();
        var second = runtime.TryAcceptInboundStreamAsync(wait.Token);
        Assert.False(second.IsCompleted);
        await wait.CancelAsync();
        Assert.Null(await second);
    }
}
