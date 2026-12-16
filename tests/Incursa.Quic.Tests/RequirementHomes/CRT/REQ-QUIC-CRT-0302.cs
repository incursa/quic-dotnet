// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0302
{
    [Fact]
    [Requirement("REQ-QUIC-CRT-0302")]
    [Requirement("REQ-QUIC-CRT-0303")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void DelayParameterBounds()
    {
        Span<byte> buffer = stackalloc byte[32];
        var parameters = new QuicTransportParameters { AckDelayExponent = 20, MaxAckDelay = 16_383 };
        Assert.True(QuicTransportParametersCodec.TryFormatTransportParameters(
            parameters, QuicTransportParameterRole.Client, buffer, out int size));
        Assert.True(QuicTransportParametersCodec.TryParseTransportParameters(
            buffer[..size], QuicTransportParameterRole.Server, out var parsed));
        Assert.Equal(20UL, parsed.AckDelayExponent);
        Assert.Equal(16_383UL, parsed.MaxAckDelay);

        parameters.AckDelayExponent = 21;
        Assert.False(QuicTransportParametersCodec.TryFormatTransportParameters(
            parameters, QuicTransportParameterRole.Client, buffer, out _));
        parameters.AckDelayExponent = 0;
        parameters.MaxAckDelay++;
        Assert.False(QuicTransportParametersCodec.TryFormatTransportParameters(
            parameters, QuicTransportParameterRole.Client, buffer, out _));
        Assert.False(QuicTransportParametersCodec.TryParseTransportParameters(
            [10, 1, 21], QuicTransportParameterRole.Server, out _));
        Assert.False(QuicTransportParametersCodec.TryParseTransportParameters(
            [11, 4, 0x80, 0, 0x40, 0], QuicTransportParameterRole.Client, out _));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0304")]
    [Requirement("REQ-QUIC-CRT-0305")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void DeadlineUsesMilliseconds()
    {
        using var runtime = QuicS13AckPiggybackTestSupport.CreateAckDelayRuntimeWithValidatedActivePath(
            localMaxAckDelayMicros: 12_000);
        Assert.Equal(12UL, runtime.TlsState.LocalTransportParameters!.MaxAckDelay);
        long received = Stopwatch.Frequency;
        _ = QuicS13AckPiggybackTestSupport.ReceiveOneRttPing(runtime, received, packetNumber: 1);
        const QuicConnectionTimerKind kind = QuicConnectionTimerKind.AckDelay;
        long due = received + (12 * Stopwatch.Frequency / 1_000);
        Assert.Equal(due, runtime.TimerState.GetDueTicks(kind));
        ulong generation = runtime.TimerState.GetGeneration(kind);
        var early = runtime.Transition(new QuicConnectionTimerExpiredEvent(due - 1, kind, generation), due - 1);
        Assert.Empty(early.Effects.OfType<QuicConnectionSendDatagramEffect>());
        var sent = runtime.Transition(new QuicConnectionTimerExpiredEvent(due, kind, generation), due);
        var effect = Assert.Single(sent.Effects.OfType<QuicConnectionSendDatagramEffect>());
        byte[] bytes = QuicS13AckPiggybackTestSupport.OpenOutgoingApplicationPayload(runtime, effect);
        Assert.True(QuicFrameCodec.TryParseAckFrame(bytes, out var frame, out _));
        using (frame)
        {
            Assert.Equal(1_500UL, frame.AckDelay);
        }

        Assert.Equal(25_000UL, QuicMaxAckDelayPolicy.ToMicroseconds(null));
        Assert.Equal(0UL, QuicMaxAckDelayPolicy.ToMicroseconds(0));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0305")]
    [Requirement("REQ-QUIC-CRT-0306")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void DelayWireRoundTrip()
    {
        var random = new Random(9000);
        Span<byte> buffer = stackalloc byte[64];
        Assert.Equal(ulong.MaxValue, QuicMaxAckDelayPolicy.DecodeDelay((1UL << 62) - 1, 20));
        Assert.Equal(80UL, QuicMaxAckDelayPolicy.DecodeDelay(10, null));
        for (int i = 0; i < 420; i++)
        {
            int exponent = i % 21;
            ulong delay = (ulong)random.NextInt64(1L << 46);
            var flow = new QuicSenderFlowController { LocalAckDelayExponent = exponent };
            const QuicPacketNumberSpace space = QuicPacketNumberSpace.ApplicationData;
            flow.AckGenerationState.RecordProcessedPacket(space, 10, true, 7);
            Assert.True(flow.TryBuildWireAckFrame(space, delay + 7, out var frame));
            using (frame)
            {
                Assert.True(QuicFrameCodec.TryFormatAckFrame(frame, buffer, out int written));
                Assert.True(QuicFrameCodec.TryParseAckFrame(buffer[..written], out var parsed, out _));
                using (parsed)
                {
                    Assert.Equal(delay >> exponent, parsed.AckDelay);
                    Assert.Equal(delay & (ulong.MaxValue << exponent),
                        QuicMaxAckDelayPolicy.DecodeDelay(parsed.AckDelay, (ulong)exponent));
                }
            }
        }
    }
}
