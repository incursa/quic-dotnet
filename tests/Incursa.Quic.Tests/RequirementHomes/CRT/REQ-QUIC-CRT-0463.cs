// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using static Incursa.Quic.Tests.QuicStreamLifecycleTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0463
{
    private static QuicConnectionRuntime Confirmed()
    {
        var runtime = Create();
        QuicPostHandshakeTicketTestSupport.ReceiveProtectedHandshakeDonePacket(runtime, 20);
        Assert.True(runtime.HandshakeConfirmed);
        return runtime;
    }

    private static void Reject(byte[] invalid, ulong type, QuicTransportErrorCode error = QuicTransportErrorCode.FrameEncodingError)
    {
        using var runtime = Confirmed();
        // Prefix enough bytes for header protection without padding the missing fields at the end.
        var result = Receive(runtime, [.. new byte[32], 1, .. invalid]);
        Assert.True(runtime.TerminalState.HasValue, $"Expected a close for {Convert.ToHexString(invalid)}.");
        AssertClose(runtime, type, error);
        Assert.Equal(QuicConnectionPhase.Closing, runtime.Phase);
        var reply = Assert.Single(result.Effects.OfType<QuicConnectionSendDatagramEffect>());
        var payload = QuicS13AckPiggybackTestSupport.OpenOutgoingApplicationPayload(runtime, reply);
        Assert.True(QuicFrameCodec.TryParseConnectionCloseFrame(payload, out var close, out int length));
        Assert.Equal(payload.Length, length);
        Assert.True(close.HasTriggeringFrameType);
        Assert.Equal((ulong)error, close.ErrorCode);
        Assert.Equal(type, close.TriggeringFrameType);
        Assert.Equal(0UL, runtime.StreamRegistry.Bookkeeping.ConnectionAccountedBytesReceived);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0463")]
    [Requirement("REQ-QUIC-CRT-0472")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void TruncatedControl()
    {
        byte[][] frames =
        [
            [4, 1, 0x40, 5, 4],
            [5, 1, 0x40, 5],
            [0x10, 0x80, 0, 0, 64],
            [0x11, 1, 0x40, 64],
            [0x12, 0x40, 5],
            [0x13, 0x40, 5],
            [0x14, 0x40, 5],
            [0x15, 1, 0x40, 8],
            [0x16, 0x40, 4],
            [0x17, 0x40, 4],
        ];
        foreach (var frame in frames)
        {
            for (int length = 1; length < frame.Length; length++)
            {
                Reject(frame[..length], frame[0]);
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0465")]
    [Requirement("REQ-QUIC-CRT-0471")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void TruncatedBodies()
    {
        byte[][] bodies =
        [
            [0x02, 0, 0, 1, 0],
            [0x03, 0, 0, 0, 0, 0, 0],
            [0x06, 0, 3, 1, 2],
            [0x07, 4, 1],
            [0x0A, 1, 3, 0, 1],
            [0x0F, 1, 0x40],
            [0x18, 1, 0, 1, 7, .. new byte[15]],
            [0x19, 0x80, 0],
            [0x1A, .. new byte[7]],
            [0x1B, .. new byte[7]],
            [0x1C, 0, 1, 2, 9],
            [0x1D, 0, 1],
            [0x31, 4, 3],
        ];
        foreach (var frame in bodies)
        {
            Reject(frame, frame[0]);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0464")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void IncompleteType()
    {
        foreach (int width in new[] { 2, 4, 8 })
        {
            var bytes = QuicVarintTestData.EncodeWithLength(1, width);
            for (int n = 1; n < width; n++)
            {
                Reject(bytes[..n], 0);
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0466")]
    [Requirement("REQ-QUIC-RFC9000-S12P4-0021")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void OverlongType()
    {
        foreach (int width in new[] { 2, 4, 8 })
        {
            foreach (ulong type in new ulong[] { 0, 1, 4, 0x0B, 0x12, 0x1A, 0x1D, 0x31 })
            {
                Reject([.. QuicVarintTestData.EncodeWithLength(type, width), 1, 0, 0], type,
                    QuicTransportErrorCode.ProtocolViolation);
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0468")]
    [Requirement("REQ-QUIC-RFC9000-S12P4-0017")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void UnknownType()
    {
        foreach (var (value, width) in new (ulong, int)[]
        {
            (0x1F, 1), (0x20, 1), (0x3F, 1), (0x40, 2), (0x3FFF, 2),
            (0x4000, 4), (1UL << 30, 8), ((1UL << 62) - 1, 8), (0x1F, 8),
        })
        {
            Reject(QuicVarintTestData.EncodeWithLength(value, width), value);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0467")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void WideFields()
    {
        foreach (int width in new[] { 2, 4, 8 })
        {
            using var runtime = Confirmed();
            byte[] wide = QuicVarintTestData.EncodeWithLength(1, width);
            Receive(runtime, [0x0A, .. wide, .. wide, 9, 0x10, .. QuicVarintTestData.EncodeWithLength(96, width)]);
            Assert.Null(runtime.TerminalState);
            var state = runtime.StreamRegistry.Bookkeeping;
            Assert.Equal(96UL, state.ConnectionSendLimit);
            Assert.True(state.TryGetStreamSnapshot(1, out var snapshot));
            Assert.Equal(1UL, snapshot.UniqueBytesReceived);
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0469")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void FatalPrefix()
    {
        byte[][] invalid = [[0x1F], [0x19, 9], [0x04, 2, 0, 1], [5, 3, 8]];
        foreach (var prefix in invalid)
        {
            using var runtime = Confirmed();
            var state = runtime.StreamRegistry.Bookkeeping;
            var limit = state.ConnectionSendLimit;
            Receive(runtime, [.. prefix, 0x10, 0x40, 96, 0x15, 1, 8]);
            Assert.Equal(QuicConnectionPhase.Closing, runtime.Phase);
            Assert.Equal(limit, state.ConnectionSendLimit);
            Assert.False(state.TryGetStreamSnapshot(1, out _));
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0470")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Authentication()
    {
        using var runtime = Confirmed();
        var packet = Protect(runtime, [1, 0, 0, 0x1F]);
        packet[^1] ^= 1;
        runtime.Transition(new QuicConnectionPacketReceivedEvent(30, runtime.ActivePath!.Value.Identity, packet), 30);
        Assert.Null(runtime.TerminalState);
        Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0473")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Duplicates()
    {
        using var runtime = Confirmed();
        var accepted = Protect(runtime, [1, 0, 0, 0]);
        var duplicate = Protect(runtime, [1, 0, 0, 0x1F]);
        var path = runtime.ActivePath!.Value.Identity;
        runtime.Transition(new QuicConnectionPacketReceivedEvent(30, path, accepted), 30);
        var replay = runtime.Transition(new QuicConnectionPacketReceivedEvent(31, path, duplicate), 31);
        Assert.Empty(replay.Effects.OfType<QuicConnectionSendDatagramEffect>());
        Assert.Null(runtime.TerminalState);
    }

    private static byte[] Protect(QuicConnectionRuntime runtime, byte[] data)
    {
        QuicHandshakeFlowCoordinator sender = new(new byte[] { 0x0A, 0x0B, 0x0C });
        sender.ContinueApplicationSequence(runtime);
        Assert.True(sender.TryBuildProtectedApplicationDataPacket(
            data, runtime.TlsState.OneRttOpenPacketProtectionMaterial!.Value, out byte[] packet));
        return packet;
    }
}
