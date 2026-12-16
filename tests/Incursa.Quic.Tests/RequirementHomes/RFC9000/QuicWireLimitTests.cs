// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers.Binary;

namespace Incursa.Quic.Tests;

public sealed class QuicWireLimitTests
{
    [Fact]
    [Requirement("REQ-QUIC-RFC9000-S19P11-0005")]
    [Requirement("REQ-QUIC-RFC9000-S19P14-0008")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void CountCeilings()
    {
        const ulong limit = 1UL << 60;
        byte[] wire = new byte[9];
        byte[] encoded = new byte[9];
        foreach (bool bidi in new[] { false, true })
        {
            for (ulong value = limit - 32; value <= limit + 32; value++)
            {
                bool valid = value <= limit;
                BinaryPrimitives.WriteUInt64BigEndian(wire.AsSpan(1), value | (3UL << 62));
                wire[0] = bidi ? (byte)0x12 : (byte)0x13;
                Assert.Equal(valid, QuicFrameCodec.TryFormatMaxStreamsFrame(new(bidi, value), encoded, out int written));
                Assert.Equal(valid, QuicFrameCodec.TryParseMaxStreamsFrame(wire, out var max, out int read));
                Assert.Equal(valid ? 9 : 0, written);
                Assert.Equal(written, read);
                if (valid)
                {
                    Assert.Equal(wire, encoded);
                    Assert.Equal(value, max.MaximumStreams);
                    Assert.Equal(bidi, max.IsBidirectional);
                }

                wire[0] = bidi ? (byte)0x16 : (byte)0x17;
                Assert.Equal(valid, QuicFrameCodec.TryFormatStreamsBlockedFrame(new(bidi, value), encoded, out written));
                Assert.Equal(valid, QuicFrameCodec.TryParseStreamsBlockedFrame(wire, out var blocked, out read));
                Assert.Equal(valid ? 9 : 0, written);
                Assert.Equal(written, read);
                if (valid)
                {
                    Assert.Equal(wire, encoded);
                    Assert.Equal(value, blocked.MaximumStreams);
                    Assert.Equal(bidi, blocked.IsBidirectional);
                }
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-RFC9000-S19P6-0010")]
    [Requirement("REQ-QUIC-RFC9000-S19P8-0019")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void OffsetCeilings()
    {
        const ulong limit = (1UL << 62) - 1;
        byte[] data = new byte[32];
        byte[] encoded = new byte[64];
        for (int gap = 0; gap <= 31; gap++)
        {
            ulong offset = limit - (ulong)gap;
            for (int length = 0; length <= data.Length; length++)
            {
                bool valid = length <= gap;
                var payload = data.AsSpan(0, length);
                byte[] wire = new byte[11 + length];
                BinaryPrimitives.WriteUInt64BigEndian(wire.AsSpan(2), offset | (3UL << 62));
                wire[10] = (byte)length;
                wire[1] = 0x06;
                Assert.Equal(valid, QuicFrameCodec.TryFormatCryptoFrame(new(offset, payload), encoded, out int written));
                Assert.Equal(valid, QuicFrameCodec.TryParseCryptoFrame(wire.AsSpan(1), out var crypto, out int read));
                Assert.Equal(valid ? 10 + length : 0, written);
                Assert.Equal(written, read);
                if (valid)
                {
                    Assert.Equal(wire[1..], encoded[..written]);
                    Assert.Equal(offset, crypto.Offset);
                }

                wire[0] = 0x0F;
                wire[1] = 4;
                Assert.Equal(valid, QuicFrameCodec.TryFormatStreamFrame(0x0F, 4, offset, payload, encoded, out written));
                Assert.Equal(valid, QuicStreamParser.TryParseStreamFrame(wire, out var stream));
                Assert.Equal(valid ? wire.Length : 0, written);
                if (valid)
                {
                    Assert.Equal(wire, encoded[..written]);
                    Assert.Equal(offset, stream.Offset);
                    Assert.Equal(written, stream.ConsumedLength);
                }
            }
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-RFC9000-1291")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void OpeningCredit()
    {
        foreach (bool bidi in new[] { false, true })
        {
            var state = QuicConnectionStreamStateTestHelpers.CreateState(
                peerBidirectionalStreamLimit: 0, peerUnidirectionalStreamLimit: 0);
            Assert.False(state.TryOpenLocalStream(bidi, out _, out var blocked));
            Assert.Equal(0UL, blocked.MaximumStreams);
            Assert.Equal(bidi, blocked.IsBidirectional);
            Assert.True(state.TryApplyMaxStreamsFrame(new(!bidi, 1)));
            Assert.False(state.TryOpenLocalStream(bidi, out _, out _));
            Assert.True(state.TryApplyMaxStreamsFrame(new(bidi, 1)));
            Assert.True(state.TryOpenLocalStream(bidi, out var id, out _));
            Assert.Equal(bidi ? 0UL : 2UL, id.Value);
            Assert.False(state.TryApplyMaxStreamsFrame(new(bidi, 0)));
            Assert.False(state.TryApplyMaxStreamsFrame(new(bidi, 1)));
            Assert.False(state.TryOpenLocalStream(bidi, out _, out blocked));
            Assert.Equal(1UL, blocked.MaximumStreams);
        }
    }
}
