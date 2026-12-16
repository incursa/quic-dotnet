// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

/// <summary>Partitions retained STREAM frames before packet protection.</summary>
internal static class QuicRepairPayload
{
    internal static bool TryFilter(
        ReadOnlySpan<byte> payload,
        ulong excluded,
        out byte[] retained,
        out ulong[] streams)
    {
        retained = [];
        streams = [];
        if (!TryCollect(payload, excluded, out byte[] bytes, out ulong[] ids) || ids.Length == 0)
        {
            return false;
        }

        retained = bytes;
        streams = ids;
        return true;
    }

    internal static bool TryPartition(
        ReadOnlySpan<byte> payload,
        int maximumLength,
        out byte[] first,
        out byte[] rest)
    {
        first = [];
        rest = [];
        if (maximumLength <= 0 || !TryCollect(payload, null, out byte[] bytes, out _))
        {
            return false;
        }

        if (bytes.Length <= maximumLength)
        {
            first = bytes;
            return true;
        }

        int boundary = 0;
        while (boundary < bytes.Length
            && QuicStreamParser.TryParseStreamFrame(bytes.AsSpan(boundary), out var frame))
        {
            if (frame.ConsumedLength <= maximumLength - boundary)
            {
                boundary += frame.ConsumedLength;
                continue;
            }

            // Prefer a complete frame boundary over creating an extra partial range.
            if (boundary > 0)
            {
                first = bytes[..boundary];
                rest = bytes[boundary..];
                return true;
            }

            if (!QuicStreamPayloadSizer.TryGetFragmentDataLength(frame, maximumLength, out int take)
                || take <= 0 || take >= frame.StreamDataLength)
            {
                return false;
            }

            byte prefixType = (byte)(frame.FrameType & ~QuicStreamFrameBits.FinBitMask);
            byte suffixType = (byte)(frame.FrameType | QuicStreamFrameBits.OffsetBitMask);
            ulong offset = frame.Offset + (ulong)take;
            if (!QuicStreamPayloadSizer.TryGetOutboundStreamFrameLength(
                    suffixType, frame.StreamId.Value, offset, frame.StreamDataLength - take, out int suffixLength))
            {
                return false;
            }

            byte[] prefix = new byte[maximumLength];
            byte[] suffix = new byte[checked(suffixLength + bytes.Length - frame.ConsumedLength)];
            if (!QuicFrameCodec.TryFormatStreamFrame(
                    prefixType, frame.StreamId.Value, frame.Offset, frame.StreamData[..take], prefix, out int written)
                || !QuicFrameCodec.TryFormatStreamFrame(
                    suffixType, frame.StreamId.Value, offset, frame.StreamData[take..], suffix, out int tail)
                || tail != suffixLength)
            {
                return false;
            }

            bytes.AsSpan(frame.ConsumedLength).CopyTo(suffix.AsSpan(tail));
            first = written == prefix.Length ? prefix : prefix[..written];
            rest = suffix;
            return true;
        }

        return false;
    }

    internal static ulong[] GetStreams(ReadOnlySpan<byte> payload)
    {
        List<ulong> ids = [];
        while (QuicStreamParser.TryParseStreamFrame(payload, out var frame))
        {
            if (!ids.Contains(frame.StreamId.Value))
            {
                ids.Add(frame.StreamId.Value);
            }

            payload = payload[frame.ConsumedLength..];
        }

        return [.. ids];
    }

    private static bool TryCollect(
        ReadOnlySpan<byte> payload,
        ulong? excluded,
        out byte[] result,
        out ulong[] streams)
    {
        result = [];
        streams = [];
        byte[] data = new byte[payload.Length];
        int length = 0;
        while (!payload.IsEmpty)
        {
            if (QuicStreamParser.TryParseStreamFrame(payload, out var frame))
            {
                if (frame.Offset > QuicVariableLengthInteger.MaxValue - (ulong)frame.StreamDataLength)
                {
                    return false;
                }

                if (frame.StreamId.Value != excluded)
                {
                    payload[..frame.ConsumedLength].CopyTo(data.AsSpan(length));
                    length += frame.ConsumedLength;
                }

                payload = payload[frame.ConsumedLength..];
            }
            else if (QuicFrameCodec.TryParsePaddingFrame(payload, out int consumed)
                || QuicFrameCodec.TryConsumeAckFrame(payload, out consumed))
            {
                payload = payload[consumed..];
            }
            else
            {
                return false;
            }
        }

        if (length == 0)
        {
            return false;
        }

        result = length == data.Length ? data : data[..length];
        if (excluded.HasValue)
        {
            streams = GetStreams(result);
        }

        return true;
    }
}
