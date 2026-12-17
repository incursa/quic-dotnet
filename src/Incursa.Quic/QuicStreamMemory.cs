// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers;
using System.Runtime.InteropServices;

namespace Incursa.Quic;

/// <summary>Prevent caller memory accessors from entering stream reduction.</summary>
internal static class QuicStreamMemory
{
    internal static bool HasManager(ReadOnlyMemory<byte> buffer)
        => MemoryMarshal.TryGetMemoryManager<byte, MemoryManager<byte>>(buffer, out _);

    internal static ReadOnlyMemory<byte> ForSubmission(ReadOnlyMemory<byte> buffer)
    {
        if (buffer.IsEmpty)
        {
            return default;
        }

        return HasManager(buffer) ? buffer.ToArray() : buffer;
    }

    internal static QuicOversizedWriteAdmissionResolution ForAdmission(
        ReadOnlyMemory<byte> buffer,
        QuicOversizedWriteAdmissionResolution admission)
    {
        // The multiplexed path retains the entire source for continuation on the owner.
        // Sequential admission lets the producer detach at most one chunk at a time.
        return admission.UseMultiplexedPath && HasManager(buffer)
            ? admission with { AppliedChunkQuantum = QuicOversizedWriteAdmissionPolicy.SingleFragmentChunkQuantum }
            : admission;
    }
}
