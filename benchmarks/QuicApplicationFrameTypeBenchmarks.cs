// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measures 1-RTT frame type validation independently of packet decryption.</summary>
[MemoryDiagnoser]
public class QuicApplicationFrameTypeBenchmarks
{
    private readonly byte[] frameTypes = [0x00, 0x01, 0x02, 0x04, 0x0A, 0x0F, 0x10, 0x11, 0x15, 0x1A, 0x30, 0x31];

    /// <summary>Classify common one-byte frame types.</summary>
    [Benchmark(OperationsPerInvoke = 12)]
    public int KnownTypes()
    {
        int accepted = 0;
        for (int i = 0; i < frameTypes.Length; i++)
        {
            if (QuicPacketFrameLegality.ValidateOneRttFrameType(frameTypes.AsSpan(i), out _) == QuicTransportErrorCode.NoError)
            {
                accepted++;
            }
        }

        return accepted;
    }

    /// <summary>Recover the complete type value for transport errors.</summary>
    [Benchmark]
    public ulong UnknownType()
    {
        QuicPacketFrameLegality.ValidateOneRttFrameType([0xC0, 0, 0, 1, 0, 0, 0, 1], out ulong type);
        return type;
    }
}
