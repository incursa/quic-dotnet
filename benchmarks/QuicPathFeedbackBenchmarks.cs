// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measures endpoint attribution and QUIC quote matching for path size reports.</summary>
[MemoryDiagnoser]
public class QuicPathFeedbackBenchmarks
{
    private static readonly byte[] Destination = [1, 2, 3, 4, 5, 6, 7, 8];
    private static readonly byte[] Source = [9, 10, 11, 12];
    private static readonly byte[] Match = [0x5F, .. Destination, 0x41, 0x42];
    private static readonly byte[] Other = [0x5F, 1, 2, 3, 4, 5, 6, 7, 9, 0x41, 0x42];
    private static readonly byte[] Initial =
        [0xC0, 0, 0, 0, 1, 8, .. Destination, 4, .. Source, 0, 2, 1, 2];

    private readonly QuicConnectionPathIdentity path = new("2001:db8::1", "2001:db8::2", 443, 50000);

    /// <summary>Check the two endpoints before accepting a quote.</summary>
    [Benchmark]
    public bool Endpoints() => QuicPathFeedback.HasEndpoints(path);

    /// <summary>Match the complete ID without interpreting header-protected fields.</summary>
    [Benchmark]
    public bool ShortHeader() => Matches(Match);

    /// <summary>Reject a quote with the same prefix and a different final ID byte.</summary>
    [Benchmark]
    public bool DifferentConnection() => Matches(Other);

    /// <summary>Reject a quote ending inside the connection ID.</summary>
    [Benchmark]
    public bool Truncated() => Matches(Match.AsSpan(0, Destination.Length));

    /// <summary>Check a long header including both length-prefixed IDs.</summary>
    [Benchmark]
    public bool LongHeader() => Matches(Initial);

    private static bool Matches(ReadOnlySpan<byte> packet)
        => QuicPathFeedback.MatchesQuote(packet, Destination, Source, QuicVersionNegotiation.Version1, false);
}
