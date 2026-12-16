// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Exercises the two forms of reset token matching without network input.</summary>
[MemoryDiagnoser]
public class QuicResetMatchingBenchmarks
{
    private readonly byte[] key = new byte[32];
    private readonly byte[] token = new byte[16];
    private readonly byte[] datagram = new byte[32];
    private readonly byte[] candidates = new byte[16 * 8];
    private readonly Dictionary<QuicConnectionStatelessResetTokenKey, int> index = [];

    /// <summary>Prepare fixed benchmark data outside the measured operation.</summary>
    [GlobalSetup]
    public void Setup()
    {
        var random = new Random(529);
        random.NextBytes(key);
        random.NextBytes(token);
        random.NextBytes(candidates);
        token.CopyTo(datagram.AsSpan(16));
        token.CopyTo(candidates.AsSpan(candidates.Length - token.Length));
        if (!QuicConnectionStatelessResetTokenKey.TryCreate(key, token, out var entry))
        {
            throw new InvalidOperationException();
        }

        index[entry] = 1;
    }

    /// <summary>Check a full list with a final candidate match.</summary>
    [Benchmark]
    public bool Candidates() => QuicStatelessReset.MatchesAnyStatelessResetToken(datagram, candidates);

    /// <summary>Transform a candidate, select the binding and confirm the full token.</summary>
    [Benchmark]
    public bool Indexed()
        => QuicConnectionStatelessResetTokenKey.TryCreate(key, datagram.AsSpan(16), out var entry)
        && index.ContainsKey(entry)
        && QuicStatelessReset.MatchesAnyStatelessResetToken(datagram, token);
}
