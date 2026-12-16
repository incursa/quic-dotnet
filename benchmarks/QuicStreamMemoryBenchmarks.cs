// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers;
using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measure stream submission for arrays and caller-managed slices.</summary>
[MemoryDiagnoser]
public class QuicStreamMemoryBenchmarks
{
    private readonly ReadOnlyMemory<byte> array = new byte[4096];
    private readonly ReadOnlyMemory<byte> managed = new CustomMemory().Memory;

    /// <summary>Submit a normal array directly.</summary>
    [Benchmark(Baseline = true)]
    public ReadOnlyMemory<byte> ArraySlice() => QuicStreamMemory.ForSubmission(array);

    /// <summary>Materialize a caller-managed slice on the producer.</summary>
    [Benchmark]
    public ReadOnlyMemory<byte> ManagedSlice() => QuicStreamMemory.ForSubmission(managed);

    private sealed class CustomMemory : MemoryManager<byte>
    {
        private readonly byte[] bytes = new byte[4096];

        public override Span<byte> GetSpan() => bytes;

        public override MemoryHandle Pin(int elementIndex = 0) => throw new NotSupportedException();

        public override void Unpin() { }

        protected override void Dispose(bool disposing) { }
    }
}
