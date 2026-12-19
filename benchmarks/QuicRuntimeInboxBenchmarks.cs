// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Exercises admission, completion and reclamation of one standalone connection inbox.</summary>
[MemoryDiagnoser]
public class QuicRuntimeInboxBenchmarks
{
    private const int Events = 64;
    private const int Credit = 4096;
    private static readonly QuicConnectionStreamStateOptions Options = new(
        false, Credit, Credit, Events, Events, Events, Events, Events, Events, Events, Events, Events, Events);

    /// <summary>Dispose a runtime without starting a reader.</summary>
    [Benchmark]
    [Arguments(0)]
    [Arguments(Events)]
    public async Task Unstarted(int count)
    {
        await using var runtime = Prepare(count);
    }

    /// <summary>Drain accepted work on a dedicated reader before reclaiming the runtime.</summary>
    [Benchmark]
    [Arguments(0)]
    [Arguments(Events)]
    public async Task Drain(int count)
    {
        await using var runtime = Prepare(count);
        await runtime.RunAsync(cancellationToken: new CancellationToken(canceled: true));
    }

    private static QuicConnectionRuntime Prepare(int count)
    {
        var runtime = new QuicConnectionRuntime(new QuicConnectionStreamState(Options));
        for (int index = 0; index < count; index++)
        {
            if (!runtime.TryPostNetworkEvent(new QuicConnectionFlowControlCreditUpdatedEvent(index)))
            {
                runtime.Dispose();
                throw new InvalidOperationException();
            }
        }

        return runtime;
    }
}
