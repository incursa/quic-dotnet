// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using BenchmarkDotNet.Attributes;

namespace Incursa.Quic.Benchmarks;

/// <summary>Measure effect production separately from consumer scheduling and delivery.</summary>
[MemoryDiagnoser]
public class QuicObserverBenchmarks
{
    private readonly QuicConnectionDiagnosticsState enabled = new(new EnabledSink());
    private readonly QuicConnectionDiagnosticsState disabled = new(null);
    private readonly QuicDeferredObserver<int> notifications = new(static _ => { });
    private ulong sequence;
    private readonly QuicDiagnosticEvent diagnostic = new("connection.runtime.path", "classified", "address");

    /// <summary>Capture one diagnostic on an enabled connection.</summary>
    [Benchmark]
    public int Enabled()
    {
        QuicConnectionEffectAccumulator effects = default;
        enabled.EmitDiagnostic(ref effects, diagnostic);
        return effects.Count;
    }

    /// <summary>Measure a disabled sink without creating an effect.</summary>
    [Benchmark]
    public int Disabled()
    {
        QuicConnectionEffectAccumulator effects = default;
        disabled.EmitDiagnostic(ref effects, diagnostic);
        return effects.Count;
    }

    /// <summary>Capture direction-specific stream capacity.</summary>
    [Benchmark]
    public int Capacity()
    {
        QuicConnectionEffectAccumulator effects = default;
        effects.Add(new QuicConnectionStreamCapacityEffect(static (_, _) => { }, 1, 1));
        return effects.Count;
    }

    /// <summary>Check a committed turn with no observations for the optional consumer.</summary>
    [Benchmark]
    public int NoPendingNotifications()
    {
        notifications.Publish(sequence);
        return notifications.Retained;
    }

    /// <summary>Capture an integer marker and release an uncommitted prior turn.</summary>
    [Benchmark]
    public int ReplaceAbandonedTurn()
    {
        notifications.Capture(++sequence, 1);
        return notifications.Retained;
    }

    private sealed class EnabledSink : IQuicDiagnosticsSink
    {
        public bool IsEnabled => true;

        public void Emit(QuicDiagnosticEvent diagnosticEvent)
            => throw new InvalidOperationException("Sink delivery must happen after reduction.");
    }
}
