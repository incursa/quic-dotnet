// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Concurrent;

namespace Incursa.Quic;

/// <summary>Delivers diagnostic snapshots without retaining the runtime or its packet leases.</summary>
internal sealed class QuicHostedDiagnostics(IQuicDiagnosticsSink sink) : IThreadPoolWorkItem
{
    internal const int Capacity = 256;
    private readonly ConcurrentQueue<QuicConnectionEmitDiagnosticEffect> pending = new();
    private int count;
    private int scheduled;
    private long omitted;

    internal long Omitted => Interlocked.Read(ref omitted);

    internal void Post(QuicConnectionEmitDiagnosticEffect effect)
    {
        if (Interlocked.Increment(ref count) > Capacity)
        {
            Interlocked.Decrement(ref count);
            Interlocked.Increment(ref omitted);
            return;
        }

        pending.Enqueue(effect);
        if (Interlocked.Exchange(ref scheduled, 1) == 0)
        {
            ThreadPool.UnsafeQueueUserWorkItem(this, preferLocal: false);
        }
    }

    void IThreadPoolWorkItem.Execute()
    {
        do
        {
            while (pending.TryDequeue(out var effect))
            {
                Interlocked.Decrement(ref count);
                Deliver(sink, effect.Diagnostic);
            }

            // A producer may have observed the previous claim after our last dequeue.
            // Either reclaim the drain or leave the new worker as the sole reader.
            Interlocked.Exchange(ref scheduled, 0);
        }
        while (!pending.IsEmpty && Interlocked.Exchange(ref scheduled, 1) == 0);
    }

    internal static void Deliver(IQuicDiagnosticsSink sink, QuicDiagnosticEvent diagnostic)
    {
        try
        {
            sink.Emit(diagnostic);
        }
        catch (Exception)
        {
            // A sink observes an already committed transition and cannot fail the transport.
        }
    }
}

internal sealed partial class QuicConnectionRuntime
{
    private QuicHostedDiagnostics? hostedDiagnostics;

    internal long OmittedDiagnosticCount => hostedDiagnostics?.Omitted ?? 0;
    internal long? OmittedTlsObservationCount => tlsObservations?.Omitted;

    internal void PublishTlsObservations(ulong sequence)
        => tlsObservations?.Publish(sequence);

    private void AppendStreamCapacityEffect(
        int bidirectionalIncrement,
        int unidirectionalIncrement,
        ref QuicConnectionEffectAccumulator effects)
    {
        if ((bidirectionalIncrement != 0 || unidirectionalIncrement != 0)
            && streamCapacityObserver is { } observer)
        {
            effects.Add(new QuicConnectionStreamCapacityEffect(
                observer, bidirectionalIncrement, unidirectionalIncrement));
        }
    }

    internal void DispatchObserverEffect(QuicConnectionEffect effect)
    {
        switch (effect)
        {
            case QuicConnectionEmitDiagnosticEffect diagnostic:
                (hostedDiagnostics ??= new QuicHostedDiagnostics(diagnosticsState.Sink)).Post(diagnostic);
                break;
            case QuicConnectionStreamCapacityEffect capacity:
                capacity.Dispatch();
                break;
        }
    }

    private QuicConnectionTransitionResult FinishManualTransition(QuicConnectionTransitionResult result)
    {
        result = CompleteManualHandshakeAndClose(result);
        PublishTlsObservations(result.Sequence);
        if (diagnosticsEnabled || streamCapacityObserver is not null)
        {
            for (int index = 0; index < result.EffectCount; index++)
            {
                switch (result.GetEffect(index))
                {
                    case QuicConnectionEmitDiagnosticEffect diagnostic:
                        QuicHostedDiagnostics.Deliver(diagnosticsState.Sink, diagnostic.Diagnostic);
                        break;
                    case QuicConnectionStreamCapacityEffect capacity:
                        capacity.Dispatch();
                        break;
                }
            }
        }

        return result;
    }
}
