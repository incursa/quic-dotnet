// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace Incursa.Quic;

/// <summary>Hands individual measurements to listeners after synchronous connection reduction.</summary>
internal sealed class QuicMetricDelivery : IThreadPoolWorkItem
{
    // A slow listener cannot pin an unbounded number of timestamped observations.
    internal const int Capacity = 1024;
    private const int InitialBatchSize = 8;
    private readonly ConcurrentQueue<Batch> pending = new();
    private int retained;
    private int scheduled;
    private long omitted;
    private static long totalOmitted;

    // Only the synchronous reducer is in scope. Never carry this state over an await
    // or flow it into application continuations via ExecutionContext.
    [ThreadStatic]
    private static Recording current;

    internal long Omitted => Interlocked.Read(ref omitted);

    internal int Retained => Volatile.Read(ref retained);

    internal static long TotalOmitted => Interlocked.Read(ref totalOmitted);

    internal static Scope Enter(QuicConnectionRuntime runtime) => new(runtime);

    internal readonly ref struct Scope
    {
        private readonly Recording previous;
        private readonly bool changed;

        internal Scope(QuicConnectionRuntime runtime)
        {
            previous = current;
            changed = !ReferenceEquals(current.Owner, runtime);
            if (changed)
            {
                BeginRecording(runtime);
            }
        }

        private static void BeginRecording(QuicConnectionRuntime runtime)
            => current = new Recording { Owner = runtime };

        private static void EndRecording(in Recording previous)
        {
            Recording finished = current;
            current = previous;
            finished.Publish();
        }

        public void Dispose()
        {
            if (changed)
            {
                EndRecording(in previous);
            }
        }
    }

    private struct Recording
    {
        internal QuicConnectionRuntime? Owner;
        private QuicMetricDelivery? delivery;
        private Sample[]? samples;
        private int count;

        internal void Capture(in Sample sample)
        {
            delivery ??= Owner!.GetMetricDelivery();
            if (Interlocked.Increment(ref delivery.retained) > Capacity)
            {
                Interlocked.Decrement(ref delivery.retained);
                Interlocked.Increment(ref delivery.omitted);
                Interlocked.Increment(ref totalOmitted);
                return;
            }

            samples ??= ArrayPool<Sample>.Shared.Rent(InitialBatchSize);
            if (count == samples.Length)
            {
                Sample[] larger = ArrayPool<Sample>.Shared.Rent(count * 2);
                samples.CopyTo(larger, 0);
                ArrayPool<Sample>.Shared.Return(samples, clearArray: true);
                samples = larger;
            }

            samples[count++] = sample;
        }

        internal readonly void Publish()
        {
            if (samples is not null)
            {
                delivery!.Post(new Batch(samples, count));
            }
        }
    }

    private readonly record struct Batch(Sample[] Items, int Count);

    // The tag sets built by QuicMetrics are small value snapshots. No connection,
    // packet lease, listener delegate or caller buffer travels with a measurement.
    private readonly struct Sample(Instrument instrument, long integer, double number, TagList tags)
    {
        internal void Deliver()
        {
            switch (instrument)
            {
                case Counter<long> counter:
                    counter.Add(integer, in tags);
                    break;
                case UpDownCounter<long> active:
                    active.Add(integer, in tags);
                    break;
                case Histogram<long> histogram:
                    histogram.Record(integer, in tags);
                    break;
                case Histogram<double> duration:
                    duration.Record(number, in tags);
                    break;
            }
        }
    }

    internal static void Add(Counter<long> instrument, long value, in TagList tags)
    {
        if (current.Owner is null)
        {
            instrument.Add(value, in tags);
        }
        else if (instrument.Enabled)
        {
            current.Capture(new Sample(instrument, value, 0, tags));
        }
    }

    internal static void Add(UpDownCounter<long> instrument, long value, in TagList tags)
    {
        if (current.Owner is null)
        {
            instrument.Add(value, in tags);
        }
        else if (instrument.Enabled)
        {
            current.Capture(new Sample(instrument, value, 0, tags));
        }
    }

    internal static void Record(Histogram<long> instrument, long value, in TagList tags)
    {
        if (current.Owner is null)
        {
            instrument.Record(value, in tags);
        }
        else if (instrument.Enabled)
        {
            current.Capture(new Sample(instrument, value, 0, tags));
        }
    }

    internal static void Record(Histogram<double> instrument, double value, in TagList tags)
    {
        if (current.Owner is null)
        {
            instrument.Record(value, in tags);
        }
        else if (instrument.Enabled)
        {
            current.Capture(new Sample(instrument, 0, value, tags));
        }
    }

    private void Post(Batch batch)
    {
        pending.Enqueue(batch);
        if (Interlocked.Exchange(ref scheduled, 1) == 0)
        {
            ThreadPool.UnsafeQueueUserWorkItem(this, preferLocal: false);
        }
    }

    void IThreadPoolWorkItem.Execute()
    {
        do
        {
            while (pending.TryDequeue(out Batch batch))
            {
                for (int i = 0; i < batch.Count; i++)
                {
                    try
                    {
                        batch.Items[i].Deliver();
                    }
                    catch (Exception)
                    {
                        // A listener cannot invalidate the committed turn or cancel later observations.
                    }
                }

                ArrayPool<Sample>.Shared.Return(batch.Items, clearArray: true);
                Interlocked.Add(ref retained, -batch.Count);
            }

            // A producer racing our final dequeue may have relied on this worker.
            Interlocked.Exchange(ref scheduled, 0);
        }
        while (!pending.IsEmpty && Interlocked.Exchange(ref scheduled, 1) == 0);
    }
}

internal sealed partial class QuicConnectionRuntime
{
    private QuicMetricDelivery? metricDelivery;

    internal QuicMetricDelivery? MetricDelivery => Volatile.Read(ref metricDelivery);

    internal QuicMetricDelivery GetMetricDelivery()
    {
        if (MetricDelivery is { } delivery)
        {
            return delivery;
        }

        var created = new QuicMetricDelivery();
        return Interlocked.CompareExchange(ref metricDelivery, created, null) ?? created;
    }
}
