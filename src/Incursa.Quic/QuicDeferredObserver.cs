// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Concurrent;

namespace Incursa.Quic;

/// <summary>Stage a private notification on the connection owner and dispatch only a committed turn.</summary>
/// <remarks>Capture, publish and stop have one producer. Only the ready queue crosses to the consumer.</remarks>
internal sealed class QuicDeferredObserver<T>(Action<T> observer) : IThreadPoolWorkItem
    where T : struct
{
    internal const int Capacity = 8;
    private readonly T[] staged = new T[Capacity];
    private readonly ConcurrentQueue<T> ready = new();
    private ulong stagedSequence;
    private int stagedCount;
    private int retained;
    private int scheduled;
    private int stopped;
    private long omitted;

    internal long Omitted => Interlocked.Read(ref omitted);
    internal int Retained => Volatile.Read(ref retained);

    internal void Capture(ulong sequence, in T value)
    {
        if (stagedCount != 0 && sequence != stagedSequence)
        {
            DiscardStaged();
        }

        if (Volatile.Read(ref stopped) != 0 || Retained == Capacity)
        {
            Interlocked.Increment(ref omitted);
            return;
        }

        Interlocked.Increment(ref retained);
        stagedSequence = sequence;
        staged[stagedCount++] = value;
    }

    internal void Publish(ulong sequence)
    {
        if (stagedCount == 0)
        {
            return;
        }

        if (sequence != stagedSequence)
        {
            DiscardStaged();
            return;
        }

        // An earlier worker can already be running. Nothing enters its queue before commit.
        for (int index = 0; index < stagedCount; index++)
        {
            ready.Enqueue(staged[index]);
            staged[index] = default;
        }

        stagedCount = 0;
        if (Interlocked.Exchange(ref scheduled, 1) == 0)
        {
            ThreadPool.UnsafeQueueUserWorkItem(this, preferLocal: false);
        }
    }

    internal void Stop()
    {
        Volatile.Write(ref stopped, 1);
        DiscardStaged();
        while (ready.TryDequeue(out _))
        {
            Interlocked.Decrement(ref retained);
            Interlocked.Increment(ref omitted);
        }
    }

    private void DiscardStaged()
    {
        Array.Clear(staged, 0, stagedCount);
        Interlocked.Add(ref retained, -stagedCount);
        Interlocked.Add(ref omitted, stagedCount);
        stagedCount = 0;
    }

    void IThreadPoolWorkItem.Execute()
    {
        do
        {
            while (ready.TryDequeue(out var value))
            {
                Interlocked.Decrement(ref retained);
                if (Volatile.Read(ref stopped) != 0)
                {
                    Interlocked.Increment(ref omitted);
                    continue;
                }

                try
                {
                    observer(value);
                }
                catch (Exception)
                {
                    // A callback cannot alter an already committed transport result.
                }
            }

            Interlocked.Exchange(ref scheduled, 0);
        }
        while (!ready.IsEmpty && Interlocked.Exchange(ref scheduled, 1) == 0);
    }
}
