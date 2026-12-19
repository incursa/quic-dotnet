// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

internal static class QuicStreamSignals
{
    private static readonly object GracefulClosure = new();

    internal static TaskCompletionSource<object?> GetOrCreateSignal(ref TaskCompletionSource<object?>? slot)
    {
        var current = Volatile.Read(ref slot);
        if (current is not null)
        {
            return current;
        }

        TaskCompletionSource<object?> created = new(TaskCreationOptions.RunContinuationsAsynchronously);
        return Interlocked.CompareExchange(ref slot, created, null) ?? created;
    }

    internal static Task ObserveClosure(ref object? outcome, ref TaskCompletionSource<object?>? slot)
    {
        if (Volatile.Read(ref outcome) is { } completed)
        {
            return completed is Exception error ? Task.FromException(error) : Task.CompletedTask;
        }

        var signal = GetOrCreateSignal(ref slot);
        if (Volatile.Read(ref outcome) is { } published)
        {
            SetClosure(signal, published);
        }

        return signal.Task;
    }

    internal static void PublishClosure(
        ref object? outcome, ref TaskCompletionSource<object?>? slot, Exception? error)
    {
        object result = error ?? GracefulClosure;
        object published = Interlocked.CompareExchange(ref outcome, result, null) ?? result;
        if (Volatile.Read(ref slot) is { } signal)
        {
            SetClosure(signal, published);
        }
    }

    private static void SetClosure(TaskCompletionSource<object?> signal, object published)
    {
        if (published is Exception error)
        {
            signal.TrySetException(error);
        }
        else
        {
            signal.TrySetResult(null);
        }
    }
}
