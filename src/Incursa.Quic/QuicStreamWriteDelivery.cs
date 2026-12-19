// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

// Only this result needs to survive disposal of the public stream while FIN is in flight.
// The owner never waits for an observer and an unobserved stream needs no Task.
internal sealed class QuicStreamWriteDelivery
{
    private object? outcome;
    private TaskCompletionSource<object?>? signal;

    internal bool IsCompleted => Volatile.Read(ref outcome) is not null;
    internal Exception? Error => Volatile.Read(ref outcome) as Exception;
    internal Task Completion => QuicStreamSignals.ObserveClosure(ref outcome, ref signal);

    internal void Complete(Exception? error = null)
        => QuicStreamSignals.PublishClosure(ref outcome, ref signal, error);
}
