// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics.CodeAnalysis;

namespace Incursa.Quic;

/// <summary>Single-owner handoff for local RESET_STREAM and STOP_SENDING requests.</summary>
internal sealed class QuicStreamControlRequests
{
    private readonly QuicPendingRequests<Identity, TaskCompletionSource> requests = new();

    internal bool TryRegister(QuicConnectionStreamActionEvent input, TaskCompletionSource completion)
        => input.ActionKind is QuicConnectionStreamActionKind.Reset or QuicConnectionStreamActionKind.StopSending
            && input.StreamId.HasValue && input.ApplicationErrorCode.HasValue
            && requests.TryRegister(input.RequestId, new Identity(input), completion);

    internal bool TryClaim(QuicConnectionStreamActionEvent input, [NotNullWhen(true)] out TaskCompletionSource? completion)
        => requests.TryClaim(input.RequestId, new Identity(input), out completion);

    internal void Close(Exception error)
        => requests.Close(error, static (completion, failure) => completion.TrySetException(failure));

    private readonly record struct Identity(QuicConnectionStreamActionKind Action, ulong? StreamId, ulong? Error)
    {
        internal Identity(QuicConnectionStreamActionEvent input)
            : this(input.ActionKind, input.StreamId, input.ApplicationErrorCode)
        {
        }
    }
}
