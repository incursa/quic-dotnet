// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic.Dns;

// A delayed query or monitor can outlive a reconnect. Keep its failure source
// and terminal result bound to the connection it actually used.
internal sealed class DoqConnectionLifetime : IDisposable
{
    private const string QueryConnectionFailedMessage = "The DoQ connection failed while a query was in progress.";
    private readonly CancellationTokenSource failureSource = new();
    private int unsolicitedResetCount;

    internal DoqConnectionLifetime(QuicConnection connection)
    {
        Connection = connection;
        Failure = failureSource.Token;
    }

    internal QuicConnection Connection { get; }

    internal CancellationToken Failure { get; }

    internal Task<QuicConnectionTerminalState?> Terminal => Connection.Runtime.TerminalCompletion;

    internal int RecordUnsolicitedReset() => Interlocked.Increment(ref unsolicitedResetCount);

    internal void SignalConnectionFailure()
    {
        try
        {
            failureSource.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // A query on a retired connection can complete after monitor cleanup.
        }
    }

    internal DoqException CreateFailure(Exception? cause = null)
    {
        SignalConnectionFailure();
        DoqErrorCode code = ClassifyFailure(Terminal.IsCompletedSuccessfully ? Terminal.Result : null);
        return cause is null
            ? new DoqException(code, QueryConnectionFailedMessage)
            : new DoqException(code, QueryConnectionFailedMessage, cause);
    }

    internal static DoqErrorCode ClassifyFailure(QuicConnectionTerminalState? result)
        => result is
        {
            Origin: QuicConnectionCloseOrigin.Remote,
            Close.TransportErrorCode: null,
            Close.ApplicationErrorCode: (ulong)DoqErrorCode.ProtocolError,
        }
            ? DoqErrorCode.ProtocolError
            : DoqErrorCode.InternalError;

    public void Dispose() => failureSource.Dispose();
}
