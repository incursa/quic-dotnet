// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Immutable;
using System.Threading;
using System.Threading.Tasks.Sources;

namespace Incursa.Quic;

/// <summary>
/// Stream facade backed by the connection stream-state seam.
/// </summary>
/// <remarks>
/// A QUIC stream provides ordered, reliable bytes for the application protocol. Message framing, request mapping,
/// cancellation meaning, and priority policy are application-layer responsibilities.
/// </remarks>
// CONTEXT: Read and write closure stay separate so half-closed and aborted states do not collapse
// into a single terminal flag, and the write gate serializes finalization against concurrent writes.
// SEE: CompleteWritesAsync and Abort
public sealed class QuicStream : Stream, IQuicStreamNotificationObserver
{
    private const long MaximumErrorCodeValue = (1L << 62) - 1;

    private readonly QuicConnectionStreamState bookkeeping;
    private readonly QuicConnectionRuntime? runtime;
    private readonly Action releaseWriteGateAction;
    private readonly Action<bool> releaseTryWriteGateAction;
    private readonly Action<bool> completeTryWriteFinalAction;
    private readonly ulong streamId;
    private readonly QuicStreamType type;
    private readonly bool canRead;
    private readonly bool canWrite;
    private TaskCompletionSource<object?>? readsClosed;
    private TaskCompletionSource<object?>? writesClosed;
    private TaskCompletionSource<object?>? writeAborted;
    private static readonly object GracefulClosure = new();
    private object? readClosure;
    private object? writeClosure;
    private TaskCompletionSource<object?>? readGateSignal;
    private TerminalReadCompletionSource? terminalReadCompletionSource;

    // Null is idle. The empty list is the uncontended owner. A nonempty list
    // has that owner and the waiters in order of successful publication.
    private ImmutableList<TaskCompletionSource>? writeGateSignal;
    private readonly long? runtimeObserverId;
    private Exception? ReadTerminalException => Volatile.Read(ref readClosure) as Exception;
    private Exception? WriteTerminalException => Volatile.Read(ref writeClosure) as Exception;
    private Exception? peerStopException;
    private int disposed;

    private sealed class TerminalReadCompletionSource : IValueTaskSource<int>
    {
        private readonly QuicStream owner;
        private const int Idle = 0;
        private const int Preparing = 1;
        private const int Waiting = 2;
        private const int Reading = 3;
        private const int Recheck = 4;
        private const int Completed = 5;
        private int state;
        private ManualResetValueTaskSourceCore<int> source;
        private CancellationTokenRegistration cancellationRegistration;
        private Memory<byte> buffer;
        private CancellationToken cancellationToken;

        internal TerminalReadCompletionSource(QuicStream owner)
        {
            this.owner = owner;
            source = new ManualResetValueTaskSourceCore<int>
            {
                RunContinuationsAsynchronously = true,
            };
        }

        internal bool TryBegin(
            Memory<byte> readBuffer,
            CancellationToken token,
            out ValueTask<int> operation)
        {
            if (Interlocked.CompareExchange(ref state, Preparing, Idle) != Idle)
            {
                operation = default;
                return false;
            }

            source.Reset();
            buffer = readBuffer;
            cancellationToken = token;
            cancellationRegistration = token.UnsafeRegister(
                static target => ((TerminalReadCompletionSource)target!).TryComplete(), this);
            operation = new ValueTask<int>(this, source.Version);
            Volatile.Write(ref state, Waiting);
            // Covers both cancellation and notification during registration.
            TryComplete();
            return true;
        }

        internal void TryComplete()
        {
            while (true)
            {
                int previous = Interlocked.CompareExchange(ref state, Reading, Waiting);
                if (previous == Waiting)
                {
                    break;
                }

                if (previous != Reading || Interlocked.CompareExchange(ref state, Recheck, Reading) == Reading)
                {
                    return;
                }
            }

            while (true)
            {
                int bytesRead;
                bool ready;
                try
                {
                    ready = owner.TryCompleteReadSynchronously(
                        buffer, cancellationToken, out bytesRead, suppressTerminalException: true);
                }
                catch (Exception exception)
                {
                    Volatile.Write(ref state, Completed);
                    source.SetException(exception);
                    return;
                }

                if (ready)
                {
                    Volatile.Write(ref state, Completed);
                    source.SetResult(bytesRead);
                    return;
                }

                if (Interlocked.CompareExchange(ref state, Waiting, Reading) == Reading)
                {
                    return;
                }

                // Another signal arrived during the check. Preserve ownership
                // until the new state has been inspected.
                Volatile.Write(ref state, Reading);
            }
        }

        int IValueTaskSource<int>.GetResult(short token)
        {
            if (source.GetStatus(token) == ValueTaskSourceStatus.Pending)
            {
                throw new InvalidOperationException("The terminal read has not completed.");
            }

            try
            {
                return source.GetResult(token);
            }
            finally
            {
                cancellationRegistration.Dispose();
                cancellationRegistration = default;
                buffer = default;
                cancellationToken = default;
                Volatile.Write(ref state, Idle);
            }
        }

        ValueTaskSourceStatus IValueTaskSource<int>.GetStatus(short token)
            => source.GetStatus(token);

        void IValueTaskSource<int>.OnCompleted(
            Action<object?> continuation,
            object? state,
            short token,
            ValueTaskSourceOnCompletedFlags flags)
            => source.OnCompleted(continuation, state, token, flags);
    }

    internal QuicStream(QuicConnectionStreamState bookkeeping, ulong streamId, QuicConnectionRuntime? runtime = null)
    {
        this.bookkeeping = bookkeeping ?? throw new ArgumentNullException(nameof(bookkeeping));
        this.runtime = runtime;
        releaseWriteGateAction = ReleaseWriteGate;
        releaseTryWriteGateAction = CompleteTryWrite;
        completeTryWriteFinalAction = CompleteTryWriteFinal;
        this.streamId = streamId;

        if (!bookkeeping.TryGetStreamSnapshot(streamId, out QuicConnectionStreamSnapshot snapshot))
        {
            throw new ArgumentOutOfRangeException(nameof(streamId));
        }

        type = snapshot.StreamType;
        canRead = snapshot.ReceiveState != QuicStreamReceiveState.None;
        canWrite = snapshot.SendState != QuicStreamSendState.None;

        if (!canRead || snapshot.ReceiveState == QuicStreamReceiveState.DataRead)
        {
            CompleteReadsClosed();
        }

        if (!canWrite || snapshot.SendState is QuicStreamSendState.DataSent or QuicStreamSendState.DataRecvd or QuicStreamSendState.ResetSent or QuicStreamSendState.ResetRecvd)
        {
            CompleteWritesClosed();
        }

        if (runtime is not null)
        {
            QuicMetrics.RecordStreamOpened(runtime.TlsState.Role, streamId, type);
            runtimeObserverId = runtime.RegisterStreamObserver(streamId, this);
        }
    }

    /// <summary>
    /// Gets the stream identifier.
    /// </summary>
    public long Id => unchecked((long)streamId);

    /// <summary>
    /// Gets the stream direction.
    /// </summary>
    public QuicStreamType Type => type;

    /// <summary>
    /// Gets the connection-owned stream bookkeeping backing this stream.
    /// </summary>
    internal QuicConnectionStreamState Bookkeeping => bookkeeping;

    /// <summary>
    /// Gets the connection runtime backing this stream when it is attached to one.
    /// </summary>
    internal QuicConnectionRuntime? Runtime => runtime;

    /// <summary>
    /// Gets a task that faults when the peer aborts the write side or the connection terminates.
    /// </summary>
    internal Task WaitForWriteAbortAsync(CancellationToken cancellationToken = default)
    {
        if (WriteTerminalException is Exception writeException)
        {
            return Task.FromException(writeException);
        }

        Exception? runtimeException = runtime?.GetStreamOperationException();
        if (runtimeException is not null)
        {
            return Task.FromException(runtimeException);
        }

        // Publish the waiter before checking for a stop received during registration.
        var completion = GetOrCreateSignal(ref writeAborted);
        if ((Volatile.Read(ref peerStopException) ?? WriteTerminalException) is Exception error)
        {
            completion.TrySetException(error);
        }

        return completion.Task.WaitAsync(cancellationToken);
    }

    /// <summary>
    /// Gets or sets the local scheduling priority for this stream.
    /// Higher values are scheduled before lower values when pending application sends are flushed.
    /// This priority is local-only and is not exchanged on the wire.
    /// </summary>
    /// <remarks>
    /// This is a local send-scheduling hint. It does not implement HTTP/3 priority signaling and it does not
    /// guarantee peer processing order.
    /// </remarks>
    public int Priority
    {
        get
        {
            if (!bookkeeping.TryGetStreamPriority(streamId, out int priority))
            {
                throw new InvalidOperationException("The stream state is unavailable.");
            }

            return priority;
        }
        set
        {
            if (!canWrite)
            {
                throw new InvalidOperationException("This stream does not have a writable side.");
            }

            if (!bookkeeping.TrySetStreamPriority(streamId, value))
            {
                throw new InvalidOperationException("The stream state is unavailable.");
            }
        }
    }

    private bool IsReadsClosed => Volatile.Read(ref readClosure) is not null;

    private bool IsWritesClosed => Volatile.Read(ref writeClosure) is not null;

    /// <summary>
    /// Gets a task that completes when the read side is closed.
    /// </summary>
    public Task ReadsClosed => GetReadsClosedTask();

    public Task WritesClosed => GetWritesClosedTask();

    public override bool CanRead => Volatile.Read(ref disposed) == 0 && canRead && !IsReadsClosed;

    public override bool CanSeek => false;

    public override bool CanTimeout => false;

    public override bool CanWrite => Volatile.Read(ref disposed) == 0 && canWrite && !IsWritesClosed;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int ReadTimeout
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int WriteTimeout
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ValidateRange(buffer.Length, offset, count);
        return ReadCoreAsync(buffer.AsMemory(offset, count), CancellationToken.None).GetAwaiter().GetResult();
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(buffer);
            ValidateRange(buffer.Length, offset, count);
            Memory<byte> readBuffer = buffer.AsMemory(offset, count);
            if (TryCompleteReadSynchronously(readBuffer, cancellationToken, out int bytesRead))
            {
                return Task.FromResult(bytesRead);
            }

            return ReadCoreAsync(readBuffer, cancellationToken).AsTask();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled<int>(cancellationToken);
        }
        catch (Exception ex)
        {
            return Task.FromException<int>(ex);
        }
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (TryCompleteReadSynchronously(buffer, cancellationToken, out int bytesRead))
        {
            return ValueTask.FromResult(bytesRead);
        }

        return ReadCoreAsync(buffer, cancellationToken);
    }

    internal ValueTask<int> TryReadTerminalAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        if (TryCompleteReadSynchronously(buffer, cancellationToken, out int bytesRead, suppressTerminalException: true))
        {
            return ValueTask.FromResult(bytesRead);
        }

        // A direct terminal completion copies on the packet reducer. Resume a caller
        // memory manager through the asynchronous read signal instead.
        if (QuicStreamMemory.HasManager(buffer))
        {
            return ReadCoreAsync(buffer, cancellationToken, suppressTerminalException: true);
        }

        TerminalReadCompletionSource completion = GetOrCreateTerminalReadCompletionSource();
        if (completion.TryBegin(buffer, cancellationToken, out ValueTask<int> operation))
        {
            return operation;
        }

        return ReadCoreAsync(buffer, cancellationToken, suppressTerminalException: true);
    }

    internal bool HasExpectedTerminalRead =>
        Volatile.Read(ref disposed) != 0
        || ReadTerminalException is Exception readException && IsExpectedTerminalException(readException)
        || runtime is { HasTerminalStreamOperation: true };

    public override void Write(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ValidateRange(buffer.Length, offset, count);
        WriteCoreAsync(buffer.AsMemory(offset, count), CancellationToken.None).GetAwaiter().GetResult();
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(buffer);
            ValidateRange(buffer.Length, offset, count);
            return WriteCoreAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled(cancellationToken);
        }
        catch (Exception ex)
        {
            return Task.FromException(ex);
        }
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        return WriteCoreAsync(buffer, cancellationToken);
    }

    internal ValueTask WriteFinalAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ValidateRange(buffer.Length, offset, count);
        return WriteFinalCoreAsync(buffer.AsMemory(offset, count), cancellationToken);
    }

    internal ValueTask WriteFinalAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        return WriteFinalCoreAsync(buffer, cancellationToken);
    }

    internal ValueTask<bool> TryWriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        return TryWriteCoreAsync(buffer, ReadOnlyMemory<byte>.Empty, finishWrites: false, cancellationToken);
    }

    internal ValueTask<bool> TryWriteSequenceAsync(
        ReadOnlyMemory<byte> prefix,
        ReadOnlyMemory<byte> suffix,
        CancellationToken cancellationToken)
    {
        return TryWriteCoreAsync(prefix, suffix, finishWrites: false, cancellationToken);
    }

    internal ValueTask<bool> TryWriteFinalAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        return TryWriteCoreAsync(buffer, ReadOnlyMemory<byte>.Empty, finishWrites: true, cancellationToken);
    }

    public override long Seek(long offset, SeekOrigin origin)
    {
        throw new NotSupportedException();
    }

    public override void SetLength(long value)
    {
        throw new NotSupportedException();
    }

    public void Abort(QuicAbortDirection abortDirection, long errorCode)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        ValidateErrorCode(errorCode);

        bool abortRead = (abortDirection & QuicAbortDirection.Read) != 0;
        bool abortWrite = (abortDirection & QuicAbortDirection.Write) != 0;

        if (abortRead && abortWrite)
        {
            if (!canRead || !canWrite)
            {
                throw new InvalidOperationException("This stream does not support combined read/write aborts.");
            }

            if (runtime is null)
            {
                throw new NotSupportedException("Aborting both sides requires the supported connection runtime path.");
            }

            if (!IsReadsClosed)
            {
                runtime.AbortStreamReadsAsync(streamId, checked((ulong)errorCode)).GetAwaiter().GetResult();
            }

            if (!IsWritesClosed)
            {
                runtime.AbortStreamWritesAsync(streamId, checked((ulong)errorCode)).GetAwaiter().GetResult();
            }

            return;
        }

        if (!abortRead && !abortWrite)
        {
            throw new ArgumentOutOfRangeException(nameof(abortDirection));
        }

        if (abortRead)
        {
            if (!canRead)
            {
                throw new InvalidOperationException("This stream does not have a readable side.");
            }

            if (IsReadsClosed)
            {
                return;
            }

            if (runtime is null)
            {
                throw new NotSupportedException("Aborting reads requires the supported connection runtime path.");
            }

            runtime.AbortStreamReadsAsync(streamId, checked((ulong)errorCode)).GetAwaiter().GetResult();
            return;
        }

        if (!canWrite)
        {
            throw new InvalidOperationException("This stream does not have a writable side.");
        }

        if (IsWritesClosed)
        {
            return;
        }

        if (runtime is null)
        {
            throw new NotSupportedException("Aborting writes requires the supported connection runtime path.");
        }

        runtime.AbortStreamWritesAsync(streamId, checked((ulong)errorCode)).GetAwaiter().GetResult();
    }

    /// <summary>
    /// Completes the writable side of the stream without closing the readable side.
    /// </summary>
    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

        if (!canWrite)
        {
            throw new InvalidOperationException("This stream does not have a writable side.");
        }

        if (IsWritesClosed)
        {
            return ValueTask.CompletedTask;
        }

        if (runtime is null)
        {
            throw new NotSupportedException("Completing writes requires the supported connection runtime path.");
        }

        ValueTask gateWait = WaitForWriteGateAsync(cancellationToken);
        if (!gateWait.IsCompletedSuccessfully)
        {
            return CompleteWritesAfterGateWaitAsync(gateWait, cancellationToken);
        }

        gateWait.GetAwaiter().GetResult();
        return CompleteWritesAfterGate(cancellationToken);
    }

    private async ValueTask CompleteWritesAfterGateWaitAsync(
        ValueTask gateWait,
        CancellationToken cancellationToken)
    {
        await gateWait.ConfigureAwait(false);
        await CompleteWritesAfterGate(cancellationToken).ConfigureAwait(false);
    }

    private ValueTask CompleteWritesAfterGate(CancellationToken cancellationToken)
    {
        try
        {
            QuicConnectionRuntime currentRuntime = runtime!;
            if (currentRuntime.GetStreamOperationException() is Exception runtimeException)
            {
                throw runtimeException;
            }

            if (!bookkeeping.TryGetSendState(streamId, out var state))
            {
                throw new InvalidOperationException("The stream state is unavailable.");
            }

            if (state is not (QuicStreamSendState.Ready or QuicStreamSendState.Send))
            {
                CompleteWritesClosed();
                ReleaseWriteGate();
                return ValueTask.CompletedTask;
            }

            ValueTask completeTask = currentRuntime.CompleteStreamWritesAsync(streamId, cancellationToken);
            if (!completeTask.IsCompletedSuccessfully)
            {
                return CompleteWritesAfterRuntimeCompleteAsync(completeTask);
            }

            completeTask.GetAwaiter().GetResult();
            CompleteWritesClosed();
            currentRuntime.TryQueueStreamCapacityRelease(streamId);
            ReleaseWriteGate();
            return ValueTask.CompletedTask;
        }
        catch
        {
            ReleaseWriteGate();
            throw;
        }
    }

    private async ValueTask CompleteWritesAfterRuntimeCompleteAsync(ValueTask completeTask)
    {
        try
        {
            await completeTask.ConfigureAwait(false);
            CompleteWritesClosed();
            runtime!.TryQueueStreamCapacityRelease(streamId);
        }
        finally
        {
            ReleaseWriteGate();
        }
    }

    public override ValueTask DisposeAsync()
    {
        return DisposeCoreAsync(useAsyncWait: true);
    }

    protected override void Dispose(bool disposing)
    {
        if (!disposing)
        {
            base.Dispose(disposing);
            return;
        }

        DisposeCoreAsync(useAsyncWait: false).GetAwaiter().GetResult();
    }

    private async ValueTask DisposeCoreAsync(bool useAsyncWait)
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
        {
            return;
        }

        try
        {
            if (runtime is not null && runtimeObserverId.HasValue)
            {
                runtime.UnregisterStreamObserver(streamId, runtimeObserverId.Value);
            }

            if (canWrite && runtime is not null)
            {
                if (useAsyncWait)
                {
                    await WaitForWriteGateAsync().ConfigureAwait(false);
                }
                else
                {
                    WaitForWriteGateAsync().GetAwaiter().GetResult();
                }

                try
                {
                    if (!runtime.HasTerminalStreamOperation
                        && bookkeeping.TryGetSendState(streamId, out var state)
                        && state is QuicStreamSendState.Ready or QuicStreamSendState.Send)
                    {
                        if (await runtime.TryCompleteStreamWritesAsync(streamId).ConfigureAwait(false))
                        {
                            CompleteWritesClosed();
                            runtime.TryQueueStreamCapacityRelease(streamId);
                        }
                    }
                }
                catch
                {
                    // Disposal is best-effort cleanup for this narrow slice.
                }
                finally
                {
                    ReleaseWriteGate();
                }
            }
        }
        finally
        {
            if (runtime is not null)
            {
                if (canRead && bookkeeping.TrySettleAbandonedRead(streamId, abandon: true, out var credit))
                {
                    if (credit.MaximumData != 0)
                    {
                        runtime.TryQueueFlowControlCreditUpdate(credit, null);
                    }

                    runtime.TryQueueStreamCapacityRelease(streamId);
                }

                bookkeeping.ReleaseApplicationStream(streamId);
                QuicMetrics.RecordStreamClosed(runtime.TlsState.Role, streamId, type);
            }

            CompleteReadsClosed();
            CompleteWritesClosed();
            terminalReadCompletionSource?.TryComplete();
            SignalReaders();
            base.Dispose(disposing: true);
        }
    }

    private async ValueTask<int> ReadCoreAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken,
        bool suppressTerminalException = false)
    {
        while (true)
        {
            if (TryCompleteReadSynchronously(buffer, cancellationToken, out int bytesWritten, suppressTerminalException))
            {
                return bytesWritten;
            }

            Task signal = GetOrCreateSignal(ref readGateSignal).Task;
            if (TryCompleteReadSynchronously(buffer, cancellationToken, out bytesWritten, suppressTerminalException))
            {
                return bytesWritten;
            }

            await signal.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private bool TryCompleteReadSynchronously(
        Memory<byte> buffer,
        CancellationToken cancellationToken,
        out int bytesRead,
        bool suppressTerminalException = false)
    {
        bytesRead = 0;
        if (Volatile.Read(ref disposed) != 0)
        {
            if (suppressTerminalException)
            {
                return true;
            }

            throw new ObjectDisposedException(GetType().FullName);
        }

        if (!canRead)
        {
            throw new InvalidOperationException("This stream does not have a readable side.");
        }

        cancellationToken.ThrowIfCancellationRequested();

        if (ReadTerminalException is Exception readException)
        {
            if (suppressTerminalException && IsExpectedTerminalException(readException))
            {
                return true;
            }

            throw readException;
        }

        if (suppressTerminalException && runtime is { HasTerminalStreamOperation: true })
        {
            return true;
        }

        Exception? runtimeException = runtime?.GetStreamOperationException();
        if (runtimeException is not null)
        {
            if (suppressTerminalException && IsExpectedTerminalException(runtimeException))
            {
                return true;
            }

            throw runtimeException;
        }

        if (buffer.IsEmpty)
        {
            return true;
        }

        bool shouldUseBatchedReceiveCredit = runtime?.ShouldUseBatchedReceiveCreditPath() ?? false;
        bool receiveDeliveryQuantumEnabled =
            runtime?.ReceiveDeliveryQuantumDecisionEnabled ?? false;
        QuicReceiveDeliveryQuantumPolicyDecision receiveDeliveryDecision =
            default;
        int maximumSourceSegments = int.MaxValue;
        if (receiveDeliveryQuantumEnabled)
        {
            receiveDeliveryDecision =
                runtime!.ResolveReceiveDeliveryQuantumPolicyDecision(
                    buffer.Length);
            maximumSourceSegments =
                receiveDeliveryDecision.MaximumSourceSegments;
        }

        if (bookkeeping.TryReadStreamData(
            streamId,
            buffer.Span,
            shouldUseBatchedReceiveCredit,
            maximumSourceSegments,
            out int bytesWritten,
            out int sourceSegmentsRead,
            out bool completed,
            out QuicMaxDataFrame maxDataFrame,
            out QuicMaxStreamDataFrame maxStreamDataFrame,
            out QuicTransportErrorCode errorCode))
        {
            if (bytesWritten > 0)
            {
                QuicMaxDataFrame? maxDataUpdate = maxDataFrame.MaximumData != 0 ? maxDataFrame : null;
                QuicMaxStreamDataFrame? maxStreamDataUpdate = maxStreamDataFrame.MaximumStreamData != 0
                    ? maxStreamDataFrame
                    : null;

                runtime?.TryQueueFlowControlCreditUpdate(maxDataUpdate, maxStreamDataUpdate);
            }

            if (receiveDeliveryQuantumEnabled && bytesWritten > 0)
            {
                runtime!.TryPublishReceiveDeliveryQuantumObservation(
                    streamId,
                    in receiveDeliveryDecision,
                    bytesWritten,
                    sourceSegmentsRead,
                    completed,
                    shouldUseBatchedReceiveCredit);
            }

            if (completed)
            {
                CompleteReadsClosed();
                SignalReaders();
                runtime?.TryQueueStreamCapacityRelease(streamId);
            }

            bytesRead = bytesWritten;
            return true;
        }

        if (completed)
        {
            CompleteReadsClosed();
            SignalReaders();
            runtime?.TryQueueStreamCapacityRelease(streamId);
            return true;
        }

        if (TryCreateReadAbortException(out Exception? readAbortException))
        {
            runtime?.TryQueueStreamCapacityRelease(streamId);
            throw readAbortException!;
        }

        if (errorCode != default)
        {
            throw new QuicException(QuicError.TransportError, null, (long)errorCode, "The stream could not be read.");
        }

        return false;
    }

    private static bool IsExpectedTerminalException(Exception exception)
    {
        if (exception is ObjectDisposedException)
        {
            return true;
        }

        return exception is QuicException
        {
            QuicError: QuicError.ConnectionAborted
                or QuicError.ConnectionIdle
                or QuicError.ConnectionTimeout
                or QuicError.OperationAborted
                or QuicError.StreamAborted,
        };
    }

    private ValueTask WriteCoreAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

        if (!canWrite)
        {
            throw new InvalidOperationException("This stream does not have a writable side.");
        }

        if (runtime is null)
        {
            throw new NotSupportedException("Writing requires the supported connection runtime path.");
        }

        if (WriteTerminalException is Exception writeException)
        {
            throw writeException;
        }

        Exception? runtimeException = runtime.GetStreamOperationException();
        if (runtimeException is not null)
        {
            throw runtimeException;
        }

        if (buffer.IsEmpty)
        {
            return ValueTask.CompletedTask;
        }

        ValueTask gateWait = WaitForWriteGateAsync(cancellationToken);
        if (!gateWait.IsCompletedSuccessfully)
        {
            return WriteCoreAfterGateWaitAsync(gateWait, buffer, cancellationToken);
        }

        gateWait.GetAwaiter().GetResult();
        return WriteCoreAfterGate(buffer, cancellationToken);
    }

    private async ValueTask WriteCoreAfterGateWaitAsync(
        ValueTask gateWait,
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken)
    {
        await gateWait.ConfigureAwait(false);
        await WriteCoreAfterGate(buffer, cancellationToken).ConfigureAwait(false);
    }

    private ValueTask WriteCoreAfterGate(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

            QuicConnectionRuntime currentRuntime = runtime!;
            Exception? runtimeException = currentRuntime.GetStreamOperationException();
            if (runtimeException is not null)
            {
                throw runtimeException;
            }

            if (WriteTerminalException is Exception completedWriteException)
            {
                throw completedWriteException;
            }

            return currentRuntime.WriteLogicalStreamAsync(
                streamId, buffer, finishWrites: false, releaseWriteGateAction, cancellationToken);
        }
        catch
        {
            ReleaseWriteGate();
            throw;
        }
    }

    private ValueTask WriteFinalCoreAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

        if (!canWrite)
        {
            throw new InvalidOperationException("This stream does not have a writable side.");
        }

        if (runtime is null)
        {
            throw new NotSupportedException("Writing requires the supported connection runtime path.");
        }

        if (WriteTerminalException is Exception writeException)
        {
            throw writeException;
        }

        Exception? runtimeException = runtime.GetStreamOperationException();
        if (runtimeException is not null)
        {
            throw runtimeException;
        }

        ValueTask gateWait = WaitForWriteGateAsync(cancellationToken);
        if (!gateWait.IsCompletedSuccessfully)
        {
            return WriteFinalAfterGateWaitAsync(gateWait, buffer, cancellationToken);
        }

        gateWait.GetAwaiter().GetResult();
        return WriteFinalAfterGate(buffer, cancellationToken);
    }

    private async ValueTask WriteFinalAfterGateWaitAsync(
        ValueTask gateWait,
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken)
    {
        await gateWait.ConfigureAwait(false);
        await WriteFinalAfterGate(buffer, cancellationToken).ConfigureAwait(false);
    }

    private ValueTask WriteFinalAfterGate(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

            QuicConnectionRuntime currentRuntime = runtime!;
            Exception? runtimeException = currentRuntime.GetStreamOperationException();
            if (runtimeException is not null)
            {
                throw runtimeException;
            }

            if (WriteTerminalException is Exception completedWriteException)
            {
                throw completedWriteException;
            }

            ValueTask writeTask = currentRuntime.WriteLogicalStreamAsync(
                streamId, buffer, finishWrites: true, completionAction: null, cancellationToken);
            if (!writeTask.IsCompletedSuccessfully)
            {
                return WriteFinalAfterRuntimeWriteAsync(writeTask, currentRuntime);
            }

            writeTask.GetAwaiter().GetResult();
            CompleteWritesClosed();
            currentRuntime.TryQueueStreamCapacityRelease(streamId);
            ReleaseWriteGate();
            return ValueTask.CompletedTask;
        }
        catch
        {
            ReleaseWriteGate();
            throw;
        }
    }

    private async ValueTask WriteFinalAfterRuntimeWriteAsync(
        ValueTask writeTask,
        QuicConnectionRuntime currentRuntime)
    {
        try
        {
            await writeTask.ConfigureAwait(false);
            CompleteWritesClosed();
            currentRuntime.TryQueueStreamCapacityRelease(streamId);
        }
        finally
        {
            ReleaseWriteGate();
        }
    }

    private ValueTask<bool> TryWriteCoreAsync(
        ReadOnlyMemory<byte> buffer,
        ReadOnlyMemory<byte> bufferSuffix,
        bool finishWrites,
        CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref disposed) != 0)
        {
            return new ValueTask<bool>(false);
        }

        if (!canWrite)
        {
            throw new InvalidOperationException("This stream does not have a writable side.");
        }

        if (runtime is null)
        {
            throw new NotSupportedException("Writing requires the supported connection runtime path.");
        }

        if (WriteTerminalException is not null || runtime.HasTerminalStreamOperation)
        {
            return new ValueTask<bool>(false);
        }

        if (buffer.IsEmpty && bufferSuffix.IsEmpty && !finishWrites)
        {
            return new ValueTask<bool>(true);
        }

        ValueTask gateWait = WaitForWriteGateAsync(cancellationToken);
        if (!gateWait.IsCompletedSuccessfully)
        {
            return TryWriteCoreAfterGateWaitAsync(gateWait, buffer, bufferSuffix, finishWrites, cancellationToken);
        }

        gateWait.GetAwaiter().GetResult();
        return TryWriteCoreAfterGate(buffer, bufferSuffix, finishWrites, cancellationToken);
    }

    private async ValueTask<bool> TryWriteCoreAfterGateWaitAsync(
        ValueTask gateWait,
        ReadOnlyMemory<byte> buffer,
        ReadOnlyMemory<byte> bufferSuffix,
        bool finishWrites,
        CancellationToken cancellationToken)
    {
        await gateWait.ConfigureAwait(false);
        return await TryWriteCoreAfterGate(buffer, bufferSuffix, finishWrites, cancellationToken).ConfigureAwait(false);
    }

    private ValueTask<bool> TryWriteCoreAfterGate(
        ReadOnlyMemory<byte> buffer,
        ReadOnlyMemory<byte> bufferSuffix,
        bool finishWrites,
        CancellationToken cancellationToken)
    {
        try
        {
            if (Volatile.Read(ref disposed) != 0)
            {
                ReleaseWriteGate();
                return new ValueTask<bool>(false);
            }

            QuicConnectionRuntime currentRuntime = runtime!;
            if (WriteTerminalException is not null || currentRuntime.HasTerminalStreamOperation)
            {
                ReleaseWriteGate();
                return new ValueTask<bool>(false);
            }

            if (!bufferSuffix.IsEmpty)
            {
                return currentRuntime.TryWriteStreamSequenceAsync(
                    streamId,
                    buffer,
                    bufferSuffix,
                    releaseTryWriteGateAction,
                    cancellationToken);
            }

            return finishWrites
                ? currentRuntime.TryWriteFinalStreamAsync(
                    streamId,
                    buffer,
                    completeTryWriteFinalAction,
                    cancellationToken)
                : currentRuntime.TryWriteStreamAsync(
                    streamId,
                    buffer,
                    releaseTryWriteGateAction,
                    cancellationToken);
        }
        catch
        {
            ReleaseWriteGate();
            throw;
        }
    }

    private void CompleteTryWrite(bool _)
        => ReleaseWriteGate();

    private void CompleteTryWriteFinal(bool completed)
    {
        try
        {
            if (completed)
            {
                CompleteWritesClosed();
                runtime!.TryQueueStreamCapacityRelease(streamId);
            }
        }
        finally
        {
            ReleaseWriteGate();
        }
    }

    private ValueTask WaitForWriteGateAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var owner = ImmutableList<TaskCompletionSource>.Empty;
        return Interlocked.CompareExchange(ref writeGateSignal, owner, null) is null
            ? ValueTask.CompletedTask
            : WaitForWriteGateSlowAsync(cancellationToken);
    }

    private async ValueTask WaitForWriteGateSlowAsync(CancellationToken cancellationToken)
    {
        TaskCompletionSource waiter = new(TaskCreationOptions.RunContinuationsAsynchronously);
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var before = Volatile.Read(ref writeGateSignal);
            var after = before?.Add(waiter) ?? ImmutableList<TaskCompletionSource>.Empty;
            if (ReferenceEquals(Interlocked.CompareExchange(ref writeGateSignal, after, before), before))
            {
                if (before is null)
                {
                    return;
                }

                break;
            }
        }

        using var registration = cancellationToken.UnsafeRegister(
            static (state, token) =>
            {
                var (stream, waiting) = ((QuicStream, TaskCompletionSource))state!;
                stream.CancelWriteWaiter(waiting, token);
            }, (this, waiter));
        await waiter.Task.ConfigureAwait(false);
    }

    private void CancelWriteWaiter(TaskCompletionSource waiter, CancellationToken cancellationToken)
    {
        while (Volatile.Read(ref writeGateSignal) is { Count: > 0 } before)
        {
            int index = before.IndexOf(waiter);
            if (index < 0)
            {
                return;
            }

            if (ReferenceEquals(Interlocked.CompareExchange(ref writeGateSignal, before.RemoveAt(index), before), before))
            {
                waiter.TrySetCanceled(cancellationToken);
                return;
            }
        }
    }

    private void ReleaseWriteGate()
    {
        while (Volatile.Read(ref writeGateSignal) is { } before)
        {
            var after = before.IsEmpty ? null : before.RemoveAt(0);
            if (ReferenceEquals(Interlocked.CompareExchange(ref writeGateSignal, after, before), before))
            {
                if (!before.IsEmpty)
                {
                    before[0].TrySetResult();
                }

                return;
            }
        }
    }

    private TerminalReadCompletionSource GetOrCreateTerminalReadCompletionSource()
    {
        TerminalReadCompletionSource? completion = Volatile.Read(ref terminalReadCompletionSource);
        if (completion is not null)
        {
            return completion;
        }

        TerminalReadCompletionSource created = new(this);
        return Interlocked.CompareExchange(ref terminalReadCompletionSource, created, null) ?? created;
    }

    internal void HandleRuntimeNotification(QuicStreamNotification notification)
    {
        switch (notification.Kind)
        {
            case QuicStreamNotificationKind.ReadAborted:
                CompleteReadsClosed(notification.Exception!);
                terminalReadCompletionSource?.TryComplete();
                SignalReaders();
                runtime?.TryQueueStreamCapacityRelease(streamId);
                break;
            case QuicStreamNotificationKind.PeerStoppedReading:
                Interlocked.CompareExchange(ref peerStopException, notification.Exception, null);
                Volatile.Read(ref writeAborted)?.TrySetException(peerStopException!);
                break;
            case QuicStreamNotificationKind.WriteAborted:
                CompleteWritesClosed(notification.Exception!);
                Volatile.Read(ref writeAborted)?.TrySetException(notification.Exception!);
                runtime?.TryQueueStreamCapacityRelease(streamId);
                break;
            case QuicStreamNotificationKind.ConnectionTerminated:
                if (canRead && !IsReadsClosed)
                {
                    CompleteReadsClosed(notification.Exception!);
                    terminalReadCompletionSource?.TryComplete();
                    SignalReaders();
                }

                if (canWrite && !IsWritesClosed)
                {
                    CompleteWritesClosed(notification.Exception!);
                }

                if (writeAborted is TaskCompletionSource<object?> writeAbortedCompletion
                    && !writeAbortedCompletion.Task.IsCompleted)
                {
                    Interlocked.CompareExchange(ref peerStopException, notification.Exception, null);
                    writeAbortedCompletion.TrySetException(notification.Exception!);
                }

                break;
            case QuicStreamNotificationKind.DataAvailable:
                terminalReadCompletionSource?.TryComplete();
                SignalReaders();
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(notification));
        }
    }

    private void SignalReaders()
        => Interlocked.Exchange(ref readGateSignal, null)?.TrySetResult(null);

    private bool TryCreateReadAbortException(out Exception? exception)
    {
        exception = null;
        if (!bookkeeping.TryGetStreamSnapshot(streamId, out QuicConnectionStreamSnapshot snapshot)
            || snapshot.ReceiveState is not QuicStreamReceiveState.ResetRecvd and not QuicStreamReceiveState.ResetRead)
        {
            return false;
        }

        if (!snapshot.HasReceiveAbortErrorCode)
        {
            return false;
        }

        bookkeeping.TryAcknowledgeReset(streamId);
        exception = ReadTerminalException ?? new QuicException(
            QuicError.StreamAborted,
            checked((long)snapshot.ReceiveAbortErrorCode),
            "The peer aborted the stream.");
        CompleteReadsClosed(exception);
        return true;
    }

    private static TaskCompletionSource<object?> GetOrCreateSignal(ref TaskCompletionSource<object?>? slot)
    {
        var current = Volatile.Read(ref slot);
        if (current is not null)
        {
            return current;
        }

        TaskCompletionSource<object?> created = new(TaskCreationOptions.RunContinuationsAsynchronously);
        return Interlocked.CompareExchange(ref slot, created, null) ?? created;
    }

    private Task GetReadsClosedTask() => ObserveClosure(ref readClosure, ref readsClosed);
    private Task GetWritesClosedTask() => ObserveClosure(ref writeClosure, ref writesClosed);

    private void CompleteReadsClosed(Exception? exception = null)
        => PublishClosure(ref readClosure, ref readsClosed, exception);

    private void CompleteWritesClosed(Exception? exception = null)
        => PublishClosure(ref writeClosure, ref writesClosed, exception);

    private static Task ObserveClosure(ref object? outcome, ref TaskCompletionSource<object?>? slot)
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

    private static void PublishClosure(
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

    private static void ValidateErrorCode(long errorCode)
    {
        if (errorCode < 0 || errorCode > MaximumErrorCodeValue)
        {
            throw new ArgumentOutOfRangeException(nameof(errorCode));
        }
    }

    private static void ValidateRange(int bufferLength, int offset, int count)
    {
        if (offset < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(offset));
        }

        if (count < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(count));
        }

        if (bufferLength - offset < count)
        {
            throw new ArgumentException("The buffer offset and count exceed the available range.", nameof(count));
        }
    }

    void IQuicStreamNotificationObserver.OnStreamNotification(QuicStreamNotification notification)
        => HandleRuntimeNotification(notification);
}
