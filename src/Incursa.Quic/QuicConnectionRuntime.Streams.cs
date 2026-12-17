// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers;
using System.Collections.Concurrent;
using System.Runtime.CompilerServices;

namespace Incursa.Quic;

// Stream actions, flow-control publication, outbound payload construction, and observer plumbing.
internal sealed partial class QuicConnectionRuntime
{
    private static readonly bool ApplicationSendDebugEnabled =
        string.Equals(
            Environment.GetEnvironmentVariable("INCURSA_QUIC_DEBUG_APP_RX"),
            "1",
            StringComparison.Ordinal);

    private static void LogApplicationSend(ref ApplicationSendLogInterpolatedStringHandler message)
    {
        if (message.Enabled)
        {
            Console.Error.WriteLine(message.GetFormattedText());
        }
    }

#pragma warning disable S1144 // The C# compiler calls these members for LogApplicationSend interpolated strings.
    [InterpolatedStringHandler]
    private ref struct ApplicationSendLogInterpolatedStringHandler
    {
        private DefaultInterpolatedStringHandler builder;

        public ApplicationSendLogInterpolatedStringHandler(int literalLength, int formattedCount, out bool shouldAppend)
        {
            Enabled = ApplicationSendDebugEnabled;
            shouldAppend = Enabled;
            builder = Enabled
                ? new DefaultInterpolatedStringHandler(literalLength, formattedCount)
                : default;
        }

        public bool Enabled { get; }

        public void AppendLiteral(string value)
        {
            if (Enabled)
            {
                builder.AppendLiteral(value);
            }
        }

        public void AppendFormatted<T>(T value)
        {
            if (Enabled)
            {
                builder.AppendFormatted(value);
            }
        }

        public void AppendFormatted<T>(T value, string? format)
        {
            if (Enabled)
            {
                builder.AppendFormatted(value, format);
            }
        }

        public void AppendFormatted<T>(T value, int alignment)
        {
            if (Enabled)
            {
                builder.AppendFormatted(value, alignment);
            }
        }

        public void AppendFormatted<T>(T value, int alignment, string? format)
        {
            if (Enabled)
            {
                builder.AppendFormatted(value, alignment, format);
            }
        }

        public string GetFormattedText()
            => Enabled ? builder.ToStringAndClear() : string.Empty;
    }
#pragma warning restore S1144

    private const string StreamWriteSendBlockedMessage = "The connection cannot send the stream write packet.";
    private const string QueuedStreamWriteSendBlockedMessage = "The connection cannot send the queued stream write packet.";
    private const string DatagramSendBlockedMessage = "The connection cannot send the DATAGRAM packet.";
    private const int MultiplexedOversizedWriteMinimumStreamCount = 16;
    private const int MultiplexedOversizedWriteMaximumStreamCount = 24;
    private const int MultiplexedOversizedWriteChunkQuantum = 2;

    private readonly record struct PendingOversizedWriteContinuation(
        long RequestId,
        QuicConnectionRuntime.StreamActionRequestCompletionSource Completion);

    private readonly record struct PendingAdaptiveBackpressureContinuation(
        long RequestId,
        QuicConnectionRuntime.StreamActionRequestCompletionSource Completion,
        QuicConnectionStreamActionKind ActionKind,
        ulong StreamId,
        ReadOnlyMemory<byte> StreamData,
        ReadOnlyMemory<byte> StreamDataSuffix);

    private bool HandleStreamAction(
        QuicConnectionStreamActionEvent streamActionEvent,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        return streamActionEvent.ActionKind switch
        {
            QuicConnectionStreamActionKind.Open
                when streamActionEvent.StreamType is QuicStreamType streamType
                => HandleOpenStreamAction(streamActionEvent.RequestId, streamType, ref effects),
            QuicConnectionStreamActionKind.Write
                when streamActionEvent.StreamId.HasValue
                => HandleWriteStreamAction(
                    nowTicks,
                    streamActionEvent.RequestId,
                    streamActionEvent.StreamId.Value,
                    streamActionEvent.StreamData,
                    streamActionEvent.StreamDataSuffix,
                    finishWrites: false,
                    ref effects),
            QuicConnectionStreamActionKind.Finish
                when streamActionEvent.StreamId.HasValue
                => HandleWriteStreamAction(
                    nowTicks,
                    streamActionEvent.RequestId,
                    streamActionEvent.StreamId.Value,
                    streamActionEvent.StreamData,
                    streamActionEvent.StreamDataSuffix,
                    finishWrites: true,
                    ref effects),
            QuicConnectionStreamActionKind.Reset
                when streamActionEvent.StreamId.HasValue && streamActionEvent.ApplicationErrorCode.HasValue
                => HandleResetStreamAction(
                    streamActionEvent.RequestId,
                    streamActionEvent.StreamId.Value,
                    streamActionEvent.ApplicationErrorCode.Value,
                    ref effects),
            QuicConnectionStreamActionKind.StopSending
                when streamActionEvent.StreamId.HasValue && streamActionEvent.ApplicationErrorCode.HasValue
                => HandleStopSendingStreamAction(
                    streamActionEvent.RequestId,
                    streamActionEvent.StreamId.Value,
                    streamActionEvent.ApplicationErrorCode.Value,
                    ref effects),
            QuicConnectionStreamActionKind.ReleaseCapacity
                when streamActionEvent.StreamId.HasValue
                => HandleReleaseCapacityStreamAction(
                    streamActionEvent.StreamId.Value,
                    ref effects),
            QuicConnectionStreamActionKind.ReleaseCapacity
                => HandleReleaseCapacityStreamAction(ref effects),
            _ => false,
        };
    }

    private bool HandleDatagramSendRequested(
        QuicConnectionDatagramSendRequestedEvent datagramSendRequestedEvent,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (!pendingDatagramSendRequests.TryRemove(
                datagramSendRequestedEvent.RequestId,
                out QuicConnectionRuntime.DatagramSendRequestCompletionSource? completion))
        {
            return false;
        }

        if (!TryValidateDatagramSendBoundary(out Exception? exception))
        {
            completion.TrySetException(exception!);
            return false;
        }

        ulong? peerMaxDatagramFrameSize = tlsState.PeerTransportParameters?.MaxDatagramFrameSize;
        if (!peerMaxDatagramFrameSize.HasValue || peerMaxDatagramFrameSize.Value == 0)
        {
            completion.TrySetException(new InvalidOperationException(
                "The peer did not advertise QUIC DATAGRAM support."));
            return false;
        }

        if (!TryBuildOutboundDatagramPayload(
                datagramSendRequestedEvent.DatagramData,
                out byte[] datagramPayload))
        {
            completion.TrySetException(new InvalidOperationException(
                "The connection runtime could not build the DATAGRAM payload."));
            return false;
        }

        if ((ulong)datagramPayload.Length > peerMaxDatagramFrameSize.Value)
        {
            completion.TrySetException(new InvalidOperationException(
                "The DATAGRAM frame exceeds the peer max_datagram_frame_size."));
            return false;
        }

        QuicConnectionPathIdentity selectedPathIdentity = activePath!.Value.Identity;
        if (TryGetPermittedPeerMigrationSendPath(out QuicConnectionPathIdentity peerMigrationPathIdentity))
        {
            selectedPathIdentity = peerMigrationPathIdentity;
        }

        if (!TryProtectAndAccountApplicationPayloadOnPath(
                selectedPathIdentity,
                datagramPayload,
                "The connection runtime could not protect the DATAGRAM packet.",
                DatagramSendBlockedMessage,
                ref effects,
                out QuicConnectionPathIdentity sendPathIdentity,
                out ReadOnlyMemory<byte> protectedPacket,
                out exception,
                retransmittable: false,
                probePacket: false,
                includeAckFrame: true,
                streamIds: null,
                enforcePathMaximumDatagramSize: true))
        {
            if (IsTransientApplicationSendPathBlocked(exception))
            {
                completion.TrySetResult();
                return false;
            }

            completion.TrySetException(exception!);
            return false;
        }

        AppendSendDatagramEffect(ref effects,
            sendPathIdentity,
            protectedPacket);
        AppendLifecycleTimerEffects(ref effects);
        completion.TrySetResult();
        return true;
    }

    private bool HandleOpenStreamAction(
        long requestId,
        QuicStreamType streamType,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (!TryProcessPendingStreamOpenRequest(requestId, streamType, ref effects, out bool stillPending))
        {
            return false;
        }

        _ = stillPending;
        return true;
    }

    private bool TryRetryPendingStreamOpenRequests(
        bool bidirectional,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (pendingStreamOpenRequests.IsEmpty)
        {
            return false;
        }

        bool stateChanged = false;
        KeyValuePair<long, StreamOpenRequestCompletionSource>[] pendingRequests = pendingStreamOpenRequests.ToArray();
        Array.Sort(pendingRequests, static (left, right) => left.Key.CompareTo(right.Key));

        foreach (KeyValuePair<long, StreamOpenRequestCompletionSource> pendingRequest in pendingRequests)
        {
            QuicStreamType streamType = pendingRequest.Value.StreamType;
            if ((streamType == QuicStreamType.Bidirectional) != bidirectional)
            {
                continue;
            }

            if (!TryProcessPendingStreamOpenRequest(
                pendingRequest.Key,
                streamType,
                ref effects,
                out bool stillPending))
            {
                continue;
            }

            if (stillPending)
            {
                return stateChanged;
            }

            stateChanged = true;
        }

        return stateChanged;
    }

    private long? connectionBlockedUntilTicks;
    private ulong advertisedBlockedLimit;

    private bool TryRetryPendingStreamWriteRequests(
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        List<PendingOversizedWriteContinuation>? pendingContinuations = null;
        bool stateChanged = false;
        lock (pendingStreamActionRequestsGate)
        {
            int pendingRetryCount = pendingStreamWriteRetryRequests.Count;
            if (pendingRetryCount == 0)
            {
                return false;
            }

            // Snapshot the ordered batch before any blocked request can put itself
            // back at the front and consume a different stream's turn.
            Span<long> batch = pendingRetryCount <= 32
                ? stackalloc long[pendingRetryCount]
                : new long[pendingRetryCount];
            for (int index = 0; index < batch.Length; index++)
            {
                batch[index] = pendingStreamWriteRetryRequests.Dequeue();
            }

            foreach (long requestId in batch)
            {
                if (!pendingStreamActionRequests.TryGetValue(
                        requestId,
                        out QuicConnectionRuntime.StreamActionRequestCompletionSource? completion)
                    || !completion.TryClearQueuedForWriteRetry())
                {
                    continue;
                }

                int admittedChunkCount = 0;
                int chunkQuantum = GetOversizedWriteChunkQuantum(completion);
                bool continueOversizedWrite;
                do
                {
                    continueOversizedWrite = false;
                    if (HandleWriteStreamActionLocked(
                            nowTicks,
                            requestId,
                            completion.StreamId,
                            completion.HasPendingOversizedStreamData
                                ? completion.GetPendingOversizedStreamData(MaximumStreamWriteChunkBytes)
                                : completion.GetOwnedStreamDataMemory(),
                            ReadOnlyMemory<byte>.Empty,
                            completion.ActionKind == QuicConnectionStreamActionKind.Finish
                                && (!completion.IsOversizedWrite
                                    || completion.IsPendingOversizedFinalChunk(MaximumStreamWriteChunkBytes)),
                            ref effects,
                            ref continueOversizedWrite))
                    {
                        stateChanged = true;
                    }

                    if (continueOversizedWrite
                        && ++admittedChunkCount >= chunkQuantum)
                    {
                        (pendingContinuations ??= []).Add(
                            new PendingOversizedWriteContinuation(requestId, completion));
                        continueOversizedWrite = false;
                    }
                }
                while (continueOversizedWrite);
            }

            if (pendingStreamWriteRetryRequests.Count == 0 && TimerState.FlowControlBlocked.DueTicks.HasValue)
            {
                AppendTimerDeadlineEffect(ref effects, QuicConnectionTimerKind.FlowControlBlocked, null);
            }
        }

        if (pendingContinuations is not null)
        {
            foreach (PendingOversizedWriteContinuation continuation in pendingContinuations)
            {
                PostOversizedWriteContinuation(continuation);
            }
        }

        return stateChanged;
    }

    private bool TryProcessPendingStreamOpenRequest(
        long requestId,
        QuicStreamType streamType,
        ref QuicConnectionEffectAccumulator effects,
        out bool stillPending)
    {
        stillPending = false;

        if (!pendingStreamOpenRequests.TryGetValue(requestId, out QuicConnectionRuntime.StreamOpenRequestCompletionSource? completion)
            || completion.StreamType != streamType)
        {
            return false;
        }

        if (!TryValidateStreamSendBoundary(out Exception? exception))
        {
            if (TryRemovePendingStreamOpenRequest(requestId, out QuicConnectionRuntime.StreamOpenRequestCompletionSource? removedCompletion))
            {
                removedCompletion!.TrySetException(exception!);
            }
            else
            {
                completion.TrySetException(exception!);
            }

            return true;
        }

        bool bidirectional = streamType == QuicStreamType.Bidirectional;
        if (!streamRegistry.Bookkeeping.TryPeekLocalStream(
                bidirectional,
                out QuicStreamId streamId,
                out QuicStreamsBlockedFrame blockedFrame))
        {
            _ = TryEmitStreamsBlockedSignal(blockedFrame, ref effects);
            stillPending = true;
            return true;
        }

        if (!TryRemovePendingStreamOpenRequest(requestId, out QuicConnectionRuntime.StreamOpenRequestCompletionSource? openCompletion))
        {
            return false;
        }

        if (!TryBuildOutboundStreamPayload(
                streamId.Value,
                0,
                ReadOnlySpan<byte>.Empty,
                fin: false,
                out byte[] streamPayload,
                out int streamPayloadLength,
                out QuicBufferCopyLifetimeToken
                    streamPayloadLifetimeToken))
        {
            openCompletion!.TrySetException(new InvalidOperationException("The connection runtime could not build the stream open payload."));
            return true;
        }

        if (!TryProtectAndAccountStreamApplicationPayload(
            streamPayload.AsMemory(0, streamPayloadLength),
            streamPayload,
            streamPayloadLifetimeToken,
            "The connection runtime could not protect the stream open packet.",
            "The connection cannot send the stream open packet.",
            probePacket: false,
            streamId: streamId.Value,
            streamIds: null,
            ref effects,
            out QuicConnectionPathIdentity sendPathIdentity,
            out ReadOnlyMemory<byte> protectedPacket,
            out Exception? payloadException))
        {
            ReleaseTrackedBufferOwner(
                streamPayload,
                in streamPayloadLifetimeToken,
                QuicBufferReleaseReason.Failed);
            if (IsTransientCongestionExhaustion(payloadException))
            {
                if (!streamRegistry.Bookkeeping.TryOpenLocalStream(bidirectional, out QuicStreamId congestionCommittedStreamId, out QuicStreamsBlockedFrame congestionCommittedBlockedFrame))
                {
                    _ = congestionCommittedBlockedFrame;
                    openCompletion!.TrySetException(new InvalidOperationException("The connection runtime could not commit the stream open."));
                    return true;
                }

                if (congestionCommittedStreamId.Value != streamId.Value)
                {
                    openCompletion!.TrySetException(new InvalidOperationException("The connection runtime committed an unexpected outbound stream identifier."));
                    return true;
                }

                streamRegistry.Publish(congestionCommittedStreamId.Value, QuicConnectionStreamOwnership.Local, lastTransitionTicks);
                openCompletion!.TrySetResult(congestionCommittedStreamId.Value);
                return true;
            }

            openCompletion!.TrySetException(payloadException!);
            return true;
        }

        if (!streamRegistry.Bookkeeping.TryOpenLocalStream(bidirectional, out QuicStreamId committedStreamId, out QuicStreamsBlockedFrame committedBlockedFrame))
        {
            _ = committedBlockedFrame;
            openCompletion!.TrySetException(new InvalidOperationException("The connection runtime could not commit the stream open."));
            return true;
        }

        if (committedStreamId.Value != streamId.Value)
        {
            openCompletion!.TrySetException(new InvalidOperationException("The connection runtime committed an unexpected outbound stream identifier."));
            return true;
        }

        AppendSendDatagramEffect(ref effects,
            sendPathIdentity,
            protectedPacket);
        AppendLifecycleTimerEffects(ref effects);

        streamRegistry.Publish(committedStreamId.Value, QuicConnectionStreamOwnership.Local, lastTransitionTicks);
        openCompletion!.TrySetResult(committedStreamId.Value);
        return true;
    }

    private bool HandleWriteStreamAction(
        long nowTicks,
        long requestId,
        ulong streamId,
        ReadOnlyMemory<byte> streamData,
        ReadOnlyMemory<byte> streamDataSuffix,
        bool finishWrites,
        ref QuicConnectionEffectAccumulator effects)
    {
        PendingOversizedWriteContinuation? pendingContinuation = null;
        PendingAdaptiveBackpressureContinuation?
            pendingBackpressureContinuation = null;
        bool stateChanged = false;
        lock (pendingStreamActionRequestsGate)
        {
            if (AdaptiveBackpressureDecisionEnabled
                && pendingStreamActionRequests.TryGetValue(
                    requestId,
                    out QuicConnectionRuntime
                        .StreamActionRequestCompletionSource? admissionCompletion)
                && admissionCompletion
                    .TryMarkAdaptiveBackpressureAdmissionEvaluated())
            {
                QuicRetentionSnapshot retention =
                    applicationSendQueue.CaptureRetentionSnapshot();
                QuicAdaptiveBackpressurePolicyDecision
                    backpressureDecision =
                        ResolveAdaptiveBackpressurePolicyDecision(
                            retention.RetainedBufferCount > int.MaxValue
                                ? int.MaxValue
                                : (int)retention.RetainedBufferCount,
                            retention.RetainedByteCount,
                            continuationAvailable:
                                streamWriteDispatcher is not null
                                || !IsDisposed);
                TryPublishAdaptiveBackpressureObservation(
                    requestId,
                    in backpressureDecision);
                if (backpressureDecision.DelayApplied)
                {
                    pendingBackpressureContinuation = new(
                        requestId,
                        admissionCompletion,
                        finishWrites
                            ? QuicConnectionStreamActionKind.Finish
                            : QuicConnectionStreamActionKind.Write,
                        streamId,
                        streamData,
                        streamDataSuffix);
                    stateChanged = true;
                }
            }

            if (!pendingBackpressureContinuation.HasValue)
            {
                int admittedChunkCount = 0;
                int chunkQuantum = GetOversizedWriteChunkQuantum(requestId);
                do
                {
                    bool continueOversizedWrite = false;
                    stateChanged |= HandleWriteStreamActionLocked(
                        nowTicks,
                        requestId,
                        streamId,
                        streamData,
                        streamDataSuffix,
                        finishWrites,
                        ref effects,
                        ref continueOversizedWrite);
                    if (!continueOversizedWrite)
                    {
                        break;
                    }

                    if (++admittedChunkCount >= chunkQuantum)
                    {
                        if (pendingStreamActionRequests.TryGetValue(
                                requestId,
                                out QuicConnectionRuntime.StreamActionRequestCompletionSource? completion)
                            && completion.HasPendingOversizedStreamData)
                        {
                            pendingContinuation =
                                new PendingOversizedWriteContinuation(
                                    requestId,
                                    completion);
                        }

                        break;
                    }
                }
                while (true);
            }
        }

        if (pendingBackpressureContinuation.HasValue)
        {
            PostAdaptiveBackpressureContinuation(
                pendingBackpressureContinuation.Value);
        }

        if (pendingContinuation.HasValue)
        {
            PostOversizedWriteContinuation(pendingContinuation.Value);
        }

        return stateChanged;
    }

    private void PostAdaptiveBackpressureContinuation(
        PendingAdaptiveBackpressureContinuation continuation)
    {
        Func<long, QuicConnectionStreamActionKind, ulong,
            ReadOnlyMemory<byte>, ReadOnlyMemory<byte>, bool>? dispatcher =
                streamWriteDispatcher;
        Exception? exception = null;
        bool posted = false;
        try
        {
            posted = dispatcher?.Invoke(
                continuation.RequestId,
                continuation.ActionKind,
                continuation.StreamId,
                continuation.StreamData,
                continuation.StreamDataSuffix)
                ?? TryPostLocalApiEvent(
                    new QuicConnectionStreamActionEvent(
                        clock.Ticks,
                        continuation.RequestId,
                        continuation.ActionKind,
                        StreamId: continuation.StreamId,
                        StreamData: continuation.StreamData,
                        StreamDataSuffix:
                            continuation.StreamDataSuffix));
        }
        catch (Exception caughtException)
        {
            exception = caughtException;
        }

        if (posted
            || !TryRemovePendingStreamActionRequest(
                continuation.RequestId,
                continuation.Completion))
        {
            return;
        }

        continuation.Completion.TrySetException(
            exception ?? new InvalidOperationException(
                "The connection runtime could not queue the adaptive-backpressure continuation."));
    }

    private static int GetOversizedWriteChunkQuantum(
        QuicConnectionRuntime.StreamActionRequestCompletionSource completion)
        => completion.IsOversizedWrite
            ? completion.OversizedWriteChunkQuantum
            : QuicOversizedWriteAdmissionPolicy.SingleFragmentChunkQuantum;

    private int GetOversizedWriteChunkQuantum(long requestId)
        => pendingStreamActionRequests.TryGetValue(
                requestId,
                out QuicConnectionRuntime.StreamActionRequestCompletionSource? completion)
            ? GetOversizedWriteChunkQuantum(completion)
            : 1;

    private void PostOversizedWriteContinuation(PendingOversizedWriteContinuation continuation)
    {
        Func<long, QuicConnectionStreamActionKind, ulong, ReadOnlyMemory<byte>, ReadOnlyMemory<byte>, bool>? dispatcher =
            streamWriteDispatcher;
        QuicConnectionRuntime.StreamActionRequestCompletionSource completion = continuation.Completion;
        Exception? exception = null;
        bool posted = false;
        try
        {
            // Cancellation can remove the request after the actor releases its gate but before this post.
            // Stream-action transitions are request-ID gated, so that unavoidable stale event is a no-op.
            if (completion.HasPendingOversizedStreamData)
            {
                completion.RecordOversizedWriteContinuationPost(
                    continuation.RequestId);
                ReadOnlyMemory<byte> streamData =
                    completion.GetPendingOversizedStreamData(
                        MaximumStreamWriteChunkBytes);
                posted = dispatcher?.Invoke(
                        continuation.RequestId,
                        completion.ActionKind,
                        completion.StreamId,
                        streamData,
                        ReadOnlyMemory<byte>.Empty)
                    ?? TryPostLocalApiEvent(
                        new QuicConnectionStreamActionEvent(
                            clock.Ticks,
                            continuation.RequestId,
                            completion.ActionKind,
                            StreamId: completion.StreamId,
                            StreamData: streamData));
            }
        }
        catch (Exception caughtException)
        {
            exception = caughtException;
        }

        if (posted
            || !TryRemovePendingStreamActionRequest(
                continuation.RequestId,
                out QuicConnectionRuntime.StreamActionRequestCompletionSource removedCompletion)
            || !ReferenceEquals(removedCompletion, completion))
        {
            return;
        }

        completion.TrySetException(
            exception ?? new InvalidOperationException(
                "The connection runtime could not queue the oversized stream write continuation."),
            QuicOversizedWriteOutcome.ContinuationPostFailed);
    }

    private bool HandleWriteStreamActionLocked(
        long nowTicks,
        long requestId,
        ulong streamId,
        ReadOnlyMemory<byte> streamData,
        ReadOnlyMemory<byte> streamDataSuffix,
        bool finishWrites,
        ref QuicConnectionEffectAccumulator effects,
        ref bool continueOversizedWrite)
    {
            if (!pendingStreamActionRequests.TryGetValue(requestId, out QuicConnectionRuntime.StreamActionRequestCompletionSource? completion))
            {
                return false;
            }

            if (completion.HasPendingOversizedStreamData)
            {
                streamData = completion.GetPendingOversizedStreamData(MaximumStreamWriteChunkBytes);
                streamDataSuffix = ReadOnlyMemory<byte>.Empty;
                finishWrites = completion.ActionKind == QuicConnectionStreamActionKind.Finish
                    && completion.IsPendingOversizedFinalChunk(MaximumStreamWriteChunkBytes);
            }

            if (!TryValidateStreamSendBoundary(out Exception? exception))
            {
                CompleteStreamWriteRequestException(requestId, completion, exception!);
                return false;
            }

            QuicConnectionStreamWritePreparationStatus preparationStatus = streamRegistry.Bookkeeping.PrepareStreamWrite(
                streamId,
                checked(streamData.Length + streamDataSuffix.Length),
                finishWrites,
                out QuicConnectionStreamWritePreparation preparation,
                out QuicDataBlockedFrame dataBlockedFrame,
                out QuicStreamDataBlockedFrame streamDataBlockedFrame,
                out QuicTransportErrorCode errorCode,
                out bool blockedByStream);
            if (preparationStatus == QuicConnectionStreamWritePreparationStatus.Unavailable)
            {
                CompleteStreamWriteRequestException(requestId, completion, errorCode != default
                    ? new QuicException(
                        QuicError.TransportError,
                        null,
                        (long)errorCode,
                        "The stream write could not be committed.")
                    : new InvalidOperationException("The stream is not available on this connection."));
                return false;
            }

            if (preparationStatus == QuicConnectionStreamWritePreparationStatus.NotWritable)
            {
                CompleteStreamWriteRequestException(
                    requestId,
                    completion,
                    new InvalidOperationException("This stream does not have a writable side."));
                return false;
            }

            if (preparationStatus == QuicConnectionStreamWritePreparationStatus.Completed)
            {
                if (finishWrites)
                {
                    CompleteStreamWriteRequestSuccess(
                        requestId,
                        completion,
                        committedStreamDataLength: 0,
                        ref continueOversizedWrite);
                    return false;
                }

                CompleteStreamWriteRequestException(
                    requestId,
                    completion,
                    new InvalidOperationException("The writable side is already completed."));
                return false;
            }

            if (preparationStatus == QuicConnectionStreamWritePreparationStatus.Error)
            {
                CompleteStreamWriteRequestException(
                    requestId,
                    completion,
                    new QuicException(
                        QuicError.TransportError,
                        null,
                        (long)errorCode,
                        "The stream write could not be committed."));
                return false;
            }

            if (preparationStatus == QuicConnectionStreamWritePreparationStatus.Blocked)
            {
                if (!completion.IsOversizedWrite)
                {
                    bool reusedCapacity =
                        completion.EnsureOwnedStreamData(
                            streamData.Span,
                            streamDataSuffix.Span);
                    int copiedBytes = checked(
                        streamData.Length
                        + streamDataSuffix.Length);
                    QuicBufferCopyLifetimeToken lifetimeToken =
                        TryPublishBufferCopyObservation(
                        QuicBufferCopyPath.ApplicationWriteRequest,
                        reusedCapacity
                            ? QuicBufferCopyOperation.ReuseAndCopy
                            : QuicBufferCopyOperation.Copy,
                        QuicBufferCopyDecisionBoundary.StreamWriteRetry,
                        requestId,
                        copiedBytes,
                        copiedBytes,
                        (streamData.IsEmpty ? 0 : 1)
                            + (streamDataSuffix.IsEmpty ? 0 : 1),
                        copiedBytes,
                        completion.OwnedStreamDataCapacity,
                        trackTerminalRelease: !reusedCapacity);
                    if (!reusedCapacity)
                    {
                        completion.SetOwnedStreamDataLifetimeToken(
                            in lifetimeToken);
                    }
                }
                QueuePendingStreamWriteRetry(requestId, completion);
                TryEmitFlowControlBlockedSignal(
                    completion, nowTicks, blockedByStream, dataBlockedFrame, streamDataBlockedFrame, ref effects);
                return true;
            }

            if (preparationStatus != QuicConnectionStreamWritePreparationStatus.Reserved)
            {
                CompleteStreamWriteRequestException(
                    requestId,
                    completion,
                    new InvalidOperationException("The stream send state is unavailable."));
                return false;
            }

            completion.StreamBlockedUntilTicks = null;
            ulong writeOffset = preparation.WriteOffset;
            if (ApplicationSendDebugEnabled)
            {
                Console.Error.WriteLine(
                    $"app-tx role={tlsState.Role} stream={streamId} offset={writeOffset} length={checked(streamData.Length + streamDataSuffix.Length)} fin={finishWrites} " +
                    $"queue={applicationSendQueue.Count} retrans={sendRuntime.PendingRetransmissionCount} " +
                    $"ackInFlight={sendRuntime.HasAckElicitingPacketsInFlight} validated={(activePath?.AmplificationState.IsAddressValidated ?? false)} " +
                    $"oneRtt={tlsState.OneRttProtectPacketProtectionMaterial.HasValue} handshakeConfirmed={HandshakeConfirmed}.");
            }

            return HandleWriteStreamActionAfterReservation(
                nowTicks,
                requestId,
                completion,
                streamId,
                streamData,
                streamDataSuffix,
                finishWrites,
                writeOffset,
                preparation.SendStateBeforeWrite,
                ref effects,
                ref continueOversizedWrite);
    }

    private void QueuePendingStreamWriteRetry(
        long requestId,
        QuicConnectionRuntime.StreamActionRequestCompletionSource completion)
    {
        if (completion.TryMarkQueuedForWriteRetry())
        {
            pendingStreamWriteRetryRequests.Enqueue(requestId, requestId);
        }
    }

    private bool HandleWriteStreamActionAfterReservation(
        long nowTicks,
        long requestId,
        QuicConnectionRuntime.StreamActionRequestCompletionSource completion,
        ulong streamId,
        ReadOnlyMemory<byte> streamData,
        ReadOnlyMemory<byte> streamDataSuffix,
        bool finishWrites,
        ulong writeOffset,
        QuicConnectionStreamSendStateSnapshot sendStateBeforeWrite,
        ref QuicConnectionEffectAccumulator effects,
        ref bool continueOversizedWrite)
    {
        ReadOnlySpan<byte> committedStreamData = completion.HasOwnedStreamData
            ? completion.GetOwnedStreamDataSpan()
            : streamData.Span;
        ReadOnlySpan<byte> committedStreamDataSuffix = completion.HasOwnedStreamData
            ? ReadOnlySpan<byte>.Empty
            : streamDataSuffix.Span;
        int committedStreamDataLength = checked(committedStreamData.Length + committedStreamDataSuffix.Length);

        LogApplicationSend(
            $"app-tx reserved role={tlsState.Role} stream={streamId} offset={writeOffset} length={committedStreamDataLength} fin={finishWrites} queue={applicationSendQueue.Count}.");

        bool queuedWritesPendingForStream = finishWrites
            && committedStreamDataLength == 0
            && applicationSendQueue.HasPendingWritesForStream(streamId);
        if (queuedWritesPendingForStream)
        {
            LogApplicationSend(
                $"app-tx branch=finish-queued-final role={tlsState.Role} stream={streamId} queue={applicationSendQueue.Count}.");
            if (!TryPromoteQueuedApplicationSendToFinal(streamId))
            {
                return FailWriteAfterRollback(
                    requestId,
                    completion,
                    sendStateBeforeWrite,
                    new InvalidOperationException("The connection runtime could not mark the queued stream write as final."));
            }

            if (!FlushPendingApplicationSends(nowTicks, ref effects, out Exception? flushException))
            {
                if (IsTransientApplicationSendPathBlocked(flushException))
                {
                    CompleteStreamWriteRequestSuccess(
                        requestId,
                        completion,
                        committedStreamDataLength,
                        ref continueOversizedWrite);
                    return true;
                }

                return FailWriteAfterRollback(
                    requestId,
                    completion,
                    sendStateBeforeWrite,
                    flushException ?? new InvalidOperationException("The connection runtime could not flush queued stream writes before finishing the writable side."));
            }

            TryReleasePeerStreamCapacity(streamId, ref effects);
            AppendLifecycleTimerEffects(ref effects);
            CompleteStreamWriteRequestSuccess(
                requestId,
                completion,
                committedStreamDataLength,
                ref continueOversizedWrite);
            return true;
        }

        byte streamFrameType = OutboundStreamControlFrameType;
        if (writeOffset != 0)
        {
            streamFrameType |= QuicStreamFrameBits.OffsetBitMask;
        }

        if (finishWrites)
        {
            streamFrameType |= QuicStreamFrameBits.FinBitMask;
        }

        int maximumApplicationPayloadBytes = GetMaximumQueuedApplicationPayloadBytes();
        if (!TryGetOutboundStreamFrameLength(
                streamFrameType,
                streamId,
                writeOffset,
                committedStreamDataLength,
                out int streamFrameLength))
        {
            return FailWriteAfterRollback(
                requestId,
                completion,
                sendStateBeforeWrite,
                new InvalidOperationException("The connection runtime could not size the stream write payload."));
        }

        if (streamFrameLength > maximumApplicationPayloadBytes)
        {
            byte[] queuedStreamData = QuicBufferPool.RentBytes(
                committedStreamDataLength,
                QuicBufferPoolOwner.QueuedRawStreamData);
            committedStreamData.CopyTo(queuedStreamData);
            committedStreamDataSuffix.CopyTo(queuedStreamData.AsSpan(committedStreamData.Length));
            QuicBufferCopyLifetimeToken queuedStreamDataLifetimeToken =
                TryPublishBufferCopyObservation(
                    QuicBufferCopyPath.OversizedRawQueue,
                    QuicBufferCopyOperation.Copy,
                    QuicBufferCopyDecisionBoundary.LogicalWriteAdmission,
                    requestId,
                    committedStreamDataLength,
                    committedStreamDataLength,
                    (committedStreamData.IsEmpty ? 0 : 1)
                        + (committedStreamDataSuffix.IsEmpty ? 0 : 1),
                    committedStreamDataLength,
                    queuedStreamData.Length,
                    trackTerminalRelease: true);
            completion.ReleaseOwnedStreamData(
                QuicBufferReleaseReason.CopiedToNextOwner);

            if (!streamRegistry.Bookkeeping.TryGetStreamPriority(streamId, out int oversizedStreamPriority))
            {
                oversizedStreamPriority = 0;
            }

            bool oversizedRetransmissionPending =
                sendRuntime.HasPendingRetransmission(
                    QuicPacketNumberSpace.ApplicationData);
            QueuePendingRawApplicationSend(
                streamId,
                oversizedStreamPriority,
                writeOffset,
                finishWrites,
                queuedStreamData,
                committedStreamDataLength,
                queuedStreamDataLifetimeToken,
                oversizedRetransmissionPending
                    ? QuicApplicationSendQueueCause.PendingRetransmission
                    : QuicApplicationSendQueueCause.OversizedWrite,
                nowTicks,
                tryFlushPendingApplicationSendsAfterEnqueue: true,
                ref effects);
            if (oversizedRetransmissionPending)
            {
                _ = TryFlushPendingRetransmissions(
                    QuicPacketNumberSpace.ApplicationData,
                    nowTicks,
                    probePacket: false,
                    ref effects);
                AppendLifecycleTimerEffects(ref effects);
            }

            CompleteStreamWriteRequestSuccess(
                requestId,
                completion,
                committedStreamDataLength,
                ref continueOversizedWrite);
            return true;
        }

        if (!TryBuildOutboundStreamPayload(
                streamId,
                writeOffset,
                committedStreamData,
                committedStreamDataSuffix,
                finishWrites,
                out byte[] streamPayload,
                out int streamPayloadLength,
                out QuicBufferCopyLifetimeToken
                    streamPayloadLifetimeToken))
        {
            return FailWriteAfterRollback(
                requestId,
                completion,
                sendStateBeforeWrite,
                new InvalidOperationException("The connection runtime could not build the stream write payload."));
        }

        completion.ReleaseOwnedStreamData(
            QuicBufferReleaseReason.CopiedToNextOwner);

        if (!streamRegistry.Bookkeeping.TryGetStreamPriority(streamId, out int streamPriority))
        {
            streamPriority = 0;
        }

        bool retransmissionPending =
            sendRuntime.HasPendingRetransmission(
                QuicPacketNumberSpace.ApplicationData);
        bool addressValidated =
            activePath?.AmplificationState.IsAddressValidated ?? false;
        bool delaySmallWrite =
            !finishWrites
            && committedStreamDataLength > 0
            && addressValidated
            && (applicationSendQueue.Count > 0
                || committedStreamDataLength
                    < ApplicationSendDelayThresholdBytes);
        if (PacketFlushCadenceDecisionEnabled)
        {
            QuicPacketFlushCadencePolicyDecision flushDecision =
                ResolvePacketFlushCadencePolicyDecision(
                    committedStreamDataLength,
                    applicationSendQueue.Count,
                    finishWrites,
                    addressValidated,
                    retransmissionPending);
            TryPublishPacketFlushCadenceObservation(
                requestId,
                in flushDecision);
            delaySmallWrite = flushDecision.DelayApplied;
        }

        if (retransmissionPending)
        {
            LogApplicationSend(
                $"app-tx branch=pending-retransmission role={tlsState.Role} stream={streamId} queue={applicationSendQueue.Count}.");
            QueuePendingApplicationSend(
                streamId,
                streamPriority,
                streamPayload,
                streamPayloadLength,
                streamPayloadLifetimeToken,
                QuicApplicationSendQueueCause.PendingRetransmission,
                nowTicks,
                tryFlushPendingApplicationSendsAfterEnqueue: true,
                ref effects);
            _ = TryFlushPendingRetransmissions(
                QuicPacketNumberSpace.ApplicationData,
                nowTicks,
                probePacket: false,
                ref effects);
            AppendLifecycleTimerEffects(ref effects);
            CompleteStreamWriteRequestSuccess(
                requestId,
                completion,
                committedStreamDataLength,
                ref continueOversizedWrite);
            return true;
        }

        if (delaySmallWrite)
        {
            LogApplicationSend(
                $"app-tx branch=delay-small-write role={tlsState.Role} stream={streamId} queue={applicationSendQueue.Count}.");
            QueuePendingApplicationSend(
                streamId,
                streamPriority,
                streamPayload,
                streamPayloadLength,
                streamPayloadLifetimeToken,
                QuicApplicationSendQueueCause.SmallWriteDelay,
                nowTicks,
                tryFlushPendingApplicationSendsAfterEnqueue: false,
                ref effects);
            CompleteStreamWriteRequestSuccess(
                requestId,
                completion,
                committedStreamDataLength,
                ref continueOversizedWrite);
            return true;
        }

        LogApplicationSend(
            $"app-tx branch=direct-send role={tlsState.Role} stream={streamId} payloadLength={streamPayloadLength} queue={applicationSendQueue.Count}.");

        Exception? exception = null;
        if (!TryProtectAndAccountStreamApplicationPayload(
            streamPayload.AsMemory(0, streamPayloadLength),
            streamPayload,
            streamPayloadLifetimeToken,
            "The connection runtime could not protect the stream write packet.",
            StreamWriteSendBlockedMessage,
            probePacket: false,
            streamId: streamId,
            streamIds: null,
            ref effects,
            out QuicConnectionPathIdentity sendPathIdentity,
            out ReadOnlyMemory<byte> protectedPacket,
            out exception))
        {
            if (IsTransientApplicationSendPathBlocked(exception))
            {
                LogApplicationSend(
                    $"app-tx branch=direct-send-blocked role={tlsState.Role} stream={streamId} length={streamPayloadLength} reason={exception?.Message}.");
                QueuePendingApplicationSend(
                    streamId,
                    streamPriority,
                    streamPayload,
                    streamPayloadLength,
                    streamPayloadLifetimeToken,
                    QuicApplicationSendQueueCause.DirectSendBlocked,
                    nowTicks,
                    tryFlushPendingApplicationSendsAfterEnqueue: true,
                    ref effects,
                    out Exception? queuedFlushException);
                if (queuedFlushException is not null && !IsTransientApplicationSendPathBlocked(queuedFlushException))
                {
                    // The stream state and queued payload are already committed, so this path cannot safely roll
                    // back. It must still complete the caller instead of orphaning the request after removal.
                    CompleteStreamWriteRequestException(
                        requestId,
                        completion,
                        queuedFlushException);
                    return false;
                }

                CompleteStreamWriteRequestSuccess(
                    requestId,
                    completion,
                    committedStreamDataLength,
                    ref continueOversizedWrite);
                return true;
            }

            ReleaseTrackedBufferOwner(
                streamPayload,
                in streamPayloadLifetimeToken,
                QuicBufferReleaseReason.Failed);
            return FailWriteAfterRollback(
                requestId,
                completion,
                sendStateBeforeWrite,
                exception!);
        }

        AppendSendDatagramEffect(ref effects, sendPathIdentity, protectedPacket);

        LogApplicationSend(
            $"app-tx sent role={tlsState.Role} stream={streamId} packet={protectedPacket.Length} fin={finishWrites} queue={applicationSendQueue.Count}.");

        if (finishWrites)
        {
            TryReleasePeerStreamCapacity(streamId, ref effects);
        }

        AppendLifecycleTimerEffects(ref effects);
        CompleteStreamWriteRequestSuccess(
            requestId,
            completion,
            committedStreamDataLength,
            ref continueOversizedWrite);
        return true;
    }

    private long? GetApplicationPacingDeadline(long nowTicks)
    {
        if (activePath is not { } path)
        {
            return null;
        }

        var identity = path.Identity;
        ulong maximum = path.MaximumDatagramSizeState.MaximumDatagramSizeBytes;
        if (TryGetPermittedPeerMigrationSendPath(out var migrating)
            && TryGetCandidatePath(migrating, out var candidate))
        {
            identity = migrating;
            maximum = candidate.MaximumDatagramSizeState.MaximumDatagramSizeBytes;
        }

        ulong delay = applicationPacer.GetDelayMicros(
            identity,
            GetElapsedMicros(nowTicks),
            maximum,
            sendRuntime.FlowController.CongestionControlState.CongestionWindowBytes,
            sendRuntime.RttEstimator.SmoothedRttMicros);
        return delay == 0 ? null : SaturatingAdd(nowTicks, ConvertMicrosToTicks(delay));
    }

    private long NextQueuedSendDeadline(long nowTicks)
        => GetApplicationPacingDeadline(nowTicks)
            ?? SaturatingAdd(nowTicks, ConvertMicrosToTicks(ApplicationSendDelayMicros));

    private bool TryFlushFragmentedQueuedApplicationSend(
        PendingApplicationSendRequest queuedWrite,
        QuicStreamFrame queuedFrame,
        int fragmentDataLength,
        long nowTicks,
        bool probePacket,
        ref QuicConnectionEffectAccumulator effects,
        out Exception? exception)
    {
        exception = null;
        long formatStartedTimestamp = QuicMetrics.GetApplicationSendPhaseStartTimestamp();

        if (fragmentDataLength <= 0
            || fragmentDataLength > queuedFrame.StreamDataLength)
        {
            exception = new InvalidOperationException("The connection runtime could not split the queued stream write packet.");
            return false;
        }

        if (!TryBuildOutboundStreamPayload(
                queuedFrame.StreamId.Value,
                queuedFrame.Offset,
                queuedFrame.StreamData[..fragmentDataLength],
                fin: false,
                out byte[] fragmentPayload,
                out int fragmentPayloadLength,
                out QuicBufferCopyLifetimeToken
                    fragmentPayloadLifetimeToken))
        {
            exception = new InvalidOperationException("The connection runtime could not build the queued stream write fragment.");
            return false;
        }

        bool hasRemainder = fragmentDataLength < queuedFrame.StreamDataLength;
        QuicStreamPayloadRemainderLayout remainderLayout = default;
        if (hasRemainder
            && !queuedWrite.ContainsRawStreamData
            && !QuicStreamPayloadSizer.TryCreateRemainderLayout(
                queuedFrame,
                queuedWrite.StreamPayloadOffset,
                fragmentDataLength,
                ApplicationMinimumProtectedPayloadLength,
                queuedWrite.StreamPayload.Length,
                out remainderLayout))
        {
            ReleaseTrackedBufferOwner(
                fragmentPayload,
                in fragmentPayloadLifetimeToken,
                QuicBufferReleaseReason.Failed);
            exception = new InvalidOperationException("The connection runtime could not plan the queued stream write remainder.");
            return false;
        }

        QuicMetrics.RecordApplicationSendPhaseTime(
            tlsState.Role,
            "fragment_format",
            formatStartedTimestamp);

        long protectStartedTimestamp = QuicMetrics.GetApplicationSendPhaseStartTimestamp();

        if (!TryProtectAndAccountStreamApplicationPayload(
                fragmentPayload.AsMemory(0, fragmentPayloadLength),
                fragmentPayload,
                fragmentPayloadLifetimeToken,
                "The connection runtime could not protect the queued stream write packet.",
                QueuedStreamWriteSendBlockedMessage,
                probePacket,
                streamId: queuedWrite.StreamId,
                streamIds: null,
                ref effects,
                out QuicConnectionPathIdentity sendPathIdentity,
                out ReadOnlyMemory<byte> protectedPacket,
                out exception))
        {
            QuicMetrics.RecordApplicationSendPhaseTime(
                tlsState.Role,
                "fragment_protect_and_account",
                protectStartedTimestamp);
            ReleaseTrackedBufferOwner(
                fragmentPayload,
                in fragmentPayloadLifetimeToken,
                QuicBufferReleaseReason.Failed);
            return false;
        }

        QuicMetrics.RecordApplicationSendPhaseTime(
            tlsState.Role,
            "fragment_protect_and_account",
            protectStartedTimestamp);

        long commitStartedTimestamp = QuicMetrics.GetApplicationSendPhaseStartTimestamp();
        long queueMutationStartedTimestamp = QuicMetrics.GetApplicationSendPhaseStartTimestamp();

        if (hasRemainder && queuedWrite.ContainsRawStreamData)
        {
            if (!applicationSendQueue.TryAdvanceQueuedRawStreamData(
                    queuedWrite.Sequence,
                    queuedWrite.StreamPayload,
                    fragmentDataLength))
            {
                throw new InvalidOperationException("The connection runtime could not advance the queued raw stream write after a partial send.");
            }
        }
        else if (hasRemainder)
        {
            QuicStreamPayloadSizer.ApplyRemainderLayout(
                queuedWrite.StreamPayload,
                remainderLayout);
            if (!applicationSendQueue.TryUpdateQueuedWritePayloadSlice(
                    queuedWrite.Sequence,
                    queuedWrite.StreamPayload,
                    remainderLayout.PayloadOffset,
                    remainderLayout.PayloadLength))
            {
                throw new InvalidOperationException("The connection runtime could not update the queued stream write after a partial send.");
            }
        }
        else if (!applicationSendQueue.TryRemoveQueuedWrite(
            queuedWrite.Sequence,
            returnPayloads: true,
            releaseReason:
                QuicBufferReleaseReason.CopiedToNextOwner))
        {
            throw new InvalidOperationException("The connection runtime could not remove the completed queued stream write.");
        }

        QuicMetrics.RecordApplicationSendPhaseTime(
            tlsState.Role,
            "fragment_queue_mutation",
            queueMutationStartedTimestamp);

        long sendEffectStartedTimestamp = QuicMetrics.GetApplicationSendPhaseStartTimestamp();
        AppendSendDatagramEffect(ref effects, sendPathIdentity, protectedPacket);
        QuicMetrics.RecordApplicationSendPhaseTime(
            tlsState.Role,
            "fragment_send_effect",
            sendEffectStartedTimestamp);

        long timerEffectsStartedTimestamp = QuicMetrics.GetApplicationSendPhaseStartTimestamp();
        if (!probePacket)
        {
            applicationPacer.RecordSend(protectedPacket.Length);
        }

        pendingApplicationSendDelayDueTicks = applicationSendQueue.Count > 0
            ? NextQueuedSendDeadline(nowTicks)
            : null;
        AppendLifecycleTimerEffects(ref effects);
        QuicMetrics.RecordApplicationSendPhaseTime(
            tlsState.Role,
            "fragment_timer_effects",
            timerEffectsStartedTimestamp);

        QuicMetrics.RecordApplicationSendPhaseTime(
            tlsState.Role,
            "fragment_queue_commit",
            commitStartedTimestamp);

        exception = null;
        return true;
    }

    private void CompleteStreamWriteRequestSuccess(
        long requestId,
        QuicConnectionRuntime.StreamActionRequestCompletionSource completion,
        int committedStreamDataLength,
        ref bool continueOversizedWrite)
    {
        completion.RecordOversizedWriteCommittedFragment(
            committedStreamDataLength);
        if (completion.IsOversizedWrite
            && committedStreamDataLength > 0
            && completion.AdvanceOversizedStreamData(committedStreamDataLength))
        {
            continueOversizedWrite = true;
            return;
        }

        pendingStreamActionRequests.Remove(requestId);
        completion.TrySetResult();
    }

    private void CompleteStreamWriteRequestException(
        long requestId,
        QuicConnectionRuntime.StreamActionRequestCompletionSource completion,
        Exception exception)
    {
        pendingStreamActionRequests.Remove(requestId);
        completion.TrySetException(exception);
    }

    private bool FailWriteAfterRollback(
        long requestId,
        QuicConnectionRuntime.StreamActionRequestCompletionSource completion,
        QuicConnectionStreamSendStateSnapshot sendStateBeforeWrite,
        Exception exception)
    {
        if (!streamRegistry.Bookkeeping.TryRestoreSendState(sendStateBeforeWrite))
        {
            CompleteStreamWriteRequestException(
                requestId,
                completion,
                new InvalidOperationException(
                    "The connection runtime could not roll back the failed stream write.",
                    exception));
            return false;
        }

        CompleteStreamWriteRequestException(
            requestId,
            completion,
            exception);
        return false;
    }

    private void QueuePendingApplicationSend(
        ulong streamId,
        int priority,
        byte[] streamPayload,
        int streamPayloadLength,
        QuicBufferCopyLifetimeToken lifetimeToken,
        QuicApplicationSendQueueCause queueCause,
        long nowTicks,
        bool tryFlushPendingApplicationSendsAfterEnqueue,
        ref QuicConnectionEffectAccumulator effects)
        => QueuePendingApplicationSend(
            streamId,
            priority,
            streamPayload,
            streamPayloadLength,
            lifetimeToken,
            queueCause,
            nowTicks,
            tryFlushPendingApplicationSendsAfterEnqueue,
            ref effects,
            out _);

    private void QueuePendingApplicationSend(
        ulong streamId,
        int priority,
        byte[] streamPayload,
        int streamPayloadLength,
        QuicBufferCopyLifetimeToken lifetimeToken,
        QuicApplicationSendQueueCause queueCause,
        long nowTicks,
        bool tryFlushPendingApplicationSendsAfterEnqueue,
        ref QuicConnectionEffectAccumulator effects,
        out Exception? flushException)
    {
        flushException = null;
        applicationSendQueue.Enqueue(
            streamId,
            priority,
            streamPayload,
            streamPayloadLength,
            GetElapsedMicros(nowTicks),
            queueCause,
            lifetimeToken);

        if (applicationSendQueue.Count == 1)
        {
            pendingApplicationSendDelayDueTicks = NextQueuedSendDeadline(nowTicks);
        }

        LogApplicationSend(
            $"app-tx queue-updated role={tlsState.Role} stream={streamId} length={streamPayloadLength} queue={applicationSendQueue.Count} dueTicks={(pendingApplicationSendDelayDueTicks?.ToString() ?? "null")}.");

        AppendLifecycleTimerEffects(ref effects);
        if (tryFlushPendingApplicationSendsAfterEnqueue)
        {
            _ = TryFlushPendingApplicationSendsAfterRecoveryProgress(nowTicks, ref effects, out flushException);
        }
    }

    private void QueuePendingRawApplicationSend(
        ulong streamId,
        int priority,
        ulong streamOffset,
        bool isFinal,
        byte[] streamData,
        int streamDataLength,
        QuicBufferCopyLifetimeToken lifetimeToken,
        QuicApplicationSendQueueCause queueCause,
        long nowTicks,
        bool tryFlushPendingApplicationSendsAfterEnqueue,
        ref QuicConnectionEffectAccumulator effects)
    {
        applicationSendQueue.EnqueueRawStreamData(
            streamId,
            priority,
            streamData,
            streamDataLength,
            streamOffset,
            isFinal,
            GetElapsedMicros(nowTicks),
            queueCause,
            lifetimeToken);

        if (applicationSendQueue.Count == 1)
        {
            pendingApplicationSendDelayDueTicks = NextQueuedSendDeadline(nowTicks);
        }

        AppendLifecycleTimerEffects(ref effects);
        if (tryFlushPendingApplicationSendsAfterEnqueue)
        {
            _ = TryFlushPendingApplicationSendsAfterRecoveryProgress(nowTicks, ref effects, out _);
        }
    }

    private bool TryPromoteQueuedApplicationSendToFinal(ulong streamId)
    {
        // CONTEXT: When a caller finishes with no new bytes, the latest queued write must be upgraded
        // in place to carry FIN so the stream's byte offsets and pending send order stay consistent.
        // Rebuilding the queued payload here avoids emitting a separate empty FIN packet for the same
        // stream state.
        // SEE: code:src/Incursa.Quic/QuicConnectionRuntime.Streams.cs#HandleWriteStreamAction
        // SEE: code:src/Incursa.Quic/QuicConnectionRuntime.Streams.cs#FlushPendingApplicationSends
        if (!applicationSendQueue.TryGetLatestQueuedWriteForStream(streamId, out PendingApplicationSendRequest queuedWrite))
        {
            return false;
        }

        if (queuedWrite.ContainsRawStreamData)
        {
            return applicationSendQueue.TryMarkQueuedWriteFinal(queuedWrite.Sequence);
        }

        if (!QuicStreamParser.TryParseStreamFrame(
                queuedWrite.StreamPayload.AsSpan(
                    queuedWrite.StreamPayloadOffset,
                    queuedWrite.StreamPayloadLength),
                out QuicStreamFrame frame)
            || !TryBuildOutboundStreamPayload(
                streamId,
                frame.Offset,
                frame.StreamData,
                fin: true,
                out byte[] finalPayload,
                out int finalPayloadLength,
                out QuicBufferCopyLifetimeToken
                    finalPayloadLifetimeToken))
        {
            return false;
        }

        if (!applicationSendQueue.TryReplaceQueuedWritePayload(
                queuedWrite.Sequence,
                finalPayload,
                finalPayloadLength,
                finalPayloadLifetimeToken))
        {
            ReleaseTrackedBufferOwner(
                finalPayload,
                in finalPayloadLifetimeToken,
                QuicBufferReleaseReason.Failed);
            return false;
        }

        return true;
    }

    private bool FlushPendingApplicationSends(long nowTicks, ref QuicConnectionEffectAccumulator effects)
        => FlushPendingApplicationSends(nowTicks, ref effects, out _);

    private bool FlushPendingApplicationSends(
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects,
        out Exception? exception)
        => FlushPendingApplicationSends(nowTicks, probePacket: false, ref effects, out exception);

    private bool FlushPendingApplicationSends(
        long nowTicks,
        bool probePacket,
        ref QuicConnectionEffectAccumulator effects)
        => FlushPendingApplicationSends(nowTicks, probePacket, ref effects, out _);

    private bool FlushPendingApplicationSends(
        long nowTicks,
        bool probePacket,
        ref QuicConnectionEffectAccumulator effects,
        out Exception? exception)
        => FlushPendingApplicationSends(
            nowTicks,
            probePacket,
            QuicQueuedApplicationSendBudget.AllowSingleDatagram(GetMaximumQueuedApplicationPayloadBytes()),
            publishTurnEvidence: !probePacket,
            ref effects,
            out exception);

    private bool FlushPendingApplicationSends(
        long nowTicks,
        bool probePacket,
        QuicQueuedApplicationSendBudget schedulerBudget,
        bool publishTurnEvidence,
        ref QuicConnectionEffectAccumulator effects,
        out Exception? exception)
    {
        bool measureFlushes = RuntimeWorkItemFlushMeasurementEnabled;
        int applicationSendCountBefore = measureFlushes ? applicationSendQueue.Count : 0;
        if (applicationSendQueue.Count == 0)
        {
            pendingApplicationSendDelayDueTicks = null;
            exception = null;
            return false;
        }

        if (!probePacket && GetApplicationPacingDeadline(nowTicks) is long due)
        {
            pendingApplicationSendDelayDueTicks = due;
            AppendLifecycleTimerEffects(ref effects);
            exception = new InvalidOperationException(QueuedStreamWriteSendBlockedMessage);
            return false;
        }

        bool observeApplicationSendTurn =
            publishTurnEvidence && HasApplicationSendTurnObservation();
        bool observeApplicationSendBatch = HasApplicationSendBatchObservation();
        QuicApplicationSendTurnQueueSnapshot queueSnapshot = default;
        QuicSendPolicySnapshot policySnapshot = default;
        if (observeApplicationSendTurn || observeApplicationSendBatch)
        {
            queueSnapshot = applicationSendQueue.CaptureBoundedTurnSnapshot(
                GetElapsedMicros(nowTicks),
                MaximumObservedApplicationSendTurnWrites,
                QuicApplicationSendPressureClassifier.MaximumObservedDistinctStreamCount);
            policySnapshot = CaptureSendPolicyForPath(includeCandidate: true);
        }

        if (observeApplicationSendTurn)
        {
            QuicQueuedApplicationSendBudget observedBudget =
                QuicSendPolicy.ComputeQueuedApplicationSendBudget(policySnapshot);
            TryPublishApplicationSendTurnEvidenceAtPlanningBoundary(
                nowTicks,
                in queueSnapshot,
                in policySnapshot,
                in observedBudget);
        }

        LogApplicationSend(
            $"app-tx flush-start role={tlsState.Role} queue={applicationSendQueue.Count} probe={probePacket} hasOnlyQueuedWrite={applicationSendQueue.Count == 1}.");

        ReadOnlyMemory<byte> combinedPayload = default;
        QuicBufferCopyLifetimeToken
            combinedPayloadLifetimeToken = default;
        ulong? payloadStreamId = null;
        ulong[]? streamIds = null;
        PendingApplicationSendRequest onlyQueuedWrite = default;
        PendingApplicationSendRequest[]? queuedWrites = null;
        byte[]? combinedPayloadOwner = null;
        ReadOnlySpan<PendingApplicationSendRequest> selectedWrites = default;
        QuicBufferCopyPolicyDecision combinedBufferPolicyDecision = default;
        int legalCombinedPayloadLength = 0;
        bool hasCombinedBufferPolicyDecision = false;
        bool hasOnlyQueuedWrite = applicationSendQueue.TryGetOnlyQueuedWrite(out onlyQueuedWrite);
        bool formattedRawQueuedWrite = false;
        QuicApplicationSendBatchPolicyMode batchPolicyMode =
            ApplicationSendBatchPolicyMode;

        try
        {
            if (hasOnlyQueuedWrite)
            {
                QuicApplicationSendPlan sendPlan = QuicApplicationSendScheduler.SelectQueuedApplicationSendPlan(
                    onlyQueuedWrite,
                    schedulerBudget,
                    batchPolicyMode,
                    out QuicStreamFrame onlyQueuedWriteFrame,
                    out exception);
                TryPublishApplicationSendBatchEvidenceAtPlanningBoundary(
                    nowTicks,
                    schedulerBudget,
                    in queueSnapshot,
                    in policySnapshot,
                    in sendPlan);
                if (TryHandleNoQueuedApplicationSendPlan(sendPlan, ref exception))
                {
                    return false;
                }

                if (sendPlan.Kind == QuicApplicationSendPlanKind.Fragment)
                {
                    if (TryFlushFragmentedQueuedApplicationSend(
                            onlyQueuedWrite,
                            onlyQueuedWriteFrame,
                            sendPlan.FragmentDataLength,
                            nowTicks,
                            probePacket,
                            ref effects,
                            out exception))
                    {
                        LogApplicationSend(
                            $"app-tx flush-fragment-sent role={tlsState.Role} stream={onlyQueuedWrite.StreamId} queue={applicationSendQueue.Count}.");
                        exception = null;
                        return true;
                    }

                    if (IsTransientApplicationSendPathBlocked(exception))
                    {
                        pendingApplicationSendDelayDueTicks = SaturatingAdd(
                            nowTicks,
                            ConvertMicrosToTicks(ApplicationSendDelayMicros));
                        AppendLifecycleTimerEffects(ref effects);
                        LogApplicationSend(
                            $"app-tx flush-fragment-blocked role={tlsState.Role} stream={onlyQueuedWrite.StreamId} queue={applicationSendQueue.Count} reason={exception?.Message}.");
                    }

                    return false;
                }

                if (onlyQueuedWrite.ContainsRawStreamData)
                {
                    if (!TryBuildOutboundStreamPayload(
                            onlyQueuedWriteFrame.StreamId.Value,
                            onlyQueuedWriteFrame.Offset,
                            onlyQueuedWriteFrame.StreamData,
                            onlyQueuedWriteFrame.IsFin,
                            out combinedPayloadOwner,
                            out int formattedPayloadLength,
                            out combinedPayloadLifetimeToken))
                    {
                        exception = new InvalidOperationException("The connection runtime could not format the queued raw stream write.");
                        return false;
                    }

                    combinedPayload = combinedPayloadOwner.AsMemory(0, formattedPayloadLength);
                    formattedRawQueuedWrite = true;
                }
                else
                {
                    combinedPayload = onlyQueuedWrite.StreamPayload.AsMemory(
                        onlyQueuedWrite.StreamPayloadOffset,
                        onlyQueuedWrite.StreamPayloadLength);
                }

                payloadStreamId = onlyQueuedWrite.StreamId;
            }
            else
            {
                if (applicationSendTurnPlanner is null)
                {
                    if (!applicationSendQueue.TryGetNextQueuedWrite(out PendingApplicationSendRequest nextQueuedWrite))
                    {
                        exception = null;
                        return false;
                    }

                    QuicApplicationSendPlan nextWritePlan = QuicApplicationSendScheduler.SelectQueuedApplicationSendPlan(
                        nextQueuedWrite,
                        schedulerBudget,
                        batchPolicyMode,
                        out QuicStreamFrame nextQueuedWriteFrame,
                        out exception);
                    if (nextWritePlan.Kind == QuicApplicationSendPlanKind.None
                        || nextWritePlan.Kind == QuicApplicationSendPlanKind.Fragment)
                    {
                        TryPublishApplicationSendBatchEvidenceAtPlanningBoundary(
                            nowTicks,
                            schedulerBudget,
                            in queueSnapshot,
                            in policySnapshot,
                            in nextWritePlan);
                    }
                    if (TryHandleNoQueuedApplicationSendPlan(nextWritePlan, ref exception))
                    {
                        return false;
                    }

                    if (nextWritePlan.Kind == QuicApplicationSendPlanKind.Fragment)
                    {
                        if (TryFlushFragmentedQueuedApplicationSend(
                                nextQueuedWrite,
                                nextQueuedWriteFrame,
                                nextWritePlan.FragmentDataLength,
                                nowTicks,
                                probePacket,
                                ref effects,
                                out exception))
                        {
                            LogApplicationSend(
                                $"app-tx flush-fragment-sent role={tlsState.Role} stream={nextQueuedWrite.StreamId} queue={applicationSendQueue.Count}.");
                            exception = null;
                            return true;
                        }

                        if (IsTransientApplicationSendPathBlocked(exception))
                        {
                            pendingApplicationSendDelayDueTicks = SaturatingAdd(
                                nowTicks,
                                ConvertMicrosToTicks(ApplicationSendDelayMicros));
                            AppendLifecycleTimerEffects(ref effects);
                            LogApplicationSend(
                                $"app-tx flush-fragment-blocked role={tlsState.Role} stream={nextQueuedWrite.StreamId} queue={applicationSendQueue.Count} reason={exception?.Message}.");
                        }

                        return false;
                    }
                }

                queuedWrites = applicationSendQueue.RentSortedQueuedWrites(out int queuedWriteCount);
                Span<PendingApplicationSendRequest> sortedQueuedWrites =
                    queuedWrites.AsSpan(0, queuedWriteCount);

                QuicStreamFrame firstSelectedWriteFrame;
                QuicApplicationSendPlan sendPlan = applicationSendTurnPlanner is null
                    ? QuicApplicationSendScheduler.SelectQueuedApplicationSendPlan(
                        sortedQueuedWrites,
                        schedulerBudget,
                        batchPolicyMode,
                        out firstSelectedWriteFrame,
                        out exception)
                    : QuicApplicationSendTurnPlannerDispatch.SelectQueuedApplicationSendPlan(
                        applicationSendTurnPlanner,
                        sortedQueuedWrites,
                        schedulerBudget,
                        batchPolicyMode,
                        out firstSelectedWriteFrame,
                        out exception);
                TryPublishApplicationSendBatchEvidenceAtPlanningBoundary(
                    nowTicks,
                    schedulerBudget,
                    in queueSnapshot,
                    in policySnapshot,
                    in sendPlan);
                if (TryHandleNoQueuedApplicationSendPlan(sendPlan, ref exception))
                {
                    return false;
                }

                int appliedSelectedWriteCount =
                    sendPlan.SelectedWriteCount;
                if (sendPlan.SelectedWriteCount > 1)
                {
                    combinedBufferPolicyDecision =
                        ResolveBufferCopyPolicyDecision(
                            sendPlan.SelectedWriteCount);
                    appliedSelectedWriteCount =
                        combinedBufferPolicyDecision
                            .AppliedSourceSegmentCount;
                    legalCombinedPayloadLength =
                        sendPlan.EligibleWriteBytes;
                    hasCombinedBufferPolicyDecision = true;
                }

                selectedWrites =
                    sortedQueuedWrites[..appliedSelectedWriteCount];

                if (sendPlan.Kind == QuicApplicationSendPlanKind.Fragment)
                {
                    if (TryFlushFragmentedQueuedApplicationSend(
                            selectedWrites[0],
                            firstSelectedWriteFrame,
                            sendPlan.FragmentDataLength,
                            nowTicks,
                            probePacket,
                            ref effects,
                            out exception))
                    {
                        LogApplicationSend(
                            $"app-tx flush-fragment-sent role={tlsState.Role} stream={selectedWrites[0].StreamId} queue={applicationSendQueue.Count}.");
                        exception = null;
                        return true;
                    }

                    if (IsTransientApplicationSendPathBlocked(exception))
                    {
                        pendingApplicationSendDelayDueTicks = SaturatingAdd(
                            nowTicks,
                            ConvertMicrosToTicks(ApplicationSendDelayMicros));
                        AppendLifecycleTimerEffects(ref effects);
                        LogApplicationSend(
                            $"app-tx flush-fragment-blocked role={tlsState.Role} stream={selectedWrites[0].StreamId} queue={applicationSendQueue.Count} reason={exception?.Message}.");
                    }

                    return false;
                }

                if (selectedWrites.Length == 1 && selectedWrites[0].ContainsRawStreamData)
                {
                    PendingApplicationSendRequest rawQueuedWrite = selectedWrites[0];
                    if (!rawQueuedWrite.TryGetStreamFrame(out QuicStreamFrame rawQueuedWriteFrame)
                        || !TryBuildOutboundStreamPayload(
                            rawQueuedWriteFrame.StreamId.Value,
                            rawQueuedWriteFrame.Offset,
                            rawQueuedWriteFrame.StreamData,
                            rawQueuedWriteFrame.IsFin,
                            out combinedPayloadOwner,
                            out int formattedPayloadLength,
                            out combinedPayloadLifetimeToken))
                    {
                        exception = new InvalidOperationException("The connection runtime could not format the selected queued raw stream write.");
                        return false;
                    }

                    combinedPayload = combinedPayloadOwner.AsMemory(0, formattedPayloadLength);
                    payloadStreamId = rawQueuedWrite.StreamId;
                    formattedRawQueuedWrite = true;
                }
                else
                {
                    int combinedPayloadLength = 0;
                    foreach (PendingApplicationSendRequest queuedWrite in selectedWrites)
                    {
                        combinedPayloadLength = checked(combinedPayloadLength + queuedWrite.StreamPayloadLength);
                    }

                    combinedPayloadOwner = QuicBufferPool.RentBytes(
                        combinedPayloadLength,
                        QuicBufferPoolOwner.CombinedApplicationSend);
                    int copyOffset = 0;
                    foreach (PendingApplicationSendRequest queuedWrite in selectedWrites)
                    {
                        queuedWrite.StreamPayload.AsSpan(
                                queuedWrite.StreamPayloadOffset,
                                queuedWrite.StreamPayloadLength)
                            .CopyTo(combinedPayloadOwner.AsSpan(copyOffset));
                        copyOffset += queuedWrite.StreamPayloadLength;
                    }

                    long? batchPlanJoinSequence =
                        applicationSendBatchPlanSequence
                            is > 0 and <= long.MaxValue
                            ? (long)applicationSendBatchPlanSequence
                            : null;
                    combinedPayloadLifetimeToken =
                        hasCombinedBufferPolicyDecision
                        ? TryPublishBufferCopyObservation(
                            QuicBufferCopyPath.CombinedApplicationSend,
                            QuicBufferCopyOperation.Combine,
                            QuicBufferCopyDecisionBoundary.PacketPlan,
                            batchPlanJoinSequence,
                            legalLogicalBytes:
                                legalCombinedPayloadLength,
                            logicalBytes: combinedPayloadLength,
                            copiedBytes: combinedPayloadLength,
                            legalSourceSegmentCount:
                                combinedBufferPolicyDecision
                                    .LegalSourceSegmentCount,
                            sourceSegmentCount: selectedWrites.Length,
                            requestedCapacityBytes: combinedPayloadLength,
                            retainedCapacityBytes:
                                combinedPayloadOwner.Length,
                            in combinedBufferPolicyDecision,
                            trackTerminalRelease: true,
                            ownerRented: true)
                        : TryPublishBufferCopyObservation(
                            QuicBufferCopyPath.CombinedApplicationSend,
                            QuicBufferCopyOperation.Combine,
                            QuicBufferCopyDecisionBoundary.PacketPlan,
                            batchPlanJoinSequence,
                            logicalBytes: combinedPayloadLength,
                            copiedBytes: combinedPayloadLength,
                            sourceSegmentCount: selectedWrites.Length,
                            requestedCapacityBytes: combinedPayloadLength,
                            retainedCapacityBytes:
                                combinedPayloadOwner.Length,
                            trackTerminalRelease: true,
                            ownerRented: true);

                    combinedPayload = combinedPayloadOwner.AsMemory(0, combinedPayloadLength);
                    if (QuicApplicationSendQueue.TryGetOnlyDistinctStreamId(selectedWrites, out ulong onlyStreamId))
                    {
                        payloadStreamId = onlyStreamId;
                    }
                    else
                    {
                        streamIds = QuicApplicationSendQueue.BuildDistinctStreamIds(selectedWrites);
                    }
                }
            }

            QuicMetrics.RecordApplicationSendBatchStreams(
                tlsState.Role,
                payloadStreamId.HasValue ? 1 : streamIds?.Length ?? 0,
                combinedWrite: !hasOnlyQueuedWrite);

            if (!TryProtectAndAccountStreamApplicationPayload(
                combinedPayload,
                formattedRawQueuedWrite || !hasOnlyQueuedWrite
                    ? combinedPayloadOwner
                    : onlyQueuedWrite.StreamPayload,
                formattedRawQueuedWrite || !hasOnlyQueuedWrite
                    ? combinedPayloadLifetimeToken
                    : onlyQueuedWrite.LifetimeToken,
                "The connection runtime could not protect the queued stream write packet.",
                QueuedStreamWriteSendBlockedMessage,
                probePacket,
                streamId: payloadStreamId,
                streamIds: streamIds,
                ref effects,
                out QuicConnectionPathIdentity sendPathIdentity,
                out ReadOnlyMemory<byte> protectedPacket,
                out exception))
            {
                if (IsTransientApplicationSendPathBlocked(exception))
                {
                    pendingApplicationSendDelayDueTicks = SaturatingAdd(
                        nowTicks,
                        ConvertMicrosToTicks(ApplicationSendDelayMicros));
                    AppendLifecycleTimerEffects(ref effects);
                    LogApplicationSend(
                        $"app-tx flush-blocked role={tlsState.Role} queue={applicationSendQueue.Count} reason={exception?.Message}.");
                }

                return false;
            }

            if (formattedRawQueuedWrite)
            {
                combinedPayloadOwner = null;
                if (hasOnlyQueuedWrite)
                {
                    applicationSendQueue.TryRemoveQueuedWrite(
                        onlyQueuedWrite.Sequence,
                        returnPayloads: true,
                        releaseReason:
                            QuicBufferReleaseReason.CopiedToNextOwner);
                }
                else
                {
                    applicationSendQueue.TryRemoveQueuedWrites(
                        selectedWrites,
                        returnPayloads: true,
                        releaseReason:
                            QuicBufferReleaseReason.CopiedToNextOwner);
                }
            }
            else if (hasOnlyQueuedWrite)
            {
                applicationSendQueue.TryRemoveQueuedWritesForStream(onlyQueuedWrite.StreamId);
            }
            else
            {
                combinedPayloadOwner = null;
                applicationSendQueue.TryRemoveQueuedWrites(
                    selectedWrites,
                    returnPayloads: true,
                    releaseReason:
                        QuicBufferReleaseReason.CopiedToNextOwner);
            }

            if (!probePacket)
            {
                applicationPacer.RecordSend(protectedPacket.Length);
            }

            pendingApplicationSendDelayDueTicks = applicationSendQueue.Count == 0
                ? null
                : NextQueuedSendDeadline(nowTicks);

            AppendSendDatagramEffect(ref effects,
                sendPathIdentity,
                protectedPacket);
            AppendLifecycleTimerEffects(ref effects);
            LogApplicationSend(
                $"app-tx flush-sent role={tlsState.Role} packet={protectedPacket.Length} queue={applicationSendQueue.Count}.");
            exception = null;
            return true;
        }
        finally
        {
            if (measureFlushes)
            {
                runtimeWorkItemFlushedApplicationSends += Math.Max(
                    0,
                    applicationSendCountBefore - applicationSendQueue.Count);
            }

            if (combinedPayloadOwner is not null)
            {
                ReleaseTrackedBufferOwner(
                    combinedPayloadOwner,
                    in combinedPayloadLifetimeToken,
                    QuicBufferReleaseReason.Failed);
            }

            if (queuedWrites is not null)
            {
                QuicApplicationSendQueue.ReturnRentedQueuedWrites(queuedWrites);
            }
        }
    }

    private bool TryProtectAndAccountStreamApplicationPayload(
        ReadOnlyMemory<byte> payload,
        byte[]? plaintextPayloadOwner,
        QuicBufferCopyLifetimeToken
            plaintextPayloadLifetimeToken,
        string protectFailureMessage,
        string amplificationFailureMessage,
        bool probePacket,
        ulong? streamId,
        ulong[]? streamIds,
        ref QuicConnectionEffectAccumulator effects,
        out QuicConnectionPathIdentity sendPathIdentity,
        out ReadOnlyMemory<byte> protectedPacket,
        out Exception? exception)
    {
        sendPathIdentity = default;
        protectedPacket = ReadOnlyMemory<byte>.Empty;

        LogApplicationSend(
            $"app-tx protect-start role={tlsState.Role} payload={payload.Length} probe={probePacket} streamId={(streamId.HasValue ? streamId.Value.ToString() : "null")} streamIds={(streamIds is null ? "null" : streamIds.Length.ToString())}.");

        if (activePath is null)
        {
            exception = new InvalidOperationException("The connection has no active path.");
            LogApplicationSend($"app-tx protect-blocked role={tlsState.Role} reason={exception.Message}.");
            return false;
        }

        QuicConnectionPathIdentity selectedPathIdentity = activePath.Value.Identity;
        if (!probePacket && TryGetPermittedPeerMigrationSendPath(out QuicConnectionPathIdentity peerMigrationPathIdentity))
        {
            selectedPathIdentity = peerMigrationPathIdentity;
        }

        return TryProtectAndAccountApplicationPayloadOnPath(
            selectedPathIdentity,
            payload,
            protectFailureMessage,
            amplificationFailureMessage,
            ref effects,
            out sendPathIdentity,
            out protectedPacket,
            out exception,
            retransmittable: true,
            probePacket: probePacket,
            includeAckFrame: true,
            streamId: streamId,
            streamIds: streamIds,
            plaintextPayloadOwner: plaintextPayloadOwner,
            plaintextPayloadLifetimeToken:
                plaintextPayloadLifetimeToken,
            enforcePathMaximumDatagramSize: true);
    }

    private bool TryFlushPendingApplicationSendsAfterRecoveryProgress(
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
        => TryFlushPendingApplicationSendsAfterRecoveryProgress(nowTicks, ref effects, out _);

    private bool TryFlushPendingApplicationSendsAfterRecoveryProgress(
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects,
        out Exception? exception)
    {
        exception = null;
        bool stateChanged = TryFlushPendingStreamResets(ref effects);
        int queuedWritesBefore = applicationSendQueue.Count;
        bool observeApplicationSendTurn = HasApplicationSendTurnObservation();
        bool observeQueuedSendBurst = HasQueuedSendBurstObservation();
        bool observePressure = QuicMetrics.ApplicationSendPressureShadowEnabled
            || observeApplicationSendTurn
            || observeQueuedSendBurst;
        int distinctQueuedStreamCount = 0;
        QuicApplicationSendTurnQueueSnapshot applicationSendTurnQueueSnapshot = default;
        if (observePressure && queuedWritesBefore > 0)
        {
            if (observeApplicationSendTurn || observeQueuedSendBurst)
            {
                applicationSendTurnQueueSnapshot = applicationSendQueue.CaptureBoundedTurnSnapshot(
                    GetElapsedMicros(nowTicks),
                    MaximumObservedApplicationSendTurnWrites,
                    QuicApplicationSendPressureClassifier.MaximumObservedDistinctStreamCount);
                distinctQueuedStreamCount = applicationSendTurnQueueSnapshot.DistinctQueuedStreams;
            }
            else
            {
                Span<ulong> distinctStreamIds =
                    stackalloc ulong[QuicApplicationSendPressureClassifier.MaximumObservedDistinctStreamCount];
                distinctQueuedStreamCount = applicationSendQueue.CountDistinctStreamIdsUpTo(distinctStreamIds);
            }
        }

        if (queuedWritesBefore > 0)
        {
            BeginHostedApplicationDatagramBatch();
        }

        try
        {
            if (queuedWritesBefore > 0)
            {
                QuicSendPolicySnapshot policySnapshot = CaptureSendPolicyForPath(includeCandidate: true);
                QuicQueuedApplicationSendBudget legalSendBudget =
                    QuicSendPolicy.ComputeQueuedApplicationSendBudget(policySnapshot);
                QuicQueuedSendBurstPolicyMode queuedSendBurstMode =
                    QueuedSendBurstPolicyMode;
                QuicQueuedApplicationSendBudget sendBudget =
                    QuicQueuedSendBurstPolicy.Apply(
                        queuedSendBurstMode,
                        legalSendBudget);
                int latchedMaximumDatagrams = sendBudget.MaxDatagrams;
                QuicQueuedSendBurstObservation queuedSendBurstObservation = default;
                QuicAdaptiveRuntimeStage1AxisDecision queuedSendBurstDecision = default;
                bool hasQueuedSendBurstDecision =
                    observeQueuedSendBurst
                    && TryBeginQueuedSendBurstDecisionAtActorBoundary(
                        nowTicks,
                        in applicationSendTurnQueueSnapshot,
                        in policySnapshot,
                        in legalSendBudget,
                        out queuedSendBurstObservation,
                        out queuedSendBurstDecision);
                if (observeApplicationSendTurn)
                {
                    TryPublishApplicationSendTurnEvidenceAtPlanningBoundary(
                        nowTicks,
                        in applicationSendTurnQueueSnapshot,
                        in policySnapshot,
                        in legalSendBudget);
                }

                QuicApplicationSendRecoveryFlushOutcome outcome =
                    QuicApplicationSendRecoveryFlushOutcome.BudgetBlocked;
                QuicSendPolicyBlockedReason blockedReason = sendBudget.BlockedReason;
                int flushedDatagrams = 0;
                while (applicationSendQueue.Count > 0)
                {
                    policySnapshot = CaptureSendPolicyForPath(includeCandidate: true);
                    legalSendBudget =
                        QuicSendPolicy.ComputeQueuedApplicationSendBudget(policySnapshot);
                    sendBudget = ApplyLatchedQueuedSendBurstCap(
                        legalSendBudget,
                        latchedMaximumDatagrams);
                    if (!legalSendBudget.CanSendQueuedApplicationData)
                    {
                        outcome = QuicApplicationSendRecoveryFlushOutcome.BudgetBlocked;
                        blockedReason = legalSendBudget.BlockedReason;
                        break;
                    }

                    if (flushedDatagrams >= sendBudget.MaxDatagrams)
                    {
                        outcome = QuicApplicationSendRecoveryFlushOutcome.BurstLimitReached;
                        break;
                    }

                    if (applicationSendTurnPlanner is not null
                        && !QuicApplicationSendTurnPlannerDispatch.ShouldScheduleNext(
                            applicationSendTurnPlanner,
                            new QuicApplicationSendTurnContext(
                                queuedWritesBefore,
                                applicationSendQueue.Count,
                                flushedDatagrams,
                                sendBudget)))
                    {
                        outcome = QuicApplicationSendRecoveryFlushOutcome.PlannerDeferred;
                        break;
                    }

                    if (!FlushPendingApplicationSends(
                            nowTicks,
                            probePacket: false,
                            sendBudget,
                            publishTurnEvidence: false,
                            ref effects,
                            out Exception? flushException))
                    {
                        exception = flushException;
                        outcome = IsTransientApplicationSendPathBlocked(flushException)
                            ? QuicApplicationSendRecoveryFlushOutcome.FlushBlocked
                            : QuicApplicationSendRecoveryFlushOutcome.FlushFailed;
                        blockedReason = ClassifyApplicationSendFlushBlockedReason(
                            flushException,
                            policySnapshot);
                        break;
                    }

                    flushedDatagrams++;
                    stateChanged = true;
                    if (sendRuntime.HasPendingRetransmission(QuicPacketNumberSpace.ApplicationData))
                    {
                        outcome = QuicApplicationSendRecoveryFlushOutcome.RetransmissionPending;
                        break;
                    }
                }

                if (applicationSendQueue.Count == 0)
                {
                    outcome = QuicApplicationSendRecoveryFlushOutcome.QueueDrained;
                }

                if (outcome == QuicApplicationSendRecoveryFlushOutcome.BurstLimitReached)
                {
                    queuedSendBurstLimitHits =
                        queuedSendBurstLimitHits == uint.MaxValue
                            ? uint.MaxValue
                            : queuedSendBurstLimitHits + 1;
                }

                if (hasQueuedSendBurstDecision)
                {
                    ulong queuedBytesAfter = applicationSendQueue.Count == 0
                        ? 0
                        : applicationSendQueue.CaptureBoundedTurnSnapshot(
                            GetElapsedMicros(nowTicks),
                            MaximumObservedApplicationSendTurnWrites,
                            QuicApplicationSendPressureClassifier
                                .MaximumObservedDistinctStreamCount)
                            .OutboundBacklogBytes;
                    QuicConnectionTimerSchedule followOnWakeSchedule =
                        lifecycleTimerState.TimerState.ApplicationSendDelay;
                    bool followOnWakeRequired =
                        applicationSendQueue.Count > 0
                        && pendingApplicationSendDelayDueTicks.HasValue
                        && followOnWakeSchedule.DueTicks
                            == pendingApplicationSendDelayDueTicks;
                    TryPublishQueuedSendBurstEvidenceAtActorBoundary(
                        in queuedSendBurstObservation,
                        in queuedSendBurstDecision,
                        latchedMaximumDatagrams,
                        flushedDatagrams,
                        queuedWritesBefore,
                        applicationSendQueue.Count,
                        queuedSendBurstObservation.OutboundBacklogBytes,
                        queuedBytesAfter,
                        followOnWakeRequired,
                        followOnWakeSchedule.DueTicks,
                        followOnWakeSchedule.Generation,
                        outcome,
                        blockedReason);
                }

                QuicMetrics.RecordApplicationSendRecoveryFlush(
                    tlsState.Role,
                    policySnapshot,
                    sendBudget,
                    queuedWritesBefore,
                    applicationSendQueue.Count,
                    flushedDatagrams,
                    outcome,
                    blockedReason);

                if (observePressure)
                {
                    bool burstLimitReached =
                        outcome == QuicApplicationSendRecoveryFlushOutcome.BurstLimitReached;
                    QuicApplicationSendPressureObservation observation =
                        applicationSendPressureClassifier.ObserveTurn(
                            distinctQueuedStreamCount,
                            burstLimitReached);
                    QuicMetrics.RecordApplicationSendPressureShadow(tlsState.Role, in observation);
                    if (observeApplicationSendTurn && burstLimitReached)
                    {
                        applicationSendTurnBurstLimitHits =
                            applicationSendTurnBurstLimitHits == uint.MaxValue
                                ? uint.MaxValue
                                : applicationSendTurnBurstLimitHits + 1;
                    }
                }

                if (RuntimeWorkItemFlushMeasurementEnabled)
                {
                    int remainingCount = applicationSendQueue.Count;
                    QuicActorContinuationAssessmentState continuationState =
                        remainingCount == 0
                            ? QuicActorContinuationAssessmentState.Drained
                            : outcome switch
                            {
                                QuicApplicationSendRecoveryFlushOutcome
                                    .BurstLimitReached
                                    or QuicApplicationSendRecoveryFlushOutcome
                                        .PlannerDeferred
                                    when pendingApplicationSendDelayDueTicks
                                        .HasValue
                                        => QuicActorContinuationAssessmentState
                                            .Scheduled,
                                QuicApplicationSendRecoveryFlushOutcome
                                    .BudgetBlocked
                                    or QuicApplicationSendRecoveryFlushOutcome
                                        .RetransmissionPending
                                    or QuicApplicationSendRecoveryFlushOutcome
                                        .FlushBlocked
                                        => QuicActorContinuationAssessmentState
                                            .Blocked,
                                _ => QuicActorContinuationAssessmentState
                                    .Invalid,
                            };
                    RecordApplicationSendContinuationAssessment(
                        continuationState,
                        remainingCount);
                }
            }
            else if (RuntimeWorkItemFlushMeasurementEnabled)
            {
                RecordApplicationSendContinuationAssessment(
                    QuicActorContinuationAssessmentState.Drained,
                    remainingCount: 0);
            }
        }
        finally
        {
            CompleteHostedApplicationDatagramBatch();
        }

        stateChanged |= TryFlushPendingFlowControlCreditUpdates(ref effects);
        stateChanged |= TryFlushPendingPeerStreamCapacityReplays(ref effects);
        stateChanged |= TryFlushPendingPeerStreamCapacityReleases(ref effects);
        return stateChanged;
    }

    private bool HasApplicationSendTurnObservation()
    {
        int mode = Volatile.Read(ref applicationSendTurnObservationMode);
        return mode is (int)QuicApplicationSendTurnObservationMode.ObserveOnly
            or (int)QuicApplicationSendTurnObservationMode.Shadow;
    }

    private bool HasApplicationSendBatchObservation()
    {
        int mode = Volatile.Read(ref applicationSendBatchObservationMode);
        return mode is (int)QuicApplicationSendBatchObservationMode.ObserveOnly
            or (int)QuicApplicationSendBatchObservationMode.Shadow;
    }

    private bool HasQueuedSendBurstObservation()
    {
        int mode = Volatile.Read(ref queuedSendBurstObservationMode);
        return mode is (int)QuicQueuedSendBurstObservationMode.ObserveOnly
            or (int)QuicQueuedSendBurstObservationMode.Shadow;
    }

    private bool TryBeginQueuedSendBurstDecisionAtActorBoundary(
        long nowTicks,
        in QuicApplicationSendTurnQueueSnapshot queueSnapshot,
        in QuicSendPolicySnapshot policySnapshot,
        in QuicQueuedApplicationSendBudget legalBudget,
        out QuicQueuedSendBurstObservation observation,
        out QuicAdaptiveRuntimeStage1AxisDecision decision)
    {
        observation = default;
        decision = default;
        if (!HasQueuedSendBurstObservation()
            || queuedSendBurstEvidenceSink is null
            || queuedSendBurstTurnSequence == ulong.MaxValue)
        {
            return false;
        }

        QuicQueuedSendBurstSignalMask missingSignalMask =
            QuicQueuedSendBurstSignalMask.None;
        uint queueDelayEwmaMicros = 0;
        if (applicationSendPressureClassifier.HasQueueDelay)
        {
            queueDelayEwmaMicros =
                (uint)applicationSendPressureClassifier.QueueDelayEwmaMicros;
        }
        else
        {
            missingSignalMask |= QuicQueuedSendBurstSignalMask.QueueDelayEwma;
        }

        uint actorServiceTimeEwmaMicros = 0;
        if (hasApplicationSendTurnActorServiceTime != 0)
        {
            actorServiceTimeEwmaMicros =
                applicationSendTurnActorServiceTimeEwmaMicros;
        }
        else
        {
            missingSignalMask |=
                QuicQueuedSendBurstSignalMask.ActorServiceTimeEwma;
        }

        QuicQueuedSendBurstObservationCondition conditions =
            QuicQueuedSendBurstObservationCondition.None;
        if (!queueSnapshot.Complete
            || queuedSendBurstLimitHits == uint.MaxValue)
        {
            conditions |=
                QuicQueuedSendBurstObservationCondition.ArithmeticSaturated;
        }

        if (queueSnapshot.QueuedApplicationWrites == 0
            || (legalBudget.CanSendQueuedApplicationData
                && legalBudget.MaxDatagrams <= 0))
        {
            conditions |= QuicQueuedSendBurstObservationCondition.Contradictory;
        }

        if (legalBudget.BlockedReason
            == QuicSendPolicyBlockedReason.ApplicationDataRetransmissionPending)
        {
            conditions |=
                QuicQueuedSendBurstObservationCondition.RecoveryUnstable;
        }
        else if (!legalBudget.CanSendQueuedApplicationData)
        {
            conditions |=
                QuicQueuedSendBurstObservationCondition.ResourceConstrained;
        }

        if (legalBudget.BlockedReason
            is QuicSendPolicyBlockedReason.InvalidPayloadBudget
                or QuicSendPolicyBlockedReason.InvalidQueuedApplicationSend)
        {
            conditions |= QuicQueuedSendBurstObservationCondition.OutOfDomain;
        }

        ulong turnSequence = queuedSendBurstTurnSequence + 1;
        uint priorBurstLimitHits = queuedSendBurstLimitHits;
        queuedSendBurstLimitHits = 0;
        observation = new QuicQueuedSendBurstObservation(
            turnSequence,
            nowTicks,
            QuicQueuedSendBurstObservation.CurrentObservationContractVersion,
            QuicQueuedSendBurstObservation.CurrentRuleVersion,
            missingSignalMask,
            QuicQueuedSendBurstSignalMask.None,
            conditions,
            CaptureAdaptiveRuntimeLifecycleFlags(),
            queueSnapshot.QueuedApplicationWrites,
            queueSnapshot.OutboundBacklogBytes,
            queueSnapshot.DistinctQueuedStreams,
            queueSnapshot.OldestQueuedSendAgeMicros,
            queueDelayEwmaMicros,
            actorServiceTimeEwmaMicros,
            priorBurstLimitHits,
            policySnapshot.BytesInFlightBytes,
            policySnapshot.CongestionWindowBytes,
            queueSnapshot.RetainedSendBuffers,
            queueSnapshot.RetainedSendBytes,
            policySnapshot.HandshakeConfirmed,
            legalBudget.MaxDatagrams,
            policySnapshot.MaximumQueuedApplicationSendBurstDatagrams);

        int configuredPolicy = Volatile.Read(ref queuedSendBurstPolicyMode);
        bool hasForcedValue =
            configuredPolicy != UnconfiguredQueuedSendBurstPolicyMode;
        QuicQueuedSendBurstPolicyMode forcedValue =
            configuredPolicy == (int)QuicQueuedSendBurstPolicyMode.SingleDatagram
                ? QuicQueuedSendBurstPolicyMode.SingleDatagram
                : QuicQueuedSendBurstPolicyMode.LegacyCurrent;
        decision = QuicQueuedSendBurstPolicy.Evaluate(
            in observation,
            QueuedSendBurstObservationMode,
            hasForcedValue,
            forcedValue,
            in legalBudget);
        queuedSendBurstTurnSequence = turnSequence;
        return true;
    }

    private static QuicQueuedApplicationSendBudget ApplyLatchedQueuedSendBurstCap(
        QuicQueuedApplicationSendBudget legalBudget,
        int latchedMaximumDatagrams)
    {
        if (!legalBudget.CanSendQueuedApplicationData)
        {
            return legalBudget;
        }

        return QuicQueuedApplicationSendBudget.Allowed(
            Math.Min(legalBudget.MaxDatagrams, latchedMaximumDatagrams),
            legalBudget.MaxPayloadBytes);
    }

    private void TryPublishQueuedSendBurstEvidenceAtActorBoundary(
        in QuicQueuedSendBurstObservation observation,
        in QuicAdaptiveRuntimeStage1AxisDecision decision,
        int appliedMaximumDatagrams,
        int emittedDatagrams,
        int queuedWritesBefore,
        int queuedWritesAfter,
        ulong queuedBytesBefore,
        ulong queuedBytesAfter,
        bool followOnWakeRequired,
        long? followOnWakeDueTicks,
        ulong followOnWakeGeneration,
        QuicApplicationSendRecoveryFlushOutcome outcome,
        QuicSendPolicyBlockedReason blockedReason)
    {
        if (queuedSendBurstEvidenceSink is not { } sink)
        {
            return;
        }

        QuicQueuedSendBurstEvidence evidence = new(
            QueuedSendBurstObservationMode,
            observation,
            decision,
            observation.LegalMaximumDatagrams,
            appliedMaximumDatagrams,
            emittedDatagrams,
            queuedWritesBefore,
            queuedWritesAfter,
            queuedBytesBefore,
            queuedBytesAfter,
            followOnWakeRequired,
            followOnWakeDueTicks,
            followOnWakeGeneration,
            outcome,
            blockedReason);
        try
        {
            _ = sink.TryPublish(in evidence);
        }
        catch (Exception)
        {
            // Evidence export is diagnostic-only. A failed sink must never affect transport behavior.
        }
    }

    private void TryPublishApplicationSendBatchEvidenceAtPlanningBoundary(
        long nowTicks,
        QuicQueuedApplicationSendBudget schedulerBudget,
        in QuicApplicationSendTurnQueueSnapshot queueSnapshot,
        in QuicSendPolicySnapshot policySnapshot,
        in QuicApplicationSendPlan plan)
    {
        if (!HasApplicationSendBatchObservation()
            || applicationSendBatchEvidenceSink is not { } sink
            || applicationSendBatchPlanSequence == ulong.MaxValue)
        {
            return;
        }

        QuicApplicationSendBatchObservationCondition conditions =
            QuicApplicationSendBatchObservationCondition.None;
        if (!queueSnapshot.Complete
            || plan.EligibleWriteBytes == int.MaxValue)
        {
            conditions |=
                QuicApplicationSendBatchObservationCondition.ArithmeticSaturated;
        }

        if ((plan.Kind == QuicApplicationSendPlanKind.None
                && plan.SelectedWriteCount != 0)
            || plan.SelectedWriteCount > plan.EligibleWriteCount)
        {
            conditions |= QuicApplicationSendBatchObservationCondition.Contradictory;
        }

        if (plan.BlockedReason is QuicSendPolicyBlockedReason.InvalidPayloadBudget
            or QuicSendPolicyBlockedReason.InvalidQueuedApplicationSend)
        {
            conditions |= QuicApplicationSendBatchObservationCondition.OutOfDomain;
        }

        QuicApplicationSendBatchSignalMask missingSignalMask =
            QuicApplicationSendBatchSignalMask.None;
        uint queueDelayEwmaMicros = 0;
        if (applicationSendPressureClassifier.HasQueueDelay)
        {
            queueDelayEwmaMicros =
                (uint)applicationSendPressureClassifier.QueueDelayEwmaMicros;
        }
        else
        {
            missingSignalMask |=
                QuicApplicationSendBatchSignalMask.QueueDelayEwma;
        }

        uint actorServiceTimeEwmaMicros = 0;
        if (hasApplicationSendTurnActorServiceTime != 0)
        {
            actorServiceTimeEwmaMicros =
                applicationSendTurnActorServiceTimeEwmaMicros;
        }
        else
        {
            missingSignalMask |=
                QuicApplicationSendBatchSignalMask.ActorServiceTimeEwma;
        }

        ulong planSequence = applicationSendBatchPlanSequence + 1;
        QuicApplicationSendBatchObservation observation = new(
            planSequence,
            nowTicks,
            QuicApplicationSendBatchObservation.CurrentObservationContractVersion,
            QuicApplicationSendBatchObservation.CurrentRuleVersion,
            missingSignalMask,
            QuicApplicationSendBatchSignalMask.None,
            conditions,
            CaptureAdaptiveRuntimeLifecycleFlags(),
            schedulerBudget.MaxPayloadBytes,
            plan.EligibleWriteCount,
            plan.EligibleWriteBytes,
            queueSnapshot.QueuedApplicationWrites,
            queueSnapshot.OutboundBacklogBytes,
            queueSnapshot.DistinctQueuedStreams,
            queueSnapshot.OldestQueuedSendAgeMicros,
            queueDelayEwmaMicros,
            actorServiceTimeEwmaMicros,
            policySnapshot.BytesInFlightBytes,
            policySnapshot.CongestionWindowBytes,
            queueSnapshot.RetainedSendBuffers,
            queueSnapshot.RetainedSendBytes);
        int configuredPolicy = Volatile.Read(ref applicationSendBatchPolicyMode);
        bool hasForcedValue =
            configuredPolicy != UnconfiguredApplicationSendBatchPolicyMode;
        QuicApplicationSendBatchPolicyMode forcedValue =
            configuredPolicy == (int)QuicApplicationSendBatchPolicyMode.SingleEligible
                ? QuicApplicationSendBatchPolicyMode.SingleEligible
                : QuicApplicationSendBatchPolicyMode.LegacyCurrent;
        QuicApplicationSendBatchObservationMode observationMode =
            ApplicationSendBatchObservationMode;
        QuicAdaptiveRuntimeStage1AxisDecision decision =
            QuicApplicationSendBatchPolicy.Evaluate(
                in observation,
                observationMode,
                hasForcedValue,
                forcedValue,
                in plan);
        QuicApplicationSendBatchOperationEvidence operationEvidence =
            QuicApplicationSendBatchPolicy.CreateOperationEvidence(
                GetNextAdaptiveRuntimeEvidenceEpochSequence(),
                in observation,
                in decision,
                in plan);
        QuicApplicationSendBatchEvidence evidence = new(
            observationMode,
            observation,
            decision,
            operationEvidence,
            plan.Kind,
            plan.SelectedWriteCount,
            plan.HasMoreQueuedData,
            plan.BlockedReason);

        applicationSendBatchPlanSequence = planSequence;
        try
        {
            _ = sink.TryPublish(in evidence);
        }
        catch (Exception)
        {
            // Evidence export is diagnostic-only. A failed sink must never affect transport behavior.
        }
    }

    private void TryPublishApplicationSendTurnEvidenceAtPlanningBoundary(
        long nowTicks,
        in QuicApplicationSendTurnQueueSnapshot queueSnapshot,
        in QuicSendPolicySnapshot policySnapshot,
        in QuicQueuedApplicationSendBudget sendBudget)
    {
        int modeValue = Volatile.Read(ref applicationSendTurnObservationMode);
        if ((modeValue != (int)QuicApplicationSendTurnObservationMode.ObserveOnly
                && modeValue != (int)QuicApplicationSendTurnObservationMode.Shadow)
            || applicationSendTurnEvidenceSink is not { } sink
            || applicationSendTurnSequence == ulong.MaxValue)
        {
            return;
        }

        QuicApplicationSendTurnSignalMask missingSignalMask =
            QuicApplicationSendTurnSignalMask.None;
        uint queueDelayEwmaMicros = 0;
        if (applicationSendPressureClassifier.HasQueueDelay)
        {
            queueDelayEwmaMicros = (uint)applicationSendPressureClassifier.QueueDelayEwmaMicros;
        }
        else
        {
            missingSignalMask |= QuicApplicationSendTurnSignalMask.QueueDelayEwma;
        }

        uint actorServiceTimeEwmaMicros = 0;
        if (hasApplicationSendTurnActorServiceTime != 0)
        {
            actorServiceTimeEwmaMicros = applicationSendTurnActorServiceTimeEwmaMicros;
        }
        else
        {
            missingSignalMask |= QuicApplicationSendTurnSignalMask.ActorServiceTimeEwma;
        }

        QuicApplicationSendTurnObservationCondition conditions =
            QuicApplicationSendTurnObservationCondition.None;
        if (!queueSnapshot.Complete
            || applicationSendTurnBurstLimitHits == uint.MaxValue
            || queueDelayEwmaMicros == int.MaxValue
            || actorServiceTimeEwmaMicros == uint.MaxValue)
        {
            conditions |= QuicApplicationSendTurnObservationCondition.ArithmeticSaturated;
        }

        if (policySnapshot.HasApplicationDataRetransmission
            || policySnapshot.PendingRetransmissionCount > 0
            || sendBudget.ShouldPrioritizeRetransmission)
        {
            conditions |= QuicApplicationSendTurnObservationCondition.RecoveryUnstable;
        }

        if (sendBudget.BlockedReason is QuicSendPolicyBlockedReason.NoActivePath
            or QuicSendPolicyBlockedReason.OrdinaryPacketsUnavailable
            or QuicSendPolicyBlockedReason.OneRttProtectionUnavailable
            or QuicSendPolicyBlockedReason.InvalidPayloadBudget
            or QuicSendPolicyBlockedReason.CongestionLimited
            or QuicSendPolicyBlockedReason.AntiAmplificationLimited)
        {
            conditions |= QuicApplicationSendTurnObservationCondition.ResourceConstrained;
        }

        ulong turnSequence = applicationSendTurnSequence + 1;
        uint burstLimitHits = applicationSendTurnBurstLimitHits;
        QuicApplicationSendTurnObservation observation = new(
            turnSequence,
            nowTicks,
            QuicApplicationSendTurnObservation.CurrentObservationContractVersion,
            QuicApplicationSendTurnObservation.CurrentPolicyRuleVersion,
            missingSignalMask,
            StaleSignalMask: QuicApplicationSendTurnSignalMask.None,
            conditions,
            CaptureAdaptiveRuntimeLifecycleFlags(),
            queueSnapshot.QueuedApplicationWrites,
            queueSnapshot.OutboundBacklogBytes,
            queueSnapshot.DistinctQueuedStreams,
            queueSnapshot.OldestQueuedSendAgeMicros,
            queueDelayEwmaMicros,
            actorServiceTimeEwmaMicros,
            burstLimitHits,
            policySnapshot.BytesInFlightBytes,
            policySnapshot.CongestionWindowBytes,
            queueSnapshot.RetainedSendBuffers,
            queueSnapshot.RetainedSendBytes);

        QuicApplicationSendTurnObservationMode mode =
            (QuicApplicationSendTurnObservationMode)modeValue;
        QuicApplicationSendTurnPolicySnapshot snapshot = default;
        bool hasRecommendation = mode == QuicApplicationSendTurnObservationMode.Shadow
            && applicationSendTurnShadowController.TryEvaluate(in observation, out snapshot);
        if (mode == QuicApplicationSendTurnObservationMode.Shadow && !hasRecommendation)
        {
            return;
        }

        int configuredPolicy = Volatile.Read(ref applicationSendTurnPolicyMode);
        bool hasForcedValue =
            configuredPolicy != UnconfiguredApplicationSendTurnPolicyMode;
        QuicApplicationSendTurnPolicyMode forcedValue =
            configuredPolicy == (int)QuicApplicationSendTurnPolicyMode.Conservative
                ? QuicApplicationSendTurnPolicyMode.Conservative
                : QuicApplicationSendTurnPolicyMode.LegacyCurrent;
        QuicApplicationSendTurnPolicyMode shadowRecommendation =
            hasRecommendation
                ? snapshot.RecommendedPolicy
                : QuicApplicationSendTurnPolicyMode.LegacyCurrent;
        QuicAdaptiveRuntimeStage1AxisDecision decision =
            QuicApplicationSendTurnStage1Policy.Evaluate(
                in observation,
                mode,
                hasForcedValue,
                forcedValue,
                hasRecommendation,
                shadowRecommendation);
        applicationSendTurnSequence = turnSequence;
        applicationSendTurnBurstLimitHits = 0;
        QuicApplicationSendTurnEvidence evidence = new(
            mode,
            observation,
            hasRecommendation,
            snapshot,
            decision);
        try
        {
            _ = sink.TryPublish(in evidence);
        }
        catch (Exception)
        {
            // Evidence export is diagnostic-only. A failed sink must never affect transport behavior.
        }
    }

    private void ObserveApplicationSendTurnActorServiceTime(long serviceStartedTicks)
    {
        long serviceCompletedTicks = clock.Ticks;
        long elapsedTicks = serviceCompletedTicks > serviceStartedTicks
            ? serviceCompletedTicks - serviceStartedTicks
            : 0;
        ulong elapsedMicros = ConvertTicksToMicros(elapsedTicks);
        uint observedMicros = elapsedMicros >= uint.MaxValue
            ? uint.MaxValue
            : (uint)elapsedMicros;
        if (hasApplicationSendTurnActorServiceTime == 0)
        {
            applicationSendTurnActorServiceTimeEwmaMicros = observedMicros;
            hasApplicationSendTurnActorServiceTime = 1;
            return;
        }

        long delta = (long)observedMicros - applicationSendTurnActorServiceTimeEwmaMicros;
        long next = applicationSendTurnActorServiceTimeEwmaMicros + (delta >> 2);
        applicationSendTurnActorServiceTimeEwmaMicros = (uint)Math.Clamp(next, 0, uint.MaxValue);
    }

    private long BeginApplicationSendTurnActorServiceObservation()
        => HasApplicationSendTurnObservation() ? clock.Ticks : long.MinValue;

    private void CompleteApplicationSendTurnActorServiceObservation(long serviceStartedTicks)
    {
        if (serviceStartedTicks != long.MinValue)
        {
            ObserveApplicationSendTurnActorServiceTime(serviceStartedTicks);
        }
    }

    internal void ObserveApplicationSendWorkItemQueueDelay(double queueDelayMilliseconds)
        => applicationSendPressureClassifier.ObserveQueueDelay(queueDelayMilliseconds);

    // Admission can run on an application thread. Only the connection owner
    // consults the mutable candidate registry while composing packets.
    internal QuicSendPolicySnapshot CaptureQueuedApplicationSendPolicySnapshot()
        => CaptureSendPolicyForPath(includeCandidate: false);

    private QuicSendPolicySnapshot CaptureSendPolicyForPath(bool includeCandidate)
    {
        QuicConnectionPathRecoverySnapshot recoverySnapshot = sendRuntime.CapturePathRecoverySnapshot();
        if (activePath is not { } currentPath)
        {
            return new QuicSendPolicySnapshot(
                HasActivePath: false,
                CanSendOrdinaryPackets: false,
                MaximumDatagramSizeBytes: 0,
                MaximumApplicationPayloadBytes: int.MaxValue,
                CongestionWindowBytes: recoverySnapshot.CongestionWindowBytes,
                BytesInFlightBytes: recoverySnapshot.BytesInFlightBytes,
                PendingRetransmissionCount: sendRuntime.PendingRetransmissionCount,
                HasApplicationDataRetransmission: sendRuntime.HasPendingRetransmission(QuicPacketNumberSpace.ApplicationData),
                AntiAmplificationAvailableBytes: 0,
                IsAddressValidated: false,
                HandshakeConfirmed: HandshakeConfirmed,
                HasOneRttProtection: tlsState.OneRttProtectPacketProtectionMaterial.HasValue,
                QueuedApplicationSendCount: applicationSendQueue.Count,
                MaximumQueuedApplicationSendBurstDatagrams: GetMaximumQueuedApplicationSendBurstDatagrams(),
                ReservedSendBytes: sendRuntime.FlowController.CongestionControlState.ReservedSendBytes);
        }

        var size = currentPath.MaximumDatagramSizeState;
        var amplification = currentPath.AmplificationState;
        if (includeCandidate && TryGetPermittedPeerMigrationSendPath(out var path)
            && TryGetCandidatePath(path, out var candidate))
        {
            size = candidate.MaximumDatagramSizeState;
            amplification = candidate.AmplificationState;
        }

        return new QuicSendPolicySnapshot(
            HasActivePath: true,
            CanSendOrdinaryPackets: CanSendOrdinaryPackets && size.CanSendOrdinaryPackets,
            MaximumDatagramSizeBytes: size.MaximumDatagramSizeBytes,
            MaximumApplicationPayloadBytes: GetPayloadBudget(size.MaximumDatagramSizeBytes, QueuedApplicationSendAdmissionAckHeadroomBytes),
            CongestionWindowBytes: recoverySnapshot.CongestionWindowBytes,
            BytesInFlightBytes: recoverySnapshot.BytesInFlightBytes,
            PendingRetransmissionCount: sendRuntime.PendingRetransmissionCount,
            HasApplicationDataRetransmission: sendRuntime.HasPendingRetransmission(QuicPacketNumberSpace.ApplicationData),
            AntiAmplificationAvailableBytes: amplification.RemainingSendBudget,
            IsAddressValidated: amplification.IsAddressValidated,
            HandshakeConfirmed: HandshakeConfirmed,
            HasOneRttProtection: tlsState.OneRttProtectPacketProtectionMaterial.HasValue,
            QueuedApplicationSendCount: applicationSendQueue.Count,
            MaximumQueuedApplicationSendBurstDatagrams: GetMaximumQueuedApplicationSendBurstDatagrams(),
            ReservedSendBytes: sendRuntime.FlowController.CongestionControlState.ReservedSendBytes);
    }

    private int GetMaximumQueuedApplicationSendBurstDatagrams()
        => HandshakeConfirmed
            ? QuicSendPolicy.EstablishedQueuedApplicationSendBurstDatagrams
            : QuicSendPolicy.MeasuredQueuedApplicationSendBurstDatagrams;

    private static bool IsTransientCongestionExhaustion(Exception? exception)
    {
        return exception is InvalidOperationException invalidOperationException
            && string.Equals(
                invalidOperationException.Message,
                CongestionControllerExhaustedMessage,
                StringComparison.Ordinal);
    }

    private static bool TryHandleNoQueuedApplicationSendPlan(
        QuicApplicationSendPlan sendPlan,
        ref Exception? exception)
    {
        if (sendPlan.Kind != QuicApplicationSendPlanKind.None)
        {
            return false;
        }

        if (exception is null
            && sendPlan.BlockedReason == QuicSendPolicyBlockedReason.InvalidPayloadBudget)
        {
            exception = CongestionControllerExhaustedException;
        }

        return true;
    }

    private static Exception MaterializeApplicationSendException(Exception exception)
    {
        return ReferenceEquals(exception, CongestionControllerExhaustedException)
            ? new InvalidOperationException(CongestionControllerExhaustedMessage)
            : exception;
    }

    private static bool IsTransientApplicationSendPathBlocked(Exception? exception)
    {
        return IsTransientCongestionExhaustion(exception)
            || exception is InvalidOperationException invalidOperationException
            && (string.Equals(
                    invalidOperationException.Message,
                    StreamWriteSendBlockedMessage,
                    StringComparison.Ordinal)
                || string.Equals(
                    invalidOperationException.Message,
                    QueuedStreamWriteSendBlockedMessage,
                    StringComparison.Ordinal));
    }

    private static QuicSendPolicyBlockedReason ClassifyApplicationSendFlushBlockedReason(
        Exception? exception,
        QuicSendPolicySnapshot snapshot)
    {
        if (IsTransientCongestionExhaustion(exception))
        {
            return QuicSendPolicyBlockedReason.CongestionLimited;
        }

        if (IsTransientApplicationSendPathBlocked(exception))
        {
            return snapshot.IsAddressValidated
                ? QuicSendPolicyBlockedReason.OrdinaryPacketsUnavailable
                : QuicSendPolicyBlockedReason.AntiAmplificationLimited;
        }

        return QuicSendPolicyBlockedReason.None;
    }

    private void TryRemoveQueuedApplicationSendsForStream(ulong streamId, ref QuicConnectionEffectAccumulator effects)
    {
        if (!applicationSendQueue.TryRemoveQueuedWritesForStream(streamId, returnPayloads: true))
        {
            return;
        }

        if (applicationSendQueue.Count == 0)
        {
            pendingApplicationSendDelayDueTicks = null;
            AppendLifecycleTimerEffects(ref effects);
        }
    }

    private int GetMaximumQueuedApplicationPayloadBytes()
        => GetMaximumApplicationPayloadBytes(
            QueuedApplicationSendAdmissionAckHeadroomBytes);

    private int GetMaximumFlowControlCreditPayloadBytes()
        => GetMaximumApplicationPayloadBytes(GetPendingApplicationAckHeadroomBytes());

    private int GetPendingApplicationAckHeadroomBytes()
    {
        int ackHeadroomBytes = 0;
        QuicAckFrame? ackFrame = null;
        try
        {
            ulong nowMicros = GetElapsedMicros(lastTransitionTicks);
            if (sendRuntime.FlowController.ShouldIncludeAckFrameWithOutgoingPacket(
                    QuicPacketNumberSpace.ApplicationData,
                    nowMicros,
                    maxAckDelayMicros: 0)
                && sendRuntime.FlowController.TryBuildWireAckFrame(
                    QuicPacketNumberSpace.ApplicationData,
                    nowMicros,
                    out ackFrame)
                && QuicFrameCodec.TryGetAckFramePayloadLength(ackFrame, out int ackPayloadLength))
            {
                ackHeadroomBytes = ackPayloadLength;
            }
        }
        finally
        {
            ackFrame?.Dispose();
        }

        return ackHeadroomBytes;
    }

    private int GetMaximumApplicationPayloadBytes(int ackHeadroomBytes)
    {
        QuicConnectionActivePathRecord? activePathSnapshot = activePath;
        if (activePathSnapshot is not { } currentPath)
        {
            return int.MaxValue;
        }

        ulong limit = TryGetPermittedPeerMigrationSendPath(out var path)
            && TryGetCandidatePath(path, out var candidate)
                ? candidate.MaximumDatagramSizeState.MaximumDatagramSizeBytes
                : currentPath.MaximumDatagramSizeState.MaximumDatagramSizeBytes;
        return GetPayloadBudget(limit, ackHeadroomBytes);
    }

    private int GetPayloadBudget(ulong maximumDatagramSizeBytes, int ackHeadroomBytes)
    {
        int shortHeaderOverheadBytes =
            1
            + CurrentPeerDestinationConnectionId.Length
            + ApplicationPacketNumberLengthBytes
            + QuicInitialPacketProtection.AuthenticationTagLength;
        ulong reservedBytes = (ulong)(shortHeaderOverheadBytes + ackHeadroomBytes);
        if (maximumDatagramSizeBytes <= reservedBytes)
        {
            return ApplicationMinimumProtectedPayloadLength;
        }

        ulong maximumPayloadBytes = maximumDatagramSizeBytes - reservedBytes;
        return maximumPayloadBytes > int.MaxValue
            ? int.MaxValue
            : Math.Max(ApplicationMinimumProtectedPayloadLength, (int)maximumPayloadBytes);
    }

    private void TryEmitFlowControlBlockedSignal(
        StreamActionRequestCompletionSource completion,
        long nowTicks,
        bool blockedByStream,
        QuicDataBlockedFrame dataBlockedFrame,
        QuicStreamDataBlockedFrame streamDataBlockedFrame,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (sendRuntime.HasAckElicitingPacketsInFlight || sendRuntime.PendingRetransmissionCount > 0)
        {
            return;
        }

        // An ACK frees flight, not flow control credit. Share connection notices
        // across writers and pace stream notices for the lifetime of this write.
        long? earliest = completion.StreamBlockedUntilTicks;
        if (!blockedByStream)
        {
            earliest = dataBlockedFrame.MaximumData == advertisedBlockedLimit ? connectionBlockedUntilTicks : null;
        }

        if (earliest is long due && due > nowTicks)
        {
            if (TimerState.FlowControlBlocked.DueTicks is not long armed || due < armed)
            {
                AppendTimerDeadlineEffect(ref effects, QuicConnectionTimerKind.FlowControlBlocked, due);
            }

            return;
        }

        QuicMetrics.RecordFlowControlBlocked(tlsState.Role);
        bool sent = blockedByStream
            ? TrySendFlowControlBlockedSignal(
                streamDataBlockedFrame,
                "The connection runtime could not protect the stream-data-blocked packet.",
                "The connection cannot send the stream-data-blocked packet.",
                ref effects)
            : TrySendFlowControlBlockedSignal(
                dataBlockedFrame,
                "The connection runtime could not protect the data-blocked packet.",
                "The connection cannot send the data-blocked packet.",
                ref effects);
        if (!sent)
        {
            return;
        }

        long next = SaturatingAdd(nowTicks, ConvertMicrosToTicks(Math.Max(1UL, currentProbeTimeoutMicros)));
        if (blockedByStream)
        {
            completion.StreamBlockedUntilTicks = next;
            EmitDiagnostic(ref effects, QuicDiagnostics.FlowControlBlocked(streamDataBlockedFrame));
        }
        else
        {
            advertisedBlockedLimit = dataBlockedFrame.MaximumData;
            connectionBlockedUntilTicks = next;
            EmitDiagnostic(ref effects, QuicDiagnostics.FlowControlBlocked(dataBlockedFrame));
        }
    }

    private bool TryEmitStreamsBlockedSignal(
        QuicStreamsBlockedFrame streamsBlockedFrame,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (sendRuntime.HasAckElicitingPacketsInFlight || sendRuntime.PendingRetransmissionCount > 0)
        {
            return false;
        }

        QuicMetrics.RecordStreamLimitBlocked(tlsState.Role, streamsBlockedFrame.IsBidirectional);
        EmitDiagnostic(ref effects, QuicDiagnostics.StreamLimitBlocked(streamsBlockedFrame));
        return TrySendStreamsBlockedSignal(
            streamsBlockedFrame,
            "The connection runtime could not protect the streams-blocked packet.",
            "The connection cannot send the streams-blocked packet.",
            ref effects);
    }

    private bool TryDeferFlowControlCreditUpdate(
        QuicMaxDataFrame? maxDataFrame,
        QuicMaxStreamDataFrame? maxStreamDataFrame)
    {
        bool deferred = false;
        if (maxDataFrame is { } connectionCredit
            && (!pendingFlowControlConnectionCreditFrame.HasValue
                || connectionCredit.MaximumData > pendingFlowControlConnectionCreditFrame.Value.MaximumData))
        {
            pendingFlowControlConnectionCreditFrame = connectionCredit;
            deferred = true;
        }

        if (maxStreamDataFrame is { } streamCredit
            && (!pendingFlowControlStreamCreditFrames.TryGetValue(streamCredit.StreamId, out QuicMaxStreamDataFrame pendingStreamCredit)
                || streamCredit.MaximumStreamData > pendingStreamCredit.MaximumStreamData))
        {
            pendingFlowControlStreamCreditFrames[streamCredit.StreamId] = streamCredit;
            deferred = true;
        }

        return deferred;
    }

    private bool TryFlushPendingFlowControlCreditUpdates(ref QuicConnectionEffectAccumulator effects)
    {
        bool measureFlushes = RuntimeWorkItemFlushMeasurementEnabled;
        int countBefore = 0;
        if (measureFlushes)
        {
            countBefore = pendingFlowControlStreamCreditFrames.Count;
            if (pendingFlowControlConnectionCreditFrame.HasValue)
            {
                countBefore++;
            }
        }
        try
        {
            return TryFlushPendingFlowControlCreditUpdatesCore(ref effects);
        }
        finally
        {
            if (measureFlushes)
            {
                int countAfter = pendingFlowControlStreamCreditFrames.Count;
                if (pendingFlowControlConnectionCreditFrame.HasValue)
                {
                    countAfter++;
                }

                runtimeWorkItemFlushedFlowControlUpdates += Math.Max(0, countBefore - countAfter);
                RecordFlowControlContinuationAssessment(
                    countAfter == 0
                        ? QuicActorContinuationAssessmentState.Drained
                        : QuicActorContinuationAssessmentState.Blocked,
                    countAfter);
            }
        }
    }

    private bool TryFlushPendingFlowControlCreditUpdatesCore(ref QuicConnectionEffectAccumulator effects)
    {
        if (!pendingFlowControlConnectionCreditFrame.HasValue
            && pendingFlowControlStreamCreditFrames.Count == 0)
        {
            return false;
        }

        bool stateChanged = false;
        if (pendingFlowControlConnectionCreditFrame is { } connectionCredit
            && pendingFlowControlStreamCreditFrames.Count > 0)
        {
            Dictionary<ulong, QuicMaxStreamDataFrame>.Enumerator streamCreditEnumerator =
                pendingFlowControlStreamCreditFrames.GetEnumerator();
            _ = streamCreditEnumerator.MoveNext();
            KeyValuePair<ulong, QuicMaxStreamDataFrame> streamCredit = streamCreditEnumerator.Current;
            if (!TrySendFlowControlCreditUpdate(
                    connectionCredit,
                    streamCredit.Value,
                    "The connection runtime could not protect the combined flow-control credit packet.",
                    "The connection cannot send the combined flow-control credit packet.",
                    ref effects))
            {
                return stateChanged;
            }

            pendingFlowControlConnectionCreditFrame = null;
            pendingFlowControlStreamCreditFrames.Remove(streamCredit.Key);
            stateChanged = true;
        }

        if (pendingFlowControlConnectionCreditFrame is { } remainingConnectionCredit)
        {
            if (!TrySendFlowControlCreditUpdate(
                    remainingConnectionCredit,
                    "The connection runtime could not protect the MAX_DATA packet.",
                    "The connection cannot send the MAX_DATA packet.",
                    ref effects))
            {
                return stateChanged;
            }

            pendingFlowControlConnectionCreditFrame = null;
            stateChanged = true;
        }

        KeyValuePair<ulong, QuicMaxStreamDataFrame>[]? streamCredits = null;
        int streamCreditCount = pendingFlowControlStreamCreditFrames.Count;
        if (streamCreditCount > 0)
        {
            streamCredits = ArrayPool<KeyValuePair<ulong, QuicMaxStreamDataFrame>>.Shared.Rent(streamCreditCount);
            int index = 0;
            foreach (KeyValuePair<ulong, QuicMaxStreamDataFrame> streamCredit in pendingFlowControlStreamCreditFrames)
            {
                streamCredits[index++] = streamCredit;
            }

            index = 0;
            try
            {
                while (index < streamCreditCount)
                {
                    if (!TrySendFlowControlCreditUpdates(
                            streamCredits.AsSpan(index, streamCreditCount - index),
                            out int sentCreditCount,
                            ref effects))
                    {
                        break;
                    }

                    for (int sentIndex = 0; sentIndex < sentCreditCount; sentIndex++)
                    {
                        pendingFlowControlStreamCreditFrames.Remove(streamCredits[index + sentIndex].Key);
                    }

                    index += sentCreditCount;
                    stateChanged = true;
                }
            }
            finally
            {
                ArrayPool<KeyValuePair<ulong, QuicMaxStreamDataFrame>>.Shared.Return(
                    streamCredits,
                    clearArray: true);
            }
        }

        return stateChanged;
    }

    private bool TrySendFlowControlCreditUpdates(
        ReadOnlySpan<KeyValuePair<ulong, QuicMaxStreamDataFrame>> streamCredits,
        out int sentCreditCount,
        ref QuicConnectionEffectAccumulator effects)
    {
        sentCreditCount = 0;
        byte[]? payloadOwner = null;
        if (!TryBuildOutboundMaxStreamDataPayload(
                streamCredits,
                out ReadOnlyMemory<byte> payload,
                out payloadOwner,
                out int payloadCreditCount))
        {
            return false;
        }

        try
        {
            if (!TryProtectAndAccountApplicationPayload(
                payload,
                "The connection runtime could not protect the MAX_STREAM_DATA packet.",
                "The connection cannot send the MAX_STREAM_DATA packet.",
                ref effects,
                out QuicConnectionActivePathRecord currentPath,
                out QuicConnectionPathAmplificationState updatedAmplificationState,
                out ReadOnlyMemory<byte> protectedPacket,
                out Exception? exception,
                plaintextPayloadOwner: payloadOwner))
            {
                _ = exception;
                return false;
            }

            payloadOwner = null;
            activePath = currentPath with
            {
                AmplificationState = updatedAmplificationState,
            };

            AppendSendDatagramEffect(ref effects, currentPath.Identity, protectedPacket);
            sentCreditCount = payloadCreditCount;
            return true;
        }
        finally
        {
            if (payloadOwner is not null)
            {
                QuicBufferPool.ReturnBytes(payloadOwner);
            }
        }
    }

    private bool TrySendFlowControlCreditUpdate(
        QuicMaxDataFrame frame,
        string protectFailureMessage,
        string amplificationFailureMessage,
        ref QuicConnectionEffectAccumulator effects)
    {
        byte[]? payloadOwner = null;
        if (!TryBuildOutboundMaxDataPayload(frame, out ReadOnlyMemory<byte> payload, out payloadOwner))
        {
            return false;
        }

        try
        {
            if (!TryProtectAndAccountApplicationPayload(
                payload,
                protectFailureMessage,
                amplificationFailureMessage,
                ref effects,
                out QuicConnectionActivePathRecord currentPath,
                out QuicConnectionPathAmplificationState updatedAmplificationState,
                out ReadOnlyMemory<byte> protectedPacket,
                out Exception? exception,
                plaintextPayloadOwner: payloadOwner))
            {
                _ = exception;
                return false;
            }

            payloadOwner = null;

            activePath = currentPath with
            {
                AmplificationState = updatedAmplificationState,
            };

            AppendSendDatagramEffect(ref effects,
                currentPath.Identity,
                protectedPacket);
            return true;
        }
        finally
        {
            if (payloadOwner is not null)
            {
                QuicBufferPool.ReturnBytes(payloadOwner);
            }
        }
    }

    private bool TrySendFlowControlCreditUpdate(
        QuicMaxDataFrame maxDataFrame,
        QuicMaxStreamDataFrame maxStreamDataFrame,
        string protectFailureMessage,
        string amplificationFailureMessage,
        ref QuicConnectionEffectAccumulator effects)
    {
        byte[]? payloadOwner = null;
        if (!TryBuildOutboundFlowControlCreditPayload(
                maxDataFrame,
                maxStreamDataFrame,
                out ReadOnlyMemory<byte> payload,
                out payloadOwner))
        {
            return false;
        }

        try
        {
            if (!TryProtectAndAccountApplicationPayload(
                payload,
                protectFailureMessage,
                amplificationFailureMessage,
                ref effects,
                out QuicConnectionActivePathRecord currentPath,
                out QuicConnectionPathAmplificationState updatedAmplificationState,
                out ReadOnlyMemory<byte> protectedPacket,
                out Exception? exception,
                plaintextPayloadOwner: payloadOwner))
            {
                _ = exception;
                return false;
            }

            payloadOwner = null;

            activePath = currentPath with
            {
                AmplificationState = updatedAmplificationState,
            };

            AppendSendDatagramEffect(ref effects,
                currentPath.Identity,
                protectedPacket);
            return true;
        }
        finally
        {
            if (payloadOwner is not null)
            {
                QuicBufferPool.ReturnBytes(payloadOwner);
            }
        }
    }

    private bool TrySendFlowControlBlockedSignal(
        QuicDataBlockedFrame frame,
        string protectFailureMessage,
        string amplificationFailureMessage,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (!TryBuildOutboundDataBlockedPayload(frame, out byte[] blockedPayload))
        {
            return false;
        }

        if (!TryProtectAndAccountApplicationPayload(
            blockedPayload,
            protectFailureMessage,
            amplificationFailureMessage,
            ref effects,
            out QuicConnectionActivePathRecord currentPath,
            out QuicConnectionPathAmplificationState updatedAmplificationState,
            out ReadOnlyMemory<byte> protectedPacket,
            out Exception? exception))
        {
            _ = exception;
            return false;
        }

        activePath = currentPath with
        {
            AmplificationState = updatedAmplificationState,
        };

        AppendEffect(ref effects, new QuicConnectionSendDatagramEffect(
            currentPath.Identity,
            protectedPacket));

        return true;
    }

    private bool TrySendFlowControlBlockedSignal(
        QuicStreamDataBlockedFrame frame,
        string protectFailureMessage,
        string amplificationFailureMessage,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (!TryBuildOutboundStreamDataBlockedPayload(frame, out byte[] blockedPayload))
        {
            return false;
        }

        if (!TryProtectAndAccountApplicationPayload(
            blockedPayload,
            protectFailureMessage,
            amplificationFailureMessage,
            ref effects,
            out QuicConnectionActivePathRecord currentPath,
            out QuicConnectionPathAmplificationState updatedAmplificationState,
            out ReadOnlyMemory<byte> protectedPacket,
            out Exception? exception))
        {
            _ = exception;
            return false;
        }

        activePath = currentPath with
        {
            AmplificationState = updatedAmplificationState,
        };

        AppendEffect(ref effects, new QuicConnectionSendDatagramEffect(
            currentPath.Identity,
            protectedPacket));

        return true;
    }

    private bool TrySendStreamsBlockedSignal(
        QuicStreamsBlockedFrame frame,
        string protectFailureMessage,
        string amplificationFailureMessage,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (!TryBuildOutboundStreamsBlockedPayload(frame, out byte[] blockedPayload))
        {
            return false;
        }

        if (!TryProtectAndAccountApplicationPayload(
            blockedPayload,
            protectFailureMessage,
            amplificationFailureMessage,
            ref effects,
            out QuicConnectionActivePathRecord currentPath,
            out QuicConnectionPathAmplificationState updatedAmplificationState,
            out ReadOnlyMemory<byte> protectedPacket,
            out Exception? exception))
        {
            _ = exception;
            return false;
        }

        activePath = currentPath with
        {
            AmplificationState = updatedAmplificationState,
        };

        AppendEffect(ref effects, new QuicConnectionSendDatagramEffect(
            currentPath.Identity,
            protectedPacket));

        return true;
    }

    private bool HandleResetStreamAction(
        long requestId,
        ulong streamId,
        ulong applicationErrorCode,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (!TryRemovePendingStreamActionRequest(requestId, out QuicConnectionRuntime.StreamActionRequestCompletionSource completion))
        {
            return false;
        }

        if (!TryValidateStreamSendBoundary(out Exception? exception))
        {
            completion.TrySetException(exception!);
            return false;
        }

        if (applicationErrorCode > QuicVariableLengthInteger.MaxValue)
        {
            completion.TrySetException(new ArgumentOutOfRangeException(nameof(applicationErrorCode)));
            return false;
        }

        if (!streamRegistry.Bookkeeping.TryAbortLocalStreamWrites(
            streamId,
            out ulong finalSize,
            out QuicTransportErrorCode errorCode))
        {
            completion.TrySetException(errorCode != default
                ? new QuicException(
                    QuicError.TransportError,
                    null,
                    (long)errorCode,
                    "The stream reset could not be committed.")
                : new InvalidOperationException("The writable side is already completed."));
            return false;
        }

        CommitStreamReset(
            new QuicResetStreamFrame(streamId, applicationErrorCode, finalSize),
            CreateLocalOperationAbortedException("The local write side was aborted."),
            ref effects);
        completion.TrySetResult();
        return true;
    }

    private bool HandleStopSendingStreamAction(
        long requestId,
        ulong streamId,
        ulong applicationErrorCode,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (!TryRemovePendingStreamActionRequest(requestId, out QuicConnectionRuntime.StreamActionRequestCompletionSource completion))
        {
            return false;
        }

        if (!TryValidateStreamSendBoundary(out Exception? exception))
        {
            completion.TrySetException(exception!);
            return false;
        }

        if (streamRegistry.Bookkeeping.TryGetStreamSnapshot(streamId, out QuicConnectionStreamSnapshot snapshot)
            && snapshot.ReceiveState is QuicStreamReceiveState.ResetRecvd or QuicStreamReceiveState.ResetRead)
        {
            completion.TrySetResult();
            return true;
        }

        if (!TryBuildOutboundStopSendingPayload(streamId, applicationErrorCode, out byte[] streamPayload))
        {
            completion.TrySetException(new InvalidOperationException("The connection runtime could not build the stream stop-sending payload."));
            return false;
        }

        if (!TryProtectAndAccountApplicationPayload(
            streamPayload,
            "The connection runtime could not protect the stream stop-sending packet.",
            "The connection cannot send the stream stop-sending packet.",
            ref effects,
            out QuicConnectionActivePathRecord currentPath,
            out QuicConnectionPathAmplificationState updatedAmplificationState,
            out ReadOnlyMemory<byte> protectedPacket,
            out exception))
        {
            completion.TrySetException(MaterializeApplicationSendException(exception!));
            return false;
        }

        activePath = currentPath with
        {
            AmplificationState = updatedAmplificationState,
        };

        AppendEffect(ref effects, new QuicConnectionSendDatagramEffect(
            currentPath.Identity,
            protectedPacket));

        _ = streamRegistry.Bookkeeping.TryMarkLocalStopSendingFrameSent(streamId, out _);
        if (streamRegistry.Bookkeeping.TrySettleAbandonedRead(streamId, abandon: true, out var credit))
        {
            _ = sendRuntime.TrySuppressStopSendingRetransmissionForStream(streamId);
            PublishAbandonedReadCredit(streamId, credit, ref effects);
        }

        NotifyStreamObservers(
            streamId,
            new QuicStreamNotification(
                QuicStreamNotificationKind.ReadAborted,
                CreateLocalOperationAbortedException("The local read side was aborted.")));

        completion.TrySetResult();
        return true;
    }

    private bool HandleReleaseCapacityStreamAction(
        ulong streamId,
        ref QuicConnectionEffectAccumulator effects)
    {
        pendingPeerStreamCapacityReleaseStreamIds.Remove(streamId);
        if (TryReleasePeerStreamCapacity(streamId, ref effects))
        {
            ClearPeerStreamCapacityReleaseScheduled(streamId);
            AppendLifecycleTimerEffects(ref effects);
            return true;
        }

        if (TryDeferPeerStreamCapacityRelease(streamId))
        {
            return true;
        }

        ClearPeerStreamCapacityReleaseScheduled(streamId);
        return false;
    }

    private bool HandleReleaseCapacityStreamAction(ref QuicConnectionEffectAccumulator effects)
    {
        _ = TryDeferScheduledPeerStreamCapacityReleases();
        bool stateChanged = TryFlushPendingPeerStreamCapacityReleases(ref effects);
        if (stateChanged)
        {
            AppendLifecycleTimerEffects(ref effects);
        }

        return stateChanged;
    }

    private bool HandleFlowControlCreditUpdated(
        QuicConnectionFlowControlCreditUpdatedEvent flowControlCreditUpdatedEvent,
        ref QuicConnectionEffectAccumulator effects)
    {
        _ = TryDeferFlowControlCreditUpdate(
            flowControlCreditUpdatedEvent.MaxDataFrame,
            flowControlCreditUpdatedEvent.MaxStreamDataFrame);

        return HandleScheduledFlowControlCreditUpdated(ref effects);
    }

    private bool HandleScheduledFlowControlCreditUpdated(ref QuicConnectionEffectAccumulator effects)
    {
        _ = TryDeferScheduledFlowControlCreditUpdate();
        bool stateChanged = TryFlushPendingFlowControlCreditUpdates(ref effects);
        if (stateChanged)
        {
            AppendLifecycleTimerEffects(ref effects);
        }

        return stateChanged;
    }

    private bool TryValidateStreamSendBoundary(out Exception? exception)
    {
        if (terminalState is QuicConnectionTerminalState terminalStateValue)
        {
            exception = CreateTerminalException(terminalStateValue);
            return false;
        }

        if (IsDisposed)
        {
            exception = new ObjectDisposedException(nameof(QuicConnectionRuntime));
            return false;
        }

        if (phase != QuicConnectionPhase.Active || activePath is null)
        {
            exception = new InvalidOperationException(
                $"The connection is not established. Phase={phase} ActivePath={(activePath is null ? "null" : "set")}");
            return false;
        }

        if (!tlsState.OneRttSendAuthorized)
        {
            exception = new InvalidOperationException("The connection is not ready to send application stream data.");
            return false;
        }

        if (!activePath.Value.MaximumDatagramSizeState.CanSendOrdinaryPackets)
        {
            exception = new InvalidOperationException("The active path cannot send ordinary packets.");
            return false;
        }

        exception = null;
        return true;
    }

    private bool TryValidateDatagramSendBoundary(out Exception? exception)
    {
        if (!TryValidateStreamSendBoundary(out exception))
        {
            if (exception is InvalidOperationException invalidOperationException
                && string.Equals(
                    invalidOperationException.Message,
                    "The connection is not ready to send application stream data.",
                    StringComparison.Ordinal))
            {
                exception = new InvalidOperationException(
                    "The connection is not ready to send application DATAGRAM data.");
            }

            return false;
        }

        return true;
    }

    private bool TryReleasePeerStreamCapacity(ulong streamId, ref QuicConnectionEffectAccumulator effects)
    {
        if (!TryValidateStreamSendBoundary(out Exception? exception))
        {
            _ = exception;
            return false;
        }

        bool release = streamRegistry.Bookkeeping.TryPeekPeerStreamCapacityRelease(
            streamId, out QuicMaxStreamsFrame maxStreamsFrame, out bool closed);
        if (closed)
        {
            streamRegistry.TryRemoveStream(streamId);
        }

        if (!release)
        {
            return false;
        }

        byte[]? streamPayloadOwner = null;
        if (!TryBuildOutboundMaxStreamsPayload(
                maxStreamsFrame,
                out ReadOnlyMemory<byte> streamPayload,
                out streamPayloadOwner))
        {
            return false;
        }

        try
        {
            if (!TryProtectAndAccountApplicationPayload(
                streamPayload,
                "The connection runtime could not protect the stream capacity release packet.",
                "The connection cannot send the stream capacity release packet.",
                ref effects,
                out QuicConnectionActivePathRecord currentPath,
                out QuicConnectionPathAmplificationState updatedAmplificationState,
                out ReadOnlyMemory<byte> protectedPacket,
                out exception,
                plaintextPayloadOwner: streamPayloadOwner))
            {
                return false;
            }

            streamPayloadOwner = null;

            if (!streamRegistry.Bookkeeping.TryCommitPeerStreamCapacityRelease(streamId, maxStreamsFrame))
            {
                return false;
            }

            activePath = currentPath with
            {
                AmplificationState = updatedAmplificationState,
            };

            AppendSendDatagramEffect(ref effects,
                currentPath.Identity,
                protectedPacket);

            return true;
        }
        finally
        {
            if (streamPayloadOwner is not null)
            {
                QuicBufferPool.ReturnBytes(streamPayloadOwner);
            }
        }
    }

    private bool TryReplayPeerStreamCapacity(
        QuicStreamsBlockedFrame streamsBlockedFrame,
        ref QuicConnectionEffectAccumulator effects)
    {
        ulong currentLimit = streamsBlockedFrame.IsBidirectional
            ? streamRegistry.Bookkeeping.IncomingBidirectionalStreamLimit
            : streamRegistry.Bookkeeping.IncomingUnidirectionalStreamLimit;
        if (streamsBlockedFrame.MaximumStreams >= currentLimit)
        {
            return false;
        }

        QuicMaxStreamsFrame maxStreamsFrame = new(streamsBlockedFrame.IsBidirectional, currentLimit);
        if (!TrySendPeerStreamCapacityReplay(maxStreamsFrame, ref effects))
        {
            return TryDeferPeerStreamCapacityReplay(streamsBlockedFrame.IsBidirectional);
        }

        ClearPendingPeerStreamCapacityReplay(streamsBlockedFrame.IsBidirectional);
        return true;
    }

    private bool TrySendPeerStreamCapacityReplay(
        QuicMaxStreamsFrame maxStreamsFrame,
        ref QuicConnectionEffectAccumulator effects)
    {
        byte[]? streamPayloadOwner = null;
        if (!TryBuildOutboundMaxStreamsPayload(
                maxStreamsFrame,
                out ReadOnlyMemory<byte> streamPayload,
                out streamPayloadOwner))
        {
            return false;
        }

        try
        {
            if (!TryProtectAndAccountApplicationPayload(
                    streamPayload,
                    "The connection runtime could not protect the stream capacity replay packet.",
                    "The connection cannot send the stream capacity replay packet.",
                    ref effects,
                    out QuicConnectionActivePathRecord currentPath,
                    out QuicConnectionPathAmplificationState updatedAmplificationState,
                    out ReadOnlyMemory<byte> protectedPacket,
                    out _,
                    plaintextPayloadOwner: streamPayloadOwner))
            {
                return false;
            }

            streamPayloadOwner = null;
            activePath = currentPath with
            {
                AmplificationState = updatedAmplificationState,
            };

            AppendSendDatagramEffect(ref effects,
                currentPath.Identity,
                protectedPacket);
            return true;
        }
        finally
        {
            if (streamPayloadOwner is not null)
            {
                QuicBufferPool.ReturnBytes(streamPayloadOwner);
            }
        }
    }

    private bool TryDeferPeerStreamCapacityReplay(bool isBidirectional)
    {
        if (IsDisposed || terminalState is not null)
        {
            return false;
        }

        ref bool pendingReplay = ref isBidirectional
            ? ref pendingPeerBidirectionalStreamCapacityReplay
            : ref pendingPeerUnidirectionalStreamCapacityReplay;
        if (pendingReplay)
        {
            return false;
        }

        pendingReplay = true;
        return true;
    }

    private void ClearPendingPeerStreamCapacityReplay(bool isBidirectional)
    {
        if (isBidirectional)
        {
            pendingPeerBidirectionalStreamCapacityReplay = false;
        }
        else
        {
            pendingPeerUnidirectionalStreamCapacityReplay = false;
        }
    }

    private bool TryFlushPendingPeerStreamCapacityReplays(ref QuicConnectionEffectAccumulator effects)
    {
        if (!pendingPeerBidirectionalStreamCapacityReplay
            && !pendingPeerUnidirectionalStreamCapacityReplay)
        {
            return false;
        }

        if (IsDisposed || terminalState is not null)
        {
            pendingPeerBidirectionalStreamCapacityReplay = false;
            pendingPeerUnidirectionalStreamCapacityReplay = false;
            return false;
        }

        bool stateChanged = false;
        if (pendingPeerBidirectionalStreamCapacityReplay)
        {
            QuicMaxStreamsFrame maxStreamsFrame = new(
                true,
                streamRegistry.Bookkeeping.IncomingBidirectionalStreamLimit);
            if (!TrySendPeerStreamCapacityReplay(maxStreamsFrame, ref effects))
            {
                return stateChanged;
            }

            pendingPeerBidirectionalStreamCapacityReplay = false;
            stateChanged = true;
        }

        if (pendingPeerUnidirectionalStreamCapacityReplay)
        {
            QuicMaxStreamsFrame maxStreamsFrame = new(
                false,
                streamRegistry.Bookkeeping.IncomingUnidirectionalStreamLimit);
            if (!TrySendPeerStreamCapacityReplay(maxStreamsFrame, ref effects))
            {
                return stateChanged;
            }

            pendingPeerUnidirectionalStreamCapacityReplay = false;
            stateChanged = true;
        }

        return stateChanged;
    }

    private bool TryDeferPeerStreamCapacityRelease(ulong streamId)
    {
        if (IsDisposed
            || terminalState is not null
            || !streamRegistry.Bookkeeping.TryPeekPeerStreamCapacityRelease(streamId, out _))
        {
            return false;
        }

        pendingPeerStreamCapacityReleaseStreamIds.Add(streamId);
        return true;
    }

    private bool TryFlushPendingPeerStreamCapacityReleases(ref QuicConnectionEffectAccumulator effects)
    {
        bool measureFlushes = RuntimeWorkItemFlushMeasurementEnabled;
        int countBefore = measureFlushes ? pendingPeerStreamCapacityReleaseStreamIds.Count : 0;
        try
        {
            return TryFlushPendingPeerStreamCapacityReleasesCore(ref effects);
        }
        finally
        {
            if (measureFlushes)
            {
                int countAfter =
                    pendingPeerStreamCapacityReleaseStreamIds.Count;
                runtimeWorkItemFlushedStreamCapacityReleases += Math.Max(
                    0,
                    countBefore - countAfter);
                RecordStreamCapacityContinuationAssessment(
                    countAfter == 0
                        ? QuicActorContinuationAssessmentState.Drained
                        : QuicActorContinuationAssessmentState.Blocked,
                    countAfter);
            }
        }
    }

    private bool TryFlushPendingPeerStreamCapacityReleasesCore(ref QuicConnectionEffectAccumulator effects)
    {
        if (pendingPeerStreamCapacityReleaseStreamIds.Count == 0)
        {
            return false;
        }

        bool stateChanged = false;
        int streamIdCount = pendingPeerStreamCapacityReleaseStreamIds.Count;
        ulong[] streamIds = ArrayPool<ulong>.Shared.Rent(streamIdCount);
        int copiedStreamIdCount = 0;
        foreach (ulong streamId in pendingPeerStreamCapacityReleaseStreamIds)
        {
            streamIds[copiedStreamIdCount++] = streamId;
        }

        try
        {
            for (int index = 0; index < copiedStreamIdCount; index++)
            {
                ulong streamId = streamIds[index];
                pendingPeerStreamCapacityReleaseStreamIds.Remove(streamId);
                if (TryReleasePeerStreamCapacity(streamId, ref effects))
                {
                    ClearPeerStreamCapacityReleaseScheduled(streamId);
                    stateChanged = true;
                    continue;
                }

                if (TryDeferPeerStreamCapacityRelease(streamId))
                {
                    break;
                }

                ClearPeerStreamCapacityReleaseScheduled(streamId);
            }
        }
        finally
        {
            ArrayPool<ulong>.Shared.Return(streamIds);
        }

        return stateChanged;
    }

    private bool TrySendRetireConnectionIdFrame(
        ulong connectionId,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (!TryValidateStreamSendBoundary(out _))
        {
            return false;
        }

        if (!TryBuildOutboundRetireConnectionIdPayload(connectionId, out byte[] payload))
        {
            return false;
        }

        if (!TryProtectAndAccountApplicationPayload(
            payload,
            "The connection runtime could not protect the connection ID retirement packet.",
            "The connection cannot send the connection ID retirement packet.",
            ref effects,
            out QuicConnectionActivePathRecord currentPath,
            out QuicConnectionPathAmplificationState updatedAmplificationState,
            out ReadOnlyMemory<byte> protectedPacket,
            out Exception? exception))
        {
            _ = exception;
            return false;
        }

        activePath = currentPath with
        {
            AmplificationState = updatedAmplificationState,
        };

        AppendEffect(ref effects, new QuicConnectionSendDatagramEffect(
            currentPath.Identity,
            protectedPacket));

        return true;
    }

    private bool TryProtectAndAccountApplicationPayload(
        ReadOnlyMemory<byte> payload,
        string protectFailureMessage,
        string amplificationFailureMessage,
        ref QuicConnectionEffectAccumulator effects,
        out QuicConnectionActivePathRecord currentPath,
        out QuicConnectionPathAmplificationState updatedAmplificationState,
        out ReadOnlyMemory<byte> protectedPacket,
        out Exception? exception,
        byte[]? plaintextPayloadOwner = null)
    {
        return TryProtectAndAccountApplicationPayload(
            payload,
            protectFailureMessage,
            amplificationFailureMessage,
            probePacket: false,
            ackOnlyPacket: false,
            streamIds: null,
            retainPlaintextPayload: true,
            ref effects,
            out currentPath,
            out updatedAmplificationState,
            out protectedPacket,
            out exception,
            plaintextPayloadOwner: plaintextPayloadOwner);
    }

    private bool TryProtectAndAccountApplicationPayload(
        ReadOnlyMemory<byte> payload,
        string protectFailureMessage,
        string amplificationFailureMessage,
        bool probePacket,
        bool ackOnlyPacket,
        ulong[]? streamIds,
        bool retainPlaintextPayload,
        ref QuicConnectionEffectAccumulator effects,
        out QuicConnectionActivePathRecord currentPath,
        out QuicConnectionPathAmplificationState updatedAmplificationState,
        out ReadOnlyMemory<byte> protectedPacket,
        out Exception? exception,
        byte[]? plaintextPayloadOwner = null,
        QuicAckFrame? standaloneAck = null,
        bool keepAlive = false)
    {
        currentPath = default;
        updatedAmplificationState = default;
        protectedPacket = ReadOnlyMemory<byte>.Empty;

        currentPath = activePath!.Value;
        if (!currentPath.MaximumDatagramSizeState.CanSendOrdinaryPackets)
        {
            exception = new InvalidOperationException("The active path cannot send ordinary packets.");
            return false;
        }

        if (!TryUsePeerDestinationConnectionIdOnPath(
                currentPath.Identity,
                retireInactivePathConnectionIds: false,
                ref effects,
                out exception))
        {
            return false;
        }

        if (!TryPrepareOneRttProtectionForAeadLimit(protectFailureMessage, ref effects, out exception))
        {
            return false;
        }

        if (TryHandlePacketNumberExhaustion(QuicPacketNumberSpace.ApplicationData, ref effects))
        {
            exception = terminalState is QuicConnectionTerminalState terminalStateValue
                ? CreateTerminalException(terminalStateValue)
                : new QuicException(
                    QuicError.TransportError,
                    null,
                    (long)QuicTransportErrorCode.ProtocolViolation,
                    "The connection reached the packet number exhaustion limit.");
            return false;
        }

        ulong nowMicros = GetElapsedMicros(lastTransitionTicks);
        QuicAckFrame? piggybackedAckFrame = null;
        int piggybackedAckFramePayloadLength = 0;
        if (!ackOnlyPacket
            && QuicConnectionAckHelpers.TryBuildApplicationAckPiggybackFrame(
                payload,
                sendRuntime.FlowController,
                nowMicros,
                out piggybackedAckFramePayloadLength,
                out QuicAckFrame includedAckFrame))
        {
            piggybackedAckFrame = includedAckFrame;
        }

        int packetPayloadLength = checked(payload.Length + piggybackedAckFramePayloadLength);
        if (keepAlive)
        {
            ulong length = EstimateProtectedApplicationDataPacketLength(packetPayloadLength);
            if (!currentPath.MaximumDatagramSizeState.CanSend(length)
                || !currentPath.AmplificationState.TryConsumeSendBudget(checked((int)length), out _))
            {
                piggybackedAckFrame?.Dispose();
                exception = new InvalidOperationException(amplificationFailureMessage);
                return false;
            }
        }

        if (!TryPreflightApplicationDataCongestionBudget(
                packetPayloadLength,
                ackOnlyPacket,
                probePacket,
                out exception))
        {
            piggybackedAckFrame?.Dispose();
            return false;
        }

        QuicBufferLease protectedPacketLease = default;
        if (!(piggybackedAckFrame is null
                ? handshakeFlowCoordinator.TryBuildProtectedApplicationDataPacketLease(
                    payload.Span,
                    tlsState.OneRttProtectPacketProtectionMaterial!.Value,
                    tlsState.CurrentOneRttKeyPhaseBit,
                    currentPath.SpinBitState.StoredValue,
                    PeerSupportsGreasedQuicBit,
                    out ulong packetNumber,
                    out protectedPacketLease)
                : handshakeFlowCoordinator.TryBuildProtectedApplicationDataPacketLease(
                    payload.Span,
                    piggybackedAckFrame,
                    piggybackedAckFramePayloadLength,
                    tlsState.OneRttProtectPacketProtectionMaterial!.Value,
                    tlsState.CurrentOneRttKeyPhaseBit,
                    currentPath.SpinBitState.StoredValue,
                    PeerSupportsGreasedQuicBit,
                    out packetNumber,
                    out protectedPacketLease)))
        {
            exception = new InvalidOperationException(protectFailureMessage);
            piggybackedAckFrame?.Dispose();
            return false;
        }

        byte[]? protectedPacketOwner = null;
        QuicBufferCopyLifetimeToken
            protectedPacketLifetimeToken = default;
        try
        {
            try
            {
                protectedPacketOwner = protectedPacketLease.TransferOwnership(out int protectedPacketLength);
                protectedPacket = protectedPacketOwner.AsMemory(0, protectedPacketLength);
                protectedPacketLifetimeToken =
                    TryPublishBufferCopyObservation(
                        QuicBufferCopyPath.OutboundPacketProtection,
                        QuicBufferCopyOperation.Protect,
                        QuicBufferCopyDecisionBoundary.PacketProtection,
                        joinOperationSequence: null,
                        logicalBytes: packetPayloadLength,
                        copiedBytes: protectedPacketLength,
                        sourceSegmentCount: 1,
                        requestedCapacityBytes: protectedPacketLength,
                        retainedCapacityBytes:
                            protectedPacketOwner.Length,
                        trackTerminalRelease: true);
            }
            finally
            {
                protectedPacketLease.Dispose();
            }

            if (!tlsState.TryRecordCurrentOneRttProtectionUse())
            {
                ReleaseTrackedBufferOwner(
                    protectedPacketOwner,
                    in protectedPacketLifetimeToken,
                    QuicBufferReleaseReason.Failed);
                protectedPacketOwner = null;
                exception = new InvalidOperationException(protectFailureMessage);
                return false;
            }

            if (!sendRuntime.FlowController.CanSend(
                QuicPacketNumberSpace.ApplicationData,
                (ulong)protectedPacket.Length,
                isAckOnlyPacket: ackOnlyPacket,
                isProbePacket: probePacket))
            {
                ReleaseTrackedBufferOwner(
                    protectedPacketOwner,
                    in protectedPacketLifetimeToken,
                    QuicBufferReleaseReason.Failed);
                protectedPacketOwner = null;
                exception = CongestionControllerExhaustedException;
                return false;
            }

            if (!currentPath.MaximumDatagramSizeState.CanSend((ulong)protectedPacket.Length))
            {
                ReleaseTrackedBufferOwner(
                    protectedPacketOwner,
                    in protectedPacketLifetimeToken,
                    QuicBufferReleaseReason.Failed);
                protectedPacketOwner = null;
                exception = new InvalidOperationException("The active path cannot send an ordinary packet.");
                return false;
            }

            if (!currentPath.AmplificationState.TryConsumeSendBudget(
                protectedPacket.Length,
                out updatedAmplificationState))
            {
                ReleaseTrackedBufferOwner(
                    protectedPacketOwner,
                    in protectedPacketLifetimeToken,
                    QuicBufferReleaseReason.Failed);
                protectedPacketOwner = null;
                exception = new InvalidOperationException(amplificationFailureMessage);
                return false;
            }

            if (ackOnlyPacket)
            {
                byte[] ackOnlyPacketBytes = protectedPacket.ToArray();
                ReleaseTrackedBufferOwner(
                    protectedPacketOwner,
                    in protectedPacketLifetimeToken,
                    QuicBufferReleaseReason.CopiedToNextOwner);
                protectedPacketOwner = null;
                protectedPacketLifetimeToken = default;
                protectedPacket = ackOnlyPacketBytes;
            }

            TrackApplicationPacket(
                packetNumber,
                protectedPacket,
                ackEliciting: !ackOnlyPacket,
                ackOnlyPacket: ackOnlyPacket,
                retransmittable: !ackOnlyPacket && !keepAlive,
                probePacket: probePacket,
                streamId: null,
                streamIds: streamIds,
                plaintextPayload: retainPlaintextPayload ? payload : default,
                plaintextPayloadOwner: plaintextPayloadOwner,
                packetBytesOwner: protectedPacketOwner,
                packetBytesLifetimeToken:
                    protectedPacketLifetimeToken);
            protectedPacketOwner = null;
            protectedPacketLifetimeToken = default;
            if (standaloneAck is not null)
            {
                MarkApplicationAckFrameSent(standaloneAck, packetNumber, nowMicros, ackOnlyPacket: true);
            }
            else if (piggybackedAckFrame is not null)
            {
                MarkApplicationAckFrameSent(
                    piggybackedAckFrame,
                    packetNumber,
                    sentAtMicros: nowMicros,
                    ackOnlyPacket: false);
            }

            exception = null;
            return true;
        }
        catch
        {
            if (protectedPacketOwner is not null)
            {
                ReleaseTrackedBufferOwner(
                    protectedPacketOwner,
                    in protectedPacketLifetimeToken,
                    QuicBufferReleaseReason.Failed);
            }

            throw;
        }
        finally
        {
            piggybackedAckFrame?.Dispose();
        }
    }

    private bool TryProtectAndAccountApplicationPayloadOnPath(
        QuicConnectionPathIdentity pathIdentity,
        ReadOnlyMemory<byte> payload,
        string protectFailureMessage,
        string amplificationFailureMessage,
        ref QuicConnectionEffectAccumulator effects,
        out QuicConnectionPathIdentity sendPathIdentity,
        out ReadOnlyMemory<byte> protectedPacket,
        out Exception? exception,
        bool retransmittable = true,
        bool probePacket = false,
        bool pathProbe = false,
        bool includeAckFrame = true,
        ulong? streamId = null,
        ulong[]? streamIds = null,
        byte[]? plaintextPayloadOwner = null,
        bool enforcePathMaximumDatagramSize = false,
        QuicBufferCopyLifetimeToken
            plaintextPayloadLifetimeToken = default)
    {
        sendPathIdentity = default;
        protectedPacket = ReadOnlyMemory<byte>.Empty;
        long preflightStartedTimestamp = QuicMetrics.GetApplicationSendPhaseStartTimestamp();

        if (!tlsState.OneRttProtectPacketProtectionMaterial.HasValue)
        {
            exception = new InvalidOperationException(protectFailureMessage);
            LogApplicationSend($"app-tx protect-blocked role={tlsState.Role} reason={exception.Message}.");
            return false;
        }
        if (!TryUsePeerDestinationConnectionIdOnPath(
                pathIdentity,
                retireInactivePathConnectionIds: false,
                ref effects,
                out exception))
        {
            LogApplicationSend($"app-tx protect-blocked role={tlsState.Role} reason={exception?.Message}.");
            return false;
        }

        if (!TryPrepareOneRttProtectionForAeadLimit(protectFailureMessage, ref effects, out exception))
        {
            LogApplicationSend($"app-tx protect-blocked role={tlsState.Role} reason={exception?.Message}.");
            return false;
        }

        QuicConnectionPathMaximumDatagramSizeState maximumDatagramSizeState = default;
        if (enforcePathMaximumDatagramSize
            && (!TryGetPathMaximumDatagramSizeState(
                    pathIdentity,
                    out maximumDatagramSizeState)
                || !maximumDatagramSizeState.CanSendOrdinaryPackets))
        {
            exception = new InvalidOperationException("The requested path cannot send ordinary packets.");
            return false;
        }

        if (TryHandlePacketNumberExhaustion(QuicPacketNumberSpace.ApplicationData, ref effects))
        {
            exception = terminalState is QuicConnectionTerminalState terminalStateValue
                ? CreateTerminalException(terminalStateValue)
                : new QuicException(
                    QuicError.TransportError,
                    null,
                    (long)QuicTransportErrorCode.ProtocolViolation,
                    "The connection reached the packet number exhaustion limit.");
            LogApplicationSend($"app-tx protect-blocked role={tlsState.Role} reason={exception.Message}.");
            return false;
        }

        ulong nowMicros = GetElapsedMicros(lastTransitionTicks);
        ReadOnlyMemory<byte> packetPayload = payload;
        QuicAckFrame? piggybackedAckFrame = null;
        int piggybackedAckFramePayloadLength = 0;
        if (includeAckFrame
            && QuicConnectionAckHelpers.TryBuildApplicationAckPiggybackFrame(
                payload,
                sendRuntime.FlowController,
                nowMicros,
                out piggybackedAckFramePayloadLength,
                out QuicAckFrame includedAckFrame))
        {
            piggybackedAckFrame = includedAckFrame;
        }

        int packetPayloadLength = checked(payload.Length + piggybackedAckFramePayloadLength);
        if (!TryPreflightApplicationDataCongestionBudget(
                packetPayloadLength,
                ackOnlyPacket: false,
                probePacket,
                out exception))
        {
            LogApplicationSend($"app-tx protect-blocked role={tlsState.Role} reason={exception?.Message} packetPayload={packetPayloadLength}.");
            piggybackedAckFrame?.Dispose();
            return false;
        }

        if (!TryGetStoredSpinBitForPath(pathIdentity, out bool pathSpinBit))
        {
            exception = new InvalidOperationException("The requested path is not available for an application packet.");
            LogApplicationSend($"app-tx protect-blocked role={tlsState.Role} reason={exception.Message}.");
            piggybackedAckFrame?.Dispose();
            return false;
        }

        QuicMetrics.RecordApplicationSendPhaseTime(
            tlsState.Role,
            "packet_preflight",
            preflightStartedTimestamp);

        QuicBufferLease protectedPacketLease = default;
        ulong packetNumber = default;
        long protectionStartedTimestamp = QuicMetrics.GetApplicationSendPhaseStartTimestamp();
        bool builtInHostedBatch = piggybackedAckFrame is null
            && TryBuildProtectedApplicationPacketInHostedBatch(
                packetPayload.Span,
                tlsState.OneRttProtectPacketProtectionMaterial!.Value,
                tlsState.CurrentOneRttKeyPhaseBit,
                pathSpinBit,
                PeerSupportsGreasedQuicBit,
                out packetNumber,
                out protectedPacket);
        if (!builtInHostedBatch
            && !(piggybackedAckFrame is null
                ? handshakeFlowCoordinator.TryBuildProtectedApplicationDataPacketLease(
                    packetPayload.Span,
                    tlsState.OneRttProtectPacketProtectionMaterial!.Value,
                    tlsState.CurrentOneRttKeyPhaseBit,
                    pathSpinBit,
                    PeerSupportsGreasedQuicBit,
                    out packetNumber,
                    out protectedPacketLease)
                : handshakeFlowCoordinator.TryBuildProtectedApplicationDataPacketLease(
                    payload.Span,
                    piggybackedAckFrame,
                    piggybackedAckFramePayloadLength,
                    tlsState.OneRttProtectPacketProtectionMaterial!.Value,
                    tlsState.CurrentOneRttKeyPhaseBit,
                    pathSpinBit,
                    PeerSupportsGreasedQuicBit,
                    out packetNumber,
                    out protectedPacketLease)))
        {
            QuicMetrics.RecordApplicationSendPhaseTime(
                tlsState.Role,
                "packet_protection",
                protectionStartedTimestamp);
            exception = new InvalidOperationException(protectFailureMessage);
            LogApplicationSend($"app-tx protect-blocked role={tlsState.Role} reason={exception.Message}.");
            piggybackedAckFrame?.Dispose();
            return false;
        }

        QuicMetrics.RecordApplicationSendPhaseTime(
            tlsState.Role,
            "packet_protection",
            protectionStartedTimestamp);

        byte[]? protectedPacketOwner = null;
        QuicBufferCopyLifetimeToken
            protectedPacketLifetimeToken = default;
        long accountingStartedTimestamp = QuicMetrics.GetApplicationSendPhaseStartTimestamp();
        try
        {
            if (!builtInHostedBatch)
            {
                try
                {
                    protectedPacketOwner = protectedPacketLease.TransferOwnership(out int protectedPacketLength);
                    protectedPacket = protectedPacketOwner.AsMemory(0, protectedPacketLength);
                    protectedPacketLifetimeToken =
                        TryPublishBufferCopyObservation(
                            QuicBufferCopyPath.OutboundPacketProtection,
                            QuicBufferCopyOperation.Protect,
                            QuicBufferCopyDecisionBoundary.PacketProtection,
                            !plaintextPayloadLifetimeToken.IsEmpty
                                && plaintextPayloadLifetimeToken
                                    .OperationSequence <= long.MaxValue
                                ? (long)plaintextPayloadLifetimeToken
                                    .OperationSequence
                                : null,
                            packetPayloadLength,
                            protectedPacketLength,
                            sourceSegmentCount: 1,
                            requestedCapacityBytes:
                                protectedPacketLength,
                            retainedCapacityBytes:
                                protectedPacketOwner.Length,
                            trackTerminalRelease: true);
                }
                finally
                {
                    protectedPacketLease.Dispose();
                }
            }

            if (!tlsState.TryRecordCurrentOneRttProtectionUse())
            {
                if (protectedPacketOwner is not null)
                {
                    ReleaseTrackedBufferOwner(
                        protectedPacketOwner,
                        in protectedPacketLifetimeToken,
                        QuicBufferReleaseReason.Failed);
                    protectedPacketOwner = null;
                }
                exception = new InvalidOperationException(protectFailureMessage);
                LogApplicationSend($"app-tx protect-blocked role={tlsState.Role} reason={exception.Message}.");
                return false;
            }

            if (!sendRuntime.FlowController.CanSend(
                    QuicPacketNumberSpace.ApplicationData,
                    (ulong)protectedPacket.Length,
                    isProbePacket: probePacket))
            {
                if (protectedPacketOwner is not null)
                {
                    ReleaseTrackedBufferOwner(
                        protectedPacketOwner,
                        in protectedPacketLifetimeToken,
                        QuicBufferReleaseReason.Failed);
                    protectedPacketOwner = null;
                }
                exception = CongestionControllerExhaustedException;
                LogApplicationSend($"app-tx protect-blocked role={tlsState.Role} reason={exception.Message} packet={protectedPacket.Length}.");
                return false;
            }

            if (enforcePathMaximumDatagramSize
                && !maximumDatagramSizeState.CanSend((ulong)protectedPacket.Length))
            {
                if (protectedPacketOwner is not null)
                {
                    ReleaseTrackedBufferOwner(
                        protectedPacketOwner,
                        in protectedPacketLifetimeToken,
                        QuicBufferReleaseReason.Failed);
                    protectedPacketOwner = null;
                }
                exception = new InvalidOperationException("The requested path cannot send an ordinary packet.");
                LogApplicationSend($"app-tx protect-blocked role={tlsState.Role} reason={exception.Message} packet={protectedPacket.Length}.");
                return false;
            }

            if (activePath is not null
                && EqualityComparer<QuicConnectionPathIdentity>.Default.Equals(activePath.Value.Identity, pathIdentity))
            {
                QuicConnectionActivePathRecord currentPath = activePath.Value;
                if (!currentPath.AmplificationState.TryConsumeSendBudget(
                    protectedPacket.Length,
                    out QuicConnectionPathAmplificationState updatedAmplificationState))
                {
                    if (protectedPacketOwner is not null)
                    {
                        ReleaseTrackedBufferOwner(
                            protectedPacketOwner,
                            in protectedPacketLifetimeToken,
                            QuicBufferReleaseReason.Failed);
                        protectedPacketOwner = null;
                    }
                    exception = new InvalidOperationException(amplificationFailureMessage);
                    LogApplicationSend($"app-tx protect-blocked role={tlsState.Role} reason={exception.Message} packet={protectedPacket.Length}.");
                    return false;
                }

                activePath = currentPath with
                {
                    AmplificationState = updatedAmplificationState,
                };
            }
            else if (TryGetCandidatePath(pathIdentity, out QuicConnectionCandidatePathRecord candidatePath))
            {
                if (!candidatePath.AmplificationState.TryConsumeSendBudget(
                    protectedPacket.Length,
                    out QuicConnectionPathAmplificationState updatedAmplificationState))
                {
                    if (protectedPacketOwner is not null)
                    {
                        ReleaseTrackedBufferOwner(
                            protectedPacketOwner,
                            in protectedPacketLifetimeToken,
                            QuicBufferReleaseReason.Failed);
                        protectedPacketOwner = null;
                    }
                    exception = new InvalidOperationException(amplificationFailureMessage);
                    LogApplicationSend($"app-tx protect-blocked role={tlsState.Role} reason={exception.Message} packet={protectedPacket.Length}.");
                    return false;
                }

                candidatePath = candidatePath with
                {
                    AmplificationState = updatedAmplificationState,
                };
                candidatePaths[pathIdentity] = candidatePath;
            }
            else
            {
                if (protectedPacketOwner is not null)
                {
                    ReleaseTrackedBufferOwner(
                        protectedPacketOwner,
                        in protectedPacketLifetimeToken,
                        QuicBufferReleaseReason.Failed);
                    protectedPacketOwner = null;
                }
                exception = new InvalidOperationException(amplificationFailureMessage);
                LogApplicationSend($"app-tx protect-blocked role={tlsState.Role} reason={exception.Message} packet={protectedPacket.Length}.");
                return false;
            }

            QuicMetrics.RecordApplicationSendPhaseTime(
                tlsState.Role,
                "packet_admission",
                accountingStartedTimestamp);

            long packetTrackingStartedTimestamp = QuicMetrics.GetApplicationSendPhaseStartTimestamp();
            TrackApplicationPacket(
                packetNumber,
                protectedPacket,
                retransmittable: retransmittable,
                probePacket: probePacket,
                pathProbe: pathProbe,
                streamId: streamId,
                streamIds: streamIds,
                plaintextPayload: payload,
                plaintextPayloadOwner: plaintextPayloadOwner,
                packetBytesOwner: protectedPacketOwner,
                plaintextPayloadLifetimeToken:
                    plaintextPayloadLifetimeToken,
                packetBytesLifetimeToken:
                    protectedPacketLifetimeToken);
            QuicMetrics.RecordApplicationSendPhaseTime(
                tlsState.Role,
                "packet_tracking",
                packetTrackingStartedTimestamp);
            protectedPacketOwner = null;
            protectedPacketLifetimeToken = default;
            long ackCommitStartedTimestamp = QuicMetrics.GetApplicationSendPhaseStartTimestamp();
            if (piggybackedAckFrame is not null)
            {
                MarkApplicationAckFrameSent(
                    piggybackedAckFrame,
                    packetNumber,
                    sentAtMicros: nowMicros,
                    ackOnlyPacket: false);
            }
            QuicMetrics.RecordApplicationSendPhaseTime(
                tlsState.Role,
                "packet_ack_commit",
                ackCommitStartedTimestamp);

            sendPathIdentity = pathIdentity;
            exception = null;
            LogApplicationSend(
                $"app-tx protect-ready role={tlsState.Role} packet={protectedPacket.Length} payload={payload.Length} path={sendPathIdentity} packetNumber={packetNumber}.");
            return true;
        }
        catch
        {
            if (protectedPacketOwner is not null)
            {
                ReleaseTrackedBufferOwner(
                    protectedPacketOwner,
                    in protectedPacketLifetimeToken,
                    QuicBufferReleaseReason.Failed);
            }

            throw;
        }
        finally
        {
            QuicMetrics.RecordApplicationSendPhaseTime(
                tlsState.Role,
                "packet_accounting",
                accountingStartedTimestamp);
            piggybackedAckFrame?.Dispose();
        }
    }

    private bool TryGetPathMaximumDatagramSizeState(
        QuicConnectionPathIdentity pathIdentity,
        out QuicConnectionPathMaximumDatagramSizeState maximumDatagramSizeState)
    {
        if (activePath is not null
            && EqualityComparer<QuicConnectionPathIdentity>.Default.Equals(activePath.Value.Identity, pathIdentity))
        {
            maximumDatagramSizeState = activePath.Value.MaximumDatagramSizeState;
            return true;
        }

        if (TryGetCandidatePath(pathIdentity, out QuicConnectionCandidatePathRecord candidatePath))
        {
            maximumDatagramSizeState = candidatePath.MaximumDatagramSizeState;
            return true;
        }

        maximumDatagramSizeState = default;
        return false;
    }

    private bool TryPreflightApplicationDataCongestionBudget(
        int packetPayloadLength,
        bool ackOnlyPacket,
        bool probePacket,
        out Exception? exception)
    {
        if (packetPayloadLength < 0)
        {
            exception = CongestionControllerExhaustedException;
            return false;
        }

        ulong estimatedProtectedPacketLength = EstimateProtectedApplicationDataPacketLength(packetPayloadLength);
        if (!sendRuntime.FlowController.CanSend(
                QuicPacketNumberSpace.ApplicationData,
                estimatedProtectedPacketLength,
                isAckOnlyPacket: ackOnlyPacket,
                isProbePacket: probePacket))
        {
            exception = CongestionControllerExhaustedException;
            return false;
        }

        exception = null;
        return true;
    }

    private ulong EstimateProtectedApplicationDataPacketLength(int packetPayloadLength)
    {
        return checked((ulong)(
            1
            + CurrentPeerDestinationConnectionId.Length
            + ApplicationPacketNumberLengthBytes
            + packetPayloadLength
            + QuicInitialPacketProtection.AuthenticationTagLength));
    }

    private bool TryUsePeerDestinationConnectionIdOnPath(
        QuicConnectionPathIdentity pathIdentity,
        bool retireInactivePathConnectionIds,
        ref QuicConnectionEffectAccumulator effects,
        out Exception? exception)
    {
        exception = null;

        if (PeerRequestedZeroLengthConnectionId())
        {
            return true;
        }

        if (!peerConnectionIdState.TryUseDestinationConnectionIdOnPath(
                pathIdentity,
                GetLocalActiveConnectionIdLimit(),
                retireInactivePathConnectionIds,
                out QuicTransportErrorCode errorCode,
                out bool destinationConnectionIdChanged,
                out ulong[] retiredSequenceNumbers))
        {
            exception = errorCode == QuicTransportErrorCode.NoError
                ? new InvalidOperationException("No unused peer connection ID is available for the selected address pair.")
                : new QuicException(
                    QuicError.TransportError,
                    null,
                    (long)errorCode,
                    "The peer connection ID address-pair policy could not be applied.");
            return false;
        }

        if (destinationConnectionIdChanged
            && !TrySetHandshakeDestinationConnectionId(peerConnectionIdState.CurrentDestinationConnectionId.Span))
        {
            exception = new InvalidOperationException("The peer connection ID could not be installed for the selected address pair.");
            return false;
        }

        foreach (ulong retiredSequenceNumber in retiredSequenceNumbers)
        {
            _ = TrySendRetireConnectionIdFrame(retiredSequenceNumber, ref effects);
        }

        return true;
    }

    private bool TryRegisterDetectedLosses(long nowTicks, QuicPacketNumberSpace space)
    {
        ulong nowMicros = GetElapsedMicros(nowTicks);
        IReadOnlyList<QuicLostPacket> lostPackets = recoveryController.DetectLostPackets(
            nowMicros,
            out _,
            out _,
            space);

        bool stateChanged = false;
        foreach (QuicLostPacket lostPacket in lostPackets)
        {
            QuicMetrics.RecordRuntimeDetectedPacketLoss(tlsState.Role, lostPacket.PacketNumberSpace);
            if (lostPacket.PacketNumberSpace == QuicPacketNumberSpace.ApplicationData
                && pathMtuProbePathsByPacketNumber.Remove(
                    lostPacket.PacketNumber,
                    out QuicConnectionPathIdentity pathIdentity))
            {
                _ = dplpmtudState.TryRegisterProbeLost(pathIdentity, lostPacket.PacketNumber);
                _ = dplpmtudState.TryRemovePath(pathIdentity);
            }

            if (sendRuntime.SentPackets.TryGetValue(
                    new(lostPacket.PacketNumberSpace, lostPacket.PacketNumber), out QuicConnectionSentPacket packet)
                && packet.AckEliciting && !packet.IsPathProbe)
            {
                recoveryController.RecordCongestionOutcome(lostPacket.PacketNumberSpace,
                    lostPacket.PacketNumber, packet.SentAtMicros, acknowledged: false);
            }

            stateChanged |= sendRuntime.TryRegisterLoss(
                lostPacket.PacketNumberSpace,
                lostPacket.PacketNumber,
                handshakeConfirmed: HandshakeConfirmed,
                detectedAtMicros: nowMicros);
        }

        if (lostPackets.Count > 0)
        {
            stateChanged |= recoveryController.TryApplyPersistentCongestion(
                sendRuntime.FlowController.CongestionControlState, nowMicros,
                QuicMaxAckDelayPolicy.ToMicroseconds(tlsState.PeerTransportParameters?.MaxAckDelay));
        }

        return stateChanged || lostPackets.Count != 0;
    }

    internal bool TryFlushPendingRetransmissions(
        QuicPacketNumberSpace packetNumberSpace,
        long nowTicks,
        bool probePacket,
        ref List<QuicConnectionEffect>? effects)
    {
        QuicConnectionEffectAccumulator accumulator = CreateEffectAccumulator(effects);
        bool stateChanged = TryFlushPendingRetransmissions(
            packetNumberSpace,
            nowTicks,
            probePacket,
            ref accumulator);
        StoreEffectAccumulator(ref effects, accumulator);
        return stateChanged;
    }

    private bool TryFlushPendingRetransmissions(
        QuicPacketNumberSpace packetNumberSpace,
        long nowTicks,
        bool probePacket,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (activePath is null || sendRuntime.PendingRetransmissionCount == 0)
        {
            return false;
        }

        if (TryHandlePacketNumberExhaustion(packetNumberSpace, ref effects))
        {
            return true;
        }

        ulong sentAtMicros = GetElapsedMicros(nowTicks);
        bool sentAny = false;
        int remainingPlans = sendRuntime.PendingRetransmissionCount;
        while (remainingPlans-- > 0)
        {
            QuicConnectionRetransmissionPlan retransmission;
            if (!(probePacket
                ? TryDequeuePreferredProbeRetransmission(packetNumberSpace, out retransmission)
                : sendRuntime.TryDequeueRetransmission(out retransmission)))
            {
                break;
            }

            if (retransmission.PacketNumberSpace != packetNumberSpace)
            {
                sendRuntime.QueueRetransmission(retransmission);
                continue;
            }

            ReadOnlyMemory<byte> datagram = retransmission.PacketBytes;
            bool rebuildableCryptoRetransmission = TryGetCryptoRetransmissionProtectionLevel(
                retransmission,
                out QuicTlsEncryptionLevel cryptoProtectionLevel);
            ulong rebuiltPacketNumber = default;
            byte[] rebuiltDatagram = [];
            ReadOnlyMemory<byte> rebuiltApplicationPayload = default;
            bool rebuildableApplicationRetransmission =
                !rebuildableCryptoRetransmission
                && retransmission.PacketNumberSpace == QuicPacketNumberSpace.ApplicationData;
            var selectedPath = SelectRetransmissionPath(packetNumberSpace, activePath.Value.Identity);
            int maximumLength = GetRepairDatagramLimit(selectedPath);
            byte[] remainingPayload = [];
            int cryptoBytesSent = 0;
            bool hasPiggybackedAck = false;
            QuicAckFrame piggybackedAckFrame = null!;
            if ((rebuildableCryptoRetransmission
                    && !TryBuildCryptoRetransmissionPacket(
                        retransmission,
                        ReadOnlySpan<byte>.Empty,
                        sentAtMicros,
                        maximumLength,
                        out cryptoBytesSent,
                        out _,
                        out rebuiltPacketNumber,
                        out rebuiltDatagram,
                        out hasPiggybackedAck,
                        out piggybackedAckFrame))
                || (rebuildableApplicationRetransmission
                    && !TryBuildApplicationRetransmissionPacket(
                        retransmission,
                        maximumLength,
                        out remainingPayload,
                        ref effects,
                        out rebuiltPacketNumber,
                        out rebuiltDatagram,
                        out rebuiltApplicationPayload)))
            {
                sendRuntime.QueueRetransmission(retransmission);
                break;
            }

            if (rebuildableCryptoRetransmission
                || rebuildableApplicationRetransmission)
            {
                datagram = rebuiltDatagram;
            }

            if (datagram.IsEmpty)
            {
                QuicConnectionSendRuntime.ReleaseRetransmissionPlanResources(
                    retransmission,
                    (IQuicBufferCopyOperationObserver)this,
                    QuicBufferReleaseReason.Failed);
                continue;
            }

            if (!TryConsumeSelectedRepairBudget(
                    selectedPath,
                    retransmission.PacketNumberSpace,
                    datagram.Length,
                    probePacket,
                    out QuicConnectionPathIdentity retransmissionPathIdentity))
            {
                sendRuntime.QueueRetransmission(retransmission);
                break;
            }

            // Install the tail only after admission. It retains the source number so a
            // delayed ACK for the whole packet can cancel even a partially sent repair.
            bool hasRemainder = remainingPayload.Length != 0 || cryptoBytesSent > 0;
            if (hasRemainder)
            {
                retransmission = retransmission with { IsFragment = true };
                if (rebuildableCryptoRetransmission)
                {
                    sendRuntime.QueueRetransmission(retransmission with { CryptoBytesSent = cryptoBytesSent });
                }
                else
                {
                    var tailIds = QuicRepairPayload.GetStreams(remainingPayload);
                    sendRuntime.QueueRetransmission(retransmission with
                    {
                        PlaintextPayload = remainingPayload,
                        StreamId = tailIds.Length == 1 ? tailIds[0] : null,
                        StreamIds = tailIds.Length == 1 ? null : tailIds,
                        PacketBytes = default,
                        PacketBytesOwner = null,
                        PacketBytesLifetimeToken = default,
                        PlaintextPayloadOwner = null,
                        PlaintextPayloadLifetimeToken = default,
                    });
                    var firstIds = QuicRepairPayload.GetStreams(rebuiltApplicationPayload.Span);
                    retransmission = retransmission with
                    {
                        StreamId = firstIds.Length == 1 ? firstIds[0] : null,
                        StreamIds = firstIds.Length == 1 ? null : firstIds,
                    };
                }

                remainingPlans++;
            }

            if (rebuildableCryptoRetransmission)
            {
                TrackCryptoRetransmissionSent(
                    retransmission,
                    retransmissionPathIdentity,
                    cryptoProtectionLevel,
                    rebuiltPacketNumber,
                    rebuiltDatagram,
                    probePacket,
                    ref effects);
                MarkCryptoRetransmissionAckFrameSent(
                    cryptoProtectionLevel,
                    rebuiltPacketNumber,
                    hasPiggybackedAck,
                    piggybackedAckFrame,
                    sentAtMicros);
            }
            else if (rebuildableApplicationRetransmission)
            {
                TrackApplicationRetransmissionSent(
                    retransmission,
                    rebuiltPacketNumber,
                    rebuiltDatagram,
                    sentAtMicros,
                    probePacket,
                    retransmission.StreamId,
                    retransmission.StreamIds,
                    rebuiltApplicationPayload);
            }
            else
            {
                TrackRetransmissionPlanSent(
                    retransmissionPathIdentity,
                    retransmission,
                    sentAtMicros,
                    probePacket,
                    ref effects);
            }

            if ((rebuildableCryptoRetransmission && !hasRemainder) || rebuildableApplicationRetransmission)
            {
                QuicConnectionSendRuntime.ReleaseRetransmissionPlanResources(
                    retransmission,
                    (IQuicBufferCopyOperationObserver)this,
                    QuicBufferReleaseReason.CopiedToNextOwner);
            }

            AppendEffect(ref effects, new QuicConnectionSendDatagramEffect(
                retransmissionPathIdentity,
                datagram));
            sentAny = true;

            if (probePacket)
            {
                break;
            }
        }

        return sentAny;
    }

    private QuicConnectionPathIdentity SelectRetransmissionPath(
        QuicPacketNumberSpace packetNumberSpace,
        QuicConnectionPathIdentity selectedPathIdentity)
    {
        if (packetNumberSpace is QuicPacketNumberSpace.Initial or QuicPacketNumberSpace.Handshake
            && TryGetMostRecentUnconfirmedServerCandidatePath(out QuicConnectionPathIdentity candidatePathIdentity))
        {
            selectedPathIdentity = candidatePathIdentity;
        }
        else if (packetNumberSpace == QuicPacketNumberSpace.ApplicationData
            && TryGetPermittedPeerMigrationSendPath(out QuicConnectionPathIdentity peerMigrationPathIdentity))
        {
            selectedPathIdentity = peerMigrationPathIdentity;
        }

        return selectedPathIdentity;
    }

    private int GetRepairDatagramLimit(QuicConnectionPathIdentity selectedPath)
    {
        if (activePath is not { } path)
        {
            return 0;
        }

        ulong limit = path.MaximumDatagramSizeState.MaximumDatagramSizeBytes;
        if (path.Identity != selectedPath)
        {
            if (!TryGetCandidatePath(selectedPath, out var candidate))
            {
                return 0;
            }

            limit = candidate.MaximumDatagramSizeState.MaximumDatagramSizeBytes;
        }

        return (int)Math.Min(limit, int.MaxValue);
    }

    private bool TryConsumeRetransmissionSendBudget(
        QuicPacketNumberSpace packetNumberSpace,
        int datagramLength,
        bool probePacket,
        out QuicConnectionPathIdentity pathIdentity)
    {
        pathIdentity = default;
        return activePath is { } path && TryConsumeSelectedRepairBudget(
            SelectRetransmissionPath(packetNumberSpace, path.Identity),
            packetNumberSpace, datagramLength, probePacket, out pathIdentity);
    }

    private bool TryConsumeSelectedRepairBudget(
        QuicConnectionPathIdentity selectedPathIdentity,
        QuicPacketNumberSpace packetNumberSpace,
        int datagramLength,
        bool probePacket,
        out QuicConnectionPathIdentity pathIdentity)
    {
        pathIdentity = default;
        if (activePath is null)
        {
            return false;
        }

        if (!sendRuntime.FlowController.CanSend(
                packetNumberSpace,
                (ulong)datagramLength,
                isAckOnlyPacket: false,
                isProbePacket: probePacket))
        {
            return false;
        }

        if (EqualityComparer<QuicConnectionPathIdentity>.Default.Equals(activePath.Value.Identity, selectedPathIdentity))
        {
            QuicConnectionActivePathRecord currentPath = activePath.Value;
            if (!currentPath.MaximumDatagramSizeState.CanSendOrdinaryPackets
                || !currentPath.MaximumDatagramSizeState.CanSend((ulong)datagramLength)
                || !currentPath.AmplificationState.TryConsumeSendBudget(
                    datagramLength,
                    out QuicConnectionPathAmplificationState updatedAmplificationState))
            {
                return false;
            }

            activePath = currentPath with
            {
                AmplificationState = updatedAmplificationState,
            };
            pathIdentity = currentPath.Identity;
            return true;
        }

        if (!TryGetCandidatePath(selectedPathIdentity, out QuicConnectionCandidatePathRecord candidatePath)
            || !candidatePath.MaximumDatagramSizeState.CanSendOrdinaryPackets
            || !candidatePath.MaximumDatagramSizeState.CanSend((ulong)datagramLength)
            || !candidatePath.AmplificationState.TryConsumeSendBudget(
                datagramLength,
                out QuicConnectionPathAmplificationState updatedCandidateAmplificationState))
        {
            return false;
        }

        candidatePaths[selectedPathIdentity] = candidatePath with
        {
            AmplificationState = updatedCandidateAmplificationState,
        };
        pathIdentity = candidatePath.Identity;
        return true;
    }

    internal bool TryDequeuePreferredProbeRetransmission(
        QuicPacketNumberSpace packetNumberSpace,
        out QuicConnectionRetransmissionPlan retransmission)
    {
        if (packetNumberSpace is QuicPacketNumberSpace.Initial or QuicPacketNumberSpace.Handshake)
        {
            return TryDequeuePreferredCryptoProbeRetransmission(packetNumberSpace, out retransmission);
        }

        if (packetNumberSpace != QuicPacketNumberSpace.ApplicationData)
        {
            return sendRuntime.TryDequeueRetransmission(packetNumberSpace, out retransmission);
        }

        retransmission = default;
        if (sendRuntime.PendingRetransmissionCount == 0)
        {
            return false;
        }

        int queuedPlanCount = sendRuntime.PendingRetransmissionCount;
        List<QuicConnectionRetransmissionPlan> queuedPlans = [];
        while (queuedPlanCount-- > 0
            && sendRuntime.TryDequeueRetransmission(out QuicConnectionRetransmissionPlan candidatePlan))
        {
            queuedPlans.Add(candidatePlan);
        }

        int selectedIndex = -1;
        bool selectedProbePacket = false;
        bool selectedHasPreferredPayload = false;
        bool selectedCarriesStreamData = false;
        bool selectedClosesStream = false;
        ulong selectedStreamEndOffset = 0;

        for (int index = 0; index < queuedPlans.Count; index++)
        {
            QuicConnectionRetransmissionPlan candidatePlan = queuedPlans[index];
            if (candidatePlan.PacketNumberSpace != packetNumberSpace)
            {
                continue;
            }

            bool candidateProbePacket = candidatePlan.ProbePacket;
            bool candidateHasPreferredPayload = candidatePlan.StreamId.HasValue
                || candidatePlan.StreamIds is { Length: > 0 };
            bool candidateCarriesStreamData = false;
            bool candidateClosesStream = false;
            ulong candidateStreamEndOffset = 0;
            if (candidateHasPreferredPayload)
            {
                _ = TryGetApplicationProbeSelectionPriority(
                    candidatePlan,
                    out candidateCarriesStreamData,
                    out candidateClosesStream,
                    out candidateStreamEndOffset);
            }

            if (selectedIndex >= 0)
            {
                bool samePayloadClass = selectedHasPreferredPayload == candidateHasPreferredPayload;
                bool preferCandidateForFreshness = selectedProbePacket
                    && !candidateProbePacket
                    && samePayloadClass;
                if (!selectedProbePacket && candidateProbePacket && samePayloadClass)
                {
                    continue;
                }

                if (!preferCandidateForFreshness)
                {
                    if (selectedHasPreferredPayload && !candidateHasPreferredPayload)
                    {
                        continue;
                    }

                    if (!selectedHasPreferredPayload && candidateHasPreferredPayload)
                    {
                        // Prefer application retransmissions that actually repair stream progress.
                    }
                    else
                    {
                        if (!IsPreferredApplicationProbeCandidate(
                                selectedCarriesStreamData,
                                selectedClosesStream,
                                selectedStreamEndOffset,
                                queuedPlans[selectedIndex].PacketNumber,
                                candidateCarriesStreamData,
                                candidateClosesStream,
                                candidateStreamEndOffset,
                                candidatePlan.PacketNumber))
                        {
                            continue;
                        }
                    }
                }
            }

            selectedIndex = index;
            selectedProbePacket = candidateProbePacket;
            selectedHasPreferredPayload = candidateHasPreferredPayload;
            selectedCarriesStreamData = candidateCarriesStreamData;
            selectedClosesStream = candidateClosesStream;
            selectedStreamEndOffset = candidateStreamEndOffset;
        }

        if (selectedIndex < 0)
        {
            foreach (QuicConnectionRetransmissionPlan queuedPlan in queuedPlans)
            {
                sendRuntime.QueueRetransmission(queuedPlan);
            }

            return false;
        }

        retransmission = queuedPlans[selectedIndex];
        for (int index = 0; index < queuedPlans.Count; index++)
        {
            if (index == selectedIndex)
            {
                continue;
            }

            sendRuntime.QueueRetransmission(queuedPlans[index]);
        }

        return true;
    }

    private bool TryDequeuePreferredCryptoProbeRetransmission(
        QuicPacketNumberSpace packetNumberSpace,
        out QuicConnectionRetransmissionPlan retransmission)
    {
        // CONTEXT: Probe retransmission selection drains the queue, scores candidates, and restores the
        // non-selected plans so the scheduler can prefer crypto-progress packets without mutating the
        // underlying pending order in place. The probe-vs-non-probe and packet-number ties are deliberate.
        // SEE: code:src/Incursa.Quic/QuicConnectionRuntime.Streams.cs#TryDequeuePreferredProbeRetransmission
        // SEE: code:src/Incursa.Quic/QuicConnectionRuntime.Streams.cs#TryPromoteOutstandingProbePacket
        retransmission = default;
        if (sendRuntime.PendingRetransmissionCount == 0)
        {
            return false;
        }

        int queuedPlanCount = sendRuntime.PendingRetransmissionCount;
        List<QuicConnectionRetransmissionPlan> queuedPlans = [];
        while (queuedPlanCount-- > 0
            && sendRuntime.TryDequeueRetransmission(out QuicConnectionRetransmissionPlan candidatePlan))
        {
            queuedPlans.Add(candidatePlan);
        }

        int selectedIndex = -1;
        bool selectedHasCryptoPriority = false;
        ulong selectedCryptoEndOffset = 0;
        bool selectedProbePacket = false;
        ulong selectedPacketNumber = 0;

        for (int index = 0; index < queuedPlans.Count; index++)
        {
            QuicConnectionRetransmissionPlan candidatePlan = queuedPlans[index];
            if (candidatePlan.PacketNumberSpace != packetNumberSpace)
            {
                continue;
            }

            bool candidateHasCryptoPriority = TryGetCryptoProbeSelectionPriority(
                candidatePlan,
                out ulong candidateCryptoEndOffset);

            if (selectedIndex >= 0)
            {
                if (selectedHasCryptoPriority && !candidateHasCryptoPriority)
                {
                    continue;
                }

                if (selectedHasCryptoPriority == candidateHasCryptoPriority)
                {
                    if (!selectedHasCryptoPriority)
                    {
                        continue;
                    }

                    if (candidateCryptoEndOffset < selectedCryptoEndOffset)
                    {
                        continue;
                    }

                    if (candidateCryptoEndOffset == selectedCryptoEndOffset)
                    {
                        if (!selectedProbePacket && candidatePlan.ProbePacket)
                        {
                            continue;
                        }

                        if (selectedProbePacket == candidatePlan.ProbePacket
                            && candidatePlan.PacketNumber <= selectedPacketNumber)
                        {
                            continue;
                        }
                    }
                }
            }

            selectedIndex = index;
            selectedHasCryptoPriority = candidateHasCryptoPriority;
            selectedCryptoEndOffset = candidateCryptoEndOffset;
            selectedProbePacket = candidatePlan.ProbePacket;
            selectedPacketNumber = candidatePlan.PacketNumber;
        }

        if (selectedIndex < 0)
        {
            foreach (QuicConnectionRetransmissionPlan queuedPlan in queuedPlans)
            {
                sendRuntime.QueueRetransmission(queuedPlan);
            }

            return false;
        }

        retransmission = queuedPlans[selectedIndex];
        for (int index = 0; index < queuedPlans.Count; index++)
        {
            if (index == selectedIndex)
            {
                continue;
            }

            sendRuntime.QueueRetransmission(queuedPlans[index]);
        }

        return true;
    }

    private bool TrySendCoalescedCryptoRecoveryProbeDatagram(
        QuicPacketNumberSpace firstPacketNumberSpace,
        QuicPacketNumberSpace secondPacketNumberSpace,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (activePath is null
            || !IsInitialAndHandshakePair(firstPacketNumberSpace, secondPacketNumberSpace))
        {
            return false;
        }

        if (TryHandlePacketNumberExhaustion(firstPacketNumberSpace, ref effects))
        {
            return true;
        }

        bool initialDequeued = TryDequeuePreferredProbeRetransmission(
            QuicPacketNumberSpace.Initial,
            out QuicConnectionRetransmissionPlan initialRetransmission);
        if (!initialDequeued
            && TryPromoteOutstandingProbePacket(QuicPacketNumberSpace.Initial))
        {
            initialDequeued = TryDequeuePreferredProbeRetransmission(
                QuicPacketNumberSpace.Initial,
                out initialRetransmission);
        }

        if (!initialDequeued)
        {
            return false;
        }

        bool handshakeDequeued = TryDequeuePreferredProbeRetransmission(
            QuicPacketNumberSpace.Handshake,
            out QuicConnectionRetransmissionPlan handshakeRetransmission);
        if (!handshakeDequeued
            && TryPromoteOutstandingProbePacket(QuicPacketNumberSpace.Handshake))
        {
            handshakeDequeued = TryDequeuePreferredProbeRetransmission(
                QuicPacketNumberSpace.Handshake,
                out handshakeRetransmission);
        }

        if (!handshakeDequeued)
        {
            sendRuntime.QueueRetransmission(initialRetransmission);
            return false;
        }

        bool queueInitialForRetry = true;
        bool queueHandshakeForRetry = true;
        try
        {
            if (!TryGetCryptoRetransmissionProtectionLevel(
                    initialRetransmission,
                    out QuicTlsEncryptionLevel initialProtectionLevel)
                || initialProtectionLevel != QuicTlsEncryptionLevel.Initial
                || !TryGetCryptoRetransmissionProtectionLevel(
                    handshakeRetransmission,
                    out QuicTlsEncryptionLevel handshakeProtectionLevel)
                || handshakeProtectionLevel != QuicTlsEncryptionLevel.Handshake)
            {
                return false;
            }

            ReadOnlySpan<byte> initialDestinationConnectionIdOverride = TryResolveClientInitialProbeDestinationConnectionId(
                initialRetransmission,
                handshakeRetransmission,
                out byte[] probeDestinationConnectionId)
                ? probeDestinationConnectionId
                : ReadOnlySpan<byte>.Empty;
            ulong sentAtMicros = GetElapsedMicros(nowTicks);
            if (!TryBuildCryptoRetransmissionPacket(
                    initialRetransmission,
                    initialDestinationConnectionIdOverride,
                    sentAtMicros,
                    int.MaxValue,
                    out _,
                    out _,
                    out ulong rebuiltInitialPacketNumber,
                    out byte[] rebuiltInitialPacketBytes,
                    out bool hasInitialPiggybackedAck,
                    out QuicAckFrame initialPiggybackedAckFrame)
                || !TryBuildCryptoRetransmissionPacket(
                    handshakeRetransmission,
                    sentAtMicros,
                    out _,
                    out ulong rebuiltHandshakePacketNumber,
                    out byte[] rebuiltHandshakePacketBytes,
                    out bool hasHandshakePiggybackedAck,
                    out QuicAckFrame handshakePiggybackedAckFrame))
            {
                return false;
            }

            ReadOnlyMemory<byte> initialPacketBytes = rebuiltInitialPacketBytes;
            int coalescedDatagramLength = checked(
                initialPacketBytes.Length + rebuiltHandshakePacketBytes.Length);
            QuicConnectionActivePathRecord currentPath = activePath.Value;
            if (!currentPath.MaximumDatagramSizeState.CanSendOrdinaryPackets
                || !currentPath.MaximumDatagramSizeState.CanSend((ulong)coalescedDatagramLength)
                || !sendRuntime.FlowController.CanSend(
                    QuicPacketNumberSpace.Initial,
                    (ulong)coalescedDatagramLength,
                    isAckOnlyPacket: false,
                    isProbePacket: true)
                || !currentPath.AmplificationState.TryConsumeSendBudget(
                    coalescedDatagramLength,
                    out QuicConnectionPathAmplificationState updatedAmplificationState))
            {
                return false;
            }

            byte[] coalescedDatagram = new byte[coalescedDatagramLength];
            initialPacketBytes.CopyTo(coalescedDatagram);
            rebuiltHandshakePacketBytes.CopyTo(coalescedDatagram.AsMemory(initialPacketBytes.Length));

            activePath = currentPath with
            {
                AmplificationState = updatedAmplificationState,
            };

            TrackCryptoRetransmissionSent(
                initialRetransmission,
                currentPath.Identity,
                QuicTlsEncryptionLevel.Initial,
                rebuiltInitialPacketNumber,
                rebuiltInitialPacketBytes,
                probePacket: true,
                ref effects);
            MarkCryptoRetransmissionAckFrameSent(
                QuicTlsEncryptionLevel.Initial,
                rebuiltInitialPacketNumber,
                hasInitialPiggybackedAck,
                initialPiggybackedAckFrame,
                sentAtMicros);
            TrackCryptoRetransmissionSent(
                handshakeRetransmission,
                currentPath.Identity,
                QuicTlsEncryptionLevel.Handshake,
                rebuiltHandshakePacketNumber,
                rebuiltHandshakePacketBytes,
                probePacket: true,
                ref effects);
            MarkCryptoRetransmissionAckFrameSent(
                QuicTlsEncryptionLevel.Handshake,
                rebuiltHandshakePacketNumber,
                hasHandshakePiggybackedAck,
                handshakePiggybackedAckFrame,
                sentAtMicros);

            AppendEffect(ref effects, new QuicConnectionSendDatagramEffect(
                currentPath.Identity,
                coalescedDatagram));

            queueInitialForRetry = false;
            queueHandshakeForRetry = false;
            return true;
        }
        finally
        {
            if (queueInitialForRetry)
            {
                sendRuntime.QueueRetransmission(initialRetransmission);
            }
            else
            {
                QuicConnectionSendRuntime.ReleaseRetransmissionPlanResources(
                    initialRetransmission,
                    (IQuicBufferCopyOperationObserver)this,
                    QuicBufferReleaseReason.CopiedToNextOwner);
            }

            if (queueHandshakeForRetry)
            {
                sendRuntime.QueueRetransmission(handshakeRetransmission);
            }
            else
            {
                QuicConnectionSendRuntime.ReleaseRetransmissionPlanResources(
                    handshakeRetransmission,
                    (IQuicBufferCopyOperationObserver)this,
                    QuicBufferReleaseReason.CopiedToNextOwner);
            }
        }
    }

    internal bool TrySendCoalescedHandshakeAndApplicationRecoveryProbeDatagram(
        long nowTicks,
        ref List<QuicConnectionEffect>? effects)
    {
        QuicConnectionEffectAccumulator accumulator = CreateEffectAccumulator(effects);
        bool stateChanged = TrySendCoalescedHandshakeAndApplicationRecoveryProbeDatagram(nowTicks, ref accumulator);
        StoreEffectAccumulator(ref effects, accumulator);
        return stateChanged;
    }

    internal bool TrySendCoalescedHandshakeAndApplicationRecoveryProbeDatagram(
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (activePath is null)
        {
            return false;
        }

        if (TryHandlePacketNumberExhaustion(QuicPacketNumberSpace.Handshake, ref effects)
            || TryHandlePacketNumberExhaustion(QuicPacketNumberSpace.ApplicationData, ref effects))
        {
            return true;
        }

        bool applicationDequeued = TryDequeuePreferredProbeRetransmission(
            QuicPacketNumberSpace.ApplicationData,
            out QuicConnectionRetransmissionPlan applicationRetransmission);
        if (!applicationDequeued
            && TryPromoteOutstandingProbePacket(QuicPacketNumberSpace.ApplicationData))
        {
            applicationDequeued = TryDequeuePreferredProbeRetransmission(
                QuicPacketNumberSpace.ApplicationData,
                out applicationRetransmission);
        }

        if (!applicationDequeued)
        {
            return false;
        }

        bool handshakeDequeued = sendRuntime.TryDequeueRetransmission(
            QuicPacketNumberSpace.Handshake,
            out QuicConnectionRetransmissionPlan handshakeRetransmission);
        if (!handshakeDequeued
            && TryPromoteOutstandingProbePacket(QuicPacketNumberSpace.Handshake))
        {
            handshakeDequeued = sendRuntime.TryDequeueRetransmission(
                QuicPacketNumberSpace.Handshake,
                out handshakeRetransmission);
        }

        if (!handshakeDequeued)
        {
            sendRuntime.QueueRetransmission(applicationRetransmission);
            return false;
        }

        bool queueHandshakeForRetry = true;
        bool queueApplicationForRetry = true;
        try
        {
            if (!TryUsePeerDestinationConnectionIdOnPath(
                    activePath.Value.Identity,
                    retireInactivePathConnectionIds: false,
                    ref effects,
                    out _))
            {
                return false;
            }

            ReadOnlySpan<byte> handshakeDestinationConnectionIdOverride =
                CurrentPeerDestinationConnectionId.IsEmpty
                    ? ReadOnlySpan<byte>.Empty
                    : CurrentPeerDestinationConnectionId.Span;
            ulong sentAtMicros = GetElapsedMicros(nowTicks);

            if (!TryGetCryptoRetransmissionProtectionLevel(
                    handshakeRetransmission,
                    out QuicTlsEncryptionLevel handshakeProtectionLevel)
                || handshakeProtectionLevel != QuicTlsEncryptionLevel.Handshake
                || handshakeRetransmission.CryptoBytesSent != 0
                || !TryBuildHandshakeCryptoRetransmissionPacketWithDestinationOverride(
                    handshakeRetransmission,
                    handshakeDestinationConnectionIdOverride,
                    sentAtMicros,
                    out ulong rebuiltHandshakePacketNumber,
                    out byte[] rebuiltHandshakePacketBytes,
                    out bool hasHandshakePiggybackedAck,
                    out QuicAckFrame handshakePiggybackedAckFrame)
                || !TryBuildApplicationRetransmissionPacket(
                    applicationRetransmission,
                    int.MaxValue,
                    out _,
                    ref effects,
                    out ulong rebuiltApplicationPacketNumber,
                    out byte[] rebuiltApplicationPacketBytes,
                    out ReadOnlyMemory<byte> rebuiltApplicationPayload))
            {
                return false;
            }

            int coalescedDatagramLength = checked(
                rebuiltHandshakePacketBytes.Length + rebuiltApplicationPacketBytes.Length);
            QuicConnectionActivePathRecord currentPath = activePath.Value;
            if (!currentPath.MaximumDatagramSizeState.CanSendOrdinaryPackets
                || !currentPath.MaximumDatagramSizeState.CanSend((ulong)coalescedDatagramLength)
                || !sendRuntime.FlowController.CanSend(
                    QuicPacketNumberSpace.Handshake,
                    (ulong)coalescedDatagramLength,
                    isAckOnlyPacket: false,
                    isProbePacket: true)
                || !currentPath.AmplificationState.TryConsumeSendBudget(
                    coalescedDatagramLength,
                    out QuicConnectionPathAmplificationState updatedAmplificationState))
            {
                return false;
            }

            byte[] coalescedDatagram = new byte[coalescedDatagramLength];
            rebuiltHandshakePacketBytes.AsSpan().CopyTo(coalescedDatagram);
            rebuiltApplicationPacketBytes.AsSpan().CopyTo(coalescedDatagram.AsSpan(rebuiltHandshakePacketBytes.Length));

            activePath = currentPath with
            {
                AmplificationState = updatedAmplificationState,
            };

            TrackCryptoRetransmissionSent(
                handshakeRetransmission,
                currentPath.Identity,
                QuicTlsEncryptionLevel.Handshake,
                rebuiltHandshakePacketNumber,
                rebuiltHandshakePacketBytes,
                probePacket: true,
                ref effects);
            MarkCryptoRetransmissionAckFrameSent(
                QuicTlsEncryptionLevel.Handshake,
                rebuiltHandshakePacketNumber,
                hasHandshakePiggybackedAck,
                handshakePiggybackedAckFrame,
                sentAtMicros);
            TrackApplicationRetransmissionSent(
                applicationRetransmission,
                rebuiltApplicationPacketNumber,
                rebuiltApplicationPacketBytes,
                sentAtMicros,
                probePacket: true,
                applicationRetransmission.StreamId,
                applicationRetransmission.StreamIds,
                rebuiltApplicationPayload);

            AppendEffect(ref effects, new QuicConnectionSendDatagramEffect(
                currentPath.Identity,
                coalescedDatagram));

            queueHandshakeForRetry = false;
            queueApplicationForRetry = false;
            return true;
        }
        finally
        {
            if (queueHandshakeForRetry)
            {
                sendRuntime.QueueRetransmission(handshakeRetransmission);
            }
            else
            {
                QuicConnectionSendRuntime.ReleaseRetransmissionPlanResources(
                    handshakeRetransmission,
                    (IQuicBufferCopyOperationObserver)this,
                    QuicBufferReleaseReason.CopiedToNextOwner);
            }

            if (queueApplicationForRetry)
            {
                sendRuntime.QueueRetransmission(applicationRetransmission);
            }
            else
            {
                QuicConnectionSendRuntime.ReleaseRetransmissionPlanResources(
                    applicationRetransmission,
                    (IQuicBufferCopyOperationObserver)this,
                    QuicBufferReleaseReason.CopiedToNextOwner);
            }
        }
    }

    private bool TryResolveClientInitialProbeDestinationConnectionId(
        QuicConnectionRetransmissionPlan initialRetransmission,
        QuicConnectionRetransmissionPlan handshakeRetransmission,
        out byte[] destinationConnectionId)
    {
        destinationConnectionId = [];

        if (tlsState.Role != QuicTlsRole.Client
            || !TryGetLongHeaderDestinationConnectionId(
                initialRetransmission.PacketBytes.Span,
                out byte[] initialDestinationConnectionId)
            || !TryGetLongHeaderDestinationConnectionId(
                handshakeRetransmission.PacketBytes.Span,
                out byte[] handshakeDestinationConnectionId)
            || initialDestinationConnectionId.AsSpan().SequenceEqual(handshakeDestinationConnectionId))
        {
            return false;
        }

        destinationConnectionId = handshakeDestinationConnectionId;
        return true;
    }

    private static bool TryGetLongHeaderDestinationConnectionId(
        ReadOnlySpan<byte> packetBytes,
        out byte[] destinationConnectionId)
    {
        destinationConnectionId = [];

        if (!QuicPacketParsing.TryParseLongHeaderFields(
                packetBytes,
                out _,
                out _,
                out ReadOnlySpan<byte> parsedDestinationConnectionId,
                out _,
                out _))
        {
            return false;
        }

        destinationConnectionId = parsedDestinationConnectionId.ToArray();
        return destinationConnectionId.Length > 0;
    }

    private bool TryBuildCryptoRetransmissionPacket(
        QuicConnectionRetransmissionPlan retransmission,
        ulong nowMicros,
        out QuicTlsEncryptionLevel packetProtectionLevel,
        out ulong packetNumber,
        out byte[] protectedPacket,
        out bool hasPiggybackedAck,
        out QuicAckFrame piggybackedAckFrame)
    {
        return TryBuildCryptoRetransmissionPacket(
            retransmission,
            ReadOnlySpan<byte>.Empty,
            nowMicros,
            int.MaxValue,
            out _,
            out packetProtectionLevel,
            out packetNumber,
            out protectedPacket,
            out hasPiggybackedAck,
            out piggybackedAckFrame);
    }

    private bool TryBuildCryptoRetransmissionPacket(
        QuicConnectionRetransmissionPlan retransmission,
        ReadOnlySpan<byte> initialDestinationConnectionIdOverride,
        ulong nowMicros,
        int maximumLength,
        out int cryptoBytesSent,
        out QuicTlsEncryptionLevel packetProtectionLevel,
        out ulong packetNumber,
        out byte[] protectedPacket,
        out bool hasPiggybackedAck,
        out QuicAckFrame piggybackedAckFrame)
    {
        packetNumber = default;
        protectedPacket = [];
        hasPiggybackedAck = false;
        piggybackedAckFrame = null!;

        cryptoBytesSent = 0;
        if (!TryGetCryptoRetransmissionProtectionLevel(retransmission, out packetProtectionLevel))
        {
            return false;
        }

        return packetProtectionLevel switch
        {
            QuicTlsEncryptionLevel.Initial => TryBuildInitialCryptoRetransmissionPacket(
                retransmission,
                initialDestinationConnectionIdOverride,
                nowMicros,
                maximumLength,
                out cryptoBytesSent,
                out packetNumber,
                out protectedPacket,
                out hasPiggybackedAck,
                out piggybackedAckFrame),
            QuicTlsEncryptionLevel.Handshake => TryBuildHandshakeCryptoRetransmissionPacket(
                retransmission,
                nowMicros,
                maximumLength,
                out cryptoBytesSent,
                out packetNumber,
                out protectedPacket,
                out hasPiggybackedAck,
                out piggybackedAckFrame),
            _ => false,
        };
    }

    private static bool TrySizeCryptoRepair(
        int maximumLength,
        int connectionIdBytes,
        int tokenLength,
        int alreadySent,
        int dataLength,
        ref ulong offset,
        ref int ackLength,
        out int length,
        out int cryptoBytesSent)
    {
        cryptoBytesSent = 0;
        length = 0;
        if (maximumLength <= 0 || alreadySent < 0 || alreadySent >= dataLength
            || offset > QuicVariableLengthInteger.MaxValue - (ulong)dataLength)
        {
            return false;
        }

        offset += (ulong)alreadySent;
        int remaining = dataLength - alreadySent;
        // Bound both variable-length fields by the selected datagram size.
        if (!QuicVariableLengthInteger.TryGetEncodedLength((ulong)maximumLength, out int lengthWidth)
            || !QuicVariableLengthInteger.TryGetEncodedLength(offset, out int offsetWidth))
        {
            return false;
        }

        int overhead = 1 + sizeof(uint) + 2 + connectionIdBytes + sizeof(uint)
            + QuicInitialPacketProtection.AuthenticationTagLength + 2 * lengthWidth + 1 + offsetWidth;
        if (tokenLength >= 0)
        {
            if (!QuicVariableLengthInteger.TryGetEncodedLength((ulong)tokenLength, out int tokenWidth))
            {
                return false;
            }

            overhead += tokenWidth + tokenLength;
        }

        int room = maximumLength - overhead;
        if (room <= 0)
        {
            return false;
        }

        if (remaining > room - ackLength)
        {
            // Leave the ACK pending for independent delivery rather than stranding CRYPTO.
            ackLength = 0;
        }

        length = Math.Min(remaining, room - ackLength);
        cryptoBytesSent = length < remaining ? alreadySent + length : 0;
        return true;
    }

    private bool TryBuildInitialCryptoRetransmissionPacket(
        QuicConnectionRetransmissionPlan retransmission,
        ReadOnlySpan<byte> destinationConnectionIdOverride,
        ulong nowMicros,
        int maximumLength,
        out int cryptoBytesSent,
        out ulong packetNumber,
        out byte[] protectedPacket,
        out bool hasPiggybackedAck,
        out QuicAckFrame piggybackedAckFrame)
    {
        cryptoBytesSent = 0;
        packetNumber = default;
        protectedPacket = [];
        hasPiggybackedAck = false;
        piggybackedAckFrame = null!;

        if (initialPacketProtection is null)
        {
            return false;
        }

        if (!handshakeFlowCoordinator.TryOpenOutboundInitialPacketLease(
                retransmission.PacketBytes.Span,
                initialPacketProtection,
                out QuicBufferLease openedPacket,
                out int payloadOffset,
                out int payloadLength))
        {
            return false;
        }

        try
        {
            if (!TryParseRetransmittableCryptoFrame(
                    openedPacket.Span.Slice(payloadOffset, payloadLength),
                    out ulong cryptoOffset,
                    out byte[] cryptoPayload))
            {
                return false;
            }

            if (!QuicPacketParser.TryParseLongHeader(retransmission.PacketBytes.Span, out QuicLongHeaderPacket longHeader))
            {
                return false;
            }

            if (!TryParseInitialRetryToken(longHeader.VersionSpecificData, out byte[] parsedRetryToken))
            {
                return false;
            }

            ReadOnlySpan<byte> destinationConnectionId = destinationConnectionIdOverride.IsEmpty
                ? longHeader.DestinationConnectionId
                : destinationConnectionIdOverride;
            hasPiggybackedAck = TryBuildLongHeaderAckPiggybackFramePayload(
                QuicPacketNumberSpace.Initial,
                nowMicros,
                out QuicBufferLease ackFramePayload,
                out int ackFramePayloadLength,
                out piggybackedAckFrame);

            try
            {
                if (!TrySizeCryptoRepair(
                        maximumLength,
                        destinationConnectionId.Length + longHeader.SourceConnectionId.Length,
                        parsedRetryToken.Length,
                        retransmission.CryptoBytesSent,
                        cryptoPayload.Length,
                        ref cryptoOffset,
                        ref ackFramePayloadLength,
                        out int length,
                        out cryptoBytesSent))
                {
                    return false;
                }

                hasPiggybackedAck &= ackFramePayloadLength != 0;
                return handshakeFlowCoordinator.TryBuildProtectedInitialPacketForRetransmission(
                    cryptoPayload.AsSpan(retransmission.CryptoBytesSent, length),
                    cryptoOffset,
                    longHeader.DestinationConnectionId,
                    destinationConnectionId,
                    longHeader.SourceConnectionId,
                    parsedRetryToken,
                    ackFramePayload.Span.Slice(0, ackFramePayloadLength),
                    initialPacketProtection,
                    out packetNumber,
                    out protectedPacket);
            }
            finally
            {
                ackFramePayload.Dispose();
            }
        }
        finally
        {
            openedPacket.Dispose();
        }
    }

    private bool TryBuildHandshakeCryptoRetransmissionPacket(
        QuicConnectionRetransmissionPlan retransmission,
        ulong nowMicros,
        int maximumLength,
        out int cryptoBytesSent,
        out ulong packetNumber,
        out byte[] protectedPacket,
        out bool hasPiggybackedAck,
        out QuicAckFrame piggybackedAckFrame)
    {
        cryptoBytesSent = 0;
        packetNumber = default;
        protectedPacket = [];
        hasPiggybackedAck = false;
        piggybackedAckFrame = null!;

        if (!tlsState.TryGetHandshakeProtectPacketProtectionMaterial(out QuicTlsPacketProtectionMaterial handshakeMaterial))
        {
            return false;
        }

        if (!handshakeFlowCoordinator.TryOpenHandshakePacketLease(
                retransmission.PacketBytes.Span,
                handshakeMaterial,
                out QuicBufferLease openedPacket,
                out int payloadOffset,
                out int payloadLength))
        {
            return false;
        }

        try
        {
            if (!TryParseRetransmittableCryptoFrame(
                    openedPacket.Span.Slice(payloadOffset, payloadLength),
                    out ulong cryptoOffset,
                    out byte[] cryptoPayload))
            {
                return false;
            }

            if (!QuicPacketParser.TryParseLongHeader(retransmission.PacketBytes.Span, out QuicLongHeaderPacket longHeader))
            {
                return false;
            }

            hasPiggybackedAck = TryBuildLongHeaderAckPiggybackFramePayload(
                QuicPacketNumberSpace.Handshake,
                nowMicros,
                out QuicBufferLease ackFramePayload,
                out int ackFramePayloadLength,
                out piggybackedAckFrame);
            try
            {
                if (!TrySizeCryptoRepair(
                        maximumLength,
                        longHeader.DestinationConnectionId.Length + longHeader.SourceConnectionId.Length,
                        -1,
                        retransmission.CryptoBytesSent,
                        cryptoPayload.Length,
                        ref cryptoOffset,
                        ref ackFramePayloadLength,
                        out int length,
                        out cryptoBytesSent))
                {
                    return false;
                }

                hasPiggybackedAck &= ackFramePayloadLength != 0;
                return handshakeFlowCoordinator.TryBuildProtectedHandshakePacketForRetransmission(
                    cryptoPayload.AsSpan(retransmission.CryptoBytesSent, length),
                    cryptoOffset,
                    longHeader.DestinationConnectionId,
                    longHeader.SourceConnectionId,
                    ackFramePayload.Span.Slice(0, ackFramePayloadLength),
                    handshakeMaterial,
                    out packetNumber,
                    out protectedPacket);
            }
            finally
            {
                ackFramePayload.Dispose();
            }
        }
        finally
        {
            openedPacket.Dispose();
        }
    }

    private static bool TryParseRetransmittableCryptoFrame(
        ReadOnlySpan<byte> payload,
        out ulong cryptoOffset,
        out byte[] cryptoPayload)
    {
        cryptoOffset = default;
        cryptoPayload = [];

        int offset = 0;
        while (offset < payload.Length)
        {
            ReadOnlySpan<byte> remaining = payload[offset..];

            if (QuicFrameCodec.TryParsePaddingFrame(remaining, out int paddingBytesConsumed))
            {
                offset += paddingBytesConsumed;
                continue;
            }

            if (QuicFrameCodec.TryConsumeAckFrame(remaining, out int ackBytesConsumed))
            {
                offset += ackBytesConsumed;
                continue;
            }

            if (QuicFrameCodec.TryParsePingFrame(remaining, out int pingBytesConsumed))
            {
                offset += pingBytesConsumed;
                continue;
            }

            if (!QuicFrameCodec.TryParseCryptoFrame(
                    remaining,
                    out QuicCryptoFrame cryptoFrame,
                    out int cryptoBytesConsumed)
                || cryptoBytesConsumed <= 0)
            {
                return false;
            }

            cryptoOffset = cryptoFrame.Offset;
            cryptoPayload = cryptoFrame.CryptoData.ToArray();
            return cryptoPayload.Length > 0;
        }

        return false;
    }

    private bool TryGetCryptoProbeSelectionPriority(
        QuicConnectionSentPacket packet,
        out ulong cryptoEndOffset)
    {
        cryptoEndOffset = default;

        QuicTlsEncryptionLevel? packetProtectionLevel = packet.PacketProtectionLevel
            ?? packet.CryptoMetadata?.EncryptionLevel;
        if (packet.PacketBytes.IsEmpty
            || packetProtectionLevel is not (QuicTlsEncryptionLevel.Initial or QuicTlsEncryptionLevel.Handshake))
        {
            return false;
        }

        return TryGetCryptoProbeSelectionPriority(
            packet.PacketBytes,
            packetProtectionLevel.Value,
            out cryptoEndOffset);
    }

    private bool TryGetCryptoProbeSelectionPriority(
        QuicConnectionRetransmissionPlan retransmission,
        out ulong cryptoEndOffset)
    {
        cryptoEndOffset = default;

        if (!TryGetCryptoRetransmissionProtectionLevel(retransmission, out QuicTlsEncryptionLevel packetProtectionLevel))
        {
            return false;
        }

        return TryGetCryptoProbeSelectionPriority(
            retransmission.PacketBytes,
            packetProtectionLevel,
            out cryptoEndOffset);
    }

    private bool TryGetCryptoProbeSelectionPriority(
        ReadOnlyMemory<byte> packetBytes,
        QuicTlsEncryptionLevel packetProtectionLevel,
        out ulong cryptoEndOffset)
    {
        cryptoEndOffset = default;

        switch (packetProtectionLevel)
        {
            case QuicTlsEncryptionLevel.Initial:
                if (initialPacketProtection is null
                    || !handshakeFlowCoordinator.TryOpenOutboundInitialPacketLease(
                        packetBytes.Span,
                        initialPacketProtection,
                        out QuicBufferLease openedInitialPacket,
                        out int initialPayloadOffset,
                        out int initialPayloadLength))
                {
                    return false;
                }

                try
                {
                    return TryParseCryptoProbeSelectionPriority(
                        openedInitialPacket.Span.Slice(initialPayloadOffset, initialPayloadLength),
                        out cryptoEndOffset);
                }
                finally
                {
                    openedInitialPacket.Dispose();
                }
            case QuicTlsEncryptionLevel.Handshake:
                if (!tlsState.TryGetHandshakeProtectPacketProtectionMaterial(out QuicTlsPacketProtectionMaterial handshakeMaterial)
                    || !handshakeFlowCoordinator.TryOpenHandshakePacketLease(
                        packetBytes.Span,
                        handshakeMaterial,
                        out QuicBufferLease openedHandshakePacket,
                        out int handshakePayloadOffset,
                        out int handshakePayloadLength))
                {
                    return false;
                }

                try
                {
                    return TryParseCryptoProbeSelectionPriority(
                        openedHandshakePacket.Span.Slice(handshakePayloadOffset, handshakePayloadLength),
                        out cryptoEndOffset);
                }
                finally
                {
                    openedHandshakePacket.Dispose();
                }
            default:
                return false;
        }
    }

    private static bool TryParseCryptoProbeSelectionPriority(
        ReadOnlySpan<byte> payload,
        out ulong cryptoEndOffset)
    {
        cryptoEndOffset = default;
        bool parsedCryptoFrame = false;

        int offset = 0;
        while (offset < payload.Length)
        {
            ReadOnlySpan<byte> remaining = payload[offset..];

            if (QuicFrameCodec.TryParsePaddingFrame(remaining, out int paddingBytesConsumed))
            {
                offset += paddingBytesConsumed;
                continue;
            }

            if (QuicFrameCodec.TryConsumeAckFrame(remaining, out int ackBytesConsumed))
            {
                offset += ackBytesConsumed;
                continue;
            }

            if (QuicFrameCodec.TryParsePingFrame(remaining, out int pingBytesConsumed))
            {
                offset += pingBytesConsumed;
                continue;
            }

            if (QuicFrameCodec.TryParseCryptoFrame(
                    remaining,
                    out QuicCryptoFrame cryptoFrame,
                    out int cryptoBytesConsumed))
            {
                if (cryptoFrame.CryptoData.Length > 0)
                {
                    ulong frameEndOffset = SaturatingAdd(
                        cryptoFrame.Offset,
                        (ulong)cryptoFrame.CryptoData.Length);
                    cryptoEndOffset = parsedCryptoFrame
                        ? Math.Max(cryptoEndOffset, frameEndOffset)
                        : frameEndOffset;
                    parsedCryptoFrame = true;
                }

                offset += cryptoBytesConsumed;
                continue;
            }

            break;
        }

        return parsedCryptoFrame;
    }

    private static ulong SaturatingAdd(ulong left, ulong right)
    {
        ulong sum = left + right;
        return sum < left ? ulong.MaxValue : sum;
    }

    private static bool TryParseInitialRetryToken(
        ReadOnlySpan<byte> versionSpecificData,
        out byte[] retryToken)
    {
        retryToken = [];

        if (!QuicVariableLengthInteger.TryParse(versionSpecificData, out ulong tokenLength, out int tokenLengthBytes)
            || tokenLength > (ulong)(versionSpecificData.Length - tokenLengthBytes))
        {
            return false;
        }

        retryToken = versionSpecificData.Slice(tokenLengthBytes, (int)tokenLength).ToArray();
        return true;
    }

    private bool TryBuildApplicationRetransmissionPacket(
        QuicConnectionRetransmissionPlan retransmission,
        int maximumLength,
        out byte[] remainder,
        ref QuicConnectionEffectAccumulator effects,
        out ulong packetNumber,
        out byte[] protectedPacket,
        out ReadOnlyMemory<byte> plaintextPayload)
    {
        protectedPacket = [];
        packetNumber = default;
        plaintextPayload = default;
        remainder = [];

        if (retransmission.PacketNumberSpace != QuicPacketNumberSpace.ApplicationData
            || !tlsState.OneRttProtectPacketProtectionMaterial.HasValue)
        {
            return false;
        }

        if (!retransmission.PlaintextPayload.IsEmpty)
        {
            plaintextPayload = retransmission.PlaintextPayload;
        }
        else
        {
            if (retransmission.PacketBytes.IsEmpty)
            {
                return false;
            }

            QuicHandshakeFlowCoordinator retransmissionOpenCoordinator = new(CurrentPeerDestinationConnectionId);
            QuicBufferLease openedPacket = default;
            try
            {
                if (!retransmissionOpenCoordinator.TryOpenProtectedApplicationDataPacketLease(
                        retransmission.PacketBytes.Span,
                        tlsState.OneRttProtectPacketProtectionMaterial.Value,
                        expectedPacketNumber: 0,
                        PeerSupportsGreasedQuicBit,
                        out openedPacket,
                        out int payloadOffset,
                        out int payloadLength,
                        out _))
                {
                    return false;
                }

                plaintextPayload = openedPacket.Memory.Slice(payloadOffset, payloadLength).ToArray();
            }
            finally
            {
                openedPacket.Dispose();
            }
        }

        int room = maximumLength - 1 - CurrentPeerDestinationConnectionId.Length
            - ApplicationPacketNumberLengthBytes - QuicInitialPacketProtection.AuthenticationTagLength;
        if (plaintextPayload.Length > room)
        {
            if (!QuicRepairPayload.TryPartition(plaintextPayload.Span, room, out var first, out remainder))
            {
                return false;
            }

            plaintextPayload = first;
        }

        ulong minimumPacketNumberExclusive = retransmission.PacketNumber;
        ulong? largestTrackedPacketNumber = sendRuntime.GetLargestTrackedPacketNumber(QuicPacketNumberSpace.ApplicationData);
        if (largestTrackedPacketNumber.HasValue)
        {
            minimumPacketNumberExclusive = Math.Max(
                minimumPacketNumberExclusive,
                largestTrackedPacketNumber.Value);
        }

        if (!TryPrepareOneRttProtectionForAeadLimit(
                "The connection runtime could not protect the retransmitted application packet.",
                ref effects,
                out _))
        {
            return false;
        }

        if (!handshakeFlowCoordinator.TryBuildProtectedApplicationDataPacketForRetransmission(
            plaintextPayload.Span,
            minimumPacketNumberExclusive,
            tlsState.OneRttProtectPacketProtectionMaterial.Value,
            tlsState.CurrentOneRttKeyPhaseBit,
            activePath?.SpinBitState.StoredValue ?? QuicConnectionPathSpinBitState.CreateInitial().StoredValue,
            out packetNumber,
            out protectedPacket))
        {
            return false;
        }

        return tlsState.TryRecordCurrentOneRttProtectionUse();
    }

    private bool TryBuildHandshakeCryptoRetransmissionPacketWithDestinationOverride(
        QuicConnectionRetransmissionPlan retransmission,
        ReadOnlySpan<byte> destinationConnectionIdOverride,
        ulong nowMicros,
        out ulong packetNumber,
        out byte[] protectedPacket,
        out bool hasPiggybackedAck,
        out QuicAckFrame piggybackedAckFrame)
    {
        packetNumber = default;
        protectedPacket = [];
        hasPiggybackedAck = false;
        piggybackedAckFrame = null!;

        if (!tlsState.TryGetHandshakeProtectPacketProtectionMaterial(out QuicTlsPacketProtectionMaterial handshakeMaterial))
        {
            return false;
        }

        if (!handshakeFlowCoordinator.TryOpenHandshakePacketLease(
                retransmission.PacketBytes.Span,
                handshakeMaterial,
                out QuicBufferLease openedPacket,
                out int payloadOffset,
                out int payloadLength))
        {
            return false;
        }

        try
        {
            if (!TryParseRetransmittableCryptoFrame(
                    openedPacket.Span.Slice(payloadOffset, payloadLength),
                    out ulong cryptoOffset,
                    out byte[] cryptoPayload))
            {
                return false;
            }

            if (!QuicPacketParser.TryParseLongHeader(retransmission.PacketBytes.Span, out QuicLongHeaderPacket longHeader))
            {
                return false;
            }

            ReadOnlySpan<byte> destinationConnectionId = destinationConnectionIdOverride.IsEmpty
                ? longHeader.DestinationConnectionId
                : destinationConnectionIdOverride;
            hasPiggybackedAck = TryBuildLongHeaderAckPiggybackFramePayload(
                QuicPacketNumberSpace.Handshake,
                nowMicros,
                out QuicBufferLease ackFramePayload,
                out int ackFramePayloadLength,
                out piggybackedAckFrame);
            try
            {
                return handshakeFlowCoordinator.TryBuildProtectedHandshakePacketForRetransmission(
                    cryptoPayload,
                    cryptoOffset,
                    destinationConnectionId,
                    longHeader.SourceConnectionId,
                    ackFramePayload.Span.Slice(0, ackFramePayloadLength),
                    handshakeMaterial,
                    out packetNumber,
                    out protectedPacket);
            }
            finally
            {
                ackFramePayload.Dispose();
            }
        }
        finally
        {
            openedPacket.Dispose();
        }
    }

    private void MarkCryptoRetransmissionAckFrameSent(
        QuicTlsEncryptionLevel packetProtectionLevel,
        ulong packetNumber,
        bool hasPiggybackedAck,
        QuicAckFrame piggybackedAckFrame,
        ulong sentAtMicros)
    {
        if (!hasPiggybackedAck)
        {
            return;
        }

        QuicPacketNumberSpace packetNumberSpace = packetProtectionLevel switch
        {
            QuicTlsEncryptionLevel.Initial => QuicPacketNumberSpace.Initial,
            QuicTlsEncryptionLevel.Handshake => QuicPacketNumberSpace.Handshake,
            _ => throw new InvalidOperationException($"Unsupported crypto retransmission ACK protection level {packetProtectionLevel}."),
        };
        sendRuntime.FlowController.MarkAckFrameSent(
            packetNumberSpace,
            packetNumber,
            piggybackedAckFrame,
            sentAtMicros,
            ackOnlyPacket: false);
    }

    private void TrackCryptoRetransmissionSent(
        QuicConnectionRetransmissionPlan source,
        QuicConnectionPathIdentity pathIdentity,
        QuicTlsEncryptionLevel packetProtectionLevel,
        ulong packetNumber,
        byte[] protectedPacket,
        bool probePacket,
        ref QuicConnectionEffectAccumulator effects)
    {
        switch (packetProtectionLevel)
        {
            case QuicTlsEncryptionLevel.Initial:
                TrackInitialPacket(packetNumber, protectedPacket, probePacket);
                if (diagnosticsEnabled)
                {
                    EmitDiagnostic(ref effects, QuicDiagnostics.InitialPacketSent(pathIdentity, protectedPacket));
                }

                break;
            case QuicTlsEncryptionLevel.Handshake:
                TrackHandshakePacket(packetNumber, protectedPacket, probePacket);
                if (diagnosticsEnabled)
                {
                    EmitDiagnostic(ref effects, QuicDiagnostics.HandshakePacketSent(pathIdentity, protectedPacket));
                }

                break;
            default:
                throw new InvalidOperationException($"Unsupported crypto retransmission protection level {packetProtectionLevel}.");
        }

        sendRuntime.RegisterRebuiltPacket(source, packetNumber);
    }

    private void TrackApplicationRetransmissionSent(
        QuicConnectionRetransmissionPlan source,
        ulong packetNumber,
        byte[] protectedPacket,
        ulong sentAtMicros,
        bool probePacket,
        ulong? streamId,
        ulong[]? streamIds,
        ReadOnlyMemory<byte> plaintextPayload)
    {
        byte[]? plaintextPayloadOwner = null;
        QuicBufferCopyLifetimeToken
            plaintextPayloadLifetimeToken = default;
        if (!plaintextPayload.IsEmpty)
        {
            plaintextPayloadOwner = QuicBufferPool.RentBytes(
                plaintextPayload.Length,
                QuicBufferPoolOwner.SentPacketRetention);
            plaintextPayload.Span.CopyTo(plaintextPayloadOwner.AsSpan(0, plaintextPayload.Length));
            plaintextPayloadLifetimeToken =
                TryPublishBufferCopyObservation(
                QuicBufferCopyPath.SentPacketPlaintextRetention,
                QuicBufferCopyOperation.Retain,
                QuicBufferCopyDecisionBoundary.SentPacketRetention,
                packetNumber <= long.MaxValue
                    ? (long)packetNumber
                    : null,
                plaintextPayload.Length,
                plaintextPayload.Length,
                sourceSegmentCount: 1,
                requestedCapacityBytes: plaintextPayload.Length,
                retainedCapacityBytes: plaintextPayloadOwner.Length,
                trackTerminalRelease: true);
            plaintextPayload = plaintextPayloadOwner.AsMemory(0, plaintextPayload.Length);
        }

        try
        {
            sendRuntime.TrackSentPacket(new QuicConnectionSentPacket(
                QuicPacketNumberSpace.ApplicationData,
                packetNumber,
                (ulong)protectedPacket.Length,
                sentAtMicros,
                AckEliciting: true,
                AckOnlyPacket: false,
                ProbePacket: probePacket,
                RecoveryProbe: probePacket,
                Retransmittable: true,
                PacketBytes: protectedPacket,
                PacketProtectionLevel: QuicTlsEncryptionLevel.OneRtt,
                StreamId: streamId,
                StreamIds: streamIds,
                PlaintextPayload: plaintextPayload,
                OneRttKeyPhase: tlsState.CurrentOneRttKeyPhase,
                PlaintextPayloadOwner: plaintextPayloadOwner,
                PlaintextPayloadLifetimeToken:
                    plaintextPayloadLifetimeToken));
            plaintextPayloadOwner = null;
            plaintextPayloadLifetimeToken = default;
        }
        finally
        {
            if (plaintextPayloadOwner is not null)
            {
                ReleaseTrackedBufferOwner(
                    plaintextPayloadOwner,
                    in plaintextPayloadLifetimeToken,
                    QuicBufferReleaseReason.Failed);
            }
        }

        sendRuntime.RegisterRebuiltPacket(source, packetNumber);
        recoveryController.RecordPacketSent(
            QuicPacketNumberSpace.ApplicationData,
            packetNumber,
            sentAtMicros,
            isAckElicitingPacket: true,
            isProbePacket: probePacket,
            packetProtectionLevel: QuicTlsEncryptionLevel.OneRtt,
            oneRttKeyPhase: tlsState.CurrentOneRttKeyPhase);

        RecordAckElicitingActivity(sentAtMicros);
    }

    private void TrackRetransmissionPlanSent(
        QuicConnectionPathIdentity pathIdentity,
        QuicConnectionRetransmissionPlan retransmission,
        ulong sentAtMicros,
        bool probePacket,
        ref QuicConnectionEffectAccumulator effects)
    {
        QuicTlsEncryptionLevel packetProtectionLevel = retransmission.PacketProtectionLevel
            ?? retransmission.CryptoMetadata?.EncryptionLevel
            ?? QuicTlsEncryptionLevel.OneRtt;

        sendRuntime.TrackSentPacket(new QuicConnectionSentPacket(
            retransmission.PacketNumberSpace,
            retransmission.PacketNumber,
            retransmission.PayloadBytes,
            sentAtMicros,
            AckEliciting: true,
            AckOnlyPacket: false,
            ProbePacket: probePacket,
            RecoveryProbe: probePacket,
            Retransmittable: true,
            CryptoMetadata: retransmission.CryptoMetadata,
            PacketBytes: retransmission.PacketBytes,
            PacketProtectionLevel: retransmission.PacketProtectionLevel,
            StreamId: retransmission.StreamId,
            StreamIds: retransmission.StreamIds,
            PlaintextPayload: retransmission.PlaintextPayload,
            PlaintextPayloadOwner: retransmission.PlaintextPayloadOwner,
            PacketBytesOwner: retransmission.PacketBytesOwner,
            PlaintextPayloadLifetimeToken:
                retransmission.PlaintextPayloadLifetimeToken,
            PacketBytesLifetimeToken:
                retransmission.PacketBytesLifetimeToken,
            OneRttKeyPhase: retransmission.PacketNumberSpace == QuicPacketNumberSpace.ApplicationData
                && packetProtectionLevel == QuicTlsEncryptionLevel.OneRtt
                ? tlsState.CurrentOneRttKeyPhase
                : null));
        recoveryController.RecordPacketSent(
            retransmission.PacketNumberSpace,
            retransmission.PacketNumber,
            sentAtMicros,
            isAckElicitingPacket: true,
            isProbePacket: probePacket,
            packetProtectionLevel: packetProtectionLevel,
            oneRttKeyPhase: retransmission.PacketNumberSpace == QuicPacketNumberSpace.ApplicationData
                && packetProtectionLevel == QuicTlsEncryptionLevel.OneRtt
                ? tlsState.CurrentOneRttKeyPhase
                : null);

        RecordAckElicitingActivity(sentAtMicros);

        if (diagnosticsEnabled)
        {
            switch (retransmission.PacketNumberSpace)
            {
                case QuicPacketNumberSpace.Initial:
                    EmitDiagnostic(ref effects, QuicDiagnostics.InitialPacketSent(pathIdentity, retransmission.PacketBytes.Span));
                    break;
                case QuicPacketNumberSpace.Handshake:
                    EmitDiagnostic(ref effects, QuicDiagnostics.HandshakePacketSent(pathIdentity, retransmission.PacketBytes.Span));
                    break;
            }
        }
    }

    private static bool IsInitialAndHandshakePair(
        QuicPacketNumberSpace firstPacketNumberSpace,
        QuicPacketNumberSpace secondPacketNumberSpace)
    {
        return (firstPacketNumberSpace == QuicPacketNumberSpace.Initial
                && secondPacketNumberSpace == QuicPacketNumberSpace.Handshake)
            || (firstPacketNumberSpace == QuicPacketNumberSpace.Handshake
                && secondPacketNumberSpace == QuicPacketNumberSpace.Initial);
    }

    private static bool TryGetCryptoRetransmissionProtectionLevel(
        QuicConnectionRetransmissionPlan retransmission,
        out QuicTlsEncryptionLevel packetProtectionLevel)
    {
        QuicTlsEncryptionLevel? actualProtectionLevel = retransmission.PacketProtectionLevel
            ?? retransmission.CryptoMetadata?.EncryptionLevel;
        if (retransmission.PacketBytes.IsEmpty
            || actualProtectionLevel is not (QuicTlsEncryptionLevel.Initial or QuicTlsEncryptionLevel.Handshake))
        {
            packetProtectionLevel = default;
            return false;
        }

        packetProtectionLevel = actualProtectionLevel.Value;
        return true;
    }

    internal bool TrySetActivePathMaximumDatagramSize(ulong maximumDatagramSizeBytes, bool isProvisional = false)
    {
        if (activePath is null)
        {
            return false;
        }

        QuicConnectionPathMaximumDatagramSizeState maximumDatagramSizeState = isProvisional
            ? activePath.Value.MaximumDatagramSizeState.WithProvisionalMaximumDatagramSize(maximumDatagramSizeBytes)
            : activePath.Value.MaximumDatagramSizeState.WithMaximumDatagramSize(maximumDatagramSizeBytes);

        QuicConnectionActivePathRecord updatedActivePath = activePath.Value with
        {
            MaximumDatagramSizeState = maximumDatagramSizeState,
        };

        activePath = updatedActivePath;
        SyncActivePathMaximumDatagramSize(updatedActivePath.MaximumDatagramSizeState);
        return true;
    }
    private bool TryBuildOutboundRetireConnectionIdPayload(ulong sequenceNumber, out byte[] payload)
    {
        payload = [];

        byte[] buffer = new byte[Math.Max(ApplicationMinimumProtectedPayloadLength, 64)];
        if (!QuicFrameCodec.TryFormatRetireConnectionIdFrame(
            new QuicRetireConnectionIdFrame(sequenceNumber),
            buffer,
            out int frameBytesWritten))
        {
            return false;
        }

        if (frameBytesWritten > buffer.Length)
        {
            return false;
        }

        if (frameBytesWritten < buffer.Length)
        {
            buffer.AsSpan(frameBytesWritten).Fill(0);
        }

        payload = buffer;
        return true;
    }

    private bool TryBuildOutboundNewConnectionIdPayload(QuicNewConnectionIdFrame frame, out byte[] payload)
    {
        payload = [];

        byte[] buffer = new byte[Math.Max(ApplicationMinimumProtectedPayloadLength, 64)];
        if (!QuicFrameCodec.TryFormatNewConnectionIdFrame(frame, buffer, out int frameBytesWritten))
        {
            return false;
        }

        if (frameBytesWritten > buffer.Length)
        {
            return false;
        }

        if (frameBytesWritten < buffer.Length)
        {
            buffer.AsSpan(frameBytesWritten).Fill(0);
        }

        payload = buffer;
        return true;
    }

    internal void TrackApplicationPacket(
        ulong packetNumber,
        ReadOnlyMemory<byte> protectedPacket,
        bool ackEliciting = true,
        bool ackOnlyPacket = false,
        bool retransmittable = true,
        bool probePacket = false,
        QuicTlsEncryptionLevel packetProtectionLevel = QuicTlsEncryptionLevel.OneRtt,
        ulong? streamId = null,
        ulong[]? streamIds = null,
        ReadOnlyMemory<byte> plaintextPayload = default,
        byte[]? plaintextPayloadOwner = null,
        byte[]? packetBytesOwner = null,
        QuicBufferCopyLifetimeToken
            plaintextPayloadLifetimeToken = default,
        QuicBufferCopyLifetimeToken
            packetBytesLifetimeToken = default,
        bool pathProbe = false)
    {
        long sentStateStartedTimestamp = QuicMetrics.GetApplicationSendPhaseStartTimestamp();
        sendRuntime.TrackSentPacket(new QuicConnectionSentPacket(
            QuicPacketNumberSpace.ApplicationData,
            packetNumber,
            (ulong)protectedPacket.Length,
            GetElapsedMicros(lastTransitionTicks),
            AckEliciting: ackEliciting,
            AckOnlyPacket: ackOnlyPacket,
            ProbePacket: probePacket,
            RecoveryProbe: probePacket && !pathProbe,
            Retransmittable: retransmittable,
            PacketBytes: protectedPacket,
            PacketProtectionLevel: packetProtectionLevel,
            StreamId: streamId,
            StreamIds: streamIds,
            PlaintextPayload: plaintextPayload,
            PlaintextPayloadOwner: plaintextPayloadOwner,
            PacketBytesOwner: packetBytesOwner,
            PlaintextPayloadLifetimeToken:
                plaintextPayloadLifetimeToken,
            PacketBytesLifetimeToken:
                packetBytesLifetimeToken,
            OneRttKeyPhase: packetProtectionLevel == QuicTlsEncryptionLevel.OneRtt
                ? tlsState.CurrentOneRttKeyPhase
                : null));
        QuicMetrics.RecordApplicationSendPhaseTime(
            tlsState.Role,
            "packet_sent_state",
            sentStateStartedTimestamp);

        long recoveryStateStartedTimestamp = QuicMetrics.GetApplicationSendPhaseStartTimestamp();
        recoveryController.RecordPacketSent(
            QuicPacketNumberSpace.ApplicationData,
            packetNumber,
            GetElapsedMicros(lastTransitionTicks),
            isAckElicitingPacket: ackEliciting,
            isProbePacket: probePacket,
            packetProtectionLevel: packetProtectionLevel,
            oneRttKeyPhase: packetProtectionLevel == QuicTlsEncryptionLevel.OneRtt
                ? tlsState.CurrentOneRttKeyPhase
                : null);
        QuicMetrics.RecordApplicationSendPhaseTime(
            tlsState.Role,
            "packet_recovery_state",
            recoveryStateStartedTimestamp);

        long idleStateStartedTimestamp = QuicMetrics.GetApplicationSendPhaseStartTimestamp();
        if (ackEliciting)
        {
            RecordAckElicitingActivity(GetElapsedMicros(lastTransitionTicks));
        }
        QuicMetrics.RecordApplicationSendPhaseTime(
            tlsState.Role,
            "packet_idle_state",
            idleStateStartedTimestamp);
    }

    private void TrackInitialPacket(ulong packetNumber, byte[] protectedPacket, bool probePacket = false)
    {
        TrackCryptoPacket(
            QuicPacketNumberSpace.Initial,
            QuicTlsEncryptionLevel.Initial,
            packetNumber,
            protectedPacket,
            probePacket);
    }

    private void TrackHandshakePacket(ulong packetNumber, byte[] protectedPacket, bool probePacket = false)
    {
        TrackCryptoPacket(
            QuicPacketNumberSpace.Handshake,
            QuicTlsEncryptionLevel.Handshake,
            packetNumber,
            protectedPacket,
            probePacket);
    }

    private void TrackCryptoPacket(
        QuicPacketNumberSpace packetNumberSpace,
        QuicTlsEncryptionLevel encryptionLevel,
        ulong packetNumber,
        byte[] protectedPacket,
        bool probePacket = false)
    {
        sendRuntime.TrackSentPacket(new QuicConnectionSentPacket(
            packetNumberSpace,
            packetNumber,
            (ulong)protectedPacket.Length,
            GetElapsedMicros(lastTransitionTicks),
            ProbePacket: probePacket,
            RecoveryProbe: probePacket,
            CryptoMetadata: new QuicConnectionCryptoSendMetadata(encryptionLevel),
            PacketBytes: protectedPacket,
            PacketProtectionLevel: encryptionLevel));
        recoveryController.RecordPacketSent(
            packetNumberSpace,
            packetNumber,
            GetElapsedMicros(lastTransitionTicks),
            isAckElicitingPacket: true,
            isProbePacket: probePacket,
            packetProtectionLevel: encryptionLevel);

        RecordAckElicitingActivity(GetElapsedMicros(lastTransitionTicks));
    }

    private bool TryBuildOutboundStreamPayload(
        ulong streamId,
        ulong offset,
        ReadOnlySpan<byte> streamData,
        bool fin,
        out byte[] payload,
        out int payloadLength,
        out QuicBufferCopyLifetimeToken lifetimeToken)
        => TryBuildOutboundStreamPayload(
            streamId,
            offset,
            streamData,
            ReadOnlySpan<byte>.Empty,
            fin,
            out payload,
            out payloadLength,
            out lifetimeToken);

    private bool TryBuildOutboundStreamPayload(
        ulong streamId,
        ulong offset,
        ReadOnlySpan<byte> streamData,
        ReadOnlySpan<byte> streamDataSuffix,
        bool fin,
        out byte[] payload,
        out int payloadLength,
        out QuicBufferCopyLifetimeToken lifetimeToken)
    {
        payload = [];
        payloadLength = 0;
        lifetimeToken = default;

        byte frameType = OutboundStreamControlFrameType;
        if (offset != 0)
        {
            frameType |= QuicStreamFrameBits.OffsetBitMask;
        }

        if (fin)
        {
            frameType |= QuicStreamFrameBits.FinBitMask;
        }

        int streamDataLength = checked(streamData.Length + streamDataSuffix.Length);
        if (!TryGetOutboundStreamFrameLength(frameType, streamId, offset, streamDataLength, out int frameLength))
        {
            return false;
        }

        int bufferLength = Math.Max(ApplicationMinimumProtectedPayloadLength, frameLength);
        QuicBufferLease bufferLease = QuicBufferPool.RentLease(
            bufferLength,
            QuicBufferPoolOwner.FormattedStreamPayload);
        try
        {
            if (!QuicFrameCodec.TryFormatStreamFrame(
                frameType,
                streamId,
                offset,
                streamData,
                streamDataSuffix,
                bufferLease.Span,
                out int frameBytesWritten))
            {
                return false;
            }

            if (frameBytesWritten > bufferLease.Length)
            {
                return false;
            }

            if (frameBytesWritten < bufferLease.Length)
            {
                bufferLease.Span.Slice(frameBytesWritten).Fill(0);
            }

            payload = bufferLease.TransferOwnership(out payloadLength);
            lifetimeToken = TryPublishBufferCopyObservation(
                    QuicBufferCopyPath.FormattedStreamPayload,
                    QuicBufferCopyOperation.Format,
                    QuicBufferCopyDecisionBoundary.PacketPlan,
                    joinOperationSequence: null,
                    logicalBytes: streamDataLength,
                    copiedBytes: streamDataLength,
                    sourceSegmentCount:
                        (streamData.IsEmpty ? 0 : 1)
                        + (streamDataSuffix.IsEmpty ? 0 : 1),
                    requestedCapacityBytes: bufferLength,
                    retainedCapacityBytes: payload.Length,
                    trackTerminalRelease: true);
            return true;
        }
        finally
        {
            bufferLease.Dispose();
        }
    }

    private void ReleaseTrackedBufferOwner(
        byte[] owner,
        in QuicBufferCopyLifetimeToken lifetimeToken,
        QuicBufferReleaseReason reason)
    {
        QuicBufferPool.ReturnBytes(owner);
        TryPublishBufferReleaseObservation(
            in lifetimeToken,
            reason,
            owner.Length);
    }

    private static bool TryGetOutboundStreamFrameLength(
        byte frameType,
        ulong streamId,
        ulong offset,
        int streamDataLength,
        out int frameLength)
    {
        frameLength = default;
        if (streamDataLength < 0)
        {
            return false;
        }

        bool hasOffset = (frameType & QuicStreamFrameBits.OffsetBitMask) != 0;
        bool hasLength = (frameType & QuicStreamFrameBits.LengthBitMask) != 0;
        ulong streamDataLengthValue = checked((ulong)streamDataLength);
        if (offset > QuicVariableLengthInteger.MaxValue - streamDataLengthValue
            || !QuicVariableLengthInteger.TryGetEncodedLength(frameType, out int frameTypeLength)
            || !QuicVariableLengthInteger.TryGetEncodedLength(streamId, out int streamIdLength))
        {
            return false;
        }

        int length = checked(frameTypeLength + streamIdLength);
        if (hasOffset)
        {
            if (!QuicVariableLengthInteger.TryGetEncodedLength(offset, out int offsetLength))
            {
                return false;
            }

            length = checked(length + offsetLength);
        }

        if (hasLength)
        {
            if (!QuicVariableLengthInteger.TryGetEncodedLength(streamDataLengthValue, out int streamDataLengthFieldLength))
            {
                return false;
            }

            length = checked(length + streamDataLengthFieldLength);
        }

        frameLength = checked(length + streamDataLength);
        return true;
    }

    private static bool TryBuildOutboundDatagramPayload(
        ReadOnlyMemory<byte> datagramData,
        out byte[] payload)
    {
        payload = [];

        byte[] buffer = new byte[
            1
            + QuicVariableLengthInteger.MaxEncodedLength
            + datagramData.Length];
        QuicDatagramFrame frame = new()
        {
            FrameType = QuicFrameCodec.DatagramWithLengthFrameType,
            DatagramData = datagramData,
        };

        if (!QuicFrameCodec.TryFormatDatagramFrame(frame, buffer, out int bytesWritten))
        {
            return false;
        }

        payload = bytesWritten == buffer.Length
            ? buffer
            : buffer[..bytesWritten];
        return true;
    }

    private bool TryBuildOutboundResetPayload(
        ulong streamId,
        ulong applicationErrorCode,
        ulong finalSize,
        out byte[] payload)
    {
        payload = [];

        byte[] buffer = new byte[Math.Max(ApplicationMinimumProtectedPayloadLength, 64)];
        if (!QuicFrameCodec.TryFormatResetStreamFrame(
            new QuicResetStreamFrame(streamId, applicationErrorCode, finalSize),
            buffer,
            out int frameBytesWritten))
        {
            return false;
        }

        if (frameBytesWritten > buffer.Length)
        {
            return false;
        }

        if (frameBytesWritten < buffer.Length)
        {
            buffer.AsSpan(frameBytesWritten).Fill(0);
        }

        payload = buffer;
        return true;
    }

    private bool TryBuildOutboundStopSendingPayload(
        ulong streamId,
        ulong applicationErrorCode,
        out byte[] payload)
    {
        payload = [];

        byte[] buffer = new byte[Math.Max(ApplicationMinimumProtectedPayloadLength, 64)];
        if (!QuicFrameCodec.TryFormatStopSendingFrame(
            new QuicStopSendingFrame(streamId, applicationErrorCode),
            buffer,
            out int frameBytesWritten))
        {
            return false;
        }

        if (frameBytesWritten > buffer.Length)
        {
            return false;
        }

        if (frameBytesWritten < buffer.Length)
        {
            buffer.AsSpan(frameBytesWritten).Fill(0);
        }

        payload = buffer;
        return true;
    }

    private bool TryBuildOutboundMaxDataPayload(
        QuicMaxDataFrame frame,
        out ReadOnlyMemory<byte> payload,
        out byte[]? payloadOwner)
    {
        payload = default;
        payloadOwner = null;

        Span<byte> frameBuffer = stackalloc byte[64];
        if (!QuicFrameCodec.TryFormatMaxDataFrame(frame, frameBuffer, out int frameBytesWritten))
        {
            return false;
        }

        return TryCreatePaddedApplicationPayload(frameBuffer[..frameBytesWritten], out payload, out payloadOwner);
    }

    private bool TryBuildOutboundMaxStreamDataPayload(
        ReadOnlySpan<KeyValuePair<ulong, QuicMaxStreamDataFrame>> streamCredits,
        out ReadOnlyMemory<byte> payload,
        out byte[]? payloadOwner,
        out int payloadCreditCount)
    {
        payload = default;
        payloadOwner = null;
        payloadCreditCount = 0;
        if (streamCredits.IsEmpty)
        {
            return false;
        }

        int maximumPayloadBytes = GetMaximumFlowControlCreditPayloadBytes();
        byte[] buffer = QuicBufferPool.RentBytes(
            maximumPayloadBytes,
            QuicBufferPoolOwner.ControlFrame);
        int bytesWritten = 0;
        while (payloadCreditCount < streamCredits.Length
            && QuicFrameCodec.TryFormatMaxStreamDataFrame(
                streamCredits[payloadCreditCount].Value,
                buffer.AsSpan(bytesWritten, maximumPayloadBytes - bytesWritten),
                out int frameBytesWritten))
        {
            bytesWritten += frameBytesWritten;
            payloadCreditCount++;
        }

        if (payloadCreditCount == 0)
        {
            QuicBufferPool.ReturnBytes(buffer);
            return false;
        }

        int payloadLength = Math.Max(ApplicationMinimumProtectedPayloadLength, bytesWritten);
        buffer.AsSpan(bytesWritten, payloadLength - bytesWritten).Clear();
        payload = buffer.AsMemory(0, payloadLength);
        payloadOwner = buffer;
        return true;
    }

    private bool TryBuildOutboundFlowControlCreditPayload(
        QuicMaxDataFrame maxDataFrame,
        QuicMaxStreamDataFrame maxStreamDataFrame,
        out ReadOnlyMemory<byte> payload,
        out byte[]? payloadOwner)
    {
        payload = default;
        payloadOwner = null;

        Span<byte> frameBuffer = stackalloc byte[128];
        if (!QuicFrameCodec.TryFormatMaxDataFrame(maxDataFrame, frameBuffer, out int maxDataBytesWritten))
        {
            return false;
        }

        if (!QuicFrameCodec.TryFormatMaxStreamDataFrame(
            maxStreamDataFrame,
            frameBuffer[maxDataBytesWritten..],
            out int maxStreamDataBytesWritten))
        {
            return false;
        }

        return TryCreatePaddedApplicationPayload(
            frameBuffer[..(maxDataBytesWritten + maxStreamDataBytesWritten)],
            out payload,
            out payloadOwner);
    }

    private bool TryBuildOutboundDataBlockedPayload(
        QuicDataBlockedFrame frame,
        out byte[] payload)
    {
        payload = [];

        byte[] buffer = new byte[Math.Max(ApplicationMinimumProtectedPayloadLength, 64)];
        if (!QuicFrameCodec.TryFormatDataBlockedFrame(frame, buffer, out int frameBytesWritten))
        {
            return false;
        }

        if (frameBytesWritten > buffer.Length)
        {
            return false;
        }

        if (frameBytesWritten < buffer.Length)
        {
            buffer.AsSpan(frameBytesWritten).Fill(0);
        }

        payload = buffer;
        return true;
    }

    private bool TryBuildOutboundStreamDataBlockedPayload(
        QuicStreamDataBlockedFrame frame,
        out byte[] payload)
    {
        payload = [];

        byte[] buffer = new byte[Math.Max(ApplicationMinimumProtectedPayloadLength, 64)];
        if (!QuicFrameCodec.TryFormatStreamDataBlockedFrame(frame, buffer, out int frameBytesWritten))
        {
            return false;
        }

        if (frameBytesWritten > buffer.Length)
        {
            return false;
        }

        if (frameBytesWritten < buffer.Length)
        {
            buffer.AsSpan(frameBytesWritten).Fill(0);
        }

        payload = buffer;
        return true;
    }

    private bool TryBuildOutboundStreamsBlockedPayload(
        QuicStreamsBlockedFrame frame,
        out byte[] payload)
    {
        payload = [];

        byte[] buffer = new byte[Math.Max(ApplicationMinimumProtectedPayloadLength, 64)];
        if (!QuicFrameCodec.TryFormatStreamsBlockedFrame(frame, buffer, out int frameBytesWritten))
        {
            return false;
        }

        if (frameBytesWritten > buffer.Length)
        {
            return false;
        }

        if (frameBytesWritten < buffer.Length)
        {
            buffer.AsSpan(frameBytesWritten).Fill(0);
        }

        payload = buffer;
        return true;
    }

    private bool TryBuildOutboundMaxStreamsPayload(
        QuicMaxStreamsFrame frame,
        out ReadOnlyMemory<byte> payload,
        out byte[]? payloadOwner)
    {
        payload = default;
        payloadOwner = null;

        Span<byte> frameBuffer = stackalloc byte[64];
        if (!QuicFrameCodec.TryFormatMaxStreamsFrame(frame, frameBuffer, out int frameBytesWritten))
        {
            return false;
        }

        return TryCreatePaddedApplicationPayload(frameBuffer[..frameBytesWritten], out payload, out payloadOwner);
    }

    private static bool TryCreatePaddedApplicationPayload(
        ReadOnlySpan<byte> frameBytes,
        out ReadOnlyMemory<byte> payload,
        out byte[]? payloadOwner)
    {
        payload = default;
        payloadOwner = null;
        if (frameBytes.IsEmpty)
        {
            return false;
        }

        int payloadLength = Math.Max(ApplicationMinimumProtectedPayloadLength, frameBytes.Length);
        payloadOwner = QuicBufferPool.RentBytes(
            payloadLength,
            QuicBufferPoolOwner.ControlFrame);
        Span<byte> payloadSpan = payloadOwner.AsSpan(0, payloadLength);
        frameBytes.CopyTo(payloadSpan);
        if (frameBytes.Length < payloadLength)
        {
            payloadSpan[frameBytes.Length..].Clear();
        }

        payload = payloadOwner.AsMemory(0, payloadLength);
        return true;
    }

    internal bool TryBuildOutboundHandshakeDonePayload(out byte[] payload)
    {
        payload = [];

        byte[] buffer = new byte[1];
        if (!QuicFrameCodec.TryFormatHandshakeDoneFrame(default, buffer, out int frameBytesWritten)
            || frameBytesWritten != buffer.Length)
        {
            return false;
        }

        payload = buffer;
        return true;
    }

    internal bool TryBuildOutboundOneRttCryptoPayload(
        ReadOnlySpan<byte> cryptoData,
        ulong cryptoOffset,
        out byte[] payload)
    {
        payload = [];

        if (cryptoData.IsEmpty)
        {
            return false;
        }

        int bufferLength = Math.Max(ApplicationMinimumProtectedPayloadLength, cryptoData.Length + 32);
        byte[] buffer = new byte[bufferLength];
        if (!QuicFrameCodec.TryFormatCryptoFrame(
            new QuicCryptoFrame(cryptoOffset, cryptoData),
            buffer,
            out int frameBytesWritten))
        {
            return false;
        }

        if (frameBytesWritten < buffer.Length)
        {
            buffer.AsSpan(frameBytesWritten).Fill(0);
        }

        payload = buffer;
        return true;
    }

    internal bool TryBuildOutboundNewTokenPayload(ReadOnlySpan<byte> token, out byte[] payload)
    {
        payload = [];

        if (tlsState.Role != QuicTlsRole.Server || token.IsEmpty)
        {
            return false;
        }

        int bufferLength = Math.Max(ApplicationMinimumProtectedPayloadLength, token.Length + 32);
        byte[] buffer = new byte[bufferLength];
        if (!QuicFrameCodec.TryFormatNewTokenFrame(new QuicNewTokenFrame(token), buffer, out int frameBytesWritten))
        {
            return false;
        }

        if (frameBytesWritten < buffer.Length)
        {
            buffer.AsSpan(frameBytesWritten).Fill(0);
        }

        payload = buffer;
        return true;
    }

    private bool TryHandleResetStreamFrame(
        QuicResetStreamFrame resetStreamFrame,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (!streamRegistry.Bookkeeping.TryReceiveResetStreamFrame(
            resetStreamFrame,
            out QuicMaxDataFrame maxDataFrame,
            out QuicTransportErrorCode errorCode,
            suppressResetSignalWhenDataRecvd: true))
        {
            return TryHandleApplicationDataFrameError(
                nowTicks,
                QuicPacketFrameLegality.HandshakePacketResetStreamFrameType,
                errorCode,
                "The peer sent a RESET_STREAM frame that violated receive-side stream or flow-control state.",
                ref effects);
        }

        QueuePeerStreamOnce(resetStreamFrame.StreamId);
        if (maxDataFrame.MaximumData != 0)
        {
            _ = TryDeferFlowControlCreditUpdate(maxDataFrame, default);
            _ = TryFlushPendingFlowControlCreditUpdates(ref effects);
        }

        if (streamRegistry.Bookkeeping.TryGetStreamSnapshot(resetStreamFrame.StreamId, out QuicConnectionStreamSnapshot snapshot)
            && snapshot.ReceiveState == QuicStreamReceiveState.ResetRecvd)
        {
            _ = sendRuntime.TrySuppressStopSendingRetransmissionForStream(resetStreamFrame.StreamId);
            if (snapshot.HasReceiveAbortErrorCode)
            {
                NotifyStreamObservers(
                    resetStreamFrame.StreamId,
                    new QuicStreamNotification(
                        QuicStreamNotificationKind.ReadAborted,
                        CreateStreamReadAbortedException(snapshot.ReceiveAbortErrorCode)));
            }

            _ = streamRegistry.Bookkeeping.TryAcknowledgeReset(resetStreamFrame.StreamId);
            TryReleasePeerStreamCapacity(resetStreamFrame.StreamId, ref effects);
        }

        return true;
    }

    private bool TryHandleStopSendingFrame(
        QuicStopSendingFrame frame,
        out QuicTransportErrorCode errorCode,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (!streamRegistry.Bookkeeping.TryReceiveStopSendingFrame(frame, out var reset, out errorCode, out bool notifyDeliveredStream))
        {
            if (notifyDeliveredStream)
            {
                NotifyStreamObservers(frame.StreamId, new QuicStreamNotification(
                    QuicStreamNotificationKind.PeerStoppedReading,
                    CreateStreamWriteAbortedException(frame.ApplicationProtocolErrorCode)));
            }

            // Delayed copies after a committed reset or an acknowledged FIN are harmless.
            return errorCode == default;
        }

        QueuePeerStreamOnce(frame.StreamId);
        CommitStreamReset(reset, CreateStreamWriteAbortedException(frame.ApplicationProtocolErrorCode), ref effects);
        return true;
    }

    private void OnStreamDataReceived(ulong id, ref QuicConnectionEffectAccumulator effects)
    {
        if (!streamRegistry.Bookkeeping.TryGetStreamSnapshot(id, out var snapshot))
        {
            return;
        }

        bool complete = snapshot.ReceiveState is QuicStreamReceiveState.DataRecvd or QuicStreamReceiveState.DataRead;
        if (complete)
        {
            _ = sendRuntime.TrySuppressStopSendingRetransmissionForStream(id);
            if (streamRegistry.Bookkeeping.TrySettleAbandonedRead(id, abandon: false, out var credit))
            {
                PublishAbandonedReadCredit(id, credit, ref effects);
                return;
            }
        }

        if (snapshot.HasContiguousReadableBytes || complete)
        {
            NotifyStreamObservers(id, new QuicStreamNotification(QuicStreamNotificationKind.DataAvailable, null));
        }

        QueuePeerStreamOnce(id);
    }

    private void PublishAbandonedReadCredit(ulong id, QuicMaxDataFrame credit, ref QuicConnectionEffectAccumulator effects)
    {
        if (credit.MaximumData != 0)
        {
            _ = TryDeferFlowControlCreditUpdate(credit, default);
            _ = TryFlushPendingFlowControlCreditUpdates(ref effects);
        }

        HandleReleaseCapacityStreamAction(id, ref effects);
    }

    private void QueuePeerStreamOnce(ulong streamId)
    {
        if (streamRegistry.Bookkeeping.TryMarkPeerAcceptQueued(streamId))
        {
            TryQueueInboundStreamId(streamId);
        }
    }

    private void CommitStreamReset(
        QuicResetStreamFrame reset,
        Exception writeError,
        ref QuicConnectionEffectAccumulator effects)
    {
        TryRemoveQueuedApplicationSendsForStream(reset.StreamId, ref effects);
        _ = sendRuntime.TrySuppressRetransmissionForStream(reset.StreamId);
        FailPendingStreamWrites(reset.StreamId, writeError);
        NotifyStreamObservers(reset.StreamId, new QuicStreamNotification(QuicStreamNotificationKind.WriteAborted, writeError));

        // The state machine commits each sender once. Only admission can be retried.
        if (pendingStreamResets is { Count: > 0 } || !TrySendStreamReset(reset, ref effects))
        {
            if (terminalState is null && !IsDisposed)
            {
                (pendingStreamResets ??= new()).Enqueue(reset);
            }
        }
    }

    private void FailPendingStreamWrites(ulong streamId, Exception error)
    {
        List<StreamActionRequestCompletionSource>? failed = null;
        lock (pendingStreamActionRequestsGate)
        {
            foreach (var (id, request) in pendingStreamActionRequests)
            {
                if (request.StreamId != streamId
                    || request.ActionKind is not (QuicConnectionStreamActionKind.Write or QuicConnectionStreamActionKind.Finish))
                {
                    continue;
                }

                pendingStreamActionRequests.Remove(id);
                if (request.TryClearQueuedForWriteRetry())
                {
                    pendingStreamWriteRetryRequests.Remove(id, out _, out _);
                }

                (failed ??= []).Add(request);
            }
        }

        if (failed is not null)
        {
            foreach (var request in failed)
            {
                request.TrySetException(error);
            }
        }
    }

    private bool TryFlushPendingStreamResets(ref QuicConnectionEffectAccumulator effects)
    {
        bool sent = false;
        while (pendingStreamResets is { Count: > 0 } queue && TrySendStreamReset(queue.Peek(), ref effects))
        {
            queue.Dequeue();
            sent = true;
        }

        return sent;
    }

    private bool TrySendStreamReset(QuicResetStreamFrame reset, ref QuicConnectionEffectAccumulator effects)
    {
        if (!TryValidateStreamSendBoundary(out _)
            || !TryBuildOutboundResetPayload(reset.StreamId, reset.ApplicationProtocolErrorCode, reset.FinalSize, out byte[] payload)
            || !TryProtectAndAccountApplicationPayload(
                payload,
                "The connection runtime could not protect the stream reset packet.",
                "The connection cannot send the stream reset packet.",
                ref effects,
                out var currentPath,
                out var updatedAmplificationState,
                out var protectedPacket,
                out _))
        {
            return false;
        }

        activePath = currentPath with { AmplificationState = updatedAmplificationState };
        AppendEffect(ref effects, new QuicConnectionSendDatagramEffect(currentPath.Identity, protectedPacket));
        TryReleasePeerStreamCapacity(reset.StreamId, ref effects);
        return true;
    }

    private void TryQueueInboundStreamId(ulong streamId)
    {
        if (ApplicationReceiveDebugEnabled)
        {
            Console.Error.WriteLine($"app-rx queue-inbound-stream role={tlsState.Role} stream={streamId}.");
        }

        streamRegistry.Publish(streamId, QuicConnectionStreamOwnership.Remote, lastTransitionTicks);
        _ = inboundStreamIds.Writer.TryWrite(streamId);
    }

    private bool TryQueueInboundDatagram(ReadOnlyMemory<byte> datagram, out ReadOnlyMemory<byte> queuedDatagram)
    {
        queuedDatagram = ReadOnlyMemory<byte>.Empty;
        if (inboundDatagrams is null)
        {
            return false;
        }

        byte[] ownedDatagram = datagram.ToArray();
        if (!inboundDatagrams.Writer.TryWrite(ownedDatagram))
        {
            return false;
        }

        queuedDatagram = ownedDatagram;
        return true;
    }

    private void CompletePendingStreamOperations(Exception completionException)
    {
        streamRegistry.Clear();
        pendingStreamResets = null;
        CompleteInboundStreamQueue(completionException);
        CompleteInboundDatagramQueue(completionException);
        CompletePendingStreamOpenRequests(completionException);
        CompletePendingStreamActionRequests(completionException);
        CompletePendingDatagramSendRequests(completionException);
        applicationSendQueue.Clear(
            IsDisposed
                ? QuicBufferReleaseReason.Disposed
                : QuicBufferReleaseReason.Terminal);
        pendingApplicationSendDelayDueTicks = null;
    }

    private void CompleteInboundStreamQueue(Exception completionException)
    {
        inboundStreamQueueCompletionException ??= completionException;

        while (inboundStreamIds.Reader.TryRead(out _))
        {
            // Drain queued stream identifiers so pending accepts observe terminal completion.
        }

        inboundStreamIds.Writer.TryComplete();
    }

    private void CompleteInboundDatagramQueue(Exception completionException)
    {
        if (inboundDatagrams is null)
        {
            return;
        }

        inboundDatagramQueueCompletionException ??= completionException;

        while (inboundDatagrams.Reader.TryRead(out _))
        {
            // Drain queued DATAGRAM payloads so pending receives observe terminal completion.
        }

        inboundDatagrams.Writer.TryComplete();
    }

    private void CompletePendingStreamOpenRequests(Exception completionException)
    {
        if (pendingStreamOpenRequests.IsEmpty)
        {
            return;
        }

        foreach (KeyValuePair<long, QuicConnectionRuntime.StreamOpenRequestCompletionSource> entry in pendingStreamOpenRequests.ToArray())
        {
            if (TryRemovePendingStreamOpenRequest(entry.Key, out QuicConnectionRuntime.StreamOpenRequestCompletionSource? completion))
            {
                completion!.TrySetException(completionException);
            }
        }
    }

    private bool TryRemovePendingStreamOpenRequest(long requestId, out QuicConnectionRuntime.StreamOpenRequestCompletionSource? completion)
    {
        return pendingStreamOpenRequests.TryRemove(requestId, out completion);
    }

    private void CompletePendingStreamActionRequests(Exception completionException)
    {
        KeyValuePair<long, QuicConnectionRuntime.StreamActionRequestCompletionSource>[]? pendingRequests = null;
        int pendingRequestCount = 0;
        lock (pendingStreamActionRequestsGate)
        {
            if (pendingStreamActionRequests.Count == 0)
            {
                return;
            }

            pendingRequestCount = pendingStreamActionRequests.Count;
            pendingRequests = ArrayPool<KeyValuePair<long, QuicConnectionRuntime.StreamActionRequestCompletionSource>>.Shared.Rent(pendingRequestCount);
            int index = 0;
            foreach (KeyValuePair<long, QuicConnectionRuntime.StreamActionRequestCompletionSource> entry in pendingStreamActionRequests)
            {
                pendingRequests[index++] = entry;
            }

            pendingStreamActionRequests.Clear();
            pendingStreamWriteRetryRequests.Clear();
        }

        try
        {
            for (int index = 0; index < pendingRequestCount; index++)
            {
                pendingRequests[index].Value.TrySetTerminalException(completionException);
            }
        }
        finally
        {
            ArrayPool<KeyValuePair<long, QuicConnectionRuntime.StreamActionRequestCompletionSource>>.Shared.Return(
                pendingRequests!,
                clearArray: true);
        }
    }

    private void CompletePendingDatagramSendRequests(Exception completionException)
    {
        if (pendingDatagramSendRequests.IsEmpty)
        {
            return;
        }

        foreach (KeyValuePair<long, QuicConnectionRuntime.DatagramSendRequestCompletionSource> entry in pendingDatagramSendRequests.ToArray())
        {
            if (pendingDatagramSendRequests.TryRemove(entry.Key, out QuicConnectionRuntime.DatagramSendRequestCompletionSource? completion))
            {
                completion.TrySetException(completionException);
            }
        }
    }

    private void NotifyStreamObservers(ulong streamId, QuicStreamNotification notification)
    {
        streamObservers.Notify(streamId, notification);
    }

    private void NotifyAllStreamObservers(Exception completionException)
    {
        if (streamObservers.IsEmpty)
        {
            return;
        }

        streamObservers.NotifyAll(new QuicStreamNotification(
            QuicStreamNotificationKind.ConnectionTerminated,
            completionException));
    }
}
