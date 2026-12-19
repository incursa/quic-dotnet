// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;

namespace Incursa.Quic;

internal sealed class QuicConnectionStreamState
{
    private const int StreamReceiveCoalescingThreshold = 1024;
    private const int InitialStreamReceiveBlockSize = 4 * 1024;
    private const int ContinuationStreamReceiveBlockSize = 8 * 1024;
    private const ulong MaximumFlowControlLimit = QuicVariableLengthInteger.MaxValue;
    private const ulong MaximumStreamCount = 1UL << 60;
    private const ulong UnidirectionalBit = 0x02;
    private const int StreamIdTypeBitCount = 2;
    private const int InlineBufferedSegmentCapacity = 2;
    private const int SpilledBufferedSegmentInitialCapacity = InlineBufferedSegmentCapacity * 4;
    private const int MaximumCachedBufferedSegmentCapacity = 64;
    private const ulong MinimumBatchedReceiveWindow = 4 * 1024;
    private const ulong ReceiveCreditUpdateDivisor = 2;

    [ThreadStatic]
    private static List<BufferedSegment>? cachedBufferedSegmentList;

    [ThreadStatic]
    private static List<BufferedSegment>? secondaryCachedBufferedSegmentList;

    private readonly bool isServer;
    // Membership, receive buffers and sparse stream creation share syncRoot. An
    // established sender only reads the published directory. A live send half
    // cannot retire until its final data or reset has been acknowledged.
    private readonly object syncRoot = new();
    private ImmutableDictionary<ulong, StreamState> streams = ImmutableDictionary<ulong, StreamState>.Empty;
    private Exception? writeDeliveryFailure;

    // Only protocol operations enter this section. Resolve membership first,
    // and never call an application observer or wait for a reader inside it.
    private readonly object sendGate = new();
    private QuicRetiredStreamHistory? retired;

    private ulong initialLocalBidirectionalReceiveLimit;
    private ulong initialPeerBidirectionalReceiveLimit;
    private ulong initialPeerUnidirectionalReceiveLimit;
    private ulong localBidirectionalSendLimit;
    private ulong localUnidirectionalSendLimit;
    private ulong peerBidirectionalSendLimit;

    private ulong nextLocalBidirectionalStreamIndex;
    private ulong nextLocalUnidirectionalStreamIndex;
    private ulong incomingBidirectionalStreamLimit;
    private ulong incomingUnidirectionalStreamLimit;
    private ulong peerBidirectionalStreamLimit;
    private ulong peerUnidirectionalStreamLimit;
    private ulong connectionAccountedBytesReceived;
    private ulong connectionUniqueBytesSent;
    private ulong connectionAccountedBytesSent;
    private ulong connectionReceiveCreditUpdateThreshold;
    private ulong connectionConsumedBytesPendingCredit;
    private ulong openedPeerBidirectionalStreams;
    private ulong openedPeerUnidirectionalStreams;
    private long retainedReceiveBufferCount;
    private long retainedReceiveBufferBytes;
    private long bufferedReadableBytes;
    private long bufferedReadableStreamCount;
    private IQuicBufferCopyOperationObserver? bufferCopyOperationObserver;

    public QuicConnectionStreamState(QuicConnectionStreamStateOptions options)
    {
        ValidateLimits(options);

        isServer = options.IsServer;
        ConnectionReceiveLimit = options.InitialConnectionReceiveLimit;
        connectionReceiveCreditUpdateThreshold = GetReceiveCreditUpdateThreshold(options.InitialConnectionReceiveLimit);
        ConnectionSendLimit = options.InitialConnectionSendLimit;
        incomingBidirectionalStreamLimit = options.InitialIncomingBidirectionalStreamLimit;
        incomingUnidirectionalStreamLimit = options.InitialIncomingUnidirectionalStreamLimit;
        peerBidirectionalStreamLimit = options.InitialPeerBidirectionalStreamLimit;
        peerUnidirectionalStreamLimit = options.InitialPeerUnidirectionalStreamLimit;

        initialLocalBidirectionalReceiveLimit = options.InitialLocalBidirectionalReceiveLimit;
        initialPeerBidirectionalReceiveLimit = options.InitialPeerBidirectionalReceiveLimit;
        initialPeerUnidirectionalReceiveLimit = options.InitialPeerUnidirectionalReceiveLimit;
        localBidirectionalSendLimit = options.InitialLocalBidirectionalSendLimit;
        localUnidirectionalSendLimit = options.InitialLocalUnidirectionalSendLimit;
        peerBidirectionalSendLimit = options.InitialPeerBidirectionalSendLimit;
    }

    public bool IsServer => isServer;
    public ulong ConnectionReceiveLimit { get; private set; }
    public ulong ConnectionSendLimit { get; private set; }
    public ulong ConnectionAccountedBytesReceived => connectionAccountedBytesReceived;
    public ulong ConnectionUniqueBytesSent => connectionUniqueBytesSent;
    internal ulong ConnectionAccountedBytesSent => connectionAccountedBytesSent;
    public ulong PeerBidirectionalStreamLimit => peerBidirectionalStreamLimit;
    public ulong PeerUnidirectionalStreamLimit => peerUnidirectionalStreamLimit;
    public ulong IncomingBidirectionalStreamLimit => incomingBidirectionalStreamLimit;
    public ulong IncomingUnidirectionalStreamLimit => incomingUnidirectionalStreamLimit;

    internal void ConfigureBufferCopyOperationObserver(
        IQuicBufferCopyOperationObserver observer)
    {
        ArgumentNullException.ThrowIfNull(observer);
        if (Interlocked.CompareExchange(
                ref bufferCopyOperationObserver,
                observer,
                comparand: null) is not null)
        {
            throw new InvalidOperationException(
                "The buffer-copy operation observer has already been configured.");
        }
    }

    // CONTEXT: Local stream reservation stays split from commit so callers can check whether the next
    // stream ID is available and surface STREAMS_BLOCKED without consuming quota until a stream is
    // actually opened.
    // SEE: code:src/Incursa.Quic/QuicConnectionStreamState.cs#TryOpenLocalStream
    // SEE: code:src/Incursa.Quic/QuicConnectionStreamState.cs#TryPeekLocalStream
    public bool TryPeekLocalStream(bool bidirectional, out QuicStreamId streamId, out QuicStreamsBlockedFrame blockedFrame)
    {
        lock (syncRoot)
        {
            ulong nextIndex = bidirectional ? nextLocalBidirectionalStreamIndex : nextLocalUnidirectionalStreamIndex;
            ulong limit = bidirectional ? peerBidirectionalStreamLimit : peerUnidirectionalStreamLimit;

            if (nextIndex >= limit)
            {
                streamId = default;
                blockedFrame = new QuicStreamsBlockedFrame(bidirectional, limit);
                return false;
            }

            streamId = new QuicStreamId(BuildLocalStreamIdValue(bidirectional, nextIndex));
            blockedFrame = default;
            return true;
        }
    }

    public bool TryOpenLocalStream(bool bidirectional, out QuicStreamId streamId, out QuicStreamsBlockedFrame blockedFrame)
    {
        lock (syncRoot)
        {
            if (!TryPeekLocalStream(bidirectional, out streamId, out blockedFrame))
            {
                return false;
            }

            Volatile.Write(ref streams, streams.Add(streamId.Value, CreateLocalStreamState(streamId)));

            if (bidirectional)
            {
                nextLocalBidirectionalStreamIndex++;
            }
            else
            {
                nextLocalUnidirectionalStreamIndex++;
            }

            return true;
        }
    }

    internal (int Live, int RetiredRuns, int FinalSizes) CaptureStreamStorage()
    {
        lock (syncRoot)
        {
            return (streams.Count, retired?.RunCount ?? 0, retired?.FinalSizeCount ?? 0);
        }
    }

    internal QuicStreamWriteDelivery AttachWriteDelivery(ulong streamId)
    {
        lock (syncRoot)
        {
            if (!streams.TryGetValue(streamId, out StreamState? state) || !state.HasSendPart)
            {
                throw new ArgumentOutOfRangeException(nameof(streamId));
            }

            if (state.WriteDelivery is { } existing)
            {
                return existing;
            }

            var delivery = new QuicStreamWriteDelivery();
            if (state.SendState == QuicStreamSendState.DataRecvd)
            {
                delivery.Complete();
            }

            // Pair publication with the terminal sweep. Shutdown never waits for the receive lock.
            Interlocked.Exchange(ref state.WriteDelivery, delivery);
            if (Volatile.Read(ref writeDeliveryFailure) is { } error)
            {
                delivery.Complete(error);
            }

            return delivery;
        }
    }

    internal void FailWriteDelivery(ulong streamId, Exception error)
    {
        if (Volatile.Read(ref streams).TryGetValue(streamId, out StreamState? state))
        {
            Volatile.Read(ref state.WriteDelivery)?.Complete(error);
        }
    }

    internal void FailOutstandingWriteDeliveries(Exception error)
    {
        if (Interlocked.CompareExchange(ref writeDeliveryFailure, error, null) is not null)
        {
            return;
        }

        foreach (var entry in Volatile.Read(ref streams))
        {
            Volatile.Read(ref entry.Value.WriteDelivery)?.Complete(error);
        }
    }

    internal void ReleaseApplicationStream(ulong streamId)
    {
        lock (syncRoot)
        {
            if (streams.TryGetValue(streamId, out StreamState? state))
            {
                state.ApplicationReleased = true;
                TryRetire(streamId, state);
            }
        }
    }

    private void TryRetire(ulong value, StreamState state)
    {
        if (!state.ApplicationReleased
            || (state.HasReceivePart && !IsStreamReceiveClosed(state))
            || (state.HasSendPart && state.SendState is not (QuicStreamSendState.DataRecvd or QuicStreamSendState.ResetRecvd)))
        {
            return;
        }

        QuicStreamId id = new(value);
        if (IsPeerInitiated(id) && !state.PeerCapacityReleaseReported
            && (id.IsBidirectional ? incomingBidirectionalStreamLimit : incomingUnidirectionalStreamLimit) < MaximumStreamCount)
        {
            return;
        }

        (retired ??= new()).Add(value, state.ReceiveFinalSize, state.PeerCapacityReleaseReported);
        Volatile.Write(ref streams, streams.Remove(value));
    }

    private bool ValidateRetiredReceive(QuicStreamId id, ulong end, bool final, out QuicTransportErrorCode errorCode)
    {
        errorCode = default;
        if (!id.IsBidirectional && IsLocalInitiated(id))
        {
            errorCode = QuicTransportErrorCode.StreamStateError;
            return false;
        }

        if (retired!.TryGetFinalSize(id.Value, out ulong size) && (end > size || (final && end != size)))
        {
            errorCode = QuicTransportErrorCode.FinalSizeError;
            return false;
        }

        return true;
    }

    public bool TryApplyMaxDataFrame(QuicMaxDataFrame frame)
    {
        lock (sendGate)
        {
            if (frame.MaximumData <= ConnectionSendLimit)
            {
                return false;
            }

            ConnectionSendLimit = frame.MaximumData;
            return true;
        }
    }

    public bool TryApplyPeerInitialMaxData(ulong initialMaxData)
    {
        lock (sendGate)
        {
            ValidateFlowControlLimit(initialMaxData);
            if (ConnectionSendLimit == initialMaxData)
            {
                return false;
            }

            ConnectionSendLimit = initialMaxData;
            return true;
        }
    }

    public bool TryApplyMaxStreamsFrame(QuicMaxStreamsFrame frame)
    {
        lock (syncRoot)
        {
            if (frame.IsBidirectional)
            {
                if (frame.MaximumStreams <= peerBidirectionalStreamLimit)
                {
                    return false;
                }

                peerBidirectionalStreamLimit = frame.MaximumStreams;
                return true;
            }

            if (frame.MaximumStreams <= peerUnidirectionalStreamLimit)
            {
                return false;
            }

            peerUnidirectionalStreamLimit = frame.MaximumStreams;
            return true;
        }
    }

    // CONTEXT: Peer-initiated capacity is released only after the stream is fully closed so the
    // connection does not advertise extra incoming credit while data or reset state is still pending.
    // The peek/commit split lets callers decide whether to emit MAX_STREAMS without incrementing the
    // limit twice for the same stream.
    // SEE: code:src/Incursa.Quic/QuicConnectionStreamState.cs#TryPeekPeerStreamCapacityRelease
    // SEE: code:src/Incursa.Quic/QuicConnectionStreamState.cs#TryCommitPeerStreamCapacityRelease
    public bool TryPeekPeerStreamCapacityRelease(ulong streamIdValue, out QuicMaxStreamsFrame frame)
        => TryPeekPeerStreamCapacityRelease(streamIdValue, out frame, out _);

    internal bool TryPeekPeerStreamCapacityRelease(ulong streamIdValue, out QuicMaxStreamsFrame frame, out bool closed)
    {
        // Only a fully closed peer stream can change the advertised limit.
        // Local FIN and half-closed streams need no receive-side bookkeeping.
        if (Volatile.Read(ref streams).TryGetValue(streamIdValue, out var published))
        {
            closed = IsPeerStreamFullyClosed(published);
            if (!closed || IsLocalInitiated(new QuicStreamId(streamIdValue)))
            {
                frame = default;
                return false;
            }
        }

        lock (syncRoot)
        {
            frame = default;

            QuicStreamId streamId = new(streamIdValue);
            if (retired?.Contains(streamIdValue) == true)
            {
                closed = true;
                return false;
            }

            closed = TryGetCreatedStream(streamIdValue, out StreamState? state) && IsPeerStreamFullyClosed(state);
            if (!closed || !IsPeerInitiated(streamId) || state!.PeerCapacityReleaseReported)
            {
                return false;
            }

            ulong currentLimit = streamId.IsBidirectional
                ? incomingBidirectionalStreamLimit
                : incomingUnidirectionalStreamLimit;
            if (currentLimit == MaximumStreamCount)
            {
                return false;
            }

            frame = new QuicMaxStreamsFrame(streamId.IsBidirectional, currentLimit + 1);
            return true;
        }
    }

    public bool TryCommitPeerStreamCapacityRelease(ulong streamIdValue, QuicMaxStreamsFrame frame)
    {
        lock (syncRoot)
        {
            QuicStreamId streamId = new(streamIdValue);
            if (!IsPeerInitiated(streamId)
                || frame.IsBidirectional != streamId.IsBidirectional
                || !TryGetCreatedStream(streamIdValue, out StreamState? state)
                || state.PeerCapacityReleaseReported
                || !IsPeerStreamFullyClosed(state))
            {
                return false;
            }

            if (streamId.IsBidirectional)
            {
                if (frame.MaximumStreams <= incomingBidirectionalStreamLimit)
                {
                    return false;
                }

                incomingBidirectionalStreamLimit = frame.MaximumStreams;
            }
            else
            {
                if (frame.MaximumStreams <= incomingUnidirectionalStreamLimit)
                {
                    return false;
                }

                incomingUnidirectionalStreamLimit = frame.MaximumStreams;
            }

            state.PeerCapacityReleaseReported = true;
            TryRetire(streamIdValue, state);
            return true;
        }
    }

    public bool TryApplyMaxStreamDataFrame(QuicMaxStreamDataFrame frame, out QuicTransportErrorCode errorCode)
    {
        lock (syncRoot)
        lock (sendGate)
        {
            errorCode = default;

            QuicStreamId streamId = new(frame.StreamId);
            if (!TryResolveSendCapableStream(streamId, allowImplicitPeerOpen: true, out StreamState? state, out errorCode))
            {
                return false;
            }

            if (frame.MaximumStreamData <= state.SendLimit)
            {
                return false;
            }

            state.SendLimit = frame.MaximumStreamData;
            return true;
        }
    }

    public bool TryMarkPeerAcceptQueued(ulong streamIdValue)
    {
        lock (syncRoot)
        {
            if (!TryGetCreatedStream(streamIdValue, out StreamState? state)
                || !IsPeerInitiated(new QuicStreamId(streamIdValue))
                || !state.HasReceivePart
                || state.PeerAcceptQueued)
            {
                return false;
            }

            state.PeerAcceptQueued = true;
            return true;
        }
    }

    public bool TryApplyPeerTransportParameterSendLimits(
        ulong localBidirectionalLimit,
        ulong peerBidirectionalLimit,
        ulong localUnidirectionalLimit)
    {
        lock (syncRoot)
        lock (sendGate)
        {
            ValidateFlowControlLimit(localBidirectionalLimit);
            ValidateFlowControlLimit(peerBidirectionalLimit);
            ValidateFlowControlLimit(localUnidirectionalLimit);

            bool stateChanged = false;

            if (localBidirectionalSendLimit != localBidirectionalLimit)
            {
                localBidirectionalSendLimit = localBidirectionalLimit;
                stateChanged = true;
            }

            if (peerBidirectionalSendLimit != peerBidirectionalLimit)
            {
                peerBidirectionalSendLimit = peerBidirectionalLimit;
                stateChanged = true;
            }

            if (localUnidirectionalSendLimit != localUnidirectionalLimit)
            {
                localUnidirectionalSendLimit = localUnidirectionalLimit;
                stateChanged = true;
            }

            foreach (KeyValuePair<ulong, StreamState> entry in streams)
            {
                QuicStreamId streamId = new(entry.Key);
                if (!entry.Value.HasSendPart)
                {
                    continue;
                }

                ulong updatedSendLimit = ResolveCurrentSendLimit(streamId);
                if (entry.Value.SendLimit == updatedSendLimit)
                {
                    continue;
                }

                entry.Value.SendLimit = updatedSendLimit;
                stateChanged = true;
            }

            return stateChanged;
        }
    }

    public bool TryApplyInitialReceiveLimits(
        ulong connectionReceiveLimit,
        ulong localBidirectionalReceiveLimit,
        ulong peerBidirectionalReceiveLimit,
        ulong peerUnidirectionalReceiveLimit)
    {
        lock (syncRoot)
        {
            ValidateFlowControlLimit(connectionReceiveLimit);
            ValidateFlowControlLimit(localBidirectionalReceiveLimit);
            ValidateFlowControlLimit(peerBidirectionalReceiveLimit);
            ValidateFlowControlLimit(peerUnidirectionalReceiveLimit);

            bool stateChanged = false;

            if (ConnectionReceiveLimit != connectionReceiveLimit)
            {
                ConnectionReceiveLimit = connectionReceiveLimit;
                stateChanged = true;
            }

            connectionReceiveCreditUpdateThreshold = GetReceiveCreditUpdateThreshold(connectionReceiveLimit);

            if (initialLocalBidirectionalReceiveLimit != localBidirectionalReceiveLimit)
            {
                initialLocalBidirectionalReceiveLimit = localBidirectionalReceiveLimit;
                stateChanged = true;
            }

            if (initialPeerBidirectionalReceiveLimit != peerBidirectionalReceiveLimit)
            {
                initialPeerBidirectionalReceiveLimit = peerBidirectionalReceiveLimit;
                stateChanged = true;
            }

            if (initialPeerUnidirectionalReceiveLimit != peerUnidirectionalReceiveLimit)
            {
                initialPeerUnidirectionalReceiveLimit = peerUnidirectionalReceiveLimit;
                stateChanged = true;
            }

            foreach (KeyValuePair<ulong, StreamState> entry in streams)
            {
                if (!entry.Value.HasReceivePart)
                {
                    continue;
                }

                QuicStreamId streamId = new(entry.Key);
                ulong updatedReceiveLimit = ResolveCurrentReceiveLimit(streamId);
                entry.Value.ReceiveCreditUpdateThreshold = GetReceiveCreditUpdateThreshold(updatedReceiveLimit);
                if (entry.Value.ReceiveLimit == updatedReceiveLimit)
                {
                    continue;
                }

                entry.Value.ReceiveLimit = updatedReceiveLimit;
                stateChanged = true;
            }

            return stateChanged;
        }
    }

    public bool TryApplyInitialIncomingStreamLimits(
        ulong bidirectionalStreamLimit,
        ulong unidirectionalStreamLimit)
    {
        lock (syncRoot)
        {
            ValidateStreamCount(bidirectionalStreamLimit);
            ValidateStreamCount(unidirectionalStreamLimit);
            if (openedPeerBidirectionalStreams != 0 || openedPeerUnidirectionalStreams != 0)
            {
                throw new InvalidOperationException("Initial incoming stream limits cannot change after a peer stream is created.");
            }

            if (incomingBidirectionalStreamLimit == bidirectionalStreamLimit
                && incomingUnidirectionalStreamLimit == unidirectionalStreamLimit)
            {
                return false;
            }

            incomingBidirectionalStreamLimit = bidirectionalStreamLimit;
            incomingUnidirectionalStreamLimit = unidirectionalStreamLimit;
            return true;
        }
    }

    public bool TryReserveSendCapacity(
        ulong streamIdValue,
        ulong offset,
        int length,
        bool fin,
        out QuicDataBlockedFrame dataBlockedFrame,
        out QuicStreamDataBlockedFrame streamDataBlockedFrame,
        out QuicTransportErrorCode errorCode)
    {
        if (!TryGetPublishedStream(streamIdValue, out var state) || !state.HasSendPart)
        {
            dataBlockedFrame = default;
            streamDataBlockedFrame = default;
            errorCode = QuicTransportErrorCode.StreamStateError;
            return false;
        }

        lock (sendGate)
        {
            return TryReserveSendCapacityCore(
                state,
                streamIdValue,
                offset,
                length,
                fin,
                out dataBlockedFrame,
                out streamDataBlockedFrame,
                out errorCode,
                out _);
        }
    }

    internal QuicConnectionStreamWritePreparationStatus PrepareStreamWrite(
        ulong streamIdValue,
        int length,
        bool fin,
        out QuicConnectionStreamWritePreparation preparation,
        out QuicDataBlockedFrame dataBlockedFrame,
        out QuicStreamDataBlockedFrame streamDataBlockedFrame,
        out QuicTransportErrorCode errorCode)
        => PrepareStreamWrite(streamIdValue, length, fin, out preparation, out dataBlockedFrame,
            out streamDataBlockedFrame, out errorCode, out _);

    internal QuicConnectionStreamWritePreparationStatus PrepareStreamWrite(
        ulong streamIdValue,
        int length,
        bool fin,
        out QuicConnectionStreamWritePreparation preparation,
        out QuicDataBlockedFrame dataBlockedFrame,
        out QuicStreamDataBlockedFrame streamDataBlockedFrame,
        out QuicTransportErrorCode errorCode,
        out bool blockedByStream,
        bool allowPartial = false)
    {
        blockedByStream = false;
        preparation = default;
        dataBlockedFrame = default;
        streamDataBlockedFrame = default;
        errorCode = default;
        if (!Volatile.Read(ref streams).TryGetValue(streamIdValue, out var state)
            && !TryMaterializeWriteTarget(streamIdValue, out state, out errorCode))
        {
            return QuicConnectionStreamWritePreparationStatus.Unavailable;
        }

        lock (sendGate)
        {
            if (!state.HasSendPart || state.SendState == QuicStreamSendState.None)
            {
                return QuicConnectionStreamWritePreparationStatus.NotWritable;
            }

            if (state.SendState is QuicStreamSendState.DataSent
                or QuicStreamSendState.DataRecvd
                or QuicStreamSendState.ResetSent
                or QuicStreamSendState.ResetRecvd)
            {
                return QuicConnectionStreamWritePreparationStatus.Completed;
            }

            QuicConnectionStreamSendStateSnapshot sendStateBeforeWrite = CaptureSendState(streamIdValue, state);
            ulong writeOffset = state.HighestSentOffset;
            if (allowPartial && length > 0)
            {
                // Choose and reserve the same prefix in one send operation. With no
                // credit, ask for one byte so the normal check identifies the exhausted limit.
                ulong streamCredit = state.SendLimit > writeOffset ? state.SendLimit - writeOffset : 0;
                ulong connectionCredit = ConnectionSendLimit > connectionAccountedBytesSent
                    ? ConnectionSendLimit - connectionAccountedBytesSent
                    : 0;
                ulong available = Math.Min(streamCredit, connectionCredit);
                if (available < (ulong)length)
                {
                    length = (int)Math.Max(1UL, available);
                    fin = false;
                }
            }

            if (!TryReserveSendCapacityCore(
                    state,
                    streamIdValue,
                    writeOffset,
                    length,
                    fin,
                    out dataBlockedFrame,
                    out streamDataBlockedFrame,
                    out errorCode,
                    out blockedByStream))
            {
                return errorCode != default
                    ? QuicConnectionStreamWritePreparationStatus.Error
                    : QuicConnectionStreamWritePreparationStatus.Blocked;
            }

            preparation = new QuicConnectionStreamWritePreparation(
                writeOffset,
                sendStateBeforeWrite,
                length);
            return QuicConnectionStreamWritePreparationStatus.Reserved;
        }
    }

    private bool TryMaterializeWriteTarget(
        ulong value, [NotNullWhen(true)] out StreamState? state, out QuicTransportErrorCode errorCode)
    {
        lock (syncRoot)
        {
            errorCode = default;
            if (TryGetCreatedStream(value, out state))
            {
                return true;
            }

            QuicStreamId id = new(value);
            if (!IsLocalInitiated(id))
            {
                return false;
            }

            if (!TryPeekLocalStream(id.IsBidirectional, out var next, out _))
            {
                errorCode = QuicTransportErrorCode.StreamLimitError;
                return false;
            }

            if (next.Value != value)
            {
                return false;
            }

            if (!TryOpenLocalStream(id.IsBidirectional, out var opened, out _)
                || opened.Value != value || !TryGetCreatedStream(value, out state))
            {
                errorCode = QuicTransportErrorCode.StreamStateError;
                return false;
            }

            return true;
        }
    }

    private bool TryReserveSendCapacityCore(
        StreamState state,
        ulong streamIdValue,
        ulong offset,
        int length,
        bool fin,
        out QuicDataBlockedFrame dataBlockedFrame,
        out QuicStreamDataBlockedFrame streamDataBlockedFrame,
        out QuicTransportErrorCode errorCode,
        out bool blockedByStream)
    {
        blockedByStream = false;
        dataBlockedFrame = default;
        streamDataBlockedFrame = default;
        errorCode = default;

        if (length < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length));
        }

        if (offset > MaximumFlowControlLimit - (ulong)length)
        {
            errorCode = QuicTransportErrorCode.FinalSizeError;
            return false;
        }

        if (IsStreamSendClosedForNewFrames(state.SendState))
        {
            errorCode = QuicTransportErrorCode.StreamStateError;
            return false;
        }

        ulong endExclusive = offset + (ulong)length;
        if (state.SendFinalSize.HasValue)
        {
            if ((fin && endExclusive != state.SendFinalSize.Value)
                || endExclusive > state.SendFinalSize.Value
                || (length > 0 && offset >= state.SendFinalSize.Value))
            {
                errorCode = QuicTransportErrorCode.FinalSizeError;
                return false;
            }
        }
        else if (fin && endExclusive < state.HighestSentOffset)
        {
            errorCode = QuicTransportErrorCode.FinalSizeError;
            return false;
        }

        var sending = state.SendState == QuicStreamSendState.Ready ? QuicStreamSendState.Send : state.SendState;
        if (sending != QuicStreamSendState.DataSent && endExclusive > state.SendLimit)
        {
            state.PublishSend(sending, state.SendFinalSize);
            blockedByStream = true;
            streamDataBlockedFrame = new QuicStreamDataBlockedFrame(streamIdValue, state.SendLimit);
            return false;
        }

        // Credit follows the largest end offset. Holes already consume credit before they are filled.
        ulong additionalCredit = endExclusive > state.HighestSentOffset ? endExclusive - state.HighestSentOffset : 0;
        ulong remainingConnectionSendCapacity = ConnectionSendLimit > connectionAccountedBytesSent
            ? ConnectionSendLimit - connectionAccountedBytesSent
            : 0;
        if (additionalCredit > remainingConnectionSendCapacity)
        {
            state.PublishSend(sending, state.SendFinalSize);
            dataBlockedFrame = new QuicDataBlockedFrame(ConnectionSendLimit);
            return false;
        }

        ulong additionalBytes = state.SentRanges.MeasureAdditionalCoverage(offset, endExclusive);
        if (additionalBytes > 0)
        {
            state.SentRanges.Add(offset, endExclusive);
            connectionUniqueBytesSent += additionalBytes;
        }

        connectionAccountedBytesSent += additionalCredit;
        state.HighestSentOffset = Math.Max(state.HighestSentOffset, endExclusive);
        state.PublishSend(fin ? QuicStreamSendState.DataSent : sending, fin ? endExclusive : state.SendFinalSize);
        return true;
    }

    public bool TryReceiveStreamFrame(QuicStreamFrame frame, out QuicTransportErrorCode errorCode, QuicApplicationDataEpoch epoch = QuicApplicationDataEpoch.OneRtt)
    {
        QuicReceiveObservations observations = default;
        try
        {
            lock (syncRoot)
            {
                errorCode = default;
                if (retired?.Contains(frame.StreamId.Value) == true)
                {
                    return ValidateRetiredReceive(frame.StreamId, frame.Offset + (ulong)frame.StreamDataLength, frame.IsFin, out errorCode);
                }

                if (!TryResolveReceiveCapableStream(frame.StreamId, out StreamState? state, out errorCode))
                {
                    return false;
                }

                ulong endExclusive = frame.Offset + (ulong)frame.StreamDataLength;
                if (state.ReceiveState is QuicStreamReceiveState.ResetRecvd or QuicStreamReceiveState.ResetRead)
                {
                    if (ViolatesKnownReceiveFinalSize(state, frame.Offset, endExclusive, frame.StreamDataLength, frame.IsFin))
                    {
                        errorCode = QuicTransportErrorCode.FinalSizeError;
                        return false;
                    }

                    return true;
                }

                if (ViolatesKnownReceiveFinalSize(state, frame.Offset, endExclusive, frame.StreamDataLength, frame.IsFin))
                {
                    errorCode = QuicTransportErrorCode.FinalSizeError;
                    return false;
                }

                ulong? proposedFinalSize = frame.IsFin ? endExclusive : state.ReceiveFinalSize;
                if (frame.IsFin && !state.ReceiveFinalSize.HasValue && endExclusive < state.HighestReceivedOffset)
                {
                    errorCode = QuicTransportErrorCode.FinalSizeError;
                    return false;
                }

                if (proposedFinalSize.HasValue && proposedFinalSize.Value > state.ReceiveLimit)
                {
                    errorCode = QuicTransportErrorCode.FlowControlError;
                    return false;
                }

                if (endExclusive > state.ReceiveLimit)
                {
                    errorCode = QuicTransportErrorCode.FlowControlError;
                    return false;
                }

                if (state.ReceiveState is QuicStreamReceiveState.DataRecvd or QuicStreamReceiveState.DataRead)
                {
                    return true;
                }

                ulong additionalBytes = state.ReceivedRanges.MeasureAdditionalCoverage(frame.Offset, endExclusive);
                ulong newAccountedBytes = Math.Max(state.AccountedBytes, endExclusive);
                ulong additionalAccountedBytes = newAccountedBytes - state.AccountedBytes;

                if (additionalAccountedBytes > ConnectionReceiveLimit - connectionAccountedBytesReceived)
                {
                    errorCode = QuicTransportErrorCode.FlowControlError;
                    return false;
                }

                state.ReceivedRanges.Add(frame.Offset, endExclusive);
                state.HighestReceivedOffset = Math.Max(state.HighestReceivedOffset, endExclusive);
                state.AccountedBytes = newAccountedBytes;
                connectionAccountedBytesReceived += additionalAccountedBytes;

                if (proposedFinalSize.HasValue)
                {
                    state.ReceiveFinalSize = proposedFinalSize.Value;
                }

                if (frame.StreamDataLength > 0 && additionalBytes > 0 && !state.ReadAbandoned)
                {
                    InsertReadableBytes(
                        state,
                        frame.Offset,
                        frame.StreamData,
                        proposedFinalSize,
                        ref observations);
                }

                if (additionalBytes > 0)
                {
                    if (epoch == QuicApplicationDataEpoch.ZeroRtt)
                    {
                        state.ReceivedZeroRttData = true;
                    }
                    else
                    {
                        state.ReceivedOneRttData = true;
                    }
                }

                UpdateReceiveState(state);
                if (!state.ReadAbandoned)
                {
                    TryRetire(frame.StreamId.Value, state);
                }
                return true;
            }
        }
        finally
        {
            observations.Publish();
        }
    }

    public bool TryReceiveStreamDataBlockedFrame(
        QuicStreamDataBlockedFrame frame,
        out QuicTransportErrorCode errorCode)
    {
        lock (syncRoot)
        {
            QuicStreamId streamId = new(frame.StreamId);
            return retired?.Contains(streamId.Value) == true
                ? ValidateRetiredReceive(streamId, 0, false, out errorCode)
                : TryResolveReceiveCapableStream(streamId, out _, out errorCode);
        }
    }

    public bool TryReceiveResetStreamFrame(
        QuicResetStreamFrame frame,
        out QuicMaxDataFrame maxDataFrame,
        out QuicTransportErrorCode errorCode)
        => TryReceiveResetStreamFrame(frame, out maxDataFrame, out errorCode, suppressResetSignalWhenDataRecvd: false);

    internal bool TryReceiveResetStreamFrame(
        QuicResetStreamFrame frame,
        out QuicMaxDataFrame maxDataFrame,
        out QuicTransportErrorCode errorCode,
        bool suppressResetSignalWhenDataRecvd)
    {
        QuicReceiveObservations observations = default;
        try
        {
            lock (syncRoot)
            {
                maxDataFrame = default;
                errorCode = default;

                QuicStreamId streamId = new(frame.StreamId);
                if (retired?.Contains(streamId.Value) == true)
                {
                    return ValidateRetiredReceive(streamId, frame.FinalSize, true, out errorCode);
                }

                if (!TryResolveReceiveCapableStream(streamId, out StreamState? state, out errorCode))
                {
                    return false;
                }

                if (state.ReceiveFinalSize.HasValue && state.ReceiveFinalSize.Value != frame.FinalSize)
                {
                    errorCode = QuicTransportErrorCode.FinalSizeError;
                    return false;
                }

                if (frame.FinalSize < state.HighestReceivedOffset)
                {
                    errorCode = QuicTransportErrorCode.FinalSizeError;
                    return false;
                }

                if (frame.FinalSize > state.ReceiveLimit)
                {
                    errorCode = QuicTransportErrorCode.FlowControlError;
                    return false;
                }

                ulong newAccountedBytes = Math.Max(state.AccountedBytes, frame.FinalSize);
                ulong additionalAccountedBytes = newAccountedBytes - state.AccountedBytes;
                if (additionalAccountedBytes > ConnectionReceiveLimit - connectionAccountedBytesReceived)
                {
                    errorCode = QuicTransportErrorCode.FlowControlError;
                    return false;
                }

                if (suppressResetSignalWhenDataRecvd && state.ReceiveState == QuicStreamReceiveState.DataRecvd)
                {
                    return true;
                }

                if (state.ReceiveState is QuicStreamReceiveState.ResetRecvd or QuicStreamReceiveState.ResetRead)
                {
                    return true;
                }

                // Bytes below ReadOffset were credited on read. The unread final extent,
                // including gaps, can never become readable after this reset.
                if (!state.AbandonedReadSettled)
                {
                    CreditUnreadExtent(state, frame.FinalSize, out maxDataFrame);
                }

                ReleaseBufferedSegments(state, ref observations);
                DecreaseBufferedReadableBytes(state, state.BufferedReadableBytes);
                state.ReceiveFinalSize = frame.FinalSize;
                state.HighestReceivedOffset = Math.Max(state.HighestReceivedOffset, frame.FinalSize);
                state.AccountedBytes = newAccountedBytes;
                connectionAccountedBytesReceived += additionalAccountedBytes;
                state.ReceiveState = QuicStreamReceiveState.ResetRecvd;
                if (!state.LocalStopSendingFrameSent)
                {
                    state.ReceiveAbortErrorCode = frame.ApplicationProtocolErrorCode;
                    state.HasReceiveAbortErrorCode = true;
                }

                return true;
            }
        }
        finally
        {
            observations.Publish(QuicBufferReleaseReason.Reset);
        }
    }

    public bool TryAbortLocalStreamWrites(
        ulong streamIdValue,
        out ulong finalSize,
        out QuicTransportErrorCode errorCode)
    {
        lock (syncRoot)
        lock (sendGate)
        {
            finalSize = 0;
            errorCode = default;

            QuicStreamId streamId = new(streamIdValue);
            if (!TryResolveOrOpenLocalSendCapableStream(streamId, out StreamState? state, out errorCode))
            {
                return false;
            }

            if (IsStreamSendClosedForNewFrames(state.SendState))
            {
                errorCode = QuicTransportErrorCode.StreamStateError;
                return false;
            }

            finalSize = state.SendFinalSize ?? state.HighestSentOffset;
            state.PublishSend(QuicStreamSendState.ResetSent, finalSize);
            return true;
        }
    }

    public bool TryReceiveStopSendingFrame(
        QuicStopSendingFrame frame,
        out QuicResetStreamFrame resetStreamFrame,
        out QuicTransportErrorCode errorCode)
        => TryReceiveStopSendingFrame(frame, out resetStreamFrame, out errorCode, out _);

    internal bool TryReceiveStopSendingFrame(
        QuicStopSendingFrame frame,
        out QuicResetStreamFrame resetStreamFrame,
        out QuicTransportErrorCode errorCode,
        out bool notifyDeliveredStream)
    {
        lock (syncRoot)
        lock (sendGate)
        {
            notifyDeliveredStream = false;
            resetStreamFrame = default;
            errorCode = default;

            QuicStreamId streamId = new(frame.StreamId);
            if (!TryResolveSendCapableStream(streamId, allowImplicitPeerOpen: true, out StreamState? state, out errorCode))
            {
                return false;
            }

            // A protocol can still be waiting for a response after the request was delivered.
            if (state.SendState == QuicStreamSendState.DataRecvd)
            {
                notifyDeliveredStream = !state.DeliveredStopReported;
                state.DeliveredStopReported = true;
                return false;
            }

            if (state.SendState is QuicStreamSendState.ResetSent or QuicStreamSendState.ResetRecvd)
            {
                return false;
            }

            ulong finalSize = state.SendFinalSize ?? state.HighestSentOffset;
            state.PublishSend(QuicStreamSendState.ResetSent, finalSize);
            state.SendAbortErrorCode = frame.ApplicationProtocolErrorCode;
            state.HasSendAbortErrorCode = true;
            resetStreamFrame = new QuicResetStreamFrame(frame.StreamId, frame.ApplicationProtocolErrorCode, finalSize);
            return true;
        }
    }

    // Preserve the coverage map and flow control checks when there is no reader.
    // A reset can settle a gap, so credit the unread extent only at a terminal event.
    internal bool TrySettleAbandonedRead(ulong id, bool abandon, out QuicMaxDataFrame connectionCredit)
    {
        QuicReceiveObservations observations = default;
        try
        {
            lock (syncRoot)
            {
                connectionCredit = default;
                if (!streams.TryGetValue(id, out StreamState? state) || !state.HasReceivePart
                    || state.ReceiveState is QuicStreamReceiveState.ResetRecvd or QuicStreamReceiveState.ResetRead)
                {
                    return false;
                }

                if (abandon && !state.ReadAbandoned)
                {
                    state.ReadAbandoned = true;
                    ReleaseBufferedSegments(state, ref observations);
                    DecreaseBufferedReadableBytes(state, state.BufferedReadableBytes);
                }

                if (!state.ReadAbandoned || state.AbandonedReadSettled
                    || state.ReceiveState is not (QuicStreamReceiveState.DataRecvd or QuicStreamReceiveState.DataRead))
                {
                    return false;
                }

                state.AbandonedReadSettled = true;
                CreditUnreadExtent(state, state.ReceiveFinalSize!.Value, out connectionCredit);
                TryRetire(id, state);
                return true;
            }
        }
        finally
        {
            observations.Publish(QuicBufferReleaseReason.Reset);
        }
    }

    private void CreditUnreadExtent(StreamState state, ulong finalSize, out QuicMaxDataFrame connectionCredit)
    {
        connectionConsumedBytesPendingCredit = IncreaseLimit(connectionConsumedBytesPendingCredit, finalSize - state.ReadOffset);
        TryPublishConnectionReceiveCredit(force: true, out connectionCredit);
        state.ConsumedBytesPendingCredit = 0;
    }

    public bool TryMarkLocalStopSendingFrameSent(
        ulong streamIdValue,
        out QuicTransportErrorCode errorCode)
    {
        lock (syncRoot)
        {
            errorCode = default;
            if (!TryGetCreatedStream(streamIdValue, out StreamState? state) || !state.HasReceivePart)
            {
                errorCode = QuicTransportErrorCode.StreamStateError;
                return false;
            }

            state.LocalStopSendingFrameSent = true;
            return true;
        }
    }

    public bool TryReadStreamData(
        ulong streamIdValue,
        Span<byte> destination,
        out int bytesWritten,
        out bool completed,
        out QuicMaxDataFrame maxDataFrame,
        out QuicMaxStreamDataFrame maxStreamDataFrame,
        out QuicTransportErrorCode errorCode)
    {
        return TryReadStreamData(
            streamIdValue,
            destination,
            useBatchedReceiveCredit: false,
            out bytesWritten,
            out completed,
            out maxDataFrame,
            out maxStreamDataFrame,
            out errorCode);
    }

    internal bool TryReadStreamData(
        ulong streamIdValue,
        Span<byte> destination,
        bool useBatchedReceiveCredit,
        out int bytesWritten,
        out bool completed,
        out QuicMaxDataFrame maxDataFrame,
        out QuicMaxStreamDataFrame maxStreamDataFrame,
        out QuicTransportErrorCode errorCode)
        => TryReadStreamData(
            streamIdValue,
            destination,
            useBatchedReceiveCredit,
            maximumSourceSegments: int.MaxValue,
            out bytesWritten,
            out _,
            out completed,
            out maxDataFrame,
            out maxStreamDataFrame,
            out errorCode);

    internal bool TryReadStreamData(
        ulong streamIdValue,
        Span<byte> destination,
        bool useBatchedReceiveCredit,
        int maximumSourceSegments,
        out int bytesWritten,
        out int sourceSegmentsRead,
        out bool completed,
        out QuicMaxDataFrame maxDataFrame,
        out QuicMaxStreamDataFrame maxStreamDataFrame,
        out QuicTransportErrorCode errorCode)
    {
        if (maximumSourceSegments <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maximumSourceSegments));
        }

        QuicReceiveObservations observations = default;
        try
        {
            lock (syncRoot)
            {
                bytesWritten = 0;
                sourceSegmentsRead = 0;
                completed = false;
                maxDataFrame = default;
                maxStreamDataFrame = default;
                errorCode = default;

                if (!TryGetCreatedStream(streamIdValue, out StreamState? state) || !state.HasReceivePart)
                {
                    return false;
                }

                if (state.ReceiveState is QuicStreamReceiveState.ResetRecvd or QuicStreamReceiveState.ResetRead)
                {
                    return false;
                }

                if (destination.IsEmpty || GetBufferedSegmentCount(state) == 0)
                {
                    completed = state.ReceiveFinalSize.HasValue && state.ReadOffset == state.ReceiveFinalSize.Value;
                    return false;
                }

                ulong expectedOffset = state.ReadOffset;
                int destinationIndex = 0;

                while (destinationIndex < destination.Length
                    && sourceSegmentsRead < maximumSourceSegments
                    && GetBufferedSegmentCount(state) > 0)
                {
                    BufferedSegment entry = GetBufferedSegment(state, 0);
                    if (entry.Offset > expectedOffset)
                    {
                        break;
                    }

                    if (entry.Offset < expectedOffset)
                    {
                        int skip = (int)(expectedOffset - entry.Offset);
                        if (skip >= entry.Length)
                        {
                            DecreaseBufferedReadableBytes(state, entry.Length);
                            RemoveBufferedSegmentAt(state, 0, ref observations);
                            continue;
                        }

                        entry = entry.Slice(skip);
                    }

                    int bytesToCopy = Math.Min(entry.Length, destination.Length - destinationIndex);
                    entry.DataSpan[..bytesToCopy].CopyTo(destination[destinationIndex..]);
                    sourceSegmentsRead++;
                    destinationIndex += bytesToCopy;
                    expectedOffset += (ulong)bytesToCopy;
                    DecreaseBufferedReadableBytes(state, bytesToCopy);

                    if (bytesToCopy == entry.Length)
                    {
                        RemoveBufferedSegmentAt(state, 0, ref observations);
                    }
                    else
                    {
                        SetBufferedSegment(state, 0, entry.Slice(bytesToCopy));
                        break;
                    }
                }

                if (destinationIndex == 0)
                {
                    completed = state.ReceiveFinalSize.HasValue && state.ReadOffset == state.ReceiveFinalSize.Value;
                    return false;
                }

                state.ReadOffset = expectedOffset;
                bytesWritten = destinationIndex;
                UpdateReceiveState(state);
                completed = state.ReceiveState == QuicStreamReceiveState.DataRead;
                if (completed)
                {
                    TryRetire(streamIdValue, state);
                }

                ulong consumedBytes = (ulong)destinationIndex;
                if (!useBatchedReceiveCredit
                    && state.ConsumedBytesPendingCredit == 0
                    && connectionConsumedBytesPendingCredit == 0)
                {
                    ulong increasedStreamLimit = IncreaseLimit(state.ReceiveLimit, consumedBytes);
                    if (increasedStreamLimit != state.ReceiveLimit)
                    {
                        state.ReceiveLimit = increasedStreamLimit;
                        maxStreamDataFrame = new QuicMaxStreamDataFrame(streamIdValue, increasedStreamLimit);
                    }

                    ulong increasedConnectionLimit = IncreaseLimit(ConnectionReceiveLimit, consumedBytes);
                    if (increasedConnectionLimit != ConnectionReceiveLimit)
                    {
                        ConnectionReceiveLimit = increasedConnectionLimit;
                        maxDataFrame = new QuicMaxDataFrame(increasedConnectionLimit);
                    }

                    return true;
                }

                state.ConsumedBytesPendingCredit = IncreaseLimit(state.ConsumedBytesPendingCredit, consumedBytes);
                connectionConsumedBytesPendingCredit = IncreaseLimit(connectionConsumedBytesPendingCredit, consumedBytes);

                if (completed)
                {
                    // A completed stream cannot consume additional stream credit. Discarding its unpublished
                    // stream-local credit avoids an unnecessary ack-eliciting MAX_STREAM_DATA packet.
                    state.ConsumedBytesPendingCredit = 0;
                }
                else
                {
                    TryPublishStreamReceiveCredit(
                        streamIdValue,
                        state,
                        useBatchedReceiveCredit,
                        out maxStreamDataFrame);
                }

                TryPublishConnectionReceiveCredit(force: completed || !useBatchedReceiveCredit, out maxDataFrame);
                return true;
            }
        }
        finally
        {
            observations.Publish(QuicBufferReleaseReason.Delivered);
        }
    }

    public bool TryAcknowledgeReset(ulong streamIdValue)
    {
        lock (syncRoot)
        {
            if (!TryGetCreatedStream(streamIdValue, out StreamState? state) || state.ReceiveState != QuicStreamReceiveState.ResetRecvd)
            {
                return false;
            }

            state.ReceiveState = QuicStreamReceiveState.ResetRead;
            TryRetire(streamIdValue, state);
            return true;
        }
    }

    // Consume the retained plaintext while its packet or repair still owns the buffer.
    // Neither removing a packet from flight nor acknowledging FIN proves prefix delivery.
    internal void AcknowledgeStreamFrames(ReadOnlySpan<byte> payload)
    {
        while (!payload.IsEmpty)
        {
            if (QuicStreamParser.TryParseStreamFrame(payload, out var frame))
            {
                AcknowledgeStreamFrame(frame);
                payload = payload[frame.ConsumedLength..];
            }
            else if (QuicFramePayloadInspector.TryConsumeNonStreamDataFrame(payload, out int consumed))
            {
                payload = payload[consumed..];
            }
            else
            {
                break;
            }
        }
    }

    private void AcknowledgeStreamFrame(QuicStreamFrame frame)
    {
        lock (syncRoot)
        lock (sendGate)
        {
            if (!streams.TryGetValue(frame.StreamId.Value, out StreamState? state)
                || state.SendState is not (QuicStreamSendState.Send or QuicStreamSendState.DataSent))
            {
                return;
            }

            ulong end = frame.Offset + (ulong)frame.StreamDataLength;
            if (end > state.HighestSentOffset
                || (frame.IsFin && state.SendFinalSize != end)
                || state.SentRanges.MeasureAdditionalCoverage(frame.Offset, end) != 0)
            {
                return;
            }

            state.AcknowledgedRanges.Add(frame.Offset, end);
            state.FinAcknowledged |= frame.IsFin;
            if (state.FinAcknowledged && state.SendFinalSize is ulong size
                && state.AcknowledgedRanges.CoversPrefix(size))
            {
                state.PublishSend(QuicStreamSendState.DataRecvd, state.SendFinalSize);
                state.WriteDelivery?.Complete();
                state.AcknowledgedRanges = default;
                TryRetire(frame.StreamId.Value, state);
            }
        }
    }

    public bool TryAcknowledgeSendCompletion(ulong streamIdValue, bool resetOnly = false)
    {
        lock (syncRoot)
        lock (sendGate)
        {
            if (!TryGetCreatedStream(streamIdValue, out StreamState? state))
            {
                return false;
            }

            switch (state.SendState)
            {
                case QuicStreamSendState.DataSent when !resetOnly:
                    state.PublishSend(QuicStreamSendState.DataRecvd, state.SendFinalSize);
                    state.WriteDelivery?.Complete();
                    TryRetire(streamIdValue, state);
                    return true;
                case QuicStreamSendState.ResetSent:
                    state.PublishSend(QuicStreamSendState.ResetRecvd, state.SendFinalSize);
                    TryRetire(streamIdValue, state);
                    return true;
                default:
                    return false;
            }
        }
    }

    public bool TryGetReceiveAbortErrorCode(ulong streamIdValue, out ulong applicationErrorCode)
    {
        lock (syncRoot)
        {
            applicationErrorCode = 0;
            if (!TryGetCreatedStream(streamIdValue, out StreamState? state)
                || !state.HasReceiveAbortErrorCode)
            {
                return false;
            }

            applicationErrorCode = state.ReceiveAbortErrorCode;
            return true;
        }
    }

    public bool TryGetSendAbortErrorCode(ulong streamIdValue, out ulong applicationErrorCode)
    {
        lock (syncRoot)
        {
            applicationErrorCode = 0;
            if (!TryGetCreatedStream(streamIdValue, out StreamState? state)
                || !state.HasSendAbortErrorCode)
            {
                return false;
            }

            applicationErrorCode = state.SendAbortErrorCode;
            return true;
        }
    }

    internal bool TryGetSendState(ulong streamIdValue, out QuicStreamSendState sendState)
    {
        sendState = default;
        if (!TryGetPublishedStream(streamIdValue, out var state))
        {
            return false;
        }

        sendState = state.SendState;
        return true;
    }

    public bool TryGetStreamPriority(ulong streamIdValue, out int priority)
    {
        priority = default;
        if (!TryGetPublishedStream(streamIdValue, out var state))
        {
            return false;
        }

        priority = Volatile.Read(ref state.Priority);
        return true;
    }

    public bool TrySetStreamPriority(ulong streamIdValue, int priority)
    {
        if (!TryGetPublishedStream(streamIdValue, out var state))
        {
            return false;
        }

        Volatile.Write(ref state.Priority, priority);
        return true;
    }

    public bool TryGetStreamSnapshot(ulong streamIdValue, out QuicConnectionStreamSnapshot snapshot)
    {
        lock (syncRoot)
        {
            snapshot = default;
            if (!TryGetCreatedStream(streamIdValue, out StreamState? state))
            {
                return false;
            }

            var progress = state.Progress;
            ulong? observableFinalSize = state.ReceiveFinalSize ?? progress.FinalSize;

            snapshot = new QuicConnectionStreamSnapshot(
                streamIdValue,
                state.StreamType,
                progress.State,
                state.ReceiveState,
                state.SendLimit,
                state.ReceiveLimit,
                observableFinalSize.GetValueOrDefault(),
                observableFinalSize.HasValue,
                progress.UniqueBytes,
                state.ReceivedRanges.TotalLength,
                state.AccountedBytes,
                state.ReadOffset,
                state.BufferedReadableBytes,
                HasContiguousReadableBytes(state),
                state.ReceiveAbortErrorCode,
                state.HasReceiveAbortErrorCode,
                state.SendAbortErrorCode,
                state.HasSendAbortErrorCode,
                state.ReceivedZeroRttData,
                state.ReceivedOneRttData);
            return true;
        }
    }

    internal QuicReceiveRetentionSnapshot CaptureReceiveRetentionSnapshot()
    {
        lock (syncRoot)
        {
            return new QuicReceiveRetentionSnapshot(
                retainedReceiveBufferCount,
                retainedReceiveBufferBytes,
                bufferedReadableBytes,
                bufferedReadableStreamCount);
        }
    }

    internal QuicPeerStreamCapacityStateSnapshot CapturePeerStreamCapacityStateSnapshot()
    {
        lock (syncRoot)
        {
            int materializedBidirectional = 0;
            int materializedUnidirectional = 0;
            int releaseReportedBidirectional = 0;
            int releaseReportedUnidirectional = 0;
            int fullyClosedUnreleasedBidirectional = 0;
            int fullyClosedUnreleasedUnidirectional = 0;
            int receiveOpenUnreleasedBidirectional = 0;
            int receiveOpenUnreleasedUnidirectional = 0;
            int sendOpenUnreleasedBidirectional = 0;
            int sendOpenUnreleasedUnidirectional = 0;

            foreach (KeyValuePair<ulong, StreamState> entry in streams)
            {
                QuicStreamId streamId = new(entry.Key);
                if (!IsPeerInitiated(streamId))
                {
                    continue;
                }

                StreamState state = entry.Value;
                ref int tracked = ref streamId.IsBidirectional
                    ? ref materializedBidirectional
                    : ref materializedUnidirectional;
                tracked++;

                if (state.PeerCapacityReleaseReported)
                {
                    ref int releaseReported = ref streamId.IsBidirectional
                        ? ref releaseReportedBidirectional
                        : ref releaseReportedUnidirectional;
                    releaseReported++;
                    continue;
                }

                if (IsPeerStreamFullyClosed(state))
                {
                    ref int fullyClosedUnreleased = ref streamId.IsBidirectional
                        ? ref fullyClosedUnreleasedBidirectional
                        : ref fullyClosedUnreleasedUnidirectional;
                    fullyClosedUnreleased++;
                    continue;
                }

                if (state.HasReceivePart && !IsStreamReceiveClosed(state))
                {
                    ref int receiveOpenUnreleased = ref streamId.IsBidirectional
                        ? ref receiveOpenUnreleasedBidirectional
                        : ref receiveOpenUnreleasedUnidirectional;
                    receiveOpenUnreleased++;
                }

                if (state.HasSendPart && !IsStreamSendClosed(state.SendState))
                {
                    ref int sendOpenUnreleased = ref streamId.IsBidirectional
                        ? ref sendOpenUnreleasedBidirectional
                        : ref sendOpenUnreleasedUnidirectional;
                    sendOpenUnreleased++;
                }
            }

            // An untouched stream has an open receive side and, if bidirectional, an open send side.
            ulong peer = isServer ? 0UL : 1UL;
            long retiredBidirectional = retired?.Count(peer) ?? 0;
            long retiredUnidirectional = retired?.Count(peer | UnidirectionalBit) ?? 0;
            long reportedBidirectional = retired?.Reported(peer) ?? 0;
            long reportedUnidirectional = retired?.Reported(peer | UnidirectionalBit) ?? 0;
            long implicitBidirectional = (long)openedPeerBidirectionalStreams - materializedBidirectional - retiredBidirectional;
            long implicitUnidirectional = (long)openedPeerUnidirectionalStreams - materializedUnidirectional - retiredUnidirectional;
            return new QuicPeerStreamCapacityStateSnapshot(
                incomingBidirectionalStreamLimit,
                incomingUnidirectionalStreamLimit,
                (long)openedPeerBidirectionalStreams,
                (long)openedPeerUnidirectionalStreams,
                releaseReportedBidirectional + reportedBidirectional,
                releaseReportedUnidirectional + reportedUnidirectional,
                fullyClosedUnreleasedBidirectional + retiredBidirectional - reportedBidirectional,
                fullyClosedUnreleasedUnidirectional + retiredUnidirectional - reportedUnidirectional,
                receiveOpenUnreleasedBidirectional + implicitBidirectional,
                receiveOpenUnreleasedUnidirectional + implicitUnidirectional,
                sendOpenUnreleasedBidirectional + implicitBidirectional,
                sendOpenUnreleasedUnidirectional,
                materializedBidirectional + materializedUnidirectional);
        }
    }

    public bool TryCaptureSendState(ulong streamIdValue, out QuicConnectionStreamSendStateSnapshot snapshot)
    {
        snapshot = default;
        if (!TryGetPublishedStream(streamIdValue, out var state))
        {
            return false;
        }

        lock (sendGate)
        {
            snapshot = CaptureSendState(streamIdValue, state);
            return true;
        }
    }

    private QuicConnectionStreamSendStateSnapshot CaptureSendState(ulong streamIdValue, StreamState state)
        => new(
            streamIdValue,
            connectionUniqueBytesSent,
            state.SendState,
            state.SendFinalSize,
            state.HighestSentOffset,
            state.SentRanges.CaptureSnapshot());

    public bool TryRestoreSendState(QuicConnectionStreamSendStateSnapshot snapshot)
    {
        if (!TryGetPublishedStream(snapshot.StreamId, out var state))
        {
            return false;
        }

        lock (sendGate)
        {
            if (IsStreamSendClosedForNewFrames(state.SendState)
                || snapshot.HighestSentOffset > state.HighestSentOffset
                || snapshot.SentRanges.TotalLength > state.SentRanges.TotalLength)
            {
                return false;
            }

            connectionUniqueBytesSent -= state.SentRanges.TotalLength - snapshot.SentRanges.TotalLength;
            connectionAccountedBytesSent -= state.HighestSentOffset - snapshot.HighestSentOffset;
            state.HighestSentOffset = snapshot.HighestSentOffset;
            state.SentRanges.Restore(snapshot.SentRanges);
            state.PublishSend(snapshot.SendState, snapshot.SendFinalSize);
            return true;
        }
    }

    private static void ValidateLimits(QuicConnectionStreamStateOptions options)
    {
        ValidateFlowControlLimit(options.InitialConnectionReceiveLimit);
        ValidateFlowControlLimit(options.InitialConnectionSendLimit);
        ValidateFlowControlLimit(options.InitialLocalBidirectionalReceiveLimit);
        ValidateFlowControlLimit(options.InitialPeerBidirectionalReceiveLimit);
        ValidateFlowControlLimit(options.InitialPeerUnidirectionalReceiveLimit);
        ValidateFlowControlLimit(options.InitialLocalBidirectionalSendLimit);
        ValidateFlowControlLimit(options.InitialLocalUnidirectionalSendLimit);
        ValidateFlowControlLimit(options.InitialPeerBidirectionalSendLimit);
        ValidateStreamCount(options.InitialIncomingBidirectionalStreamLimit);
        ValidateStreamCount(options.InitialIncomingUnidirectionalStreamLimit);
        ValidateStreamCount(options.InitialPeerBidirectionalStreamLimit);
        ValidateStreamCount(options.InitialPeerUnidirectionalStreamLimit);
    }

    private static void ValidateFlowControlLimit(ulong value)
    {
        if (value > MaximumFlowControlLimit)
        {
            throw new ArgumentOutOfRangeException(nameof(value));
        }
    }

    private static void ValidateStreamCount(ulong value)
    {
        if (value > MaximumStreamCount)
        {
            throw new ArgumentOutOfRangeException(nameof(value));
        }
    }

    private bool TryResolveReceiveCapableStream(QuicStreamId streamId, [NotNullWhen(true)] out StreamState? state, out QuicTransportErrorCode errorCode)
    {
        errorCode = default;
        if (TryGetCreatedStream(streamId.Value, out state))
        {
            if (!state.HasReceivePart)
            {
                errorCode = QuicTransportErrorCode.StreamStateError;
                return false;
            }

            return true;
        }

        if (IsPeerInitiated(streamId))
        {
            return TryOpenIncomingStreamSequence(streamId, out state, out errorCode);
        }

        errorCode = QuicTransportErrorCode.StreamStateError;
        return false;
    }

    private bool TryResolveSendCapableStream(QuicStreamId streamId, bool allowImplicitPeerOpen, [NotNullWhen(true)] out StreamState? state, out QuicTransportErrorCode errorCode)
    {
        errorCode = default;
        if (TryGetCreatedStream(streamId.Value, out state))
        {
            if (!state.HasSendPart)
            {
                errorCode = QuicTransportErrorCode.StreamStateError;
                return false;
            }

            return true;
        }

        if (allowImplicitPeerOpen && retired?.Contains(streamId.Value) == true
            && (streamId.IsBidirectional || IsLocalInitiated(streamId)))
        {
            return false;
        }

        if (allowImplicitPeerOpen && IsPeerInitiated(streamId) && streamId.IsBidirectional)
        {
            return TryOpenIncomingStreamSequence(streamId, out state, out errorCode);
        }

        errorCode = QuicTransportErrorCode.StreamStateError;
        return false;
    }

    private bool TryResolveOrOpenLocalSendCapableStream(QuicStreamId streamId, [NotNullWhen(true)] out StreamState? state, out QuicTransportErrorCode errorCode)
    {
        errorCode = default;
        if (TryGetCreatedStream(streamId.Value, out state))
        {
            if (!state.HasSendPart)
            {
                errorCode = QuicTransportErrorCode.StreamStateError;
                return false;
            }

            return true;
        }

        if (!IsLocalInitiated(streamId))
        {
            errorCode = QuicTransportErrorCode.StreamStateError;
            return false;
        }

        bool bidirectional = streamId.IsBidirectional;
        if (!TryPeekLocalStream(bidirectional, out QuicStreamId nextStreamId, out QuicStreamsBlockedFrame blockedFrame))
        {
            _ = blockedFrame;
            errorCode = QuicTransportErrorCode.StreamLimitError;
            return false;
        }

        if (nextStreamId.Value != streamId.Value)
        {
            errorCode = QuicTransportErrorCode.StreamStateError;
            return false;
        }

        if (!TryOpenLocalStream(bidirectional, out QuicStreamId committedStreamId, out QuicStreamsBlockedFrame committedBlockedFrame))
        {
            _ = committedBlockedFrame;
            errorCode = QuicTransportErrorCode.StreamLimitError;
            return false;
        }

        if (committedStreamId.Value != streamId.Value || !TryGetCreatedStream(streamId.Value, out state))
        {
            errorCode = QuicTransportErrorCode.StreamStateError;
            return false;
        }

        return true;
    }

    private bool TryOpenIncomingStreamSequence(QuicStreamId streamId, [NotNullWhen(true)] out StreamState? state, out QuicTransportErrorCode errorCode)
    {
        state = default;
        errorCode = default;

        ulong streamIndex = streamId.Value >> StreamIdTypeBitCount;
        ulong limit = streamId.IsBidirectional ? incomingBidirectionalStreamLimit : incomingUnidirectionalStreamLimit;
        if (streamIndex >= limit)
        {
            errorCode = QuicTransportErrorCode.StreamLimitError;
            return false;
        }

        // The dictionary contains only streams that have actually been referenced.
        // Lower IDs of this type are opened logically by advancing the count.
        ref ulong opened = ref streamId.IsBidirectional
            ? ref openedPeerBidirectionalStreams
            : ref openedPeerUnidirectionalStreams;
        opened = Math.Max(opened, streamIndex + 1);
        state = CreatePeerStreamState(streamId);
        Volatile.Write(ref streams, streams.Add(streamId.Value, state));
        return true;
    }

    private bool TryGetPublishedStream(ulong value, [NotNullWhen(true)] out StreamState? state)
    {
        if (Volatile.Read(ref streams).TryGetValue(value, out state))
        {
            return true;
        }

        lock (syncRoot)
        {
            return TryGetCreatedStream(value, out state);
        }
    }

    private bool TryGetCreatedStream(ulong value, [NotNullWhen(true)] out StreamState? state)
    {
        if (streams.TryGetValue(value, out state))
        {
            return true;
        }

        QuicStreamId id = new(value);
        ulong opened = id.IsBidirectional ? openedPeerBidirectionalStreams : openedPeerUnidirectionalStreams;
        if (!IsPeerInitiated(id) || (value >> StreamIdTypeBitCount) >= opened || retired?.Contains(value) == true)
        {
            return false;
        }

        state = CreatePeerStreamState(id);
        Volatile.Write(ref streams, streams.Add(value, state));
        return true;
    }

    private StreamState CreateLocalStreamState(QuicStreamId streamId)
    {
        return streamId.IsBidirectional
            ? new StreamState(streamId.StreamType, true, true, QuicStreamSendState.Ready, QuicStreamReceiveState.Recv, localBidirectionalSendLimit, initialLocalBidirectionalReceiveLimit, priority: 0)
            : new StreamState(streamId.StreamType, true, false, QuicStreamSendState.Ready, QuicStreamReceiveState.None, localUnidirectionalSendLimit, 0, priority: 0);
    }

    private StreamState CreatePeerStreamState(QuicStreamId streamId)
    {
        return streamId.IsBidirectional
            ? new StreamState(streamId.StreamType, true, true, QuicStreamSendState.Ready, QuicStreamReceiveState.Recv, peerBidirectionalSendLimit, initialPeerBidirectionalReceiveLimit, priority: 0)
            : new StreamState(streamId.StreamType, false, true, QuicStreamSendState.None, QuicStreamReceiveState.Recv, 0, initialPeerUnidirectionalReceiveLimit, priority: 0);
    }

    private ulong ResolveCurrentSendLimit(QuicStreamId streamId)
    {
        if (IsLocalInitiated(streamId))
        {
            return streamId.IsBidirectional
                ? localBidirectionalSendLimit
                : localUnidirectionalSendLimit;
        }

        return streamId.IsBidirectional
            ? peerBidirectionalSendLimit
            : 0;
    }

    private ulong ResolveCurrentReceiveLimit(QuicStreamId streamId)
    {
        if (IsLocalInitiated(streamId))
        {
            return streamId.IsBidirectional
                ? initialLocalBidirectionalReceiveLimit
                : 0;
        }

        return streamId.IsBidirectional
            ? initialPeerBidirectionalReceiveLimit
            : initialPeerUnidirectionalReceiveLimit;
    }

    private static ulong GetReceiveCreditUpdateThreshold(ulong receiveWindow)
    {
        if (receiveWindow < MinimumBatchedReceiveWindow)
        {
            return 1;
        }

        return Math.Max(1UL, receiveWindow / ReceiveCreditUpdateDivisor);
    }

    private static void TryPublishStreamReceiveCredit(
        ulong streamIdValue,
        StreamState state,
        bool useBatchedReceiveCredit,
        out QuicMaxStreamDataFrame maxStreamDataFrame)
    {
        maxStreamDataFrame = default;
        ulong updateThreshold = useBatchedReceiveCredit ? state.ReceiveCreditUpdateThreshold : 1;
        if (state.ConsumedBytesPendingCredit < updateThreshold
            && state.ConsumedBytesPendingCredit < MaximumFlowControlLimit - state.ReceiveLimit)
        {
            return;
        }

        ulong consumedBytes = state.ConsumedBytesPendingCredit;
        state.ConsumedBytesPendingCredit = 0;
        ulong increasedLimit = IncreaseLimit(state.ReceiveLimit, consumedBytes);
        if (increasedLimit == state.ReceiveLimit)
        {
            return;
        }

        state.ReceiveLimit = increasedLimit;
        maxStreamDataFrame = new QuicMaxStreamDataFrame(streamIdValue, increasedLimit);
    }

    private void TryPublishConnectionReceiveCredit(bool force, out QuicMaxDataFrame maxDataFrame)
    {
        maxDataFrame = default;
        if (connectionConsumedBytesPendingCredit == 0
            || (!force
                && connectionConsumedBytesPendingCredit < connectionReceiveCreditUpdateThreshold
                && connectionConsumedBytesPendingCredit < MaximumFlowControlLimit - ConnectionReceiveLimit))
        {
            return;
        }

        ulong consumedBytes = connectionConsumedBytesPendingCredit;
        connectionConsumedBytesPendingCredit = 0;
        ulong increasedLimit = IncreaseLimit(ConnectionReceiveLimit, consumedBytes);
        if (increasedLimit == ConnectionReceiveLimit)
        {
            return;
        }

        ConnectionReceiveLimit = increasedLimit;
        maxDataFrame = new QuicMaxDataFrame(increasedLimit);
    }

    private static bool ViolatesKnownReceiveFinalSize(StreamState state, ulong offset, ulong endExclusive, int length, bool fin)
    {
        if (!state.ReceiveFinalSize.HasValue)
        {
            return false;
        }

        ulong finalSize = state.ReceiveFinalSize.Value;
        return (fin && endExclusive != finalSize)
            || endExclusive > finalSize
            || (length > 0 && offset >= finalSize);
    }

    private static void UpdateReceiveState(StreamState state)
    {
        if (!state.HasReceivePart || state.ReceiveState is QuicStreamReceiveState.ResetRecvd or QuicStreamReceiveState.ResetRead || !state.ReceiveFinalSize.HasValue)
        {
            return;
        }

        state.ReceiveState = QuicStreamReceiveState.SizeKnown;
        if (state.ReceivedRanges.CoversPrefix(state.ReceiveFinalSize.Value))
        {
            state.ReceiveState = QuicStreamReceiveState.DataRecvd;
        }

        if (state.ReadOffset == state.ReceiveFinalSize.Value)
        {
            state.ReceiveState = QuicStreamReceiveState.DataRead;
            ReleaseBufferedSegmentScratch(state);
        }
    }

    private static ulong IncreaseLimit(ulong currentLimit, ulong delta)
    {
        if (delta == 0 || currentLimit == MaximumFlowControlLimit)
        {
            return currentLimit;
        }

        ulong remaining = MaximumFlowControlLimit - currentLimit;
        return currentLimit + Math.Min(remaining, delta);
    }

    private bool IsPeerInitiated(QuicStreamId streamId)
    {
        return isServer ? streamId.IsClientInitiated : streamId.IsServerInitiated;
    }

    private bool IsLocalInitiated(QuicStreamId streamId)
    {
        return isServer ? streamId.IsServerInitiated : streamId.IsClientInitiated;
    }

    private static bool IsStreamReceiveClosed(StreamState state)
        => state.AbandonedReadSettled || state.ReceiveState is QuicStreamReceiveState.DataRead or QuicStreamReceiveState.ResetRead;

    private static bool IsStreamSendClosed(QuicStreamSendState sendState)
    {
        return sendState is QuicStreamSendState.DataSent
            or QuicStreamSendState.DataRecvd
            or QuicStreamSendState.ResetSent
            or QuicStreamSendState.ResetRecvd;
    }

    private static bool IsStreamSendClosedForNewFrames(QuicStreamSendState sendState)
    {
        return sendState is QuicStreamSendState.DataRecvd
            or QuicStreamSendState.ResetSent
            or QuicStreamSendState.ResetRecvd;
    }

    private static bool IsPeerStreamFullyClosed(StreamState state)
    {
        if (state.HasReceivePart && !IsStreamReceiveClosed(state))
        {
            return false;
        }

        if (state.HasSendPart && !IsStreamSendClosed(state.SendState))
        {
            return false;
        }

        return true;
    }

    private ulong BuildLocalStreamIdValue(bool bidirectional, ulong streamIndex)
    {
        ulong initiatorBit = isServer ? 1UL : 0UL;
        ulong directionBit = bidirectional ? 0UL : UnidirectionalBit;
        return (streamIndex << StreamIdTypeBitCount) | initiatorBit | directionBit;
    }

    private void InsertReadableBytes(
        StreamState state,
        ulong offset,
        ReadOnlySpan<byte> data,
        ulong? finalOffset,
        ref QuicReceiveObservations observations)
    {
        if (data.Length == 0)
        {
            return;
        }

        if (offset < state.ReadOffset)
        {
            int trim = (int)(state.ReadOffset - offset);
            if (trim >= data.Length)
            {
                return;
            }

            offset = state.ReadOffset;
            data = data[trim..];
        }

        ulong currentOffset = offset;
        ulong endOffset = offset + (ulong)data.Length;
        int dataIndex = 0;
        int currentIndex = 0;
        int bufferedSegmentCount = GetBufferedSegmentCount(state);
        if (bufferedSegmentCount == 0)
        {
            AddBufferedSegment(
                state,
                CreateBufferedSegment(
                    currentOffset,
                    data,
                    dataIndex,
                    data.Length,
                    useContinuationBlock: false,
                    finalOffset,
                    ref observations));
            IncreaseBufferedReadableBytes(state, data.Length);
            return;
        }

        BufferedSegment lastSegment = GetBufferedSegment(state, bufferedSegmentCount - 1);
        if (TryAppendBufferedSegment(state, bufferedSegmentCount - 1, lastSegment, currentOffset, data, ref observations))
        {
            IncreaseBufferedReadableBytes(state, data.Length);
            return;
        }

        if (lastSegment.End <= currentOffset)
        {
            AddBufferedSegment(
                state,
                CreateBufferedSegment(
                    currentOffset,
                    data,
                    dataIndex,
                    data.Length,
                    useContinuationBlock: lastSegment.End == currentOffset,
                    finalOffset,
                    ref observations));
            IncreaseBufferedReadableBytes(state, data.Length);
            return;
        }

        BufferedSegment tailSegment = lastSegment;
        if (tailSegment.Offset <= currentOffset
            && currentOffset < tailSegment.End
            && tailSegment.End < endOffset)
        {
            int tailDataIndex = (int)(tailSegment.End - offset);
            int tailLength = (int)(endOffset - tailSegment.End);
            if (TryAppendBufferedSegment(
                    state,
                    bufferedSegmentCount - 1,
                    tailSegment,
                    tailSegment.End,
                    data.Slice(tailDataIndex, tailLength),
                    ref observations))
            {
                IncreaseBufferedReadableBytes(state, tailLength);
                return;
            }

            AddBufferedSegment(
                state,
                CreateBufferedSegment(
                    tailSegment.End,
                    data,
                    tailDataIndex,
                    tailLength,
                    useContinuationBlock: true,
                    finalOffset,
                    ref observations));
            IncreaseBufferedReadableBytes(state, tailLength);
            return;
        }

        List<BufferedSegment> updated = state.BufferedSegmentScratch ??= RentBufferedSegmentList(bufferedSegmentCount + 2);
        updated.Clear();
        int expectedUpdatedCount = bufferedSegmentCount + 2;
        if (updated.Capacity < expectedUpdatedCount)
        {
            updated.EnsureCapacity(expectedUpdatedCount);
        }

        while (currentIndex < bufferedSegmentCount && GetBufferedSegment(state, currentIndex).End <= currentOffset)
        {
            updated.Add(GetBufferedSegment(state, currentIndex++));
        }

        while (currentIndex < bufferedSegmentCount && currentOffset < endOffset)
        {
            BufferedSegment existing = GetBufferedSegment(state, currentIndex);
            if (existing.Offset > currentOffset)
            {
                ulong gapEnd = Math.Min(existing.Offset, endOffset);
                int gapLength = (int)(gapEnd - currentOffset);
                if (gapLength > 0)
                {
                    updated.Add(CreateBufferedSegment(
                        currentOffset,
                        data,
                        dataIndex,
                        gapLength,
                        useContinuationBlock: false,
                        finalOffset,
                        ref observations));
                    IncreaseBufferedReadableBytes(state, gapLength);
                    dataIndex += gapLength;
                    currentOffset += (ulong)gapLength;
                }
            }

            if (currentOffset >= endOffset)
            {
                break;
            }

            if (existing.End > currentOffset)
            {
                ulong skipEnd = Math.Min(existing.End, endOffset);
                if (skipEnd > currentOffset)
                {
                    dataIndex += (int)(skipEnd - currentOffset);
                    currentOffset = skipEnd;
                }
            }

            updated.Add(existing);
            currentIndex++;
        }

        if (currentOffset < endOffset)
        {
            int tailLength = (int)(endOffset - currentOffset);
            updated.Add(CreateBufferedSegment(
                currentOffset,
                data,
                dataIndex,
                tailLength,
                useContinuationBlock: false,
                finalOffset,
                ref observations));
            IncreaseBufferedReadableBytes(state, tailLength);
        }

        while (currentIndex < bufferedSegmentCount)
        {
            updated.Add(GetBufferedSegment(state, currentIndex++));
        }

        ReplaceBufferedSegments(state, updated);
    }

    private static int GetBufferedSegmentCount(StreamState state)
    {
        if (state.BufferedSegmentList is { } segments)
        {
            return segments.Count;
        }

        if (state.HasSecondInlineBufferedSegment)
        {
            return InlineBufferedSegmentCapacity;
        }

        return state.HasInlineBufferedSegment ? 1 : 0;
    }

    private static BufferedSegment GetBufferedSegment(StreamState state, int index)
    {
        if (state.BufferedSegmentList is { } segments)
        {
            return segments[index];
        }

        if (state.HasInlineBufferedSegment)
        {
            return index switch
            {
                0 => state.InlineBufferedSegment,
                1 when state.HasSecondInlineBufferedSegment => state.SecondInlineBufferedSegment,
                _ => throw new ArgumentOutOfRangeException(nameof(index)),
            };
        }

        throw new ArgumentOutOfRangeException(nameof(index));
    }

    private static void SetBufferedSegment(StreamState state, int index, BufferedSegment segment)
    {
        if (state.BufferedSegmentList is { } segments)
        {
            segments[index] = segment;
            return;
        }

        if (state.HasInlineBufferedSegment)
        {
            switch (index)
            {
                case 0:
                    state.InlineBufferedSegment = segment;
                    return;
                case 1 when state.HasSecondInlineBufferedSegment:
                    state.SecondInlineBufferedSegment = segment;
                    return;
            }
        }

        throw new ArgumentOutOfRangeException(nameof(index));
    }

    private static void AddBufferedSegment(StreamState state, BufferedSegment segment)
    {
        if (state.BufferedSegmentList is { } segments)
        {
            segments.Add(segment);
            return;
        }

        if (!state.HasInlineBufferedSegment)
        {
            state.InlineBufferedSegment = segment;
            state.HasInlineBufferedSegment = true;
            return;
        }

        if (!state.HasSecondInlineBufferedSegment)
        {
            state.SecondInlineBufferedSegment = segment;
            state.HasSecondInlineBufferedSegment = true;
            return;
        }

        List<BufferedSegment> promotedSegments;
        if (state.BufferedSegmentScratch is { } scratch)
        {
            state.BufferedSegmentScratch = null;
            scratch.Clear();
            scratch.EnsureCapacity(SpilledBufferedSegmentInitialCapacity);
            promotedSegments = scratch;
        }
        else
        {
            promotedSegments = RentBufferedSegmentList(SpilledBufferedSegmentInitialCapacity);
        }

        promotedSegments.Add(state.InlineBufferedSegment);
        promotedSegments.Add(state.SecondInlineBufferedSegment);
        promotedSegments.Add(segment);
        state.BufferedSegmentList = promotedSegments;
        state.InlineBufferedSegment = default;
        state.SecondInlineBufferedSegment = default;
        state.HasInlineBufferedSegment = false;
        state.HasSecondInlineBufferedSegment = false;
    }

    private bool TryAppendBufferedSegment(
        StreamState state,
        int index,
        BufferedSegment segment,
        ulong offset,
        ReadOnlySpan<byte> data,
        ref QuicReceiveObservations observations)
    {
        int appendOffset = segment.DataOffset + segment.Length;
        if (segment.End != offset
            || !segment.OwnsData
            || data.Length > segment.Data.Length - appendOffset)
        {
            return false;
        }

        data.CopyTo(segment.Data.AsSpan(appendOffset));
        SetBufferedSegment(state, index, segment with { Length = segment.Length + data.Length });
        observations.Copy(bufferCopyOperationObserver, data.Length, data.Length, segment.Data.Length, reused: true);
        return true;
    }

    private static void ReplaceBufferedSegments(StreamState state, List<BufferedSegment> segments)
    {
        List<BufferedSegment>? previousActiveSegments = state.BufferedSegmentList;
        state.BufferedSegmentList = null;
        state.InlineBufferedSegment = default;
        state.SecondInlineBufferedSegment = default;
        state.HasInlineBufferedSegment = false;
        state.HasSecondInlineBufferedSegment = false;

        switch (segments.Count)
        {
            case 0:
                break;
            case 1:
                state.InlineBufferedSegment = segments[0];
                state.HasInlineBufferedSegment = true;
                break;
            case InlineBufferedSegmentCapacity:
                state.InlineBufferedSegment = segments[0];
                state.SecondInlineBufferedSegment = segments[1];
                state.HasInlineBufferedSegment = true;
                state.HasSecondInlineBufferedSegment = true;
                break;
            default:
                previousActiveSegments?.Clear();
                state.BufferedSegmentList = segments;
                state.BufferedSegmentScratch = previousActiveSegments;
                return;
        }

        segments.Clear();
        if (previousActiveSegments is not null
            && previousActiveSegments.Capacity > segments.Capacity)
        {
            previousActiveSegments.Clear();
            state.BufferedSegmentScratch = previousActiveSegments;
            ReturnBufferedSegmentList(segments);
            return;
        }

        state.BufferedSegmentScratch = segments;
        if (previousActiveSegments is not null)
        {
            ReturnBufferedSegmentList(previousActiveSegments);
        }
    }

    private static void ClearBufferedSegmentStorage(StreamState state)
    {
        List<BufferedSegment>? activeSegments = state.BufferedSegmentList;
        List<BufferedSegment>? scratchSegments = state.BufferedSegmentScratch;
        state.BufferedSegmentList = null;
        state.BufferedSegmentScratch = null;
        state.InlineBufferedSegment = default;
        state.SecondInlineBufferedSegment = default;
        state.HasInlineBufferedSegment = false;
        state.HasSecondInlineBufferedSegment = false;

        if (activeSegments is not null)
        {
            ReturnBufferedSegmentList(activeSegments);
        }

        if (scratchSegments is not null && !ReferenceEquals(activeSegments, scratchSegments))
        {
            ReturnBufferedSegmentList(scratchSegments);
        }
    }

    private BufferedSegment CreateBufferedSegment(
        ulong offset,
        ReadOnlySpan<byte> data,
        int dataIndex,
        int length,
        bool useContinuationBlock,
        ulong? finalOffset,
        ref QuicReceiveObservations observations)
    {
        int receiveBlockSize = useContinuationBlock
            ? ContinuationStreamReceiveBlockSize
            : InitialStreamReceiveBlockSize;
        bool reachesFinalOffset = finalOffset.HasValue
            && offset + (ulong)length == finalOffset.Value;
        int minimumCapacity = !reachesFinalOffset
            && length >= StreamReceiveCoalescingThreshold
            && length < receiveBlockSize
                ? receiveBlockSize
                : length;
        byte[] segmentData = QuicBufferPool.RentBytes(
            minimumCapacity,
            QuicBufferPoolOwner.ReceiveSegment);
        data.Slice(dataIndex, length).CopyTo(segmentData);
        retainedReceiveBufferCount++;
        retainedReceiveBufferBytes += segmentData.Length;
        var lifetime = observations.Copy(bufferCopyOperationObserver, length, minimumCapacity, segmentData.Length);
        return new BufferedSegment(
            offset,
            segmentData,
            DataOffset: 0,
            Length: length,
            OwnsData: true,
            lifetime);
    }

    private void RemoveBufferedSegmentAt(StreamState state, int index, ref QuicReceiveObservations observations)
    {
        BufferedSegment segment = GetBufferedSegment(state, index);
        DecreaseRetainedReceiveBuffers(segment);
        segment.Release(ref observations);
        if (state.BufferedSegmentList is { } segments)
        {
            segments.RemoveAt(index);
            if (segments.Count <= InlineBufferedSegmentCapacity)
            {
                if (segments.Count >= 1)
                {
                    state.InlineBufferedSegment = segments[0];
                    state.HasInlineBufferedSegment = true;
                }

                if (segments.Count == InlineBufferedSegmentCapacity)
                {
                    state.SecondInlineBufferedSegment = segments[1];
                    state.HasSecondInlineBufferedSegment = true;
                }

                state.BufferedSegmentList = null;
                RetainBufferedSegmentScratch(state, segments);
            }

            return;
        }

        if (index == 0 && state.HasInlineBufferedSegment)
        {
            if (state.HasSecondInlineBufferedSegment)
            {
                state.InlineBufferedSegment = state.SecondInlineBufferedSegment;
                state.SecondInlineBufferedSegment = default;
                state.HasSecondInlineBufferedSegment = false;
            }
            else
            {
                state.InlineBufferedSegment = default;
                state.HasInlineBufferedSegment = false;
            }

            return;
        }

        if (index == 1 && state.HasSecondInlineBufferedSegment)
        {
            state.SecondInlineBufferedSegment = default;
            state.HasSecondInlineBufferedSegment = false;
            return;
        }

        throw new ArgumentOutOfRangeException(nameof(index));
    }

    private static void RetainBufferedSegmentScratch(StreamState state, List<BufferedSegment> candidate)
    {
        candidate.Clear();
        if (ReferenceEquals(state.BufferedSegmentScratch, candidate))
        {
            return;
        }

        if (state.BufferedSegmentScratch is null
            || candidate.Capacity > state.BufferedSegmentScratch.Capacity)
        {
            if (state.BufferedSegmentScratch is { } previousScratch)
            {
                ReturnBufferedSegmentList(previousScratch);
            }

            state.BufferedSegmentScratch = candidate;
            return;
        }

        ReturnBufferedSegmentList(candidate);
    }

    private static List<BufferedSegment> RentBufferedSegmentList(int minimumCapacity)
    {
        List<BufferedSegment>? segments = cachedBufferedSegmentList;
        if (segments is not null)
        {
            cachedBufferedSegmentList = secondaryCachedBufferedSegmentList;
            secondaryCachedBufferedSegmentList = null;
            segments.EnsureCapacity(minimumCapacity);
            return segments;
        }

        return new List<BufferedSegment>(minimumCapacity);
    }

    private static void ReturnBufferedSegmentList(List<BufferedSegment> segments)
    {
        segments.Clear();
        if (segments.Capacity > MaximumCachedBufferedSegmentCapacity)
        {
            return;
        }

        if (ReferenceEquals(cachedBufferedSegmentList, segments)
            || ReferenceEquals(secondaryCachedBufferedSegmentList, segments))
        {
            return;
        }

        if (cachedBufferedSegmentList is null)
        {
            cachedBufferedSegmentList = segments;
            return;
        }

        if (secondaryCachedBufferedSegmentList is null)
        {
            if (segments.Capacity > cachedBufferedSegmentList.Capacity)
            {
                secondaryCachedBufferedSegmentList = cachedBufferedSegmentList;
                cachedBufferedSegmentList = segments;
            }
            else
            {
                secondaryCachedBufferedSegmentList = segments;
            }

            return;
        }

        if (segments.Capacity > cachedBufferedSegmentList.Capacity)
        {
            secondaryCachedBufferedSegmentList = cachedBufferedSegmentList;
            cachedBufferedSegmentList = segments;
        }
        else if (segments.Capacity > secondaryCachedBufferedSegmentList.Capacity)
        {
            secondaryCachedBufferedSegmentList = segments;
        }
    }

    private static void ReleaseBufferedSegmentScratch(StreamState state)
    {
        if (state.BufferedSegmentScratch is not { } scratch)
        {
            return;
        }

        state.BufferedSegmentScratch = null;
        ReturnBufferedSegmentList(scratch);
    }

    private void ReleaseBufferedSegments(StreamState state, ref QuicReceiveObservations observations)
    {
        int count = GetBufferedSegmentCount(state);
        for (int index = 0; index < count; index++)
        {
            BufferedSegment segment = GetBufferedSegment(state, index);
            DecreaseRetainedReceiveBuffers(segment);
            segment.Release(ref observations);
        }

        ClearBufferedSegmentStorage(state);
    }

    private void IncreaseBufferedReadableBytes(StreamState state, int count)
    {
        if (count <= 0)
        {
            return;
        }

        if (state.BufferedReadableBytes == 0)
        {
            bufferedReadableStreamCount++;
        }

        state.BufferedReadableBytes += count;
        bufferedReadableBytes += count;
    }

    private void DecreaseBufferedReadableBytes(StreamState state, int count)
    {
        if (count <= 0)
        {
            return;
        }

        state.BufferedReadableBytes -= count;
        bufferedReadableBytes -= count;
        if (state.BufferedReadableBytes == 0)
        {
            bufferedReadableStreamCount--;
        }
    }

    private void DecreaseRetainedReceiveBuffers(BufferedSegment segment)
    {
        if (!segment.OwnsData)
        {
            return;
        }

        retainedReceiveBufferCount--;
        retainedReceiveBufferBytes -= segment.Data.Length;
    }

    private static bool HasContiguousReadableBytes(StreamState state)
    {
        return GetBufferedSegmentCount(state) > 0
            && GetBufferedSegment(state, 0).Offset <= state.ReadOffset
            && GetBufferedSegment(state, 0).End > state.ReadOffset;
    }

    // Publish only the facts read by application snapshots. The range set
    // and undo information remain private to the protocol sender.
    private sealed record SendProgress(QuicStreamSendState State, ulong? FinalSize, ulong UniqueBytes);

    private sealed class StreamState(
        QuicStreamType streamType,
        bool hasSendPart,
        bool hasReceivePart,
        QuicStreamSendState sendState,
        QuicStreamReceiveState receiveState,
        ulong sendLimit,
        ulong receiveLimit,
        int priority)
    {
        public QuicStreamType StreamType { get; } = streamType;
        public bool HasSendPart { get; } = hasSendPart;
        public bool HasReceivePart { get; } = hasReceivePart;
        private SendProgress progress = new(sendState, null, 0);
        public QuicStreamWriteDelivery? WriteDelivery;

        public SendProgress Progress => Volatile.Read(ref progress);

        public QuicStreamSendState SendState => Progress.State;
        public ulong? SendFinalSize => Progress.FinalSize;

        public void PublishSend(QuicStreamSendState next, ulong? finalSize)
        {
            var before = Progress;
            if (before.State != next || before.FinalSize != finalSize || before.UniqueBytes != SentRanges.TotalLength)
            {
                Volatile.Write(ref progress, new(next, finalSize, SentRanges.TotalLength));
            }
        }

        public volatile QuicStreamReceiveState ReceiveState = receiveState;
        public ulong SendLimit { get; set; } = sendLimit;
        public ulong ReceiveLimit { get; set; } = receiveLimit;
        public ulong ReceiveCreditUpdateThreshold { get; set; } = GetReceiveCreditUpdateThreshold(receiveLimit);
        public ulong ConsumedBytesPendingCredit { get; set; }
        public int Priority = priority;
        public ulong? ReceiveFinalSize { get; set; }
        public ulong AccountedBytes { get; set; }
        public ulong ReadOffset { get; set; }
        public int BufferedReadableBytes { get; set; }
        public ulong HighestSentOffset { get; set; }
        public ulong HighestReceivedOffset { get; set; }
        public ulong ReceiveAbortErrorCode { get; set; }
        public bool HasReceiveAbortErrorCode { get; set; }
        public ulong SendAbortErrorCode { get; set; }
        public bool HasSendAbortErrorCode { get; set; }
        public bool LocalStopSendingFrameSent { get; set; }
        public bool DeliveredStopReported { get; set; }
        public bool ReadAbandoned { get; set; }
        public volatile bool AbandonedReadSettled;
        public bool PeerCapacityReleaseReported { get; set; }
        public bool PeerAcceptQueued { get; set; }
        public bool ApplicationReleased { get; set; }
        public QuicByteRangeSet AcknowledgedRanges;
        public bool FinAcknowledged { get; set; }
        public QuicByteRangeSet SentRanges = new();
        public QuicByteRangeSet ReceivedRanges = new();
        public BufferedSegment InlineBufferedSegment { get; set; }
        public BufferedSegment SecondInlineBufferedSegment { get; set; }
        public bool HasInlineBufferedSegment { get; set; }
        public bool HasSecondInlineBufferedSegment { get; set; }
        public List<BufferedSegment>? BufferedSegmentList { get; set; }
        public List<BufferedSegment>? BufferedSegmentScratch { get; set; }
        public bool ReceivedZeroRttData { get; set; }
        public bool ReceivedOneRttData { get; set; }
    }

    private readonly record struct BufferedSegment(
        ulong Offset,
        byte[] Data,
        int DataOffset,
        int Length,
        bool OwnsData,
        QuicReceiveObservations.Lifetime? Lifetime)
    {
        public BufferedSegment(ulong offset, byte[] data)
            : this(
                offset,
                data,
                0,
                data.Length,
                OwnsData: false,
                Lifetime: null)
        {
        }

        public ulong End => Offset + (ulong)Length;

        public ReadOnlySpan<byte> DataSpan => Data.AsSpan(DataOffset, Length);

        public BufferedSegment Slice(int bytesConsumed)
        {
            return new BufferedSegment(
                Offset + (ulong)bytesConsumed,
                Data,
                DataOffset + bytesConsumed,
                Length - bytesConsumed,
                OwnsData,
                Lifetime);
        }

        public void Release(ref QuicReceiveObservations observations)
        {
            if (OwnsData)
            {
                QuicBufferPool.ReturnBytes(Data);
                if (Lifetime is not null)
                {
                    observations.Add(Lifetime);
                }
            }
        }
    }
}

internal readonly record struct QuicConnectionStreamSendStateSnapshot(
    ulong StreamId,
    ulong ConnectionUniqueBytesSent,
    QuicStreamSendState SendState,
    ulong? SendFinalSize,
    ulong HighestSentOffset,
    QuicByteRangeSetSnapshot SentRanges);

internal readonly record struct QuicPeerStreamCapacityStateSnapshot(
    ulong IncomingBidirectionalLimit,
    ulong IncomingUnidirectionalLimit,
    long TrackedBidirectional,
    long TrackedUnidirectional,
    long ReleaseReportedBidirectional,
    long ReleaseReportedUnidirectional,
    long FullyClosedUnreleasedBidirectional,
    long FullyClosedUnreleasedUnidirectional,
    long ReceiveOpenUnreleasedBidirectional,
    long ReceiveOpenUnreleasedUnidirectional,
    long SendOpenUnreleasedBidirectional,
    long SendOpenUnreleasedUnidirectional,
    int MaterializedPeerStreams);

internal readonly record struct QuicConnectionStreamWritePreparation(
    ulong WriteOffset,
    QuicConnectionStreamSendStateSnapshot SendStateBeforeWrite,
    int ReservedLength);

internal enum QuicConnectionStreamWritePreparationStatus
{
    Reserved,
    Unavailable,
    NotWritable,
    Completed,
    Blocked,
    Error,
}
