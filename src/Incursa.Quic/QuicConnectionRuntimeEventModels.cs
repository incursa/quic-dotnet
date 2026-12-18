// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

internal enum QuicConnectionEventKind
{
    PacketReceived = 0,
    TimerExpired = 1,
    PeerHandshakeTranscriptCompleted = 2,
    LocalCloseRequested = 3,
    ConnectionCloseFrameReceived = 4,
    AcceptedStatelessReset = 5,
    PathValidationSucceeded = 6,
    PathValidationFailed = 7,
    StreamAction = 8,
    TransportParametersCommitted = 9,
    ConnectionIdIssued = 10,
    ConnectionIdRetired = 11,
    ConnectionIdAcknowledged = 12,
    TlsStateUpdated = 13,
    CryptoFrameReceived = 14,
    HandshakeBootstrapRequested = 15,
    RetryReceived = 16,
    VersionNegotiationReceived = 17,
    FlowControlCreditUpdated = 18,
    IcmpMaximumDatagramSizeReduction = 19,
    DatagramSendRequested = 20,
    CertificatePolicyCompleted = 21,
    LocalDatagramSizeRejected = 22,
}

internal enum QuicConnectionEffectKind
{
    SendDatagram = 0,
    ArmTimer = 1,
    CancelTimer = 2,
    PromoteActivePath = 3,
    UpdateEndpointBindings = 4,
    RegisterStatelessResetToken = 5,
    RetireStatelessResetToken = 6,
    NotifyStreamsOfTerminalState = 7,
    DiscardConnectionState = 8,
    EmitDiagnostic = 9,
    RegisterConnectionIdRoute = 10,
    RetireConnectionIdRoute = 11,
    UpdateMaxUdpPayloadSize = 12,
    DeliverDatagram = 13,
    EvaluateCertificatePolicy = 14,
    StreamCapacityIncreased = 15,
}

internal enum QuicConnectionStreamActionKind
{
    Open = 0,
    Write = 1,
    Finish = 2,
    StopSending = 3,
    Reset = 4,
    Abort = 5,
    ReleaseCapacity = 6,
}

internal abstract record QuicConnectionEvent(QuicConnectionEventKind Kind, long ObservedAtTicks);

// CONTEXT: Packet-received events may own a pooled datagram buffer or just reference a borrowed slice.
// The release method stays separate so the shard can dispose pooled storage after processing without
// forcing every event to copy its datagram up front.
// SEE: code:src/Incursa.Quic/QuicConnectionRuntimeEventModels.cs#QuicConnectionPacketReceivedEvent
// SEE: code:src/Incursa.Quic/QuicConnectionRuntimeEventModels.cs#WithBorrowedDatagramSlice
internal sealed record QuicConnectionPacketReceivedEvent(
    long ObservedAtTicks,
    QuicConnectionPathIdentity PathIdentity,
    ReadOnlyMemory<byte> Datagram,
    ulong? RoutedLocallyIssuedConnectionId = null,
    QuicEcnCounts? EcnCounts = null,
    byte[]? OwnedDatagramBuffer = null,
    QuicReceiveBufferOwnership OwnedDatagramBufferOwnership = default)
    : QuicConnectionEvent(QuicConnectionEventKind.PacketReceived, ObservedAtTicks)
{
    private byte[]? ownedDatagramBuffer = OwnedDatagramBuffer;

    internal QuicConnectionPacketReceivedEvent WithBorrowedDatagramSlice(ReadOnlyMemory<byte> datagram)
    {
        return new QuicConnectionPacketReceivedEvent(
            ObservedAtTicks,
            PathIdentity,
            datagram,
            RoutedLocallyIssuedConnectionId,
            EcnCounts);
    }

    internal void ReleaseOwnedDatagramBuffer()
    {
        byte[]? buffer = Interlocked.Exchange(ref ownedDatagramBuffer, null);
        if (buffer is not null)
        {
            if (OwnedDatagramBufferOwnership.Pool is { } pool)
            {
                pool.Return(buffer, OwnedDatagramBufferOwnership);
            }
            else
            {
                QuicBufferPool.ReturnBytes(buffer);
            }
        }
    }
}

internal readonly record struct QuicConnectionPacketReceivedContext(
    long ObservedAtTicks,
    QuicConnectionPathIdentity PathIdentity,
    ReadOnlyMemory<byte> Datagram,
    ulong? RoutedLocallyIssuedConnectionId = null,
    QuicEcnCounts? EcnCounts = null)
{
    internal QuicConnectionPacketReceivedContext(QuicConnectionPacketReceivedEvent packetReceivedEvent)
        : this(
            packetReceivedEvent.ObservedAtTicks,
            packetReceivedEvent.PathIdentity,
            packetReceivedEvent.Datagram,
            packetReceivedEvent.RoutedLocallyIssuedConnectionId,
            packetReceivedEvent.EcnCounts)
    {
    }

    internal QuicConnectionPacketReceivedContext WithBorrowedDatagramSlice(ReadOnlyMemory<byte> datagram)
    {
        return new QuicConnectionPacketReceivedContext(
            ObservedAtTicks,
            PathIdentity,
            datagram,
            RoutedLocallyIssuedConnectionId,
            EcnCounts);
    }
}

internal sealed record QuicConnectionTimerExpiredEvent(
    long ObservedAtTicks,
    QuicConnectionTimerKind TimerKind,
    ulong Generation)
    : QuicConnectionEvent(QuicConnectionEventKind.TimerExpired, ObservedAtTicks);

internal sealed record QuicConnectionPeerHandshakeTranscriptCompletedEvent(long ObservedAtTicks)
    : QuicConnectionEvent(QuicConnectionEventKind.PeerHandshakeTranscriptCompleted, ObservedAtTicks);

internal sealed record QuicConnectionHandshakeBootstrapRequestedEvent(
    long ObservedAtTicks,
    QuicTransportParameters? LocalTransportParameters,
    ReadOnlyMemory<byte> InitialAddressValidationToken = default)
    : QuicConnectionEvent(QuicConnectionEventKind.HandshakeBootstrapRequested, ObservedAtTicks);

internal sealed record QuicConnectionRetryReceivedEvent(
    long ObservedAtTicks,
    ReadOnlyMemory<byte> RetrySourceConnectionId,
    ReadOnlyMemory<byte> RetryToken,
    ReadOnlyMemory<byte> Datagram = default)
    : QuicConnectionEvent(QuicConnectionEventKind.RetryReceived, ObservedAtTicks);

internal sealed record QuicConnectionVersionNegotiationReceivedEvent(
    long ObservedAtTicks,
    ReadOnlyMemory<byte> Datagram)
    : QuicConnectionEvent(QuicConnectionEventKind.VersionNegotiationReceived, ObservedAtTicks);

internal sealed record QuicConnectionLocalDatagramSizeRejectedEvent(
    long ObservedAtTicks,
    QuicConnectionPathIdentity PathIdentity,
    int DatagramLength)
    : QuicConnectionEvent(QuicConnectionEventKind.LocalDatagramSizeRejected, ObservedAtTicks);

internal sealed record QuicConnectionIcmpMaximumDatagramSizeReductionEvent(
    long ObservedAtTicks,
    QuicConnectionPathIdentity PathIdentity,
    ReadOnlyMemory<byte> QuotedPacket,
    ulong MaximumDatagramSizeBytes)
    : QuicConnectionEvent(QuicConnectionEventKind.IcmpMaximumDatagramSizeReduction, ObservedAtTicks);

internal sealed record QuicConnectionFlowControlCreditUpdatedEvent(
    long ObservedAtTicks,
    QuicMaxDataFrame? MaxDataFrame = null,
    QuicMaxStreamDataFrame? MaxStreamDataFrame = null)
    : QuicConnectionEvent(QuicConnectionEventKind.FlowControlCreditUpdated, ObservedAtTicks);

internal sealed record QuicConnectionLocalCloseRequestedEvent(
    long ObservedAtTicks,
    QuicConnectionCloseMetadata Close)
    : QuicConnectionEvent(QuicConnectionEventKind.LocalCloseRequested, ObservedAtTicks)
{
    public TaskCompletionSource? DispatchCompletion { get; init; }
}

internal sealed record QuicConnectionConnectionCloseFrameReceivedEvent(
    long ObservedAtTicks,
    QuicConnectionCloseMetadata Close)
    : QuicConnectionEvent(QuicConnectionEventKind.ConnectionCloseFrameReceived, ObservedAtTicks);

internal sealed record QuicConnectionAcceptedStatelessResetEvent(
    long ObservedAtTicks,
    QuicConnectionPathIdentity PathIdentity,
    ulong ConnectionId)
    : QuicConnectionEvent(QuicConnectionEventKind.AcceptedStatelessReset, ObservedAtTicks);

internal sealed record QuicConnectionPathValidationSucceededEvent(
    long ObservedAtTicks,
    QuicConnectionPathIdentity PathIdentity)
    : QuicConnectionEvent(QuicConnectionEventKind.PathValidationSucceeded, ObservedAtTicks);

internal sealed record QuicConnectionPathValidationFailedEvent(
    long ObservedAtTicks,
    QuicConnectionPathIdentity PathIdentity,
    bool IsAbandoned)
    : QuicConnectionEvent(QuicConnectionEventKind.PathValidationFailed, ObservedAtTicks);

internal sealed record QuicConnectionStreamActionEvent(
    long ObservedAtTicks,
    long RequestId,
    QuicConnectionStreamActionKind ActionKind,
    QuicStreamType? StreamType = null,
    ulong? StreamId = null,
    ReadOnlyMemory<byte> StreamData = default,
    ReadOnlyMemory<byte> StreamDataSuffix = default,
    ulong? ApplicationErrorCode = null)
    : QuicConnectionEvent(QuicConnectionEventKind.StreamAction, ObservedAtTicks);

internal sealed record QuicConnectionDatagramSendRequestedEvent(
    long ObservedAtTicks,
    long RequestId,
    ReadOnlyMemory<byte> DatagramData)
    : QuicConnectionEvent(QuicConnectionEventKind.DatagramSendRequested, ObservedAtTicks);

internal sealed record QuicConnectionTransportParametersCommittedEvent(
    long ObservedAtTicks,
    QuicConnectionTransportState TransportFlags,
    ulong? LocalMaxIdleTimeoutMicros = null,
    ulong? PeerMaxIdleTimeoutMicros = null,
    ulong? CurrentProbeTimeoutMicros = null)
    : QuicConnectionEvent(QuicConnectionEventKind.TransportParametersCommitted, ObservedAtTicks);

internal sealed record QuicConnectionConnectionIdIssuedEvent(
    long ObservedAtTicks,
    ulong ConnectionId,
    ReadOnlyMemory<byte> StatelessResetToken,
    ReadOnlyMemory<byte> ConnectionIdBytes = default)
    : QuicConnectionEvent(QuicConnectionEventKind.ConnectionIdIssued, ObservedAtTicks);

internal sealed record QuicConnectionConnectionIdRetiredEvent(
    long ObservedAtTicks,
    ulong ConnectionId)
    : QuicConnectionEvent(QuicConnectionEventKind.ConnectionIdRetired, ObservedAtTicks);

internal sealed record QuicConnectionConnectionIdAcknowledgedEvent(
    long ObservedAtTicks,
    ulong ConnectionId)
    : QuicConnectionEvent(QuicConnectionEventKind.ConnectionIdAcknowledged, ObservedAtTicks);

internal sealed record QuicConnectionTlsStateUpdatedEvent(
    long ObservedAtTicks,
    QuicTlsStateUpdate Update)
    : QuicConnectionEvent(QuicConnectionEventKind.TlsStateUpdated, ObservedAtTicks);

internal sealed record QuicConnectionCryptoFrameReceivedEvent(
    long ObservedAtTicks,
    QuicTlsEncryptionLevel EncryptionLevel,
    ulong Offset,
    ReadOnlyMemory<byte> CryptoData)
    : QuicConnectionEvent(QuicConnectionEventKind.CryptoFrameReceived, ObservedAtTicks);

internal abstract record QuicConnectionEffect(QuicConnectionEffectKind Kind);

internal sealed record QuicPendingPeerClose(
    QuicConnectionCloseMetadata Close,
    QuicConnectionSendDatagramEffect Reply);

internal sealed record QuicConnectionSendDatagramEffect(
    QuicConnectionPathIdentity PathIdentity,
    ReadOnlyMemory<byte> Datagram,
    QuicEcnMarking EcnMarking = QuicEcnMarking.NotEct)
    : QuicConnectionEffect(QuicConnectionEffectKind.SendDatagram);

internal readonly record struct QuicConnectionSendDatagramUpdate(
    QuicConnectionPathIdentity PathIdentity,
    ReadOnlyMemory<byte> Datagram,
    QuicEcnMarking EcnMarking,
    byte[]? DatagramOwner = null,
    QuicBufferCopyLifetimeToken DatagramOwnerLifetimeToken = default,
    IQuicBufferCopyOperationObserver? BufferCopyOperationObserver = null)
{
    internal QuicConnectionSendDatagramEffect ToEffect()
        => new(PathIdentity, Datagram, EcnMarking);

    internal void ReleaseDatagramOwner(
        QuicBufferReleaseReason reason =
            QuicBufferReleaseReason.Completed)
    {
        byte[]? owner = DatagramOwner;
        if (owner is null)
        {
            return;
        }

        QuicBufferPool.ReturnBytes(owner);
        if (BufferCopyOperationObserver is null
            || DatagramOwnerLifetimeToken.IsEmpty)
        {
            return;
        }

        try
        {
            QuicBufferCopyLifetimeToken lifetimeToken =
                DatagramOwnerLifetimeToken;
            BufferCopyOperationObserver.ObserveBufferRelease(
                in lifetimeToken,
                reason,
                owner.Length);
        }
        catch (Exception)
        {
            // Endpoint evidence follows the authoritative pool return and
            // cannot change send progress or ownership.
        }
    }
}

internal delegate void QuicConnectionSendDatagramBatchObserver(
    QuicConnectionHandle handle,
    ReadOnlySpan<QuicConnectionSendDatagramUpdate> updates);

internal delegate void QuicConnectionRuntimeSendDatagramBatchObserver(
    QuicConnectionHandle handle,
    int shardIndex,
    ReadOnlySpan<QuicConnectionSendDatagramUpdate> updates);

internal sealed record QuicConnectionHostedSendDatagramMarkerEffect : QuicConnectionEffect
{
    private QuicConnectionHostedSendDatagramMarkerEffect()
        : base(QuicConnectionEffectKind.SendDatagram)
    {
    }

    internal static QuicConnectionHostedSendDatagramMarkerEffect Instance { get; } = new();
}

internal sealed record QuicConnectionDeliverDatagramEffect(
    QuicConnectionPathIdentity PathIdentity,
    ReadOnlyMemory<byte> Datagram,
    byte FrameType)
    : QuicConnectionEffect(QuicConnectionEffectKind.DeliverDatagram);

internal sealed record QuicConnectionArmTimerEffect(
    QuicConnectionTimerKind TimerKind,
    ulong Generation,
    QuicConnectionTimerPriority Priority)
    : QuicConnectionEffect(QuicConnectionEffectKind.ArmTimer);

internal sealed record QuicConnectionCancelTimerEffect(
    QuicConnectionTimerKind TimerKind,
    ulong Generation)
    : QuicConnectionEffect(QuicConnectionEffectKind.CancelTimer);

internal readonly record struct QuicConnectionTimerUpdate(
    QuicConnectionTimerKind TimerKind,
    ulong Generation,
    QuicConnectionTimerPriority? Priority)
{
    internal QuicConnectionEffect ToEffect()
    {
        return Priority is QuicConnectionTimerPriority priority
            ? new QuicConnectionArmTimerEffect(TimerKind, Generation, priority)
            : new QuicConnectionCancelTimerEffect(TimerKind, Generation);
    }
}

internal sealed record QuicConnectionPromoteActivePathEffect(
    QuicConnectionPathIdentity PathIdentity,
    bool RestoreSavedState = false)
    : QuicConnectionEffect(QuicConnectionEffectKind.PromoteActivePath);

internal sealed record QuicConnectionUpdateEndpointBindingsEffect(
    QuicConnectionPathIdentity PathIdentity)
    : QuicConnectionEffect(QuicConnectionEffectKind.UpdateEndpointBindings);

internal sealed record QuicConnectionRegisterStatelessResetTokenEffect(
    ulong ConnectionId,
    ReadOnlyMemory<byte> Token)
    : QuicConnectionEffect(QuicConnectionEffectKind.RegisterStatelessResetToken);

internal sealed record QuicConnectionRetireStatelessResetTokenEffect(ulong ConnectionId)
    : QuicConnectionEffect(QuicConnectionEffectKind.RetireStatelessResetToken);

internal sealed record QuicConnectionRegisterConnectionIdRouteEffect(
    ulong ConnectionId,
    ReadOnlyMemory<byte> ConnectionIdBytes)
    : QuicConnectionEffect(QuicConnectionEffectKind.RegisterConnectionIdRoute);

internal sealed record QuicConnectionRetireConnectionIdRouteEffect(
    ulong ConnectionId,
    ReadOnlyMemory<byte> ConnectionIdBytes)
    : QuicConnectionEffect(QuicConnectionEffectKind.RetireConnectionIdRoute);

internal sealed record QuicConnectionUpdateMaxUdpPayloadSizeEffect(ulong MaxUdpPayloadSize)
    : QuicConnectionEffect(QuicConnectionEffectKind.UpdateMaxUdpPayloadSize);

internal sealed record QuicConnectionNotifyStreamsOfTerminalStateEffect(
    QuicConnectionTerminalState TerminalState)
    : QuicConnectionEffect(QuicConnectionEffectKind.NotifyStreamsOfTerminalState);

internal sealed record QuicConnectionDiscardConnectionStateEffect(
    QuicConnectionTerminalState? TerminalState = null)
    : QuicConnectionEffect(QuicConnectionEffectKind.DiscardConnectionState);

internal sealed record QuicConnectionStreamCapacityEffect(
    Action<int, int> Observer,
    int BidirectionalIncrement,
    int UnidirectionalIncrement)
    : QuicConnectionEffect(QuicConnectionEffectKind.StreamCapacityIncreased)
{
    internal void Dispatch()
    {
        ThreadPool.UnsafeQueueUserWorkItem(static notification =>
        {
            try
            {
                notification.Observer(notification.BidirectionalIncrement, notification.UnidirectionalIncrement);
            }
            catch (Exception)
            {
                // Application observer failures cannot invalidate the peer's committed limits.
            }
        }, this, preferLocal: false);
    }
}

internal sealed record QuicConnectionEmitDiagnosticEffect(QuicDiagnosticEvent Diagnostic)
    : QuicConnectionEffect(QuicConnectionEffectKind.EmitDiagnostic);

internal struct QuicConnectionEffectAccumulator
{
    private const int InlineEffectCapacity = 8;
    private const int FirstInlineEffectIndex = 0;
    private const int SecondInlineEffectIndex = 1;
    private const int ThirdInlineEffectIndex = 2;
    private const int FourthInlineEffectIndex = 3;
    private const int FifthInlineEffectIndex = 4;
    private const int SixthInlineEffectIndex = 5;
    private const int SeventhInlineEffectIndex = 6;
    private const int EighthInlineEffectIndex = 7;
    private const int OverflowEffectListCapacity = InlineEffectCapacity * 2;

    private int effectCount;
    private QuicConnectionEffect? effect0;
    private QuicConnectionEffect? effect1;
    private QuicConnectionEffect? effect2;
    private QuicConnectionEffect? effect3;
    private QuicConnectionEffect? effect4;
    private QuicConnectionEffect? effect5;
    private QuicConnectionEffect? effect6;
    private QuicConnectionEffect? effect7;
    private List<QuicConnectionEffect>? effectList;

    private QuicConnectionEffectAccumulator(List<QuicConnectionEffect> effectList)
    {
        effectCount = 0;
        effect0 = null;
        effect1 = null;
        effect2 = null;
        effect3 = null;
        effect4 = null;
        effect5 = null;
        effect6 = null;
        effect7 = null;
        this.effectList = effectList;
    }

    internal static QuicConnectionEffectAccumulator FromList(List<QuicConnectionEffect> effectList)
    {
        return new QuicConnectionEffectAccumulator(effectList);
    }

    internal bool HasEffects => Count > 0;

    internal QuicPendingPeerClose? PendingPeerClose { get; set; }

    internal void CancelPendingSends()
    {
        // The shard releases unconsumed hosted buffers at the end of the turn.
        if (effectList is not null)
        {
            effectList.RemoveAll(static effect => effect is QuicConnectionSendDatagramEffect
                or QuicConnectionHostedSendDatagramMarkerEffect);
            return;
        }

        QuicConnectionEffectAccumulator retained = default;
        for (int index = 0; index < effectCount; index++)
        {
            QuicConnectionEffect effect = GetEffect(index);
            if (effect is not (QuicConnectionSendDatagramEffect or QuicConnectionHostedSendDatagramMarkerEffect))
            {
                retained.Add(effect);
            }
        }

        this = retained;
    }

    internal int Count => effectList?.Count ?? effectCount;

    internal void Add(QuicConnectionEffect effect)
    {
        if (effectList is not null)
        {
            effectList.Add(effect);
            return;
        }

        switch (effectCount)
        {
            case FirstInlineEffectIndex:
                effect0 = effect;
                effectCount = SecondInlineEffectIndex;
                return;
            case SecondInlineEffectIndex:
                effect1 = effect;
                effectCount = ThirdInlineEffectIndex;
                return;
            case ThirdInlineEffectIndex:
                effect2 = effect;
                effectCount = FourthInlineEffectIndex;
                return;
            case FourthInlineEffectIndex:
                effect3 = effect;
                effectCount = FifthInlineEffectIndex;
                return;
            case FifthInlineEffectIndex:
                effect4 = effect;
                effectCount = SixthInlineEffectIndex;
                return;
            case SixthInlineEffectIndex:
                effect5 = effect;
                effectCount = SeventhInlineEffectIndex;
                return;
            case SeventhInlineEffectIndex:
                effect6 = effect;
                effectCount = EighthInlineEffectIndex;
                return;
            case EighthInlineEffectIndex:
                effect7 = effect;
                effectCount = InlineEffectCapacity;
                return;
        }

        effectList = new List<QuicConnectionEffect>(capacity: OverflowEffectListCapacity)
        {
            effect0!,
            effect1!,
            effect2!,
            effect3!,
            effect4!,
            effect5!,
            effect6!,
            effect7!,
            effect,
        };
        effectCount = 0;
        effect0 = null;
        effect1 = null;
        effect2 = null;
        effect3 = null;
        effect4 = null;
        effect5 = null;
        effect6 = null;
        effect7 = null;
    }

    internal QuicConnectionEffect GetEffect(int index)
    {
        if (effectList is not null)
        {
            return effectList[index];
        }

        if ((uint)index >= (uint)effectCount)
        {
            throw new ArgumentOutOfRangeException(nameof(index));
        }

        return index switch
        {
            FirstInlineEffectIndex => effect0!,
            SecondInlineEffectIndex => effect1!,
            ThirdInlineEffectIndex => effect2!,
            FourthInlineEffectIndex => effect3!,
            FifthInlineEffectIndex => effect4!,
            SixthInlineEffectIndex => effect5!,
            SeventhInlineEffectIndex => effect6!,
            _ => effect7!,
        };
    }

    internal QuicConnectionEffect[] ToArray()
    {
        if (effectList is not null)
        {
            return effectList.ToArray();
        }

        if (effectCount == 0)
        {
            return Array.Empty<QuicConnectionEffect>();
        }

        QuicConnectionEffect[] effects = new QuicConnectionEffect[effectCount];
        CopyInlineEffectsTo(effects);
        return effects;
    }

    internal List<QuicConnectionEffect>? ToList()
    {
        if (effectList is not null)
        {
            return effectList;
        }

        if (effectCount == 0)
        {
            return null;
        }

        List<QuicConnectionEffect> effects = new(effectCount);
        for (int index = 0; index < effectCount; index++)
        {
            effects.Add(GetEffect(index));
        }

        return effects;
    }

    private void CopyInlineEffectsTo(QuicConnectionEffect[] effects)
    {
        effects[FirstInlineEffectIndex] = effect0!;
        if (effectCount > SecondInlineEffectIndex)
        {
            effects[SecondInlineEffectIndex] = effect1!;
        }

        if (effectCount > ThirdInlineEffectIndex)
        {
            effects[ThirdInlineEffectIndex] = effect2!;
        }

        if (effectCount > FourthInlineEffectIndex)
        {
            effects[FourthInlineEffectIndex] = effect3!;
        }

        if (effectCount > FifthInlineEffectIndex)
        {
            effects[FifthInlineEffectIndex] = effect4!;
        }

        if (effectCount > SixthInlineEffectIndex)
        {
            effects[SixthInlineEffectIndex] = effect5!;
        }

        if (effectCount > SeventhInlineEffectIndex)
        {
            effects[SeventhInlineEffectIndex] = effect6!;
        }

        if (effectCount > EighthInlineEffectIndex)
        {
            effects[EighthInlineEffectIndex] = effect7!;
        }
    }
}

internal readonly struct QuicConnectionTransitionResult
{
    private readonly QuicConnectionEffect[]? effects;
    private readonly QuicConnectionEffectAccumulator effectAccumulator;

    public QuicConnectionTransitionResult(
        ulong Sequence,
        long ObservedAtTicks,
        QuicConnectionEventKind EventKind,
        QuicConnectionPhase PreviousPhase,
        QuicConnectionPhase CurrentPhase,
        bool StateChanged,
        QuicConnectionEffect[] Effects)
    {
        this.Sequence = Sequence;
        this.ObservedAtTicks = ObservedAtTicks;
        this.EventKind = EventKind;
        this.PreviousPhase = PreviousPhase;
        this.CurrentPhase = CurrentPhase;
        this.StateChanged = StateChanged;
        this.effects = Effects ?? Array.Empty<QuicConnectionEffect>();
        effectAccumulator = default;
    }

    internal QuicConnectionTransitionResult(
        ulong Sequence,
        long ObservedAtTicks,
        QuicConnectionEventKind EventKind,
        QuicConnectionPhase PreviousPhase,
        QuicConnectionPhase CurrentPhase,
        bool StateChanged,
        QuicConnectionEffectAccumulator EffectAccumulator)
    {
        this.Sequence = Sequence;
        this.ObservedAtTicks = ObservedAtTicks;
        this.EventKind = EventKind;
        this.PreviousPhase = PreviousPhase;
        this.CurrentPhase = CurrentPhase;
        this.StateChanged = StateChanged;
        effects = null;
        effectAccumulator = EffectAccumulator;
    }

    public ulong Sequence { get; }

    public long ObservedAtTicks { get; }

    public QuicConnectionEventKind EventKind { get; }

    public QuicConnectionPhase PreviousPhase { get; }

    public QuicConnectionPhase CurrentPhase { get; }

    public bool StateChanged { get; }

    internal int EffectCount => effects?.Length ?? effectAccumulator.Count;

    internal QuicPendingPeerClose? PendingPeerClose => effectAccumulator.PendingPeerClose;

    internal QuicConnectionEffectAccumulator PendingEffects => effectAccumulator;

    internal QuicConnectionEffect GetEffect(int index)
    {
        if (effects is not null)
        {
            return effects[index];
        }

        return effectAccumulator.GetEffect(index);
    }

    public QuicConnectionEffect[] Effects => effects ?? effectAccumulator.ToArray();

    public bool HasEffects => EffectCount > 0;
}
