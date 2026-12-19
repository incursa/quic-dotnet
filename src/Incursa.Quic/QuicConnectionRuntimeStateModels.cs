// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics;

namespace Incursa.Quic;

[Flags]
internal enum QuicConnectionTransportState
{
    None = 0,
    DisableActiveMigration = 1 << 0,
    PeerTransportParametersCommitted = 1 << 1,
    PeerAddressValidated = 1 << 2,
}

internal enum QuicConnectionPathClassification
{
    SamePathTraffic = 0,
    ProbableNatRebinding = 1,
    MigrationCandidate = 2,
    PreferredAddressTransition = 3,
    NoiseOrAttack = 4,
}

internal enum QuicConnectionCloseOrigin
{
    None = 0,
    Local = 1,
    Remote = 2,
    StatelessReset = 3,
    IdleTimeout = 4,
    ProtocolViolation = 5,
    Application = 6,
    VersionNegotiation = 7,
}

internal enum QuicConnectionSendingMode
{
    Ordinary = 0,
    CloseOnly = 1,
    None = 2,
}

internal enum QuicConnectionTimerKind
{
    IdleTimeout = 0,
    CloseLifetime = 1,
    DrainLifetime = 2,
    PathValidation = 3,
    ApplicationSendDelay = 4,
    Recovery = 5,
    KeyUpdateRetention = 6,
    AckDelay = 7,
    PathMtuProbe = 8,
    FlowControlBlocked = 9,
    KeepAlive = 10,
}

internal enum QuicConnectionStreamOwnership
{
    Local = 0,
    Remote = 1,
}

internal enum QuicConnectionStreamDirection
{
    Bidirectional = 0,
    Unidirectional = 1,
}

internal readonly record struct QuicConnectionHandle(ulong Value);

internal readonly record struct QuicConnectionPathIdentity(
    string RemoteAddress,
    string? LocalAddress = null,
    int? RemotePort = null,
    int? LocalPort = null);

internal readonly record struct QuicConnectionPathRecoverySnapshot(
    ulong SmoothedRttMicros,
    ulong RttVarMicros,
    ulong CongestionWindowBytes,
    ulong BytesInFlightBytes,
    bool EcnValidated);

internal readonly record struct QuicConnectionPathMaximumDatagramSizeState
{
    internal const ulong MinimumAllowedMaximumDatagramSizeBytes = QuicVersionNegotiation.Version1MinimumDatagramPayloadSize;

    internal QuicConnectionPathMaximumDatagramSizeState(ulong maximumDatagramSizeBytes)
    {
        if (maximumDatagramSizeBytes == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumDatagramSizeBytes));
        }

        MaximumDatagramSizeBytes = maximumDatagramSizeBytes;
    }

    internal ulong MaximumDatagramSizeBytes { get; init; } = MinimumAllowedMaximumDatagramSizeBytes;

    internal bool IsProvisional { get; init; }

    internal bool HasDiscoveryProbeBeenSent { get; init; }

    internal long? NextDiscoveryTicks { get; init; }

    internal static QuicConnectionPathMaximumDatagramSizeState CreateInitial()
    {
        return new QuicConnectionPathMaximumDatagramSizeState(MinimumAllowedMaximumDatagramSizeBytes);
    }

    internal QuicConnectionPathMaximumDatagramSizeState WithMaximumDatagramSize(ulong maximumDatagramSizeBytes)
    {
        return new QuicConnectionPathMaximumDatagramSizeState(maximumDatagramSizeBytes)
        {
            HasDiscoveryProbeBeenSent = HasDiscoveryProbeBeenSent,
        };
    }

    internal QuicConnectionPathMaximumDatagramSizeState WithProvisionalMaximumDatagramSize(ulong maximumDatagramSizeBytes)
    {
        return new QuicConnectionPathMaximumDatagramSizeState(maximumDatagramSizeBytes)
        {
            IsProvisional = true,
            HasDiscoveryProbeBeenSent = HasDiscoveryProbeBeenSent,
        };
    }

    internal bool IsDiscoveryDue(long nowTicks)
        => NextDiscoveryTicks is long due ? nowTicks >= due : !HasDiscoveryProbeBeenSent;

    internal QuicConnectionPathMaximumDatagramSizeState DeferDiscovery(long nowTicks)
    {
        // RFC 8899 section 5.1. Reconsider the path on stream progress instead of
        // arming an idle timer or sending periodic confirmation packets.
        const int raiseIntervalSeconds = 600;
        long interval = Stopwatch.Frequency * raiseIntervalSeconds;
        return this with
        {
            NextDiscoveryTicks = nowTicks > long.MaxValue - interval ? long.MaxValue : nowTicks + interval,
        };
    }

    internal QuicConnectionPathMaximumDatagramSizeState WithDiscoveryProbeSent(long nowTicks)
        => DeferDiscovery(nowTicks) with { HasDiscoveryProbeBeenSent = true };

    internal bool CanSend(ulong datagramSizeBytes, bool isProbePacket = false)
    {
        if (datagramSizeBytes == 0)
        {
            return false;
        }

        if (isProbePacket)
        {
            return datagramSizeBytes > MaximumDatagramSizeBytes;
        }

        return CanSendOrdinaryPackets
            && datagramSizeBytes <= MaximumDatagramSizeBytes;
    }

    internal bool CanSendOrdinaryPackets => MaximumDatagramSizeBytes >= MinimumAllowedMaximumDatagramSizeBytes;
}

internal readonly record struct QuicConnectionPathAmplificationState(
    ulong ReceivedPayloadBytes,
    ulong SentPayloadBytes,
    bool IsAddressValidated)
{
    // RFC 9000 section 8.1 limits a server to three times the attributed payload before validation.
    private const ulong AmplificationFactor = 3;

    public ulong RemainingSendBudget => IsAddressValidated
        ? ulong.MaxValue
        : GetRemainingSendBudget();

    public bool CanSend(int payloadBytes)
    {
        return payloadBytes >= 0
            && (IsAddressValidated || (ulong)payloadBytes <= RemainingSendBudget);
    }

    public bool TryRegisterReceivedDatagramPayloadBytes(
        int payloadBytes,
        bool uniquelyAttributedToSingleConnection,
        out QuicConnectionPathAmplificationState updatedState)
    {
        updatedState = this;

        if (payloadBytes < 0)
        {
            return false;
        }

        if (!uniquelyAttributedToSingleConnection)
        {
            return true;
        }

        updatedState = this with
        {
            ReceivedPayloadBytes = SaturatingAdd(ReceivedPayloadBytes, (ulong)payloadBytes),
        };
        return true;
    }

    public bool TryConsumeSendBudget(int payloadBytes, out QuicConnectionPathAmplificationState updatedState)
    {
        updatedState = this;

        if (!CanSend(payloadBytes))
        {
            return false;
        }

        updatedState = this with
        {
            SentPayloadBytes = SaturatingAdd(SentPayloadBytes, (ulong)payloadBytes),
        };
        return true;
    }

    public QuicConnectionPathAmplificationState MarkAddressValidated()
    {
        return IsAddressValidated ? this : this with { IsAddressValidated = true };
    }

    private ulong GetRemainingSendBudget()
    {
        ulong maximumAllowedBytes = SaturatingMultiply(ReceivedPayloadBytes, AmplificationFactor);
        return SentPayloadBytes >= maximumAllowedBytes ? 0 : maximumAllowedBytes - SentPayloadBytes;
    }

    private static ulong SaturatingAdd(ulong left, ulong right)
    {
        ulong result = left + right;
        return result < left ? ulong.MaxValue : result;
    }

    private static ulong SaturatingMultiply(ulong value, ulong multiplier)
    {
        if (value > ulong.MaxValue / multiplier)
        {
            return ulong.MaxValue;
        }

        return value * multiplier;
    }
}

internal readonly record struct QuicConnectionPathValidationState(
    ulong Generation,
    bool IsValidated,
    bool IsAbandoned,
    ulong ChallengeSendCount,
    long? ChallengeSentAtTicks,
    long? ValidationDeadlineTicks,
    ReadOnlyMemory<byte> ChallengePayload,
    ReadOnlyMemory<byte> PreviousChallengePayload)
{
    internal QuicPathProbeSchedule? Schedule { get; init; }
    internal ReadOnlyMemory<byte> OldestChallengePayload { get; init; }

    // Bit zero describes the most recent challenge. Each admitted retry shifts
    // the earlier size evidence along with the corresponding payload.
    internal byte ExpandedProbes { get; init; }

    private const byte LatestProbe = 1;
    private const byte PreviousProbe = 2;
    private const byte OldestProbe = 4;

    internal bool TryMatch(ReadOnlySpan<byte> response, out bool expanded)
    {
        expanded = false;
        if (IsAbandoned || IsValidated || response.Length != QuicPathValidation.PathChallengeDataLength)
        {
            return false;
        }

        if (response.SequenceEqual(ChallengePayload.Span))
        {
            expanded = (ExpandedProbes & LatestProbe) != 0;
        }
        else if (response.SequenceEqual(PreviousChallengePayload.Span))
        {
            expanded = (ExpandedProbes & PreviousProbe) != 0;
        }
        else if (response.SequenceEqual(OldestChallengePayload.Span))
        {
            expanded = (ExpandedProbes & OldestProbe) != 0;
        }
        else
        {
            return false;
        }

        return true;
    }
}

internal readonly record struct QuicConnectionPathSpinBitState(
    bool StoredValue,
    bool HasHighestReceivedPacketNumber,
    ulong HighestReceivedPacketNumber)
{
    public static QuicConnectionPathSpinBitState CreateInitial()
    {
        return new QuicConnectionPathSpinBitState(
            StoredValue: true,
            HasHighestReceivedPacketNumber: false,
            HighestReceivedPacketNumber: 0);
    }

    public bool TryUpdateFromReceivedPacket(
        QuicTlsRole role,
        ulong packetNumber,
        bool receivedSpinBit,
        out QuicConnectionPathSpinBitState updated)
    {
        updated = this;

        if (HasHighestReceivedPacketNumber && packetNumber <= HighestReceivedPacketNumber)
        {
            return false;
        }

        bool storedValue = role == QuicTlsRole.Client
            ? !receivedSpinBit
            : receivedSpinBit;
        updated = new QuicConnectionPathSpinBitState(
            storedValue,
            HasHighestReceivedPacketNumber: true,
            packetNumber);
        return updated != this;
    }
}

internal readonly record struct QuicConnectionActivePathRecord(
    QuicConnectionPathIdentity Identity,
    long ActivatedAtTicks,
    long LastActivityTicks,
    bool IsValidated,
    QuicConnectionPathRecoverySnapshot? RecoverySnapshot)
{
    public QuicConnectionPathAmplificationState AmplificationState { get; init; }

    public QuicConnectionPathMaximumDatagramSizeState MaximumDatagramSizeState { get; init; } = QuicConnectionPathMaximumDatagramSizeState.CreateInitial();

    public QuicConnectionPathSpinBitState SpinBitState { get; init; } = QuicConnectionPathSpinBitState.CreateInitial();
}

internal readonly record struct QuicConnectionCandidatePathRecord(
    QuicConnectionPathIdentity Identity,
    long DiscoveredAtTicks,
    long LastActivityTicks,
    QuicConnectionPathValidationState Validation,
    QuicConnectionPathRecoverySnapshot? SavedRecoverySnapshot)
{
    public QuicConnectionPathAmplificationState AmplificationState { get; init; }

    public QuicConnectionPathMaximumDatagramSizeState MaximumDatagramSizeState { get; init; } = QuicConnectionPathMaximumDatagramSizeState.CreateInitial();

    public QuicConnectionPathSpinBitState SpinBitState { get; init; } = QuicConnectionPathSpinBitState.CreateInitial();

    public bool HasHighestNonProbingPacketNumber { get; init; }

    public ulong HighestNonProbingPacketNumber { get; init; }
}

internal readonly record struct QuicConnectionValidatedPathRecord(
    QuicConnectionPathIdentity Identity,
    long ValidatedAtTicks,
    QuicConnectionPathRecoverySnapshot? SavedRecoverySnapshot)
{
    public long LastActivityTicks { get; init; }

    public QuicConnectionPathAmplificationState AmplificationState { get; init; }

    public QuicConnectionPathMaximumDatagramSizeState MaximumDatagramSizeState { get; init; } = QuicConnectionPathMaximumDatagramSizeState.CreateInitial();

    public QuicConnectionPathSpinBitState SpinBitState { get; init; } = QuicConnectionPathSpinBitState.CreateInitial();
}

internal readonly record struct QuicConnectionCloseMetadata(
    QuicTransportErrorCode? TransportErrorCode,
    ulong? ApplicationErrorCode,
    ulong? TriggeringFrameType,
    string? ReasonPhrase);

internal readonly record struct QuicConnectionTerminalState(
    QuicConnectionPhase Phase,
    QuicConnectionCloseOrigin Origin,
    QuicConnectionCloseMetadata Close,
    long EnteredAtTicks);

internal readonly record struct QuicConnectionTimerSchedule(
    long? DueTicks,
    ulong Generation);

// CONTEXT: Timer ordering must stay deterministic for equal due ticks, so the sequence
// tie-breaker preserves insertion order across re-arms instead of letting the heap reshuffle
// same-deadline timers.
// SEE: code:src/Incursa.Quic/QuicConnectionRuntimeStateModels.cs#CreatePriority
// SEE: code:src/Incursa.Quic/QuicConnectionRuntimeStateModels.cs#AdvancePrioritySequence
internal readonly record struct QuicConnectionTimerPriority(long DueTicks, ulong Sequence)
    : IComparable<QuicConnectionTimerPriority>
{
    public int CompareTo(QuicConnectionTimerPriority other)
    {
        int dueComparison = DueTicks.CompareTo(other.DueTicks);
        return dueComparison != 0 ? dueComparison : Sequence.CompareTo(other.Sequence);
    }

    public static bool operator <(QuicConnectionTimerPriority left, QuicConnectionTimerPriority right)
    {
        return left.CompareTo(right) < 0;
    }

    public static bool operator <=(QuicConnectionTimerPriority left, QuicConnectionTimerPriority right)
    {
        return left.CompareTo(right) <= 0;
    }

    public static bool operator >(QuicConnectionTimerPriority left, QuicConnectionTimerPriority right)
    {
        return left.CompareTo(right) > 0;
    }

    public static bool operator >=(QuicConnectionTimerPriority left, QuicConnectionTimerPriority right)
    {
        return left.CompareTo(right) >= 0;
    }
}

internal readonly record struct QuicConnectionTimerDeadlineState(
    QuicConnectionTimerSchedule IdleTimeout,
    QuicConnectionTimerSchedule CloseLifetime,
    QuicConnectionTimerSchedule DrainLifetime,
    QuicConnectionTimerSchedule PathValidation,
    QuicConnectionTimerSchedule ApplicationSendDelay,
    QuicConnectionTimerSchedule Recovery,
    QuicConnectionTimerSchedule KeyUpdateRetention,
    QuicConnectionTimerSchedule AckDelay,
    QuicConnectionTimerSchedule PathMtuProbe,
    ulong NextSequence)
{
    internal QuicConnectionTimerDeadlineState(
        QuicConnectionTimerSchedule IdleTimeout,
        QuicConnectionTimerSchedule CloseLifetime,
        QuicConnectionTimerSchedule DrainLifetime,
        QuicConnectionTimerSchedule PathValidation,
        QuicConnectionTimerSchedule ApplicationSendDelay,
        ulong NextSequence)
        : this(
            IdleTimeout,
            CloseLifetime,
            DrainLifetime,
            PathValidation,
            ApplicationSendDelay,
            default,
            default,
            default,
            default,
            NextSequence)
    {
    }

    internal QuicConnectionTimerDeadlineState(
        QuicConnectionTimerSchedule IdleTimeout,
        QuicConnectionTimerSchedule CloseLifetime,
        QuicConnectionTimerSchedule DrainLifetime,
        QuicConnectionTimerSchedule PathValidation,
        QuicConnectionTimerSchedule ApplicationSendDelay,
        QuicConnectionTimerSchedule Recovery,
        ulong NextSequence)
        : this(
            IdleTimeout,
            CloseLifetime,
            DrainLifetime,
            PathValidation,
            ApplicationSendDelay,
            Recovery,
            default,
            default,
            default,
            NextSequence)
    {
    }

    internal QuicConnectionTimerSchedule FlowControlBlocked { get; init; }

    internal QuicConnectionTimerSchedule KeepAlive { get; init; }

    public bool HasAnyDeadline => IdleTimeout.DueTicks.HasValue
        || CloseLifetime.DueTicks.HasValue
        || DrainLifetime.DueTicks.HasValue
        || PathValidation.DueTicks.HasValue
        || ApplicationSendDelay.DueTicks.HasValue
        || Recovery.DueTicks.HasValue
        || KeyUpdateRetention.DueTicks.HasValue
        || AckDelay.DueTicks.HasValue
        || PathMtuProbe.DueTicks.HasValue
        || FlowControlBlocked.DueTicks.HasValue
        || KeepAlive.DueTicks.HasValue;

    public QuicConnectionTimerPriority CreatePriority(long dueTicks)
    {
        return new QuicConnectionTimerPriority(dueTicks, NextSequence);
    }

    public long? GetDueTicks(QuicConnectionTimerKind timerKind)
    {
        return GetSchedule(timerKind).DueTicks;
    }

    public ulong GetGeneration(QuicConnectionTimerKind timerKind)
    {
        return GetSchedule(timerKind).Generation;
    }

    public bool IsCurrent(QuicConnectionTimerKind timerKind, ulong generation)
    {
        QuicConnectionTimerSchedule schedule = GetSchedule(timerKind);
        return schedule.DueTicks.HasValue && schedule.Generation == generation;
    }

    public QuicConnectionTimerDeadlineState WithSchedule(
        QuicConnectionTimerKind timerKind,
        long? dueTicks,
        ulong generation)
    {
        QuicConnectionTimerSchedule schedule = new(dueTicks, generation);

        return timerKind switch
        {
            QuicConnectionTimerKind.IdleTimeout => this with { IdleTimeout = schedule },
            QuicConnectionTimerKind.CloseLifetime => this with { CloseLifetime = schedule },
            QuicConnectionTimerKind.DrainLifetime => this with { DrainLifetime = schedule },
            QuicConnectionTimerKind.PathValidation => this with { PathValidation = schedule },
            QuicConnectionTimerKind.ApplicationSendDelay => this with { ApplicationSendDelay = schedule },
            QuicConnectionTimerKind.Recovery => this with { Recovery = schedule },
            QuicConnectionTimerKind.KeyUpdateRetention => this with { KeyUpdateRetention = schedule },
            QuicConnectionTimerKind.AckDelay => this with { AckDelay = schedule },
            QuicConnectionTimerKind.PathMtuProbe => this with { PathMtuProbe = schedule },
            QuicConnectionTimerKind.KeepAlive => this with { KeepAlive = schedule },
            QuicConnectionTimerKind.FlowControlBlocked => this with { FlowControlBlocked = schedule },
            _ => throw new ArgumentOutOfRangeException(nameof(timerKind)),
        };
    }

    public QuicConnectionTimerDeadlineState AdvancePrioritySequence()
    {
        return this with { NextSequence = IncrementCounter(NextSequence) };
    }

    public static ulong IncrementCounter(ulong value)
    {
        return value == ulong.MaxValue ? ulong.MaxValue : value + 1;
    }

    private QuicConnectionTimerSchedule GetSchedule(QuicConnectionTimerKind timerKind)
    {
        return timerKind switch
        {
            QuicConnectionTimerKind.IdleTimeout => IdleTimeout,
            QuicConnectionTimerKind.CloseLifetime => CloseLifetime,
            QuicConnectionTimerKind.DrainLifetime => DrainLifetime,
            QuicConnectionTimerKind.PathValidation => PathValidation,
            QuicConnectionTimerKind.ApplicationSendDelay => ApplicationSendDelay,
            QuicConnectionTimerKind.Recovery => Recovery,
            QuicConnectionTimerKind.KeyUpdateRetention => KeyUpdateRetention,
            QuicConnectionTimerKind.AckDelay => AckDelay,
            QuicConnectionTimerKind.PathMtuProbe => PathMtuProbe,
            QuicConnectionTimerKind.KeepAlive => KeepAlive,
            QuicConnectionTimerKind.FlowControlBlocked => FlowControlBlocked,
            _ => throw new ArgumentOutOfRangeException(nameof(timerKind)),
        };
    }
}

internal readonly record struct QuicConnectionStreamRecord(
    ulong StreamId,
    QuicConnectionStreamOwnership Ownership,
    QuicConnectionStreamDirection Direction,
    long LastActivityTicks);

internal readonly record struct QuicConnectionRuntimeScheduledTimerKey(
    QuicConnectionHandle Handle,
    QuicConnectionTimerKind TimerKind);

internal readonly record struct QuicConnectionRuntimeScheduledTimerEntry(
    QuicConnectionHandle Handle,
    QuicConnectionRuntime Runtime,
    QuicConnectionTimerKind TimerKind,
    long DueTicks,
    ulong Generation,
    QuicConnectionTimerPriority Priority);

internal readonly record struct QuicConnectionRuntimeScheduledTimerRegistration(
    QuicConnectionRuntime Runtime,
    long DueTicks,
    ulong Generation,
    QuicConnectionTimerPriority Priority);
