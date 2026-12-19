// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;

namespace Incursa.Quic;

// Packet dispatch, timer dispatch, connection-id events, and close/idle transitions.
internal sealed partial class QuicConnectionRuntime
{
    private const int LocallyIssuedConnectionIdLength = 8;
    private const int MaximumConnectionIdGenerationAttempts = 8;

    private bool HandlePacketReceived(
        QuicConnectionPacketReceivedContext packetReceivedEvent,
        long nowTicks,
        bool deferApplicationAckFinalization,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (SendingMode == QuicConnectionSendingMode.None)
        {
            return false;
        }

        bool stateChanged = false;
        bool packetDiscarded = false;
        int payloadBytes = packetReceivedEvent.Datagram.Length;

        if (activePath is null)
        {
            stateChanged = InitializeActivePath(packetReceivedEvent.PathIdentity, payloadBytes, nowTicks);
        }
        else if (EqualityComparer<QuicConnectionPathIdentity>.Default.Equals(activePath.Value.Identity, packetReceivedEvent.PathIdentity))
        {
            stateChanged = UpdateActivePathTraffic(payloadBytes, nowTicks);
        }
        else if (phase == QuicConnectionPhase.Closing)
        {
            // RFC 9000 §10.2.1 permits discarding traffic from an unvalidated address.
            // Keep the closing path fixed so a change cannot start validation or trigger a reply.
            return false;
        }
        else
        {
            stateChanged = HandleAddressChangePacket(
                packetReceivedEvent.PathIdentity,
                payloadBytes,
                nowTicks,
                packetReceivedEvent.Datagram.Span,
                packetReceivedEvent.RoutedLocallyIssuedConnectionId,
                ShouldDeferTrustedPathReusePromotion(packetReceivedEvent.PathIdentity, packetReceivedEvent.Datagram),
                ref effects,
                out packetDiscarded);
        }

        if (packetDiscarded)
        {
            if (stateChanged)
            {
                AppendLifecycleTimerEffects(ref effects);
            }

            return stateChanged;
        }

        if (phase == QuicConnectionPhase.Closing)
        {
            if (terminalState is QuicConnectionTerminalState terminalStateValue)
            {
                if (TryHandlePacketNumberExhaustion(QuicPacketNumberSpace.ApplicationData, ref effects))
                {
                    return true;
                }

                if (TryHandleClosingPacketReceived(packetReceivedEvent, nowTicks, ref effects))
                {
                    return true;
                }

                AppendConnectionClosePacket(ref effects, terminalStateValue.Close);
            }
        }
        else
        {
            stateChanged |= TryHandleReceivedPacketDatagram(
                packetReceivedEvent,
                nowTicks,
                deferApplicationAckFinalization,
                ref effects);
            if (HasDeferredPackets)
            {
                stateChanged |= ReplayReadyPackets(nowTicks, ref effects);
            }
        }

        if (effects.PendingPeerClose is not null || !CanSendOrdinaryPackets)
        {
            return stateChanged;
        }

        if (tlsState.Role == QuicTlsRole.Server && tlsState.InitialEgressCryptoBuffer.BufferedBytes > 0)
        {
            stateChanged |= TryFlushInitialPackets(ref effects);
        }

        bool flushedHandshakePackets = TryFlushHandshakePackets(ref effects);
        stateChanged |= flushedHandshakePackets;
        if (!flushedHandshakePackets)
        {
            stateChanged |= TrySendPendingClientHandshakeAckProbeWhenNoHandshakeDataInFlight(nowTicks, ref effects);
        }
        stateChanged |= TryFlushHandshakeDonePacket(ref effects);
        stateChanged |= TryFlushNewTokenEmissions(nowTicks, ref effects);

        if (stateChanged)
        {
            AppendLifecycleTimerEffects(ref effects);
        }

        return stateChanged;
    }

    private bool TryHandleClosingPacketReceived(
        QuicConnectionPacketReceivedContext packetReceivedEvent,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (!tlsState.OneRttReceiveAuthorized)
        {
            return false;
        }

        if (TryStopUsingConnectionForOneRttOpenAeadLimit(
                tlsState.CurrentOneRttOpenKeyLifecycle,
                ref effects))
        {
            return true;
        }

        QuicBufferLease openedPacket = default;
        bool openedPacketOwned = false;
        try
        {
            if (!handshakeFlowCoordinator.TryOpenProtectedApplicationDataPacketLease(
                    packetReceivedEvent.Datagram.Span,
                    tlsState.OneRttOpenPacketProtectionMaterial!.Value,
                    GetExpectedReceivedPacketNumber(QuicPacketNumberSpace.ApplicationData),
                    CanReceiveGreasedQuicBitPackets,
                    out openedPacket,
                    out int payloadOffset,
                    out int payloadLength,
                    out _))
            {
                return false;
            }

            openedPacketOwned = true;
            int payloadEnd = payloadOffset + payloadLength;
            int offset = payloadOffset;

            while (offset < payloadEnd)
            {
                ReadOnlySpan<byte> remaining = openedPacket.Span.Slice(offset, payloadEnd - offset);
                if (QuicFrameCodec.TryParsePaddingFrame(remaining, out int paddingBytesConsumed))
                {
                    if (paddingBytesConsumed <= 0)
                    {
                        return false;
                    }

                    offset += paddingBytesConsumed;
                    continue;
                }

                if (!QuicFrameCodec.TryParseConnectionCloseFrame(
                        remaining,
                        out QuicConnectionCloseFrame connectionCloseFrame,
                        out int connectionCloseBytesConsumed)
                    || connectionCloseBytesConsumed <= 0)
                {
                    return false;
                }

                QuicConnectionCloseMetadata closeMetadata = CreateCloseMetadata(connectionCloseFrame);
                return HandleConnectionCloseFrameReceived(
                    new QuicConnectionConnectionCloseFrameReceivedEvent(
                        nowTicks,
                        closeMetadata),
                    nowTicks,
                    ref effects);
            }

            return false;
        }
        finally
        {
            if (openedPacketOwned)
            {
                openedPacket.Dispose();
            }
        }
    }

    private static bool MatchesCoalescedDestination(ReadOnlyMemory<byte> packet, ReadOnlySpan<byte> firstDestination)
    {
        if ((packet.Span[0] & QuicPacketHeaderBits.HeaderFormBitMask) == 0)
        {
            return packet.Span[1..].StartsWith(firstDestination);
        }

        return QuicPacketParsing.TryParseLongHeaderMemoryFields(packet, out _, out _, out var destination, out _, out _)
            && destination.Span.SequenceEqual(firstDestination);
    }

    private bool TryHandleReceivedPacketDatagram(
        QuicConnectionPacketReceivedContext packetReceivedEvent,
        long nowTicks,
        bool deferApplicationAckFinalization,
        ref QuicConnectionEffectAccumulator effects)
    {
        bool stateChanged = false;
        bool processedAnyPacket = false;
        int packetOffset = 0;
        int packetIndex = 0;
        ReadOnlyMemory<byte> firstDestination = default;

        while (packetOffset < packetReceivedEvent.Datagram.Length)
        {
            ReadOnlyMemory<byte> remainingDatagram = packetReceivedEvent.Datagram[packetOffset..];
            if (!QuicPacketParser.TryGetDatagramMemberLength(
                    remainingDatagram.Span,
                    out int packetLength,
                    CanReceiveGreasedQuicBitPackets)
                || packetLength <= 0)
            {
                if (ApplicationReceiveDebugEnabled)
                {
                    Console.Error.WriteLine(
                        $"app-rx packet-length-failed role={tlsState.Role} datagram={packetReceivedEvent.Datagram.Length} offset={packetOffset} remaining={remainingDatagram.Length} first=0x{remainingDatagram.Span[0]:X2}.");
                }

                return processedAnyPacket && stateChanged;
            }

            QuicConnectionPacketReceivedContext packetEvent = packetOffset == 0 && packetLength == packetReceivedEvent.Datagram.Length
                ? packetReceivedEvent
                : packetReceivedEvent.WithBorrowedDatagramSlice(remainingDatagram[..packetLength]);

            // RFC 9000 §12.2. Only the first packet was routed by the endpoint.
            if (packetOffset == 0 && packetLength < remainingDatagram.Length)
            {
                if (!QuicPacketParsing.TryParseLongHeaderMemoryFields(
                    packetEvent.Datagram, out _, out _, out firstDestination, out _, out _))
                {
                    return false;
                }
            }
            else if (packetOffset != 0 && !MatchesCoalescedDestination(packetEvent.Datagram, firstDestination.Span))
            {
                packetOffset += packetLength;
                packetIndex++;
                continue;
            }

            processedAnyPacket = true;
            if (diagnosticsEnabled)
            {
                EmitDiagnostic(ref effects, QuicDiagnostics.PacketHeaderObserved(
                    packetReceivedEvent.PathIdentity,
                    packetEvent.Datagram.Span,
                    packetIndex,
                    packetOffset,
                    packetReceivedEvent.Datagram.Length));
            }

            switch (phase)
            {
                case QuicConnectionPhase.Establishing:
                    stateChanged |= TryHandleInitialPacketReceived(packetEvent, nowTicks, ref effects);
                    stateChanged |= TryHandleHandshakePacketReceived(packetEvent, nowTicks, ref effects);
                    // CONTEXT: The establishing phase can still receive protected 1-RTT packets before the
                    // runtime flips fully active, so this path must not gate short-header ingress on phase alone.
                    // SEE: code:src/Incursa.Quic/QuicConnectionRuntime.Protocol.cs#TryHandleApplicationPacketReceived
                    // SEE: code:src/Incursa.Quic/QuicConnectionRuntime.Protocol.cs#HandlePeerHandshakeTranscriptCompleted
                    stateChanged |= TryHandleApplicationPacketReceived(
                        packetEvent,
                        nowTicks,
                        deferApplicationAckFinalization,
                        ref effects);
                    break;

                case QuicConnectionPhase.Active:
                    stateChanged |= TryHandleApplicationPacketReceived(
                        packetEvent,
                        nowTicks,
                        deferApplicationAckFinalization,
                        ref effects);
                    break;

                case QuicConnectionPhase.Closing:
                    if (terminalState is QuicConnectionTerminalState terminalStateValue)
                    {
                        AppendConnectionClosePacket(ref effects, terminalStateValue.Close);
                    }

                    return stateChanged;

                default:
                    return stateChanged;
            }

            if (effects.PendingPeerClose is not null || phase is QuicConnectionPhase.Draining or QuicConnectionPhase.Discarded)
            {
                return stateChanged;
            }

            packetOffset += packetLength;
            packetIndex++;
        }

        if (diagnosticsEnabled && packetIndex > 1)
        {
            EmitDiagnostic(ref effects, QuicDiagnostics.CoalescedDatagramReceived(
                packetReceivedEvent.PathIdentity,
                packetIndex,
                packetReceivedEvent.Datagram.Length));
        }

        return stateChanged;
    }

    private bool HandlePathValidationSucceeded(
        QuicConnectionPathValidationSucceededEvent pathValidationSucceededEvent,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (!TryGetCandidatePath(pathValidationSucceededEvent.PathIdentity, out QuicConnectionCandidatePathRecord candidatePath))
        {
            return false;
        }

        if (candidatePath.Validation.IsAbandoned || (candidatePath.Validation.IsValidated && !candidatePath.Validation.IsAbandoned))
        {
            return false;
        }

        RememberPathResponses(candidatePath.Validation);
        QuicConnectionPathIdentity? originalPathIdentity = activePath?.Identity;
        bool preferredAddressPathValidated = IsPreferredAddressPath(pathValidationSucceededEvent.PathIdentity);

        candidatePath = candidatePath with
        {
            Validation = candidatePath.Validation with
            {
                IsValidated = true,
                IsAbandoned = false,
                ValidationDeadlineTicks = null,
                ChallengeSentAtTicks = candidatePath.Validation.ChallengeSentAtTicks ?? nowTicks,
                PreviousChallengePayload = ReadOnlyMemory<byte>.Empty,
                OldestChallengePayload = ReadOnlyMemory<byte>.Empty,
                Schedule = null,
            },
            AmplificationState = candidatePath.AmplificationState.MarkAddressValidated(),
            LastActivityTicks = nowTicks,
        };
        candidatePaths[pathValidationSucceededEvent.PathIdentity] = candidatePath;

        if (diagnosticsEnabled)
        {
            EmitDiagnostic(ref effects, QuicDiagnostics.PathValidationSucceeded(pathValidationSucceededEvent.PathIdentity));
        }

        AppendRecentlyValidatedPath(
            candidatePath.Identity,
            nowTicks,
            candidatePath.SavedRecoverySnapshot,
            candidatePath.AmplificationState,
            candidatePath.MaximumDatagramSizeState);
        lastValidatedRemoteAddress = candidatePath.Identity.RemoteAddress;

        bool stateChanged = true;
        if (preferredAddressPathValidated
            && originalPathIdentity.HasValue)
        {
            stateChanged |= TryAbandonOriginalCandidatePathAfterPreferredAddressValidation(
                originalPathIdentity.Value,
                pathValidationSucceededEvent.PathIdentity,
                nowTicks);
        }

        if (CanPromoteActivePathMigration(pathValidationSucceededEvent.PathIdentity)
            && TryPromoteValidatedCandidatePath(pathValidationSucceededEvent.PathIdentity, nowTicks, ref effects))
        {
            stateChanged = true;
        }

        UpdatePeerAddressValidationFlag();
        stateChanged |= TryQueueNewTokenEmission(pathValidationSucceededEvent.PathIdentity, nowTicks, ref effects);
        stateChanged |= TryFlushNewTokenEmissions(nowTicks, ref effects);
        AppendLifecycleTimerEffects(ref effects);
        stateChanged |= TryFlushHandshakePackets(ref effects);
        stateChanged |= TryFlushHandshakeDonePacket(ref effects);
        if (TryFlushPendingRetransmissions(
                QuicPacketNumberSpace.ApplicationData,
                nowTicks,
                probePacket: false,
                ref effects))
        {
            stateChanged = true;
            AppendLifecycleTimerEffects(ref effects);
        }

        stateChanged |= TryFlushPendingApplicationSendsAfterRecoveryProgress(nowTicks, ref effects);
        return stateChanged;
    }

    private bool HandlePathValidationFailed(
        QuicConnectionPathValidationFailedEvent pathValidationFailedEvent,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (!TryGetCandidatePath(pathValidationFailedEvent.PathIdentity, out QuicConnectionCandidatePathRecord candidatePath))
        {
            if (HasValidatedPath)
            {
                AppendLifecycleTimerEffects(ref effects);
                return false;
            }

            if (diagnosticsEnabled)
            {
                EmitDiagnostic(ref effects, QuicDiagnostics.PathValidationFailedNoValidatedPathsRemain(pathValidationFailedEvent.PathIdentity));
            }

            UpdatePeerAddressValidationFlag();
            return DiscardConnection(nowTicks, QuicConnectionCloseOrigin.Remote, CreateNoViablePathCloseMetadata(), ref effects);
        }

        RememberPathResponses(candidatePath.Validation);
        candidatePath = candidatePath with
        {
            Validation = candidatePath.Validation with
            {
                IsAbandoned = true,
                Schedule = null,
                ValidationDeadlineTicks = null,
            },
            LastActivityTicks = nowTicks,
        };
        candidatePaths[pathValidationFailedEvent.PathIdentity] = candidatePath;

        if (diagnosticsEnabled)
        {
            EmitDiagnostic(ref effects, QuicDiagnostics.PathValidationFailed(pathValidationFailedEvent.PathIdentity));
        }

        bool stateChanged = true;
        bool preserveActivePathAfterPreferredAddressFailure = activePath is not null
            && !EqualityComparer<QuicConnectionPathIdentity>.Default.Equals(activePath.Value.Identity, candidatePath.Identity)
            && IsPreferredAddressPath(candidatePath.Identity);

        if (activePath is not null
            && EqualityComparer<QuicConnectionPathIdentity>.Default.Equals(activePath.Value.Identity, candidatePath.Identity))
        {
            if (TryPromoteFallbackValidatedPath(nowTicks, ref effects))
            {
                stateChanged = true;
            }
            else if (activePath is not null)
            {
                activePath = activePath.Value with
                {
                    IsValidated = false,
                    RecoverySnapshot = null,
                    LastActivityTicks = nowTicks,
                };
            }
        }

        if (!HasValidatedPath)
        {
            if (preserveActivePathAfterPreferredAddressFailure)
            {
                UpdatePeerAddressValidationFlag();
                AppendLifecycleTimerEffects(ref effects);
                return stateChanged;
            }

            // Keep the connection alive if another validation attempt can still succeed.
            if (HasPendingPathValidation())
            {
                UpdatePeerAddressValidationFlag();
                AppendLifecycleTimerEffects(ref effects);
                return stateChanged;
            }

            if (diagnosticsEnabled)
            {
                EmitDiagnostic(ref effects, QuicDiagnostics.PathValidationFailedNoValidatedPathsRemain(pathValidationFailedEvent.PathIdentity));
            }

            UpdatePeerAddressValidationFlag();
            return DiscardConnection(nowTicks, QuicConnectionCloseOrigin.Remote, CreateNoViablePathCloseMetadata(), ref effects);
        }

        UpdatePeerAddressValidationFlag();
        AppendLifecycleTimerEffects(ref effects);
        return stateChanged;
    }

    private static QuicConnectionCloseMetadata CreateNoViablePathCloseMetadata()
    {
        return new QuicConnectionCloseMetadata(
            TransportErrorCode: QuicTransportErrorCode.NoViablePath,
            ApplicationErrorCode: null,
            TriggeringFrameType: null,
            ReasonPhrase: "The endpoint has no viable path to its peer.");
    }

    private bool HandlePathValidationTimerExpired(
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        bool stateChanged = false;
        foreach (var identity in candidatePaths.Keys.ToArray())
        {
            if (!TryGetCandidatePath(identity, out var candidate)
                || candidate.Validation.IsValidated || candidate.Validation.IsAbandoned
                || candidate.Validation.ValidationDeadlineTicks is not long due || nowTicks < due)
            {
                continue;
            }

            if (candidate.Validation.Schedule is { } schedule && nowTicks >= schedule.ExpiresAt)
            {
                if (diagnosticsEnabled)
                {
                    EmitDiagnostic(ref effects, QuicDiagnostics.PathValidationTimedOut(identity));
                }

                stateChanged |= HandlePathValidationFailed(new(nowTicks, identity, IsAbandoned: true), nowTicks, ref effects);
                if (phase == QuicConnectionPhase.Discarded)
                {
                    return true;
                }
            }
            else
            {
                TrySendPathValidationChallenge(identity, nowTicks, ref candidate, ref effects);
                stateChanged = true;
            }
        }

        if (stateChanged)
        {
            UpdatePeerAddressValidationFlag();
            AppendLifecycleTimerEffects(ref effects);
        }

        return stateChanged;
    }

    private bool HandleLocalCloseRequested(
        QuicConnectionLocalCloseRequestedEvent localCloseRequestedEvent,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (phase == QuicConnectionPhase.Closing)
        {
            if (localCloseEffectsPending
                && terminalState is QuicConnectionTerminalState terminalStateValue
                && terminalStateValue.Origin == QuicConnectionCloseOrigin.Local)
            {
                localCloseEffectsPending = false;
                AppendTerminalEffects(ref effects, emitClosePacket: true);
                AppendLifecycleTimerEffects(ref effects);
                return true;
            }

            return false;
        }

        if (phase is QuicConnectionPhase.Draining or QuicConnectionPhase.Discarded)
        {
            return false;
        }

        if (TryHandlePacketNumberExhaustion(QuicPacketNumberSpace.ApplicationData, ref effects))
        {
            return true;
        }

        EnterTerminalPhase(
            QuicConnectionPhase.Closing,
            QuicConnectionCloseOrigin.Local,
            localCloseRequestedEvent.Close,
            nowTicks,
            preserveTerminalEndTicks: false);

        if (diagnosticsEnabled)
        {
            EmitDiagnostic(ref effects, QuicDiagnostics.ConnectionCloseStateChanged(
                QuicConnectionCloseOrigin.Local,
                QuicConnectionPhase.Closing));
        }

        AppendTerminalEffects(ref effects, emitClosePacket: true);
        AppendLifecycleTimerEffects(ref effects);
        return true;
    }

    internal QuicConnectionEffectAccumulator ProjectLocalCloseRequested(
        QuicConnectionLocalCloseRequestedEvent localCloseRequestedEvent,
        long nowTicks)
    {
        using var measurements = QuicMetricDelivery.Enter(this);
        if (phase is QuicConnectionPhase.Closing or QuicConnectionPhase.Draining or QuicConnectionPhase.Discarded)
        {
            return default;
        }

        QuicConnectionEffectAccumulator effects = default;
        if (TryHandlePacketNumberExhaustion(QuicPacketNumberSpace.ApplicationData, ref effects))
        {
            return effects;
        }

        EnterTerminalPhase(
            QuicConnectionPhase.Closing,
            QuicConnectionCloseOrigin.Local,
            localCloseRequestedEvent.Close,
            nowTicks,
            preserveTerminalEndTicks: false);

        if (diagnosticsEnabled)
        {
            EmitDiagnostic(ref effects, QuicDiagnostics.ConnectionCloseStateChanged(
                QuicConnectionCloseOrigin.Local,
                QuicConnectionPhase.Closing));
        }

        localCloseEffectsPending = true;
        return effects;
    }

    private bool HandleConnectionCloseFrameReceived(
        QuicConnectionConnectionCloseFrameReceivedEvent connectionCloseFrameReceivedEvent,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (phase is QuicConnectionPhase.Draining or QuicConnectionPhase.Discarded)
        {
            return false;
        }

        effects.CancelPendingSends();

        if (TryHandlePacketNumberExhaustion(QuicPacketNumberSpace.ApplicationData, ref effects))
        {
            return true;
        }

        // The optional response is one protected packet, even when a locally
        // initiated close could use several encryption levels.
        if (phase == QuicConnectionPhase.Active && HandshakeConfirmed && activePath is { } path
            && TryFormatOneRttConnectionCloseDatagram(CreatePeerConnectionCloseReplyMetadata(), ref effects, out var reply)
            && path.AmplificationState.TryConsumeSendBudget(reply.Length, out var budget))
        {
            activePath = path with { AmplificationState = budget };
            effects.PendingPeerClose = new QuicPendingPeerClose(
                connectionCloseFrameReceivedEvent.Close,
                new QuicConnectionSendDatagramEffect(path.Identity, reply, sendRuntime.CurrentEcnMarking));
            return true;
        }

        // Protection failure can discard the connection. Never reopen it.
        if (phase != QuicConnectionPhase.Discarded)
        {
            EnterPeerDraining(connectionCloseFrameReceivedEvent.Close, nowTicks, ref effects);
        }

        return true;
    }

    private void EnterPeerDraining(
        QuicConnectionCloseMetadata close,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        EnterTerminalPhase(
            QuicConnectionPhase.Draining,
            QuicConnectionCloseOrigin.Remote,
            close,
            nowTicks,
            preserveTerminalEndTicks: phase == QuicConnectionPhase.Closing);

        if (diagnosticsEnabled)
        {
            EmitDiagnostic(ref effects, QuicDiagnostics.ConnectionCloseStateChanged(
                QuicConnectionCloseOrigin.Remote,
                QuicConnectionPhase.Draining));
        }

        AppendTerminalEffects(ref effects, emitClosePacket: false);
        AppendLifecycleTimerEffects(ref effects);
    }

    internal QuicConnectionTransitionResult CompletePeerClose(
        in QuicConnectionTransitionResult result,
        bool includeReply)
    {
        using var measurements = QuicMetricDelivery.Enter(this);
        QuicPendingPeerClose pending = result.PendingPeerClose
            ?? throw new InvalidOperationException("No peer close is pending.");
        QuicConnectionEffectAccumulator effects = result.PendingEffects;
        effects.PendingPeerClose = null;
        if (includeReply)
        {
            effects.Add(pending.Reply);
        }

        EnterPeerDraining(pending.Close, result.ObservedAtTicks, ref effects);
        return new QuicConnectionTransitionResult(
            result.Sequence, result.ObservedAtTicks, result.EventKind, result.PreviousPhase,
            phase, true, effects);
    }

    private bool HandleAcceptedStatelessReset(
        QuicConnectionAcceptedStatelessResetEvent acceptedStatelessResetEvent,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (phase is QuicConnectionPhase.Draining or QuicConnectionPhase.Discarded)
        {
            return false;
        }

        RetireAllStatelessResetTokens(ref effects);
        if (diagnosticsEnabled)
        {
            EmitDiagnostic(ref effects, QuicDiagnostics.AcceptedStatelessReset(
                acceptedStatelessResetEvent.PathIdentity,
                acceptedStatelessResetEvent.ConnectionId));
        }

        EnterTerminalPhase(
            QuicConnectionPhase.Draining,
            QuicConnectionCloseOrigin.StatelessReset,
            default,
            nowTicks,
            preserveTerminalEndTicks: phase == QuicConnectionPhase.Closing);

        if (diagnosticsEnabled)
        {
            EmitDiagnostic(ref effects, QuicDiagnostics.ConnectionCloseStateChanged(
                QuicConnectionCloseOrigin.StatelessReset,
                QuicConnectionPhase.Draining));
        }

        AppendTerminalEffects(ref effects, emitClosePacket: false);
        AppendLifecycleTimerEffects(ref effects);
        return true;
    }

    private bool HandleConnectionIdIssued(
        QuicConnectionConnectionIdIssuedEvent connectionIdIssuedEvent,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (connectionIdIssuedEvent.StatelessResetToken.Length != QuicStatelessReset.StatelessResetTokenLength
            || issuedConnectionIdState.StatelessResetTokensByConnectionId.ContainsKey(connectionIdIssuedEvent.ConnectionId)
            || LocallySelectedZeroLengthConnectionId()
            || !issuedConnectionIdState.CanIssueAnotherConnectionId(MaximumLocallyIssuedConnectionIds)
            || !issuedConnectionIdState.HasRoomForAdditionalPeerIssuedConnectionId(GetPeerActiveConnectionIdLimit()))
        {
            return false;
        }

        byte[]? connectionIdBytes = null;
        if (!connectionIdIssuedEvent.ConnectionIdBytes.IsEmpty)
        {
            ReadOnlySpan<byte> candidateConnectionIdBytes = connectionIdIssuedEvent.ConnectionIdBytes.Span;
            if (!QuicConnectionIdKey.TryCreate(candidateConnectionIdBytes, out _))
            {
                return false;
            }

            if (issuedConnectionIdState.IsActiveIssuedConnectionId(candidateConnectionIdBytes))
            {
                return false;
            }

            connectionIdBytes = candidateConnectionIdBytes.ToArray();
        }

        byte[] token = connectionIdIssuedEvent.StatelessResetToken.ToArray();
        if (!issuedConnectionIdState.TryRegisterIssuedConnectionId(
                connectionIdIssuedEvent.ConnectionId,
                connectionIdBytes,
                token,
                GetPeerActiveConnectionIdLimit()))
        {
            return false;
        }

        if (connectionIdBytes is not null)
        {
            AppendEffect(ref effects, new QuicConnectionRegisterConnectionIdRouteEffect(
                connectionIdIssuedEvent.ConnectionId,
                connectionIdBytes));
        }

        AppendEffect(ref effects, new QuicConnectionRegisterStatelessResetTokenEffect(connectionIdIssuedEvent.ConnectionId, token));
        if (diagnosticsEnabled)
        {
            EmitDiagnostic(ref effects, QuicDiagnostics.ConnectionIdIssued(connectionIdIssuedEvent.ConnectionId));
        }

        return true;
    }

    private bool HandleConnectionIdRetired(
        QuicConnectionConnectionIdRetiredEvent connectionIdRetiredEvent,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (!TryRetireIssuedConnectionId(connectionIdRetiredEvent.ConnectionId, ref effects))
        {
            return false;
        }

        // Token retirement is locally actionable even when no path is available to emit RETIRE_CONNECTION_ID yet.
        bool stateChanged = true;
        stateChanged |= TrySendRetireConnectionIdFrame(connectionIdRetiredEvent.ConnectionId, ref effects);
        return stateChanged;
    }

    private bool HandleConnectionIdAcknowledged(QuicConnectionConnectionIdAcknowledgedEvent connectionIdAcknowledgedEvent)
    {
        _ = connectionIdAcknowledgedEvent;
        return false;
    }

    private bool TryRetireIssuedConnectionId(ulong connectionId, ref QuicConnectionEffectAccumulator effects)
    {
        if (!issuedConnectionIdState.TryRetireIssuedConnectionId(connectionId, out byte[]? connectionIdBytes))
        {
            return false;
        }

        if (connectionIdBytes is not null)
        {
            AppendEffect(ref effects, new QuicConnectionRetireConnectionIdRouteEffect(connectionId, connectionIdBytes));
        }

        AppendEffect(ref effects, new QuicConnectionRetireStatelessResetTokenEffect(connectionId));
        if (diagnosticsEnabled)
        {
            EmitDiagnostic(ref effects, QuicDiagnostics.ConnectionIdRetired(connectionId));
        }

        return true;
    }

    private bool TryHandlePreviouslyUnusedIssuedConnectionId(
        QuicConnectionPacketReceivedContext packetReceivedEvent,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (packetReceivedEvent.RoutedLocallyIssuedConnectionId is not ulong connectionId
            || !issuedConnectionIdState.TryMarkIssuedConnectionIdUsed(connectionId))
        {
            return false;
        }

        if (diagnosticsEnabled)
        {
            EmitDiagnostic(ref effects, QuicDiagnostics.ConnectionIdUsedOnPath(
                packetReceivedEvent.PathIdentity,
                connectionId));
        }

        _ = TryReplenishIssuedConnectionId(ref effects);
        return true;
    }

    private bool TryReplenishIssuedConnectionId(ref QuicConnectionEffectAccumulator effects)
    {
        if (!issuedConnectionIdState.HasRoomForAdditionalPeerIssuedConnectionId(GetPeerActiveConnectionIdLimit())
            || issuedConnectionIdState.HighestConnectionIdIssuedToPeer == ulong.MaxValue
            || LocallySelectedZeroLengthConnectionId()
            || !issuedConnectionIdState.CanIssueAnotherConnectionId(MaximumLocallyIssuedConnectionIds)
            || !TryValidateStreamSendBoundary(out _)
            || !TryGenerateUniqueIssuedConnectionIdBytes(out byte[] connectionIdBytes))
        {
            return false;
        }

        byte[] statelessResetToken = new byte[QuicStatelessReset.StatelessResetTokenLength];
        RandomNumberGenerator.Fill(statelessResetToken);

        ulong replacementConnectionId = issuedConnectionIdState.HighestConnectionIdIssuedToPeer + 1;
        if (!TryBuildOutboundNewConnectionIdPayload(
                new QuicNewConnectionIdFrame(
                    replacementConnectionId,
                    retirePriorTo: 0,
                    connectionIdBytes,
                    statelessResetToken),
                out byte[] payload))
        {
            return false;
        }

        if (!TryProtectAndAccountApplicationPayload(
                payload,
                "The connection runtime could not protect the replacement connection ID packet.",
                "The connection cannot send the replacement connection ID packet.",
                ref effects,
                out QuicConnectionActivePathRecord currentPath,
                out QuicConnectionPathAmplificationState updatedAmplificationState,
                out ReadOnlyMemory<byte> protectedPacket,
                out Exception? exception))
        {
            _ = exception;
            return false;
        }

        if (!issuedConnectionIdState.TryRegisterIssuedConnectionId(
                replacementConnectionId,
                connectionIdBytes,
                statelessResetToken,
                GetPeerActiveConnectionIdLimit()))
        {
            return false;
        }

        activePath = currentPath with
        {
            AmplificationState = updatedAmplificationState,
        };

        AppendEffect(ref effects, new QuicConnectionRegisterConnectionIdRouteEffect(replacementConnectionId, connectionIdBytes));
        AppendEffect(ref effects, new QuicConnectionRegisterStatelessResetTokenEffect(replacementConnectionId, statelessResetToken));
        AppendEffect(ref effects, new QuicConnectionSendDatagramEffect(currentPath.Identity, protectedPacket));
        return true;
    }

    private bool TryGenerateUniqueIssuedConnectionIdBytes(out byte[] connectionIdBytes)
    {
        connectionIdBytes = [];

        for (int attempt = 0; attempt < MaximumConnectionIdGenerationAttempts; attempt++)
        {
            byte[] candidate = new byte[LocallyIssuedConnectionIdLength];
            RandomNumberGenerator.Fill(candidate);
            if (!issuedConnectionIdState.IsActiveIssuedConnectionId(candidate))
            {
                connectionIdBytes = candidate;
                return true;
            }
        }

        return false;
    }

    internal QuicConnectionEffect[] SetTimerDeadline(QuicConnectionTimerKind timerKind, long? dueTicks)
    {
        return lifecycleTimerState.SetTimerDeadline(timerKind, dueTicks);
    }

    private bool TryHandleTimerExpired(
        QuicConnectionTimerExpiredEvent timerExpiredEvent,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (timerExpiredEvent.TimerKind is QuicConnectionTimerKind.CloseLifetime or QuicConnectionTimerKind.DrainLifetime
            && nowTicks < lifecycleTimerState.TerminalEndTicks)
        {
            return false;
        }

        if (timerExpiredEvent.TimerKind is QuicConnectionTimerKind.Recovery or QuicConnectionTimerKind.AckDelay
            or QuicConnectionTimerKind.ApplicationSendDelay or QuicConnectionTimerKind.PathValidation
            or QuicConnectionTimerKind.FlowControlBlocked or QuicConnectionTimerKind.KeepAlive
            && TimerState.GetDueTicks(timerExpiredEvent.TimerKind) is long dueTicks && nowTicks < dueTicks)
        {
            return false;
        }

        if (!lifecycleTimerState.TryConsumeTimerExpiration(timerExpiredEvent.TimerKind, timerExpiredEvent.Generation))
        {
            return false;
        }

        switch (timerExpiredEvent.TimerKind)
        {
            case QuicConnectionTimerKind.IdleTimeout:
                return HandleIdleTimeoutExpired(nowTicks, ref effects);
            case QuicConnectionTimerKind.CloseLifetime:
                return phase == QuicConnectionPhase.Closing
                    && DiscardConnection(nowTicks, QuicConnectionCloseOrigin.Local, terminalState?.Close ?? default, ref effects);
            case QuicConnectionTimerKind.DrainLifetime:
                return phase == QuicConnectionPhase.Draining
                    && DiscardConnection(nowTicks, terminalState?.Origin ?? QuicConnectionCloseOrigin.Remote, terminalState?.Close ?? default, ref effects);
            case QuicConnectionTimerKind.PathValidation:
                return HandlePathValidationTimerExpired(nowTicks, ref effects);
            case QuicConnectionTimerKind.ApplicationSendDelay:
                if (!FlushPendingApplicationSends(nowTicks, ref effects))
                {
                    return TimerState.GetDueTicks(QuicConnectionTimerKind.ApplicationSendDelay).HasValue;
                }

                AppendLifecycleTimerEffects(ref effects);
                return true;
            case QuicConnectionTimerKind.KeepAlive:
                return HandleKeepAliveExpired(nowTicks, ref effects);
            case QuicConnectionTimerKind.FlowControlBlocked:
                if (!CanSendOrdinaryPackets)
                {
                    return false;
                }

                bool retried = TryRetryPendingStreamWriteRequests(nowTicks, ref effects);
                AppendLifecycleTimerEffects(ref effects);
                return retried;
            case QuicConnectionTimerKind.AckDelay:
                return HandleAckDelayTimerExpired(nowTicks, ref effects);
            case QuicConnectionTimerKind.Recovery:
                return HandleRecoveryTimerExpired(nowTicks, ref effects);
            case QuicConnectionTimerKind.KeyUpdateRetention:
                return HandleKeyUpdateRetentionTimerExpired(ref effects);
            case QuicConnectionTimerKind.PathMtuProbe:
                return HandlePathMtuProbeTimerExpired(nowTicks, ref effects);
            default:
                throw new ArgumentOutOfRangeException(nameof(timerExpiredEvent), "TimerKind was not recognized.");
        }
    }

    private bool HandleIdleTimeoutExpired(long nowTicks, ref QuicConnectionEffectAccumulator effects)
    {
        if (phase is QuicConnectionPhase.Closing or QuicConnectionPhase.Draining or QuicConnectionPhase.Discarded)
        {
            return false;
        }

        return DiscardConnection(nowTicks, QuicConnectionCloseOrigin.IdleTimeout, default, ref effects);
    }

    private bool HandleRecoveryTimerExpired(long nowTicks, ref QuicConnectionEffectAccumulator effects)
    {
        if (phase is not (QuicConnectionPhase.Establishing or QuicConnectionPhase.Active))
        {
            return false;
        }

        if (!TrySelectRecoveryTimer(nowTicks, out ulong deadline, out QuicPacketNumberSpace selectedPacketNumberSpace)
            || deadline > GetElapsedMicros(nowTicks))
        {
            AppendLifecycleTimerEffects(ref effects);
            return false;
        }

        // RFC 9002 A.9: a loss alarm is not a PTO, even if another space is overdue.
        if (TryRegisterDetectedLosses(nowTicks, selectedPacketNumberSpace))
        {
            _ = TryFlushPendingRetransmissions(selectedPacketNumberSpace, nowTicks, probePacket: false, ref effects);
            _ = TryFlushPendingApplicationSendsAfterRecoveryProgress(nowTicks, ref effects);
            AppendLifecycleTimerEffects(ref effects);
            return true;
        }

        if (phase == QuicConnectionPhase.Active && activePath is { } path
            && CanTrySmallerPackets(selectedPacketNumberSpace, recoveryController.ProbeTimeoutBackoffCount,
                HandshakeConfirmed, path, candidatePaths.Count != 0)
            && sendRuntime.HasOutstandingLargeStreamPacket())
        {
            ReduceActivePathToBaseSize(path, nowTicks, allowRediscovery: true, ref effects);
        }

        bool validationProbe = !recoveryController.HasAnyAckElicitingPacketsInFlight;
        bool sentProbe = validationProbe
            ? TrySendLongHeaderAckProbePacket(selectedPacketNumberSpace, nowTicks, probePacket: true, requireAckFrame: false, ref effects)
            : TrySendRecoveryProbes(selectedPacketNumberSpace, nowTicks, ref effects);
        if (!sentProbe)
        {
            return false;
        }

        recoveryController.RecordProbeTimeoutExpired();
        QuicMetrics.RecordProbeTimeout(tlsState.Role, selectedPacketNumberSpace);
        _ = TryFlushPendingApplicationSendsAfterRecoveryProgress(nowTicks, ref effects);
        AppendLifecycleTimerEffects(ref effects);
        return true;
    }

    internal static bool CanTrySmallerPackets(
        QuicPacketNumberSpace space,
        int previousTimeouts,
        bool handshakeConfirmed,
        in QuicConnectionActivePathRecord path,
        bool hasCandidatePath)
    {
        // Try a smaller recovery probe on the third PTO. Missing ACKs alone
        // cannot distinguish a size limit from a temporary outage.
        const int priorTimeoutThreshold = 2;
        var size = path.MaximumDatagramSizeState;
        return space == QuicPacketNumberSpace.ApplicationData
            && previousTimeouts >= priorTimeoutThreshold
            && handshakeConfirmed && !hasCandidatePath
            && path.IsValidated && path.AmplificationState.IsAddressValidated
            && size.HasDiscoveryProbeBeenSent && !size.IsProvisional
            && size.MaximumDatagramSizeBytes > QuicConnectionPathMaximumDatagramSizeState.MinimumAllowedMaximumDatagramSizeBytes;
    }

    private bool HandleKeyUpdateRetentionTimerExpired(ref QuicConnectionEffectAccumulator effects)
    {
        if (phase is not (QuicConnectionPhase.Establishing or QuicConnectionPhase.Active))
        {
            return false;
        }

        return TryDiscardRetainedOldOneRttKeyMaterial(ref effects);
    }

    internal bool TrySelectRecoveryTimer(
        long nowTicks,
        out ulong selectedRecoveryTimerMicros,
        out QuicPacketNumberSpace selectedPacketNumberSpace)
    {
        ulong nowMicros = GetElapsedMicros(nowTicks);
        ulong maxAckDelayMicros = QuicMaxAckDelayPolicy.ToMicroseconds(tlsState.PeerTransportParameters?.MaxAckDelay);
        bool isHandshakeConfirmed = HandshakeConfirmed;
        bool serverAtAntiAmplificationLimit = tlsState.Role == QuicTlsRole.Server
            && (activePath is null
                || (!activePath.Value.AmplificationState.IsAddressValidated
                    && activePath.Value.AmplificationState.RemainingSendBudget == 0));
        bool peerAddressValidationComplete = (transportFlags & QuicConnectionTransportState.PeerAddressValidated) != 0;
        return recoveryController.TrySelectLossDetectionTimer(
            nowMicros,
            maxAckDelayMicros,
            isHandshakeConfirmed,
            serverAtAntiAmplificationLimit,
            peerAddressValidationComplete,
            tlsState.HandshakeKeysAvailable,
            out selectedRecoveryTimerMicros,
            out selectedPacketNumberSpace,
            armClientValidation: tlsState.Role == QuicTlsRole.Client
                && phase == QuicConnectionPhase.Establishing
                && (initialPacketProtection is not null || tlsState.HandshakeKeysAvailable));
    }

    private bool TrySendRecoveryProbes(
        QuicPacketNumberSpace selectedPacketNumberSpace,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        bool sentProbe;
        switch (selectedPacketNumberSpace)
        {
            case QuicPacketNumberSpace.Initial:
                sentProbe = TrySendRecoveryProbeSequence(
                    QuicPacketNumberSpace.Initial,
                    QuicPacketNumberSpace.Handshake,
                    QuicPacketNumberSpace.ApplicationData,
                    nowTicks,
                    ref effects);
                break;
            case QuicPacketNumberSpace.Handshake:
                sentProbe = TrySendRecoveryProbeSequence(
                    QuicPacketNumberSpace.Handshake,
                    QuicPacketNumberSpace.Initial,
                    QuicPacketNumberSpace.ApplicationData,
                    nowTicks,
                    ref effects);
                break;
            case QuicPacketNumberSpace.ApplicationData:
                sentProbe = TrySendRecoveryProbeSequence(
                    QuicPacketNumberSpace.ApplicationData,
                    QuicPacketNumberSpace.Handshake,
                    QuicPacketNumberSpace.Initial,
                    nowTicks,
                    ref effects);
                break;
            default:
                return false;
        }

        if (sentProbe)
        {
            return true;
        }

        return selectedPacketNumberSpace == QuicPacketNumberSpace.ApplicationData
            ? TrySendRecoveryPingProbe(ref effects)
            : TrySendLongHeaderAckProbePacket(selectedPacketNumberSpace, nowTicks, probePacket: true, requireAckFrame: false, ref effects);
    }

    internal bool TrySendRecoveryProbeDatagram(
        QuicPacketNumberSpace packetNumberSpace,
        long nowTicks,
        ref List<QuicConnectionEffect>? effects)
    {
        QuicConnectionEffectAccumulator accumulator = CreateEffectAccumulator(effects);
        bool stateChanged = TrySendRecoveryProbeDatagram(packetNumberSpace, nowTicks, ref accumulator);
        StoreEffectAccumulator(ref effects, accumulator);
        return stateChanged;
    }

    internal bool TrySendRecoveryProbeDatagram(
        QuicPacketNumberSpace packetNumberSpace,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
        => TrySendRecoveryProbeDatagram(packetNumberSpace, nowTicks, ref effects, out _);

    private bool TrySendRecoveryProbeDatagram(
        QuicPacketNumberSpace packetNumberSpace,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects,
        out QuicConnectionSentPacketKey? source,
        QuicConnectionSentPacketKey? previousSource = null)
    {
        source = null;
        return packetNumberSpace switch
        {
            QuicPacketNumberSpace.Initial => TryFlushInitialPackets(
                    ref effects,
                    probePacket: true,
                    maximumDatagrams: 1)
                || TryFlushPendingRetransmissions(
                    QuicPacketNumberSpace.Initial,
                    nowTicks,
                    probePacket: true,
                    ref effects)
                || TryPromoteOutstandingProbePacket(QuicPacketNumberSpace.Initial, out source, previousSource)
                && TryFlushPendingRetransmissions(
                    QuicPacketNumberSpace.Initial,
                    nowTicks,
                    probePacket: true,
                    ref effects),
            QuicPacketNumberSpace.Handshake => TryFlushHandshakePackets(
                    ref effects,
                    probePacket: true,
                    maximumDatagrams: 1)
                || TryFlushPendingRetransmissions(
                    QuicPacketNumberSpace.Handshake,
                    nowTicks,
                    probePacket: true,
                    ref effects)
                || TryPromoteOutstandingProbePacket(QuicPacketNumberSpace.Handshake, out source, previousSource)
                && TryFlushPendingRetransmissions(
                    QuicPacketNumberSpace.Handshake,
                    nowTicks,
                    probePacket: true,
                    ref effects)
                || (pendingClientHandshakeAckProbeOnPto
                    && TrySendLongHeaderAckProbePacket(
                    QuicPacketNumberSpace.Handshake,
                    nowTicks,
                    probePacket: true,
                    requireAckFrame: true,
                    ref effects)),
            QuicPacketNumberSpace.ApplicationData => FlushPendingApplicationSends(nowTicks, probePacket: true, ref effects)
                || TryFlushPendingRetransmissions(
                    QuicPacketNumberSpace.ApplicationData,
                    nowTicks,
                    probePacket: true,
                    ref effects)
                || TryPromoteOutstandingProbePacket(QuicPacketNumberSpace.ApplicationData, out source, previousSource)
                && TryFlushPendingRetransmissions(
                    QuicPacketNumberSpace.ApplicationData,
                    nowTicks,
                    probePacket: true,
                    ref effects),
            _ => false,
        };
    }

    private bool TryPromoteOutstandingProbePacket(QuicPacketNumberSpace packetNumberSpace)
        => TryPromoteOutstandingProbePacket(packetNumberSpace, out _, null);

    private bool TryPromoteOutstandingProbePacket(
        QuicPacketNumberSpace packetNumberSpace,
        out QuicConnectionSentPacketKey? source,
        QuicConnectionSentPacketKey? previousSource)
    {
        source = null;
        bool preferStreamData = packetNumberSpace == QuicPacketNumberSpace.ApplicationData;
        bool preferCryptoData = packetNumberSpace is QuicPacketNumberSpace.Initial or QuicPacketNumberSpace.Handshake;
        QuicConnectionSentPacketKey? candidateKey = null;
        bool candidateIsProbePacket = false;
        bool candidateHasPreferredPayload = false;
        bool candidateCarriesStreamData = false;
        bool candidateClosesStream = false;
        ulong candidateStreamEndOffset = 0;
        bool candidateHasCryptoPriority = false;
        ulong candidateCryptoEndOffset = 0;

        foreach (KeyValuePair<QuicConnectionSentPacketKey, QuicConnectionSentPacket> entry in sendRuntime.SentPackets)
        {
            if (entry.Key.PacketNumberSpace != packetNumberSpace)
            {
                continue;
            }

            QuicConnectionSentPacket packet = entry.Value;
            // Prefer distinct stream work on the second probe. CRYPTO can repeat
            // a flight when it is the only way to make handshake progress.
            if (previousSource.HasValue && packetNumberSpace == QuicPacketNumberSpace.ApplicationData
                && (entry.Key == previousSource.Value || packet.ProbePacket))
            {
                continue;
            }

            if (!packet.AckEliciting
                || packet.AckOnlyPacket
                || !packet.Retransmittable
                || packet.PacketBytes.IsEmpty)
            {
                continue;
            }

            bool entryIsProbePacket = packet.ProbePacket;
            bool entryHasCryptoPriority = false;
            ulong entryCryptoEndOffset = 0;
            if (preferCryptoData)
            {
                entryHasCryptoPriority = TryGetCryptoProbeSelectionPriority(
                    packet,
                    out entryCryptoEndOffset);
            }

            bool entryHasPreferredPayload = preferCryptoData
                ? entryHasCryptoPriority
                : !preferStreamData
                || packet.StreamId.HasValue
                || packet.StreamIds is { Length: > 0 };
            bool entryCarriesStreamData = false;
            bool entryClosesStream = false;
            ulong entryStreamEndOffset = 0;
            if (preferStreamData
                && entryHasPreferredPayload)
            {
                _ = TryGetApplicationProbeSelectionPriority(
                    packet,
                    out entryCarriesStreamData,
                    out entryClosesStream,
                    out entryStreamEndOffset);
            }

            if (candidateKey is not null)
            {
                if (preferCryptoData)
                {
                    if (!IsPreferredOutstandingCryptoProbeCandidate(
                            candidateHasCryptoPriority,
                            candidateCryptoEndOffset,
                            candidateIsProbePacket,
                            candidateKey.Value.PacketNumber,
                            entryHasCryptoPriority,
                            entryCryptoEndOffset,
                            entryIsProbePacket,
                            entry.Key.PacketNumber))
                    {
                        continue;
                    }
                }
                else
                {
                    bool samePayloadClass = candidateHasPreferredPayload == entryHasPreferredPayload;
                    bool preferEntryForFreshness = candidateIsProbePacket
                        && !entryIsProbePacket
                        && samePayloadClass;
                    if (!candidateIsProbePacket && entryIsProbePacket && samePayloadClass)
                    {
                        continue;
                    }

                    if (!preferEntryForFreshness)
                    {
                        if (candidateHasPreferredPayload && !entryHasPreferredPayload)
                        {
                            continue;
                        }

                        if (!candidateHasPreferredPayload && entryHasPreferredPayload)
                        {
                            // Prefer application packets that actually repair stream progress.
                        }
                        else if (preferStreamData)
                        {
                            if (!IsPreferredApplicationProbeCandidate(
                                    candidateCarriesStreamData,
                                    candidateClosesStream,
                                    candidateStreamEndOffset,
                                    candidateKey.Value.PacketNumber,
                                    entryCarriesStreamData,
                                    entryClosesStream,
                                    entryStreamEndOffset,
                                    entry.Key.PacketNumber))
                            {
                                continue;
                            }
                        }
                        else if (entry.Key.PacketNumber >= candidateKey.Value.PacketNumber)
                        {
                            continue;
                        }
                    }
                }
            }

            candidateKey = entry.Key;
            candidateIsProbePacket = entryIsProbePacket;
            candidateHasPreferredPayload = entryHasPreferredPayload;
            candidateCarriesStreamData = entryCarriesStreamData;
            candidateClosesStream = entryClosesStream;
            candidateStreamEndOffset = entryStreamEndOffset;
            candidateHasCryptoPriority = entryHasCryptoPriority;
            candidateCryptoEndOffset = entryCryptoEndOffset;
        }

        if (candidateKey is null)
        {
            return false;
        }

        source = candidateKey;
        return sendRuntime.TryQueueProbeCopy(candidateKey.Value);
    }

    private static bool IsPreferredOutstandingCryptoProbeCandidate(
        bool currentHasCryptoPriority,
        ulong currentCryptoEndOffset,
        bool currentProbePacket,
        ulong currentPacketNumber,
        bool candidateHasCryptoPriority,
        ulong candidateCryptoEndOffset,
        bool candidateProbePacket,
        ulong candidatePacketNumber)
    {
        if (currentHasCryptoPriority != candidateHasCryptoPriority)
        {
            return candidateHasCryptoPriority;
        }

        if (currentHasCryptoPriority)
        {
            if (currentCryptoEndOffset != candidateCryptoEndOffset)
            {
                return candidateCryptoEndOffset > currentCryptoEndOffset;
            }

            if (currentProbePacket != candidateProbePacket)
            {
                return !candidateProbePacket;
            }

            return candidatePacketNumber > currentPacketNumber;
        }

        if (currentProbePacket != candidateProbePacket)
        {
            return !candidateProbePacket;
        }

        return candidatePacketNumber < currentPacketNumber;
    }

    private bool TryGetApplicationProbeSelectionPriority(
        QuicConnectionSentPacket packet,
        out bool carriesStreamData,
        out bool closesStream,
        out ulong streamEndOffset)
    {
        if (!packet.PlaintextPayload.IsEmpty)
        {
            return TryParseApplicationProbeSelectionPriority(
                packet.PlaintextPayload.Span,
                out carriesStreamData,
                out closesStream,
                out streamEndOffset);
        }

        return TryGetApplicationProbeSelectionPriority(
            packet.PacketBytes,
            out carriesStreamData,
            out closesStream,
            out streamEndOffset);
    }

    private bool TryGetApplicationProbeSelectionPriority(
        QuicConnectionRetransmissionPlan retransmission,
        out bool carriesStreamData,
        out bool closesStream,
        out ulong streamEndOffset)
    {
        if (!retransmission.PlaintextPayload.IsEmpty)
        {
            return TryParseApplicationProbeSelectionPriority(
                retransmission.PlaintextPayload.Span,
                out carriesStreamData,
                out closesStream,
                out streamEndOffset);
        }

        return TryGetApplicationProbeSelectionPriority(
            retransmission.PacketBytes,
            out carriesStreamData,
            out closesStream,
            out streamEndOffset);
    }

    private bool TryGetApplicationProbeSelectionPriority(
        ReadOnlyMemory<byte> packetBytes,
        out bool carriesStreamData,
        out bool closesStream,
        out ulong streamEndOffset)
    {
        carriesStreamData = false;
        closesStream = false;
        streamEndOffset = 0;

        if (!tlsState.OneRttProtectPacketProtectionMaterial.HasValue)
        {
            return false;
        }

        QuicHandshakeFlowCoordinator probeSelectionCoordinator = new(CurrentPeerDestinationConnectionId);
        QuicBufferLease openedPacket = default;
        try
        {
            if (!probeSelectionCoordinator.TryOpenProtectedApplicationDataPacketLease(
                    packetBytes.Span,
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

            return TryParseApplicationProbeSelectionPriority(
                openedPacket.Span.Slice(payloadOffset, payloadLength),
                out carriesStreamData,
                out closesStream,
                out streamEndOffset);
        }
        finally
        {
            openedPacket.Dispose();
        }
    }

    private static bool TryParseApplicationProbeSelectionPriority(
        ReadOnlySpan<byte> payload,
        out bool carriesStreamData,
        out bool closesStream,
        out ulong streamEndOffset)
    {
        carriesStreamData = false;
        closesStream = false;
        streamEndOffset = 0;

        bool parsedStreamFrame = false;
        int offset = 0;
        while (offset < payload.Length)
        {
            ReadOnlySpan<byte> remaining = payload[offset..];
            int paddingLength = 0;
            while (paddingLength < remaining.Length
                && remaining[paddingLength] == 0)
            {
                paddingLength++;
            }

            if (paddingLength > 0)
            {
                offset += paddingLength;
                continue;
            }

            if (QuicStreamParser.TryParseStreamFrame(remaining, out QuicStreamFrame streamFrame))
            {
                parsedStreamFrame = true;
                carriesStreamData |= streamFrame.StreamDataLength > 0;
                closesStream |= streamFrame.IsFin;
                ulong streamFrameEndOffset = streamFrame.Offset + (ulong)streamFrame.StreamDataLength;
                if (streamFrameEndOffset > streamEndOffset)
                {
                    streamEndOffset = streamFrameEndOffset;
                }

                offset += streamFrame.ConsumedLength;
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

            if (QuicFrameCodec.TryParseCryptoFrame(remaining, out _, out int cryptoBytesConsumed))
            {
                offset += cryptoBytesConsumed;
                continue;
            }

            if (QuicFrameCodec.TryParseNewTokenFrame(remaining, out _, out int newTokenBytesConsumed))
            {
                offset += newTokenBytesConsumed;
                continue;
            }

            if (QuicFrameCodec.TryParseHandshakeDoneFrame(remaining, out _, out int handshakeDoneBytesConsumed))
            {
                offset += handshakeDoneBytesConsumed;
                continue;
            }

            break;
        }

        return parsedStreamFrame;
    }

    private static bool IsPreferredApplicationProbeCandidate(
        bool currentCarriesStreamData,
        bool currentClosesStream,
        ulong currentStreamEndOffset,
        ulong currentPacketNumber,
        bool candidateCarriesStreamData,
        bool candidateClosesStream,
        ulong candidateStreamEndOffset,
        ulong candidatePacketNumber)
    {
        if (currentCarriesStreamData != candidateCarriesStreamData)
        {
            return candidateCarriesStreamData;
        }

        if (currentClosesStream != candidateClosesStream)
        {
            return candidateClosesStream;
        }

        if (currentStreamEndOffset != candidateStreamEndOffset)
        {
            return candidateStreamEndOffset > currentStreamEndOffset;
        }

        return candidatePacketNumber > currentPacketNumber;
    }

    private bool TrySendRecoveryProbeSequence(
        QuicPacketNumberSpace firstPacketNumberSpace,
        QuicPacketNumberSpace secondPacketNumberSpace,
        QuicPacketNumberSpace thirdPacketNumberSpace,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (firstPacketNumberSpace == QuicPacketNumberSpace.ApplicationData
            && IsInitialAndHandshakePair(secondPacketNumberSpace, thirdPacketNumberSpace))
        {
            bool sentCryptoProbe = TrySendCoalescedCryptoRecoveryProbeDatagram(
                    secondPacketNumberSpace,
                    thirdPacketNumberSpace,
                    nowTicks,
                    ref effects)
                || TrySendRecoveryProbeDatagram(secondPacketNumberSpace, nowTicks, ref effects)
                || TrySendRecoveryProbeDatagram(thirdPacketNumberSpace, nowTicks, ref effects);
            if (sentCryptoProbe)
            {
                _ = TrySendRecoveryProbeDatagram(firstPacketNumberSpace, nowTicks, ref effects);
                return true;
            }
        }

        if (TrySendCoalescedCryptoRecoveryProbeDatagram(
            firstPacketNumberSpace,
            secondPacketNumberSpace,
            nowTicks,
            ref effects))
        {
            _ = TrySendAdditionalRecoveryProbeDatagram(
                firstPacketNumberSpace,
                secondPacketNumberSpace,
                thirdPacketNumberSpace,
                nowTicks,
                initialAndHandshakeAlreadyCoalesced: true,
                ref effects);
            return true;
        }

        if (!TrySendRecoveryProbeDatagram(firstPacketNumberSpace, nowTicks, ref effects, out var firstSource))
        {
            return false;
        }

        _ = TrySendAdditionalRecoveryProbeDatagram(
            firstPacketNumberSpace,
            secondPacketNumberSpace,
            thirdPacketNumberSpace,
            nowTicks,
            initialAndHandshakeAlreadyCoalesced: false,
            ref effects,
            firstSource);
        return true;
    }

    internal bool TrySendAdditionalRecoveryProbeDatagram(
        QuicPacketNumberSpace firstPacketNumberSpace,
        QuicPacketNumberSpace secondPacketNumberSpace,
        QuicPacketNumberSpace thirdPacketNumberSpace,
        long nowTicks,
        bool initialAndHandshakeAlreadyCoalesced,
        ref List<QuicConnectionEffect>? effects)
    {
        QuicConnectionEffectAccumulator accumulator = CreateEffectAccumulator(effects);
        bool stateChanged = TrySendAdditionalRecoveryProbeDatagram(
            firstPacketNumberSpace,
            secondPacketNumberSpace,
            thirdPacketNumberSpace,
            nowTicks,
            initialAndHandshakeAlreadyCoalesced,
            ref accumulator);
        StoreEffectAccumulator(ref effects, accumulator);
        return stateChanged;
    }

    internal bool TrySendAdditionalRecoveryProbeDatagram(
        QuicPacketNumberSpace firstPacketNumberSpace,
        QuicPacketNumberSpace secondPacketNumberSpace,
        QuicPacketNumberSpace thirdPacketNumberSpace,
        long nowTicks,
        bool initialAndHandshakeAlreadyCoalesced,
        ref QuicConnectionEffectAccumulator effects,
        QuicConnectionSentPacketKey? firstSource = null)
    {
        if (initialAndHandshakeAlreadyCoalesced)
        {
            if (IsInitialAndHandshakePair(firstPacketNumberSpace, secondPacketNumberSpace)
                && thirdPacketNumberSpace == QuicPacketNumberSpace.ApplicationData
                && TrySendCoalescedHandshakeAndApplicationRecoveryProbeDatagram(
                    nowTicks,
                    ref effects))
            {
                return true;
            }

            return TrySendRecoveryProbeDatagram(thirdPacketNumberSpace, nowTicks, ref effects);
        }

        if (firstPacketNumberSpace == QuicPacketNumberSpace.Initial
            && secondPacketNumberSpace == QuicPacketNumberSpace.Handshake
            && thirdPacketNumberSpace == QuicPacketNumberSpace.ApplicationData)
        {
            return TrySendCoalescedHandshakeAndApplicationRecoveryProbeDatagram(
                    nowTicks,
                    ref effects)
                || TrySendRecoveryProbeDatagram(secondPacketNumberSpace, nowTicks, ref effects)
                || TrySendRecoveryProbeDatagram(thirdPacketNumberSpace, nowTicks, ref effects)
                || TrySendRecoveryProbeDatagram(firstPacketNumberSpace, nowTicks, ref effects, out _, firstSource);
        }

        if (IsInitialAndHandshakePair(firstPacketNumberSpace, secondPacketNumberSpace)
            && thirdPacketNumberSpace == QuicPacketNumberSpace.ApplicationData
            && TrySendCoalescedHandshakeAndApplicationRecoveryProbeDatagram(
                nowTicks,
                ref effects))
        {
            return true;
        }

        if (IsInitialAndHandshakePair(firstPacketNumberSpace, secondPacketNumberSpace)
            && thirdPacketNumberSpace == QuicPacketNumberSpace.ApplicationData
            && TrySendRecoveryProbeDatagram(thirdPacketNumberSpace, nowTicks, ref effects))
        {
            return true;
        }

        if (IsInitialAndHandshakePair(firstPacketNumberSpace, secondPacketNumberSpace))
        {
            return TrySendRecoveryProbeDatagram(secondPacketNumberSpace, nowTicks, ref effects)
                || TrySendRecoveryProbeDatagram(firstPacketNumberSpace, nowTicks, ref effects, out _, firstSource);
        }

        return TrySendRecoveryProbeDatagram(firstPacketNumberSpace, nowTicks, ref effects, out _, firstSource);
    }

    internal bool TrySendRecoveryPingProbe(ref List<QuicConnectionEffect>? effects)
    {
        QuicConnectionEffectAccumulator accumulator = CreateEffectAccumulator(effects);
        bool stateChanged = TrySendRecoveryPingProbe(ref accumulator);
        StoreEffectAccumulator(ref effects, accumulator);
        return stateChanged;
    }

    private bool TrySendRecoveryPingProbe(ref QuicConnectionEffectAccumulator effects)
    {
        if (activePath is null
            || !activePath.Value.MaximumDatagramSizeState.CanSendOrdinaryPackets
            || !tlsState.OneRttProtectPacketProtectionMaterial.HasValue)
        {
            return false;
        }

        if (TryHandlePacketNumberExhaustion(QuicPacketNumberSpace.ApplicationData, ref effects))
        {
            return true;
        }

        Span<byte> applicationPayload = stackalloc byte[ApplicationMinimumProtectedPayloadLength];
        applicationPayload.Clear();
        if (!QuicFrameCodec.TryFormatPingFrame(applicationPayload, out int bytesWritten)
            || bytesWritten <= 0)
        {
            return false;
        }

        QuicConnectionActivePathRecord currentPath = activePath.Value;
        if (!TryPrepareOneRttProtectionForAeadLimit(
                "The connection runtime could not protect the recovery PING probe packet.",
                ref effects,
                out _))
        {
            return false;
        }

        if (!handshakeFlowCoordinator.TryBuildProtectedApplicationDataPacket(
            applicationPayload[..bytesWritten],
            tlsState.OneRttProtectPacketProtectionMaterial!.Value,
            tlsState.CurrentOneRttKeyPhaseBit,
            currentPath.SpinBitState.StoredValue,
            PeerSupportsGreasedQuicBit,
            out ulong packetNumber,
            out byte[] protectedPacket))
        {
            return false;
        }

        if (!tlsState.TryRecordCurrentOneRttProtectionUse())
        {
            return false;
        }

        if (!currentPath.MaximumDatagramSizeState.CanSend((ulong)protectedPacket.Length))
        {
            return false;
        }

        if (!currentPath.AmplificationState.TryConsumeSendBudget(
            protectedPacket.Length,
            out QuicConnectionPathAmplificationState updatedAmplificationState))
        {
            return false;
        }

        activePath = currentPath with
        {
            AmplificationState = updatedAmplificationState,
        };

        TrackApplicationPacket(packetNumber, protectedPacket, retransmittable: false, probePacket: true);
        AppendEffect(ref effects, new QuicConnectionSendDatagramEffect(
            currentPath.Identity,
            protectedPacket));
        return true;
    }

    private bool CanSearchPathMtu(in QuicConnectionActivePathRecord path, long nowTicks, out ulong target)
    {
        target = 0;
        var size = path.MaximumDatagramSizeState;
        if (!size.IsDiscoveryDue(nowTicks) || HasOutstandingPathMtuProbe
            || !path.IsValidated || !path.AmplificationState.IsAddressValidated
            || !HandshakeConfirmed || phase != QuicConnectionPhase.Active
            || (tlsState.Role == QuicTlsRole.Server && !handshakeDonePacketSent)
            || !tlsState.OneRttProtectPacketProtectionMaterial.HasValue)
        {
            return false;
        }

        ulong peerLimit = tlsState.PeerTransportParameters?.MaxUdpPayloadSize
            ?? QuicTransportParameters.DefaultMaxUdpPayloadSize;
        if (peerLimit <= size.MaximumDatagramSizeBytes)
        {
            return false;
        }

        target = GetPathMtuProbeSize(path.Identity, peerLimit);
        return size.CanSend(target, isProbePacket: true);
    }

    private bool TrySendPathMtuProbe(long nowTicks, ref QuicConnectionEffectAccumulator effects)
    {
        if (activePath is not QuicConnectionActivePathRecord currentPath
            || !CanSearchPathMtu(in currentPath, nowTicks, out ulong probeSizeBytes))
        {
            return false;
        }

        if (TryHandlePacketNumberExhaustion(QuicPacketNumberSpace.ApplicationData, ref effects))
        {
            return true;
        }

        int fixedPacketBytes = 1
            + handshakeFlowCoordinator.DestinationConnectionId.Length
            + ApplicationPacketNumberLengthBytes
            + QuicInitialPacketProtection.AuthenticationTagLength;
        int payloadBytes = checked((int)probeSizeBytes - fixedPacketBytes);
        if (payloadBytes < ApplicationMinimumProtectedPayloadLength)
        {
            return false;
        }

        Span<byte> applicationPayload = stackalloc byte[payloadBytes];
        applicationPayload.Clear();
        if (!QuicFrameCodec.TryFormatPingFrame(applicationPayload, out int bytesWritten)
            || bytesWritten <= 0)
        {
            return false;
        }

        if (!TryPrepareOneRttProtectionForAeadLimit(
                "The connection runtime could not protect the path MTU probe packet.",
                ref effects,
                out _))
        {
            return false;
        }

        if (!handshakeFlowCoordinator.TryBuildProtectedApplicationDataPacket(
                applicationPayload,
                tlsState.OneRttProtectPacketProtectionMaterial!.Value,
                tlsState.CurrentOneRttKeyPhaseBit,
                currentPath.SpinBitState.StoredValue,
                PeerSupportsGreasedQuicBit,
                out ulong packetNumber,
                out byte[] protectedPacket))
        {
            return false;
        }

        if (!tlsState.TryRecordCurrentOneRttProtectionUse())
        {
            return false;
        }

        if ((ulong)protectedPacket.Length != probeSizeBytes
            || !currentPath.AmplificationState.TryConsumeSendBudget(
                protectedPacket.Length,
                out QuicConnectionPathAmplificationState updatedAmplificationState)
            || !dplpmtudState.TryTrackProbe(currentPath.Identity, packetNumber, probeSizeBytes))
        {
            return false;
        }

        outstandingPathMtuProbe = (packetNumber, currentPath.Identity);
        activePath = currentPath with
        {
            AmplificationState = updatedAmplificationState,
            MaximumDatagramSizeState = currentPath.MaximumDatagramSizeState.WithDiscoveryProbeSent(nowTicks),
        };

        TrackApplicationPacket(packetNumber, protectedPacket, retransmittable: false, probePacket: true, pathProbe: true);
        AppendEffect(ref effects, new QuicConnectionSendDatagramEffect(
            currentPath.Identity,
            protectedPacket));
        return true;
    }

    private bool TryArmPathMtuProbeTimer(long nowTicks)
    {
        if (pendingPathMtuProbeDueTicks.HasValue
            || activePath is not QuicConnectionActivePathRecord currentPath
            || !CanSearchPathMtu(in currentPath, nowTicks, out _))
        {
            return false;
        }

        long delayTicks = Math.Max(1, Stopwatch.Frequency * PathMtuProbeDelayMilliseconds / 1_000);
        pendingPathMtuProbeDueTicks = nowTicks > long.MaxValue - delayTicks
            ? long.MaxValue
            : nowTicks + delayTicks;
        pendingPathMtuProbePathIdentity = currentPath.Identity;
        return true;
    }

    private bool HandlePathMtuProbeTimerExpired(long nowTicks, ref QuicConnectionEffectAccumulator effects)
    {
        QuicConnectionPathIdentity? scheduledPathIdentity = pendingPathMtuProbePathIdentity;
        pendingPathMtuProbeDueTicks = null;
        pendingPathMtuProbePathIdentity = null;

        if (scheduledPathIdentity is not QuicConnectionPathIdentity scheduledPath
            || activePath is not QuicConnectionActivePathRecord currentPath
            || currentPath.Identity != scheduledPath)
        {
            AppendLifecycleTimerEffects(ref effects);
            return false;
        }

        if (applicationSendQueue.Count > 0
            || sendRuntime.HasAckElicitingPacketsInFlight
            || sendRuntime.HasPendingRetransmission(QuicPacketNumberSpace.ApplicationData))
        {
            pendingPathMtuProbePathIdentity = scheduledPath;
            AppendLifecycleTimerEffects(ref effects);
            return false;
        }

        bool sent = TrySendPathMtuProbe(nowTicks, ref effects);
        AppendLifecycleTimerEffects(ref effects);
        return sent;
    }

    internal static ulong GetPathMtuProbeSize(
        QuicConnectionPathIdentity pathIdentity,
        ulong peerMaximumUdpPayloadSize = QuicTransportParameters.DefaultMaxUdpPayloadSize)
    {
        ulong addressFamilyTarget = IPAddress.TryParse(pathIdentity.RemoteAddress, out IPAddress? remoteAddress)
            && remoteAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                ? CommonEthernetIpv4QuicDatagramSizeBytes
                : CommonEthernetIpv6QuicDatagramSizeBytes;
        return Math.Min(addressFamilyTarget, peerMaximumUdpPayloadSize);
    }

    private bool DiscardConnection(
        long nowTicks,
        QuicConnectionCloseOrigin origin,
        QuicConnectionCloseMetadata closeMetadata,
        ref QuicConnectionEffectAccumulator effects)
    {
        System.Diagnostics.Debug.WriteLine($"[QUIC] {nameof(DiscardConnection)} phase={phase}->Discarded origin={origin} reason='{closeMetadata.ReasonPhrase}'");
        phase = QuicConnectionPhase.Discarded;
        ReleaseEstablishmentAndMigrationState();
        lifecycleTimerState.ClearTerminalEndTicks();
        terminalState = new QuicConnectionTerminalState(
            QuicConnectionPhase.Discarded,
            origin,
            closeMetadata,
            nowTicks);

        terminalCompletion.TrySetResult(terminalState);
        discardedCompletion.TrySetResult();
        Exception terminalException = CreateTerminalException(terminalState.Value);
        CompletePendingStreamOperations(terminalException);
        NotifyAllStreamObservers(terminalException);
        AppendEffect(ref effects, new QuicConnectionNotifyStreamsOfTerminalStateEffect(terminalState.Value));
        AppendEffect(ref effects, new QuicConnectionDiscardConnectionStateEffect(terminalState));
        AppendLifecycleTimerEffects(ref effects);
        return true;
    }

    private void RetireAllStatelessResetTokens(ref QuicConnectionEffectAccumulator effects)
    {
        int issuedConnectionIdCount = issuedConnectionIdState.IssuedConnectionIdCount;
        if (issuedConnectionIdCount == 0)
        {
            return;
        }

        ulong[]? connectionIds = ArrayPool<ulong>.Shared.Rent(issuedConnectionIdCount);
        int connectionIdCount = 0;
        try
        {
            foreach (ulong connectionId in issuedConnectionIdState.StatelessResetTokensByConnectionId.Keys)
            {
                connectionIds[connectionIdCount++] = connectionId;
            }

            for (int index = 0; index < connectionIdCount; index++)
            {
                ulong connectionId = connectionIds[index];
                if (issuedConnectionIdState.TryRetireIssuedConnectionId(connectionId, out byte[]? connectionIdBytes))
                {
                    if (connectionIdBytes is not null)
                    {
                        AppendEffect(ref effects, new QuicConnectionRetireConnectionIdRouteEffect(connectionId, connectionIdBytes));
                    }

                    AppendEffect(ref effects, new QuicConnectionRetireStatelessResetTokenEffect(connectionId));
                }
            }
        }
        finally
        {
            ArrayPool<ulong>.Shared.Return(connectionIds, clearArray: true);
        }
    }

    private bool RecomputeIdleTimeoutState(long nowTicks)
    {
        if (!QuicIdleTimeoutState.TryComputeEffectiveIdleTimeoutMicros(
            localMaxIdleTimeoutMicros,
            peerMaxIdleTimeoutMicros,
            currentProbeTimeoutMicros,
            out ulong effectiveIdleTimeoutMicros))
        {
            if (idleTimeoutState is null)
            {
                return false;
            }

            idleTimeoutState = null;
            return true;
        }

        if (idleTimeoutState is not null)
        {
            return idleTimeoutState.TryUpdateEffectiveIdleTimeoutMicros(effectiveIdleTimeoutMicros);
        }

        idleTimeoutState = new QuicIdleTimeoutState(effectiveIdleTimeoutMicros);
        idleTimeoutState.RecordPeerPacketProcessed(GetElapsedMicros(nowTicks));
        return true;
    }
}
