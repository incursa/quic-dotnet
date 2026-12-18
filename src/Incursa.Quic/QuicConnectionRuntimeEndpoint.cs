// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace Incursa.Quic;

/// <summary>
/// Owns the endpoint-side ingress pipeline, route registries, and handoff into the sharded connection runtime host.
/// </summary>
internal sealed class QuicConnectionRuntimeEndpoint : IAsyncDisposable, IDisposable
{
    private readonly IMonotonicClock clock;
    private readonly byte[] resetIndexKey = RandomNumberGenerator.GetBytes(HMACSHA256.HashSizeInBytes);
    private readonly QuicConnectionRuntimeHost host;
    private readonly ConcurrentDictionary<QuicConnectionHandle, byte> registeredHandles = new();
    private readonly ConcurrentDictionary<QuicConnectionHandle, QuicConnectionPathIdentity> pathByHandle = new();
    private readonly ConcurrentDictionary<QuicConnectionHandle, ConcurrentDictionary<QuicConnectionIdKey, byte>> routeIdsByHandle = new();
    private readonly ConcurrentDictionary<byte, ConcurrentDictionary<QuicConnectionIdKey, QuicConnectionHandle>> routesByLength = new();
    private readonly ConcurrentDictionary<QuicConnectionHandle, ConcurrentDictionary<QuicConnectionIdKey, ulong>> statelessResetConnectionIdsByRouteIdByHandle = new();
    private readonly ConcurrentDictionary<QuicConnectionHandle, ConcurrentDictionary<ulong, byte>> statelessResetTokenIdsByHandle = new();
    private readonly ConcurrentDictionary<QuicConnectionStatelessResetMatchKey, QuicConnectionStatelessResetBinding> statelessResetBindingsByMatchKey = new();
    private readonly ConcurrentDictionary<(QuicConnectionHandle Handle, ulong ConnectionId), QuicConnectionStatelessResetBinding> statelessResetBindingsByConnectionId = new();
    private readonly ConcurrentDictionary<byte, ConcurrentDictionary<QuicConnectionIdKey, QuicConnectionStatelessResetBinding>> retainedStatelessResetBindingsByRouteLength = new();
    private readonly ConcurrentDictionary<QuicConnectionHandle, QuicConnectionVersionProfile> versionProfilesByHandle = new();
    private readonly ConcurrentDictionary<QuicConnectionHandle, ulong> maxUdpPayloadSizeByHandle = new();
    private readonly ConcurrentDictionary<string, int> statelessResetEmissionCountsByRemoteAddress = new(StringComparer.Ordinal);
    private readonly int maximumStatelessResetEmissionsPerRemoteAddress;

    public QuicConnectionRuntimeEndpoint(
        int shardCount,
        IMonotonicClock? clock = null,
        int maximumStatelessResetEmissionsPerRemoteAddress = 1,
        bool suppressHostedTimerEffectObjects = false,
        QuicConnectionShardPlacementObservationMode
            placementObservationMode =
                QuicConnectionShardPlacementObservationMode.Disabled,
        QuicConnectionShardPlacementPolicyValue? forcedPlacementValue = null)
    {
        if (shardCount <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(shardCount));
        }

        if (maximumStatelessResetEmissionsPerRemoteAddress < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumStatelessResetEmissionsPerRemoteAddress));
        }

        this.clock = clock ?? new MonotonicClock();
        host = new QuicConnectionRuntimeHost(
            shardCount,
            this.clock,
            suppressHostedTimerEffectObjects,
            placementObservationMode,
            forcedPlacementValue);
        this.maximumStatelessResetEmissionsPerRemoteAddress = maximumStatelessResetEmissionsPerRemoteAddress;
    }

    public int ShardCount => host.ShardCount;

    public QuicConnectionRuntimeHost Host => host;

    internal void ReportLocalDatagramSizeRejection(
        QuicConnectionHandle? handle,
        in QuicConnectionSendDatagramUpdate update)
    {
        if (handle is QuicConnectionHandle owner && !update.Datagram.IsEmpty)
        {
            // The send buffer belongs to the dispatch turn. Queue only the outcome.
            _ = host.TryPostEvent(owner, new QuicConnectionLocalDatagramSizeRejectedEvent(
                clock.Ticks, update.PathIdentity, update.Datagram.Length));
        }
    }

    // CONTEXT: The endpoint keeps routing, CID ownership, and retained stateless-reset bindings in
    // separate maps because packet routing, CID retirement, and late reset handling each use a different
    // key shape. The split is intentional so unregistering a handle can still preserve a retained
    // stateless-reset route when requested.
    // SEE: code:src/Incursa.Quic/QuicConnectionRuntimeEndpoint.cs#TryRegisterConnectionId
    // SEE: code:src/Incursa.Quic/QuicConnectionRuntimeEndpoint.cs#TryRetireConnectionId
    // SEE: code:src/Incursa.Quic/QuicConnectionRuntimeEndpoint.cs#RetainStatelessResetRoute
    internal ConcurrentDictionary<QuicConnectionHandle, ConcurrentDictionary<QuicConnectionIdKey, byte>> RouteIdsByHandle => routeIdsByHandle;

    internal ConcurrentDictionary<byte, ConcurrentDictionary<QuicConnectionIdKey, QuicConnectionHandle>> RoutesByLength => routesByLength;

    internal ConcurrentDictionary<QuicConnectionHandle, ConcurrentDictionary<QuicConnectionIdKey, ulong>> StatelessResetConnectionIdsByRouteIdByHandle => statelessResetConnectionIdsByRouteIdByHandle;

    internal ConcurrentDictionary<QuicConnectionHandle, ConcurrentDictionary<ulong, byte>> StatelessResetTokenIdsByHandle => statelessResetTokenIdsByHandle;

    internal ConcurrentDictionary<QuicConnectionStatelessResetMatchKey, QuicConnectionStatelessResetBinding> StatelessResetBindingsByMatchKey => statelessResetBindingsByMatchKey;

    internal ConcurrentDictionary<(QuicConnectionHandle Handle, ulong ConnectionId), QuicConnectionStatelessResetBinding> StatelessResetBindingsByConnectionId => statelessResetBindingsByConnectionId;

    internal ConcurrentDictionary<byte, ConcurrentDictionary<QuicConnectionIdKey, QuicConnectionStatelessResetBinding>> RetainedStatelessResetBindingsByRouteLength => retainedStatelessResetBindingsByRouteLength;

    internal void SetVersionProfileForTests(QuicConnectionHandle handle, QuicConnectionVersionProfile versionProfile)
    {
        versionProfilesByHandle[handle] = versionProfile;
    }

    public QuicConnectionHandle AllocateConnectionHandle()
    {
        return host.AllocateConnectionHandle();
    }

    public int GetShardIndex(QuicConnectionHandle handle)
    {
        return host.GetShardIndex(handle);
    }

    public bool TryRegisterConnection(QuicConnectionHandle handle, QuicConnectionRuntime runtime)
    {
        if (!host.TryRegisterConnection(handle, runtime))
        {
            return false;
        }

        if (!registeredHandles.TryAdd(handle, 0))
        {
            host.TryUnregisterConnection(handle);
            return false;
        }

        versionProfilesByHandle[handle] = runtime.VersionProfile;
        maxUdpPayloadSizeByHandle[handle] = QuicTransportParameters.DefaultMaxUdpPayloadSize;

        return true;
    }

    public bool TryUnregisterConnection(QuicConnectionHandle handle, bool preserveStatelessResetEmissionState = false)
    {
        if (!registeredHandles.ContainsKey(handle))
        {
            return false;
        }

        if (!host.TryUnregisterConnection(handle))
        {
            return false;
        }

        registeredHandles.TryRemove(handle, out _);
        pathByHandle.TryRemove(handle, out _);
        versionProfilesByHandle.TryRemove(handle, out _);
        maxUdpPayloadSizeByHandle.TryRemove(handle, out _);

        if (routeIdsByHandle.TryRemove(handle, out ConcurrentDictionary<QuicConnectionIdKey, byte>? routeIds))
        {
            foreach (QuicConnectionIdKey routeId in routeIds.Keys)
            {
                if (preserveStatelessResetEmissionState)
                {
                    RetainStatelessResetRoute(handle, routeId);
                }

                TryRemoveRoute(handle, routeId);
            }
        }

        statelessResetConnectionIdsByRouteIdByHandle.TryRemove(handle, out _);

        if (statelessResetTokenIdsByHandle.TryRemove(handle, out ConcurrentDictionary<ulong, byte>? tokenIds))
        {
            foreach (ulong connectionId in tokenIds.Keys)
            {
                TryRemoveStatelessResetBinding(handle, connectionId, preserveStatelessResetEmissionState);
            }
        }

        return true;
    }

    private void RetainStatelessResetRoute(QuicConnectionHandle handle, QuicConnectionIdKey routeId)
    {
        if (routeId.Length == 0
            || !statelessResetConnectionIdsByRouteIdByHandle.TryGetValue(handle, out ConcurrentDictionary<QuicConnectionIdKey, ulong>? connectionIdsByRoute)
            || !connectionIdsByRoute.TryGetValue(routeId, out ulong connectionId)
            || !statelessResetBindingsByConnectionId.TryGetValue((handle, connectionId), out QuicConnectionStatelessResetBinding? binding)
            || binding.Handle != handle)
        {
            return;
        }

        ConcurrentDictionary<QuicConnectionIdKey, QuicConnectionStatelessResetBinding> retainedRoutes = retainedStatelessResetBindingsByRouteLength.GetOrAdd(
            routeId.Length,
            static _ => new ConcurrentDictionary<QuicConnectionIdKey, QuicConnectionStatelessResetBinding>());
        retainedRoutes[routeId] = binding;
    }

    public bool TryRegisterConnectionId(
        QuicConnectionHandle handle,
        ReadOnlySpan<byte> connectionId,
        ulong? statelessResetConnectionId = null)
    {
        if (!registeredHandles.ContainsKey(handle)
            || !QuicConnectionIdKey.TryCreate(connectionId, out QuicConnectionIdKey routeId))
        {
            return false;
        }

        ConcurrentDictionary<QuicConnectionIdKey, byte> routeIds = routeIdsByHandle.GetOrAdd(
            handle,
            static _ => new ConcurrentDictionary<QuicConnectionIdKey, byte>());

        if (!routeIds.TryAdd(routeId, 0))
        {
            return false;
        }

        ConcurrentDictionary<QuicConnectionIdKey, QuicConnectionHandle> bucket = routesByLength.GetOrAdd(
            routeId.Length,
            static _ => new ConcurrentDictionary<QuicConnectionIdKey, QuicConnectionHandle>());

        if (!bucket.TryAdd(routeId, handle))
        {
            routeIds.TryRemove(routeId, out _);
            if (routeIds.IsEmpty)
            {
                routeIdsByHandle.TryRemove(handle, out _);
            }

            return false;
        }

        if (statelessResetConnectionId.HasValue)
        {
            ConcurrentDictionary<QuicConnectionIdKey, ulong> statelessResetRouteIds = statelessResetConnectionIdsByRouteIdByHandle.GetOrAdd(
                handle,
                static _ => new ConcurrentDictionary<QuicConnectionIdKey, ulong>());

            if (!statelessResetRouteIds.TryAdd(routeId, statelessResetConnectionId.Value))
            {
                TryRemoveRoute(handle, routeId);
                routeIds.TryRemove(routeId, out _);
                if (routeIds.IsEmpty)
                {
                    routeIdsByHandle.TryRemove(handle, out _);
                }

                return false;
            }
        }

        return true;
    }

    public bool TryRetireConnectionId(QuicConnectionHandle handle, ReadOnlySpan<byte> connectionId)
    {
        if (!registeredHandles.ContainsKey(handle)
            || !QuicConnectionIdKey.TryCreate(connectionId, out QuicConnectionIdKey routeId))
        {
            return false;
        }

        if (!routeIdsByHandle.TryGetValue(handle, out ConcurrentDictionary<QuicConnectionIdKey, byte>? routeIds)
            || !routeIds.TryRemove(routeId, out _))
        {
            return false;
        }

        if (!TryRemoveRoute(handle, routeId))
        {
            routeIds.TryAdd(routeId, 0);
            return false;
        }

        if (routeIds.IsEmpty)
        {
            routeIdsByHandle.TryRemove(handle, out _);
        }

        if (statelessResetConnectionIdsByRouteIdByHandle.TryGetValue(handle, out ConcurrentDictionary<QuicConnectionIdKey, ulong>? statelessResetRouteIds))
        {
            statelessResetRouteIds.TryRemove(routeId, out _);
            if (statelessResetRouteIds.IsEmpty)
            {
                statelessResetConnectionIdsByRouteIdByHandle.TryRemove(handle, out _);
            }
        }

        return true;
    }

    public bool TryUpdateEndpointBinding(QuicConnectionHandle handle, QuicConnectionPathIdentity pathIdentity)
    {
        if (!registeredHandles.ContainsKey(handle))
        {
            return false;
        }

        if (!statelessResetTokenIdsByHandle.TryGetValue(handle, out var tokenIds))
        {
            pathByHandle[handle] = pathIdentity;
            return true;
        }

        // The owner serializes updates for this handle. Other owners can still claim
        // a target address, so reserve every new match before publishing the path.
        List<(QuicConnectionStatelessResetMatchKey Source, QuicConnectionStatelessResetMatchKey Target,
            QuicConnectionStatelessResetBinding Updated)> moves = new(tokenIds.Count);
        foreach (ulong connectionId in tokenIds.Keys)
        {
            if (!statelessResetBindingsByConnectionId.TryGetValue((handle, connectionId), out var binding)
                || !QuicConnectionStatelessResetTokenKey.TryCreate(resetIndexKey, binding.Token, out var tokenKey))
            {
                return false;
            }

            if (binding.PathIdentity != pathIdentity)
            {
                moves.Add((new(binding.PathIdentity.RemoteAddress, tokenKey),
                    new(pathIdentity.RemoteAddress, tokenKey), binding with { PathIdentity = pathIdentity }));
            }
        }

        for (int i = 0; i < moves.Count; i++)
        {
            var move = moves[i];
            if (move.Source == move.Target || statelessResetBindingsByMatchKey.TryAdd(move.Target, move.Updated))
            {
                continue;
            }

            for (int j = 0; j < i; j++)
            {
                if (moves[j].Source != moves[j].Target)
                {
                    statelessResetBindingsByMatchKey.TryRemove(moves[j].Target, out _);
                }
            }

            return false;
        }

        pathByHandle[handle] = pathIdentity;
        foreach (var move in moves)
        {
            if (move.Source == move.Target)
            {
                statelessResetBindingsByMatchKey[move.Target] = move.Updated;
            }
            else
            {
                statelessResetBindingsByMatchKey.TryRemove(move.Source, out _);
            }

            statelessResetBindingsByConnectionId[(handle, move.Updated.ConnectionId)] = move.Updated;
        }

        return true;
    }

    public bool TryUpdateMaxUdpPayloadSize(QuicConnectionHandle handle, ulong maxUdpPayloadSize)
    {
        if (!registeredHandles.ContainsKey(handle)
            || maxUdpPayloadSize < QuicTransportParameters.MinimumMaxUdpPayloadSize)
        {
            return false;
        }

        maxUdpPayloadSizeByHandle[handle] = maxUdpPayloadSize;
        return true;
    }

    public bool TryRegisterStatelessResetToken(QuicConnectionHandle handle, ulong connectionId, ReadOnlySpan<byte> token)
    {
        if (!registeredHandles.ContainsKey(handle)
            || token.Length != QuicStatelessReset.StatelessResetTokenLength
            || !pathByHandle.TryGetValue(handle, out QuicConnectionPathIdentity pathIdentity)
            || !versionProfilesByHandle.TryGetValue(handle, out QuicConnectionVersionProfile versionProfile))
        {
            return false;
        }

        ConcurrentDictionary<ulong, byte> tokenIds = statelessResetTokenIdsByHandle.GetOrAdd(
            handle,
            static _ => new ConcurrentDictionary<ulong, byte>());

        if (!tokenIds.TryAdd(connectionId, 0))
        {
            return false;
        }

        byte[] tokenBuffer = token.ToArray();
        if (!QuicConnectionStatelessResetTokenKey.TryCreate(resetIndexKey, tokenBuffer, out QuicConnectionStatelessResetTokenKey tokenKey))
        {
            tokenIds.TryRemove(connectionId, out _);
            if (tokenIds.IsEmpty)
            {
                statelessResetTokenIdsByHandle.TryRemove(handle, out _);
            }

            return false;
        }

        QuicConnectionStatelessResetBinding binding = new(handle, connectionId, pathIdentity, tokenBuffer, versionProfile);
        QuicConnectionStatelessResetMatchKey matchKey = new(pathIdentity.RemoteAddress, tokenKey);
        if (!statelessResetBindingsByMatchKey.TryAdd(matchKey, binding))
        {
            tokenIds.TryRemove(connectionId, out _);
            if (tokenIds.IsEmpty)
            {
                statelessResetTokenIdsByHandle.TryRemove(handle, out _);
            }

            return false;
        }

        if (!statelessResetBindingsByConnectionId.TryAdd((handle, connectionId), binding))
        {
            statelessResetBindingsByMatchKey.TryRemove(matchKey, out _);
            tokenIds.TryRemove(connectionId, out _);
            if (tokenIds.IsEmpty)
            {
                statelessResetTokenIdsByHandle.TryRemove(handle, out _);
            }

            return false;
        }

        return true;
    }

    public bool TryRetireStatelessResetToken(QuicConnectionHandle handle, ulong connectionId)
    {
        if (!registeredHandles.ContainsKey(handle)
            || !statelessResetTokenIdsByHandle.TryGetValue(handle, out ConcurrentDictionary<ulong, byte>? tokenIds)
            || !tokenIds.TryRemove(connectionId, out _))
        {
            return false;
        }

        TryRemoveStatelessResetBinding(handle, connectionId);

        if (tokenIds.IsEmpty)
        {
            statelessResetTokenIdsByHandle.TryRemove(handle, out _);
        }

        return true;
    }

    public QuicConnectionStatelessResetEmissionResult TryCreateStatelessResetDatagram(
        QuicConnectionHandle handle,
        ulong connectionId,
        int triggeringPacketLength,
        bool hasLoopPreventionState)
    {
        if (!statelessResetBindingsByConnectionId.TryGetValue((handle, connectionId), out QuicConnectionStatelessResetBinding? binding)
            || binding.Handle != handle)
        {
            return new QuicConnectionStatelessResetEmissionResult(
                QuicConnectionStatelessResetEmissionDisposition.TokenUnavailable,
                null,
                ReadOnlyMemory<byte>.Empty);
        }

        return TryCreateStatelessResetDatagram(
            binding,
            binding.PathIdentity,
            triggeringPacketLength,
            hasLoopPreventionState);
    }

    public QuicConnectionStatelessResetEmissionResult TryCreateStatelessResetDatagramForPacket(
        ReadOnlyMemory<byte> datagram,
        QuicConnectionPathIdentity pathIdentity,
        bool hasLoopPreventionState)
    {
        if (!TryLookupRetainedStatelessResetBinding(datagram.Span, pathIdentity, out QuicConnectionStatelessResetBinding? binding))
        {
            return new QuicConnectionStatelessResetEmissionResult(
                QuicConnectionStatelessResetEmissionDisposition.TokenUnavailable,
                null,
                ReadOnlyMemory<byte>.Empty);
        }

        if (IsKnownStatelessResetTrigger(datagram.Span, binding!.Token))
        {
            return new QuicConnectionStatelessResetEmissionResult(
                QuicConnectionStatelessResetEmissionDisposition.StatelessResetLoopSuppressed,
                pathIdentity,
                ReadOnlyMemory<byte>.Empty);
        }

        return TryCreateStatelessResetDatagram(
            binding,
            pathIdentity,
            datagram.Length,
            hasLoopPreventionState);
    }

    private QuicConnectionStatelessResetEmissionResult TryCreateStatelessResetDatagram(
        QuicConnectionStatelessResetBinding binding,
        QuicConnectionPathIdentity responsePathIdentity,
        int triggeringPacketLength,
        bool hasLoopPreventionState)
    {
        int datagramLength = Math.Max(QuicStatelessReset.MinimumDatagramLength, triggeringPacketLength - 1);
        if (!QuicStatelessReset.CanSendStatelessReset(triggeringPacketLength, datagramLength, hasLoopPreventionState))
        {
            return new QuicConnectionStatelessResetEmissionResult(
                QuicConnectionStatelessResetEmissionDisposition.LoopOrAmplificationPrevented,
                responsePathIdentity,
                ReadOnlyMemory<byte>.Empty);
        }

        if (!TryReserveStatelessResetEmission(responsePathIdentity.RemoteAddress))
        {
            return new QuicConnectionStatelessResetEmissionResult(
                QuicConnectionStatelessResetEmissionDisposition.RateLimited,
                responsePathIdentity,
                ReadOnlyMemory<byte>.Empty);
        }

        byte[] datagram = new byte[datagramLength];
        if (!QuicStatelessReset.TryFormatStatelessResetDatagram(
                binding.Token,
                binding.VersionProfile.SupportedVersions.Span,
                datagramLength,
                datagram,
                out int bytesWritten))
        {
            return new QuicConnectionStatelessResetEmissionResult(
                QuicConnectionStatelessResetEmissionDisposition.FormatFailed,
                responsePathIdentity,
                ReadOnlyMemory<byte>.Empty);
        }

        return new QuicConnectionStatelessResetEmissionResult(
            QuicConnectionStatelessResetEmissionDisposition.Emitted,
            responsePathIdentity,
            datagram.AsMemory(0, bytesWritten));
    }

    public QuicConnectionIngressResult ReceiveDatagram(
        ReadOnlyMemory<byte> datagram,
        QuicConnectionPathIdentity pathIdentity,
        QuicEcnCounts? ecnCounts = null,
        byte[]? ownedDatagramBuffer = null,
        QuicReceiveBufferOwnership ownedDatagramBufferOwnership = default)
    {
        if (datagram.IsEmpty)
        {
            return new QuicConnectionIngressResult(
                QuicConnectionIngressDisposition.Malformed,
                QuicConnectionEndpointHandlingKind.None,
                null);
        }

        ReadOnlySpan<byte> packet = datagram.Span;

        if (!QuicPacketParser.TryClassifyHeaderForm(packet, out QuicHeaderForm headerForm))
        {
            return new QuicConnectionIngressResult(
                QuicConnectionIngressDisposition.Malformed,
                QuicConnectionEndpointHandlingKind.None,
                null);
        }

        if (headerForm == QuicHeaderForm.Short)
        {
            return ReceiveShortHeaderDatagram(
                datagram,
                pathIdentity,
                packet,
                ecnCounts,
                ownedDatagramBuffer,
                ownedDatagramBufferOwnership);
        }

        if (QuicPacketParser.TryParseVersionNegotiation(packet, out _))
        {
            return new QuicConnectionIngressResult(
                QuicConnectionIngressDisposition.EndpointHandling,
                QuicConnectionEndpointHandlingKind.VersionNegotiation,
                null);
        }

        bool validHeader = QuicPacketParser.TryParseLongHeader(packet, allowClearedFixedBit: true, out QuicLongHeaderPacket longHeader);
        if (!validHeader && !TryReadBoundedLeadingHeader(packet, out longHeader))
        {
            if (TryDispatchStatelessReset(datagram, pathIdentity, out QuicConnectionIngressResult parseFailureResetResult))
            {
                return parseFailureResetResult;
            }

            return new QuicConnectionIngressResult(
                QuicConnectionIngressDisposition.Malformed,
                QuicConnectionEndpointHandlingKind.None,
                null);
        }

        if (longHeader.IsVersionNegotiation)
        {
            return new QuicConnectionIngressResult(
                QuicConnectionIngressDisposition.Malformed,
                QuicConnectionEndpointHandlingKind.None,
                null);
        }

        if (QuicVersionNegotiation.IsSupportedTransportVersion(longHeader.Version)
            && QuicVersionNegotiation.TryGetLongHeaderPacketType(
                longHeader.Version,
                longHeader.LongPacketTypeBits,
                out QuicLongPacketType packetType)
            && packetType == QuicLongPacketType.Retry)
        {
            if (!longHeader.FixedBit)
            {
                return new QuicConnectionIngressResult(
                    QuicConnectionIngressDisposition.Malformed,
                    QuicConnectionEndpointHandlingKind.None,
                    null);
            }

            return new QuicConnectionIngressResult(
                QuicConnectionIngressDisposition.EndpointHandling,
                QuicConnectionEndpointHandlingKind.Retry,
                null);
        }

        if (QuicVersionNegotiation.TryGetLongHeaderPacketType(
                longHeader.Version,
                longHeader.LongPacketTypeBits,
                out QuicLongPacketType longPacketType)
            && longPacketType == QuicLongPacketType.Initial
            && datagram.Length < QuicVersionNegotiation.GetMinimumInitialDatagramPayloadSize(longHeader.Version))
        {
            return new QuicConnectionIngressResult(
                QuicConnectionIngressDisposition.Malformed,
                QuicConnectionEndpointHandlingKind.None,
                null);
        }

        if (TryLookupExactRoute(
            longHeader.DestinationConnectionId,
            pathIdentity,
            out QuicConnectionHandle routedHandle,
            out ulong? routedLocallyIssuedConnectionId))
        {
            if (ExceedsMaxUdpPayloadSize(routedHandle, datagram.Length))
            {
                return CreateDroppedIngressResult(routedHandle);
            }

            if (TryPostPacketReceived(
                    routedHandle,
                    datagram,
                    pathIdentity,
                    routedLocallyIssuedConnectionId,
                    ecnCounts,
                    ownedDatagramBuffer,
                    ownedDatagramBufferOwnership))
            {
                return new QuicConnectionIngressResult(
                    QuicConnectionIngressDisposition.RoutedToConnection,
                    QuicConnectionEndpointHandlingKind.None,
                    routedHandle);
            }

            return new QuicConnectionIngressResult(
                QuicConnectionIngressDisposition.Unroutable,
                QuicConnectionEndpointHandlingKind.None,
                null);
        }

        if (TryDispatchStatelessReset(datagram, pathIdentity, out QuicConnectionIngressResult routeMissResetResult))
        {
            return routeMissResetResult;
        }

        return new QuicConnectionIngressResult(
            validHeader ? QuicConnectionIngressDisposition.Unroutable : QuicConnectionIngressDisposition.Malformed,
            QuicConnectionEndpointHandlingKind.None,
            null);
    }

    // Use only the invariant fields for an existing route. The connection
    // validates each member separately, including the damaged first packet.
    private static bool TryReadBoundedLeadingHeader(ReadOnlySpan<byte> packet, out QuicLongHeaderPacket header)
    {
        if (QuicPacketParser.TryGetDatagramMemberLength(packet, out int length)
            && length > 0 && length < packet.Length
            && QuicPacketParsing.TryParseLongHeaderFields(
                packet[..length], out byte bits, out uint version, out var destination, out var source, out var data))
        {
            header = new QuicLongHeaderPacket(bits, version, destination, source, data);
            return true;
        }

        header = default;
        return false;
    }

    internal bool TryGetRetainedVersionProfile(
        QuicConnectionHandle handle,
        out QuicConnectionVersionProfile versionProfile)
    {
        return versionProfilesByHandle.TryGetValue(handle, out versionProfile);
    }

    public Task RunAsync(
        Action<QuicConnectionHandle, int, QuicConnectionTransitionResult>? transitionObserver = null,
        Action<QuicConnectionHandle, int, QuicConnectionEffect>? effectObserver = null,
        CancellationToken cancellationToken = default,
        Action<QuicConnectionHandle, int, QuicConnectionSendDatagramUpdate>? sendDatagramObserver = null,
        QuicConnectionRuntimeSendDatagramBatchObserver? sendDatagramBatchObserver = null)
    {
        return host.RunAsync(
            transitionObserver,
            (handle, shardIndex, effect) =>
            {
                TryApplyEffect(handle, effect);
                effectObserver?.Invoke(handle, shardIndex, effect);
            },
            cancellationToken,
            sendDatagramObserver,
            sendDatagramBatchObserver);
    }

    public bool TryApplyEffect(QuicConnectionHandle handle, QuicConnectionEffect effect)
    {
        ArgumentNullException.ThrowIfNull(effect);

        return effect switch
        {
            QuicConnectionSendDatagramEffect => true,
            QuicConnectionPromoteActivePathEffect promoteActivePathEffect
                => TryUpdateEndpointBinding(handle, promoteActivePathEffect.PathIdentity),
            QuicConnectionUpdateEndpointBindingsEffect updateEndpointBindingsEffect
                => TryUpdateEndpointBinding(handle, updateEndpointBindingsEffect.PathIdentity),
            QuicConnectionRegisterConnectionIdRouteEffect registerConnectionIdRouteEffect
                => TryRegisterConnectionId(handle, registerConnectionIdRouteEffect.ConnectionIdBytes.Span, registerConnectionIdRouteEffect.ConnectionId),
            QuicConnectionRetireConnectionIdRouteEffect retireConnectionIdRouteEffect
                => TryRetireConnectionId(handle, retireConnectionIdRouteEffect.ConnectionIdBytes.Span),
            QuicConnectionRegisterStatelessResetTokenEffect registerStatelessResetTokenEffect
                => TryRegisterStatelessResetToken(handle, registerStatelessResetTokenEffect.ConnectionId, registerStatelessResetTokenEffect.Token.Span),
            QuicConnectionRetireStatelessResetTokenEffect retireStatelessResetTokenEffect
                => TryRetireStatelessResetToken(handle, retireStatelessResetTokenEffect.ConnectionId),
            QuicConnectionUpdateMaxUdpPayloadSizeEffect updateMaxUdpPayloadSizeEffect
                => TryUpdateMaxUdpPayloadSize(handle, updateMaxUdpPayloadSizeEffect.MaxUdpPayloadSize),
            QuicConnectionDiscardConnectionStateEffect discardConnectionStateEffect
                => TryUnregisterConnection(handle, discardConnectionStateEffect.TerminalState is not null),
            _ => false,
        };
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await host.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(resetIndexKey);
        }

        registeredHandles.Clear();
        pathByHandle.Clear();
        routeIdsByHandle.Clear();
        routesByLength.Clear();
        statelessResetConnectionIdsByRouteIdByHandle.Clear();
        statelessResetTokenIdsByHandle.Clear();
        statelessResetBindingsByMatchKey.Clear();
        statelessResetBindingsByConnectionId.Clear();
        retainedStatelessResetBindingsByRouteLength.Clear();
        versionProfilesByHandle.Clear();
        maxUdpPayloadSizeByHandle.Clear();
        statelessResetEmissionCountsByRemoteAddress.Clear();
    }

    public void Dispose()
    {
        DisposeAsync().GetAwaiter().GetResult();
    }

    private QuicConnectionIngressResult ReceiveShortHeaderDatagram(
        ReadOnlyMemory<byte> datagram,
        QuicConnectionPathIdentity pathIdentity,
        ReadOnlySpan<byte> packet,
        QuicEcnCounts? ecnCounts,
        byte[]? ownedDatagramBuffer,
        QuicReceiveBufferOwnership ownedDatagramBufferOwnership)
    {
        if (packet.IsEmpty)
        {
            return new QuicConnectionIngressResult(
                QuicConnectionIngressDisposition.Malformed,
                QuicConnectionEndpointHandlingKind.None,
                null);
        }

        if ((packet[0] & QuicPacketHeaderBits.HeaderFormBitMask) == 0)
        {
            if (TryLookupRouteByPrefix(
                packet[1..],
                pathIdentity,
                out QuicConnectionHandle routedHandle,
                out ulong? routedLocallyIssuedConnectionId))
            {
                if (ExceedsMaxUdpPayloadSize(routedHandle, datagram.Length))
                {
                    return CreateDroppedIngressResult(routedHandle);
                }

                if (TryPostPacketReceived(
                        routedHandle,
                        datagram,
                        pathIdentity,
                        routedLocallyIssuedConnectionId,
                        ecnCounts,
                        ownedDatagramBuffer,
                        ownedDatagramBufferOwnership))
                {
                    return new QuicConnectionIngressResult(
                        QuicConnectionIngressDisposition.RoutedToConnection,
                        QuicConnectionEndpointHandlingKind.None,
                        routedHandle);
                }

                return new QuicConnectionIngressResult(
                    QuicConnectionIngressDisposition.Unroutable,
                    QuicConnectionEndpointHandlingKind.None,
                    null);
            }

            if (TryDispatchStatelessReset(datagram, pathIdentity, out QuicConnectionIngressResult statelessResetResult))
            {
                return statelessResetResult;
            }

            return new QuicConnectionIngressResult(
                QuicConnectionIngressDisposition.Unroutable,
                QuicConnectionEndpointHandlingKind.None,
                null);
        }

        if (TryDispatchStatelessReset(datagram, pathIdentity, out QuicConnectionIngressResult shortHeaderResetResult))
        {
            return shortHeaderResetResult;
        }

        return new QuicConnectionIngressResult(
            QuicConnectionIngressDisposition.Malformed,
            QuicConnectionEndpointHandlingKind.None,
            null);
    }

    private bool ExceedsMaxUdpPayloadSize(QuicConnectionHandle handle, int datagramLength)
    {
        ulong limit = maxUdpPayloadSizeByHandle.TryGetValue(handle, out ulong configuredLimit)
            ? configuredLimit
            : QuicTransportParameters.DefaultMaxUdpPayloadSize;

        return (ulong)datagramLength > limit;
    }

    private static QuicConnectionIngressResult CreateDroppedIngressResult(QuicConnectionHandle handle)
    {
        return new QuicConnectionIngressResult(
            QuicConnectionIngressDisposition.Dropped,
            QuicConnectionEndpointHandlingKind.None,
            handle);
    }

    private bool TryLookupExactRoute(
        ReadOnlySpan<byte> connectionId,
        QuicConnectionPathIdentity pathIdentity,
        out QuicConnectionHandle handle,
        out ulong? routedLocallyIssuedConnectionId)
    {
        handle = default;
        routedLocallyIssuedConnectionId = null;

        if (!QuicConnectionIdKey.TryCreate(connectionId, out QuicConnectionIdKey routeId))
        {
            return false;
        }

        return TryLookupRoute(routeId, pathIdentity, out handle, out routedLocallyIssuedConnectionId);
    }

    private bool TryLookupRouteByPrefix(
        ReadOnlySpan<byte> connectionIdRemainder,
        QuicConnectionPathIdentity pathIdentity,
        out QuicConnectionHandle handle,
        out ulong? routedLocallyIssuedConnectionId)
    {
        handle = default;
        routedLocallyIssuedConnectionId = null;

        int maximumCandidateLength = Math.Min(connectionIdRemainder.Length, QuicConnectionIdKey.MaximumLength);
        for (int candidateLength = maximumCandidateLength; candidateLength >= 0; candidateLength--)
        {
            if (!routesByLength.TryGetValue((byte)candidateLength, out ConcurrentDictionary<QuicConnectionIdKey, QuicConnectionHandle>? bucket))
            {
                continue;
            }

            if (!QuicConnectionIdKey.TryCreate(connectionIdRemainder[..candidateLength], out QuicConnectionIdKey routeId))
            {
                continue;
            }

            if (bucket.TryGetValue(routeId, out handle)
                && IsRouteAddressMatch(routeId, handle, pathIdentity))
            {
                routedLocallyIssuedConnectionId = TryGetRoutedLocallyIssuedConnectionId(handle, routeId, out ulong connectionId)
                    ? connectionId
                    : null;
                return true;
            }
        }

        return false;
    }

    private bool TryLookupRoute(
        QuicConnectionIdKey routeId,
        QuicConnectionPathIdentity pathIdentity,
        out QuicConnectionHandle handle,
        out ulong? routedLocallyIssuedConnectionId)
    {
        routedLocallyIssuedConnectionId = null;
        if (!routesByLength.TryGetValue(routeId.Length, out ConcurrentDictionary<QuicConnectionIdKey, QuicConnectionHandle>? bucket))
        {
            handle = default;
            return false;
        }

        if (!bucket.TryGetValue(routeId, out handle)
            || !IsRouteAddressMatch(routeId, handle, pathIdentity))
        {
            handle = default;
            return false;
        }

        routedLocallyIssuedConnectionId = TryGetRoutedLocallyIssuedConnectionId(handle, routeId, out ulong connectionId)
            ? connectionId
            : null;
        return true;
    }

    private bool IsRouteAddressMatch(
        QuicConnectionIdKey routeId,
        QuicConnectionHandle handle,
        QuicConnectionPathIdentity pathIdentity)
    {
        return routeId.Length != 0
            || (pathByHandle.TryGetValue(handle, out QuicConnectionPathIdentity registeredPathIdentity)
                && IsSameLocalEndpoint(registeredPathIdentity, pathIdentity));
    }

    private bool TryGetRoutedLocallyIssuedConnectionId(
        QuicConnectionHandle handle,
        QuicConnectionIdKey routeId,
        out ulong connectionId)
    {
        connectionId = default;
        return statelessResetConnectionIdsByRouteIdByHandle.TryGetValue(
            handle,
            out ConcurrentDictionary<QuicConnectionIdKey, ulong>? connectionIdsByRoute)
            && connectionIdsByRoute.TryGetValue(routeId, out connectionId);
    }

    private bool TryLookupRetainedStatelessResetBinding(
        ReadOnlySpan<byte> datagram,
        QuicConnectionPathIdentity pathIdentity,
        out QuicConnectionStatelessResetBinding? binding)
    {
        binding = null;

        if (datagram.IsEmpty
            || !QuicPacketParser.TryClassifyHeaderForm(datagram, out QuicHeaderForm headerForm))
        {
            return false;
        }

        if (headerForm == QuicHeaderForm.Long)
        {
            if (!QuicPacketParser.TryParseLongHeader(datagram, out QuicLongHeaderPacket longHeader)
                || longHeader.DestinationConnectionId.IsEmpty
                || !QuicConnectionIdKey.TryCreate(longHeader.DestinationConnectionId, out QuicConnectionIdKey routeId))
            {
                return false;
            }

            return TryLookupRetainedStatelessResetBinding(routeId, pathIdentity, out binding);
        }

        if ((datagram[0] & QuicPacketHeaderBits.HeaderFormBitMask) != 0
            || (datagram[0] & QuicPacketHeaderBits.FixedBitMask) == 0)
        {
            return false;
        }

        ReadOnlySpan<byte> connectionIdRemainder = datagram[1..];
        int maximumCandidateLength = Math.Min(connectionIdRemainder.Length, QuicConnectionIdKey.MaximumLength);
        for (int candidateLength = maximumCandidateLength; candidateLength > 0; candidateLength--)
        {
            if (!retainedStatelessResetBindingsByRouteLength.ContainsKey((byte)candidateLength)
                || !QuicConnectionIdKey.TryCreate(connectionIdRemainder[..candidateLength], out QuicConnectionIdKey routeId))
            {
                continue;
            }

            if (TryLookupRetainedStatelessResetBinding(routeId, pathIdentity, out binding))
            {
                return true;
            }
        }

        return false;
    }

    private bool TryLookupRetainedStatelessResetBinding(
        QuicConnectionIdKey routeId,
        QuicConnectionPathIdentity pathIdentity,
        out QuicConnectionStatelessResetBinding? binding)
    {
        binding = null;

        if (!retainedStatelessResetBindingsByRouteLength.TryGetValue(
                routeId.Length,
                out ConcurrentDictionary<QuicConnectionIdKey, QuicConnectionStatelessResetBinding>? retainedRoutes)
            || !retainedRoutes.TryGetValue(routeId, out QuicConnectionStatelessResetBinding? candidateBinding)
            || !IsSameRemoteEndpoint(candidateBinding.PathIdentity, pathIdentity))
        {
            return false;
        }

        binding = candidateBinding;
        return true;
    }

    private bool TryRemoveRoute(QuicConnectionHandle handle, QuicConnectionIdKey routeId)
    {
        // A bucket is shared by all owners of this CID length. Keep the bounded
        // set of buckets so a concurrent insertion cannot disappear with an empty bucket.
        return routesByLength.TryGetValue(routeId.Length, out var bucket)
            && bucket.TryRemove(new KeyValuePair<QuicConnectionIdKey, QuicConnectionHandle>(routeId, handle));
    }

    private bool TryPostPacketReceived(
        QuicConnectionHandle handle,
        ReadOnlyMemory<byte> datagram,
        QuicConnectionPathIdentity pathIdentity,
        ulong? routedLocallyIssuedConnectionId,
        QuicEcnCounts? ecnCounts = null,
        byte[]? ownedDatagramBuffer = null,
        QuicReceiveBufferOwnership ownedDatagramBufferOwnership = default)
    {
        return host.TryPostPacketReceived(handle, new QuicConnectionPacketReceivedContext(
            clock.Ticks,
            pathIdentity,
            datagram,
            routedLocallyIssuedConnectionId,
            ecnCounts),
            ownedDatagramBuffer,
            ownedDatagramBufferOwnership);
    }

    private bool TryDispatchStatelessReset(
        ReadOnlyMemory<byte> datagram,
        QuicConnectionPathIdentity pathIdentity,
        out QuicConnectionIngressResult result)
    {
        if (!TryCreateStatelessResetMatchKey(pathIdentity.RemoteAddress, datagram.Span, out QuicConnectionStatelessResetMatchKey matchKey)
            || !statelessResetBindingsByMatchKey.TryGetValue(matchKey, out QuicConnectionStatelessResetBinding? binding)
            || !QuicStatelessReset.MatchesAnyStatelessResetToken(datagram.Span, binding.Token)
            || !pathByHandle.TryGetValue(binding.Handle, out var currentPath)
            || !string.Equals(currentPath.RemoteAddress, pathIdentity.RemoteAddress, StringComparison.Ordinal))
        {
            result = default;
            return false;
        }

        if (!host.TryPostEvent(binding.Handle, new QuicConnectionAcceptedStatelessResetEvent(clock.Ticks, pathIdentity, binding.ConnectionId)))
        {
            result = default;
            return false;
        }

        result = new QuicConnectionIngressResult(
            QuicConnectionIngressDisposition.EndpointHandling,
            QuicConnectionEndpointHandlingKind.StatelessReset,
            binding.Handle);
        return true;
    }

    private bool TryCreateStatelessResetMatchKey(
        string remoteAddress,
        ReadOnlySpan<byte> datagram,
        out QuicConnectionStatelessResetMatchKey matchKey)
    {
        if (!QuicStatelessReset.IsPotentialStatelessReset(datagram)
            || !QuicStatelessReset.TryGetTrailingStatelessResetToken(datagram, out ReadOnlySpan<byte> trailingToken)
            || !QuicConnectionStatelessResetTokenKey.TryCreate(resetIndexKey, trailingToken, out QuicConnectionStatelessResetTokenKey tokenKey))
        {
            matchKey = default;
            return false;
        }

        matchKey = new QuicConnectionStatelessResetMatchKey(remoteAddress, tokenKey);
        return true;
    }

    private static bool IsKnownStatelessResetTrigger(
        ReadOnlySpan<byte> datagram,
        ReadOnlySpan<byte> token)
    {
        return QuicStatelessReset.IsPotentialStatelessReset(datagram)
            && QuicStatelessReset.MatchesAnyStatelessResetToken(datagram, token);
    }

    private void TryRemoveStatelessResetBinding(QuicConnectionHandle handle, ulong connectionId, bool preserveEmissionState = false)
    {
        if (!statelessResetBindingsByConnectionId.TryGetValue((handle, connectionId), out QuicConnectionStatelessResetBinding? binding)
            || !QuicConnectionStatelessResetTokenKey.TryCreate(resetIndexKey, binding.Token, out QuicConnectionStatelessResetTokenKey tokenKey))
        {
            return;
        }

        statelessResetBindingsByMatchKey.TryRemove(
            new QuicConnectionStatelessResetMatchKey(binding.PathIdentity.RemoteAddress, tokenKey),
            out _);

        if (!preserveEmissionState)
        {
            statelessResetBindingsByConnectionId.TryRemove((handle, connectionId), out _);
            TryRemoveRetainedStatelessResetBindings(handle, connectionId);
        }
    }

    private void TryRemoveRetainedStatelessResetBindings(QuicConnectionHandle handle, ulong connectionId)
    {
        foreach (var retainedRoutes in retainedStatelessResetBindingsByRouteLength.Values)
        {
            foreach (var entry in retainedRoutes)
            {
                if (entry.Value.Handle == handle && entry.Value.ConnectionId == connectionId)
                {
                    retainedRoutes.TryRemove(entry);
                }
            }
        }
    }

    private bool TryReserveStatelessResetEmission(string remoteAddress)
    {
        if (maximumStatelessResetEmissionsPerRemoteAddress == 0)
        {
            return false;
        }

        while (true)
        {
            if (!statelessResetEmissionCountsByRemoteAddress.TryGetValue(remoteAddress, out int currentCount))
            {
                if (statelessResetEmissionCountsByRemoteAddress.TryAdd(remoteAddress, 1))
                {
                    return true;
                }

                continue;
            }

            if (currentCount >= maximumStatelessResetEmissionsPerRemoteAddress)
            {
                return false;
            }

            if (statelessResetEmissionCountsByRemoteAddress.TryUpdate(remoteAddress, currentCount + 1, currentCount))
            {
                return true;
            }
        }
    }

    private static bool IsSameRemoteEndpoint(QuicConnectionPathIdentity left, QuicConnectionPathIdentity right)
    {
        return string.Equals(left.RemoteAddress, right.RemoteAddress, StringComparison.Ordinal)
            && left.RemotePort == right.RemotePort;
    }

    private static bool IsSameLocalEndpoint(QuicConnectionPathIdentity left, QuicConnectionPathIdentity right)
    {
        return string.Equals(left.LocalAddress, right.LocalAddress, StringComparison.Ordinal)
            && left.LocalPort == right.LocalPort;
    }
}
