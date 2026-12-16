// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Concurrent;

namespace Incursa.Quic;

/// <summary>
/// Owns the shard set for runtime-driven QUIC connection processing and routes handles to the correct shard.
/// </summary>
/// <remarks>
/// The host starts at most one consumer fan-out, tracks handle ownership, and coordinates orderly shutdown of
/// all shard inboxes before waiting for the processing task to finish.
/// </remarks>
internal sealed class QuicConnectionRuntimeHost : IAsyncDisposable, IDisposable
{
    private readonly ConcurrentDictionary<QuicConnectionHandle, QuicConnectionRuntimeRoute> routes = new();
    private readonly ConcurrentDictionary<QuicConnectionRuntime, QuicConnectionHandle> runtimeOwnership =
        new(ReferenceEqualityComparer.Instance);
    private readonly int[] activeConnectionsPerShard;
    private readonly QuicConnectionShardPlacementObservationMode
        placementObservationMode;
    private readonly QuicConnectionShardPlacementPolicyValue?
        forcedPlacementValue;
    private readonly QuicConnectionRuntimeShard[] shards;

    private long nextHandleValue;
    private int consumerStarted;
    private int disposed;
    private Task? processingTask;

    /// <summary>
    /// Creates a runtime host with the requested number of shards.
    /// </summary>
    public QuicConnectionRuntimeHost(
        int shardCount,
        IMonotonicClock? clock = null,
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

        QuicConnectionShardPlacementPolicy.ValidateObservationMode(
            placementObservationMode);
        if (forcedPlacementValue is { } forced)
        {
            QuicConnectionShardPlacementPolicy.ValidateValue(forced);
        }

        this.placementObservationMode = placementObservationMode;
        this.forcedPlacementValue = forcedPlacementValue;
        IMonotonicClock sharedClock = clock ?? new MonotonicClock();
        shards = new QuicConnectionRuntimeShard[shardCount];
        activeConnectionsPerShard = new int[shardCount];
        for (int index = 0; index < shards.Length; index++)
        {
            shards[index] = new QuicConnectionRuntimeShard(
                index,
                sharedClock,
                suppressHostedTimerEffectObjects);
        }
    }

    /// <summary>
    /// Gets the number of shards owned by this host.
    /// </summary>
    public int ShardCount => shards.Length;

    internal bool IsDisposed => Volatile.Read(ref disposed) != 0;

    /// <summary>
    /// Allocates a new connection handle owned by this host.
    /// </summary>
    public QuicConnectionHandle AllocateConnectionHandle()
    {
        ThrowIfDisposed();

        long nextValue = Interlocked.Increment(ref nextHandleValue);
        return new QuicConnectionHandle(unchecked((ulong)nextValue));
    }

    /// <summary>
    /// Maps a handle to its owning shard index.
    /// </summary>
    public int GetShardIndex(QuicConnectionHandle handle)
    {
        if (routes.TryGetValue(handle, out QuicConnectionRuntimeRoute route))
        {
            return route.ShardIndex;
        }

        return SelectShardIndex(handle, ShardCount);
    }

    internal int GetActiveConnectionCount(int shardIndex)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(shardIndex);
        if (shardIndex >= ShardCount)
        {
            throw new ArgumentOutOfRangeException(nameof(shardIndex));
        }

        return Math.Max(
            0,
            Volatile.Read(ref activeConnectionsPerShard[shardIndex]));
    }

    internal bool TryGetPlacementDecision(
        QuicConnectionHandle handle,
        out QuicConnectionShardPlacementDecision decision)
    {
        if (routes.TryGetValue(handle, out QuicConnectionRuntimeRoute route))
        {
            decision = route.PlacementDecision;
            return true;
        }

        decision = default;
        return false;
    }

    /// <summary>
    /// Registers a runtime handle pair so later events can be routed back to the same shard.
    /// </summary>
    public bool TryRegisterConnection(QuicConnectionHandle handle, QuicConnectionRuntime runtime)
    {
        ArgumentNullException.ThrowIfNull(runtime);

        if (Volatile.Read(ref disposed) != 0)
        {
            return false;
        }

        if (runtime.IsDisposed || runtime.IsInboxConsumerRunning)
        {
            return false;
        }

        if (!runtimeOwnership.TryAdd(runtime, handle))
        {
            return false;
        }

        QuicConnectionShardPlacementDecision candidateIndexes =
            QuicConnectionShardPlacementPolicy.Evaluate(
                placementObservationMode,
                forcedPlacementValue,
                handle.Value,
                ShardCount,
                legacyShardActiveConnections: 0,
                alternateShardActiveConnections: 0,
                lifecycleGuard: false);
        int legacyActive = Volatile.Read(
            ref activeConnectionsPerShard[
                candidateIndexes.LegacyShardIndex]);
        int alternateActive = Volatile.Read(
            ref activeConnectionsPerShard[
                candidateIndexes.AlternateShardIndex]);
        QuicConnectionShardPlacementDecision placement =
            QuicConnectionShardPlacementPolicy.Evaluate(
                placementObservationMode,
                forcedPlacementValue,
                handle.Value,
                ShardCount,
                legacyActive,
                alternateActive,
                lifecycleGuard: false);
        int shardIndex = placement.AppliedShardIndex;
        if (!runtime.TrySetConnectionShardPlacementDecision(in placement))
        {
            runtimeOwnership.TryRemove(runtime, out _);
            return false;
        }

        Interlocked.Increment(ref activeConnectionsPerShard[shardIndex]);
        if (!routes.TryAdd(
                handle,
                new QuicConnectionRuntimeRoute(
                    shardIndex,
                    runtime,
                    placement)))
        {
            Interlocked.Decrement(
                ref activeConnectionsPerShard[shardIndex]);
            runtime.TryClearUnconfirmedConnectionShardPlacementDecision(
                in placement);
            runtimeOwnership.TryRemove(runtime, out _);
            return false;
        }

        if (!runtime.TryConfirmConnectionShardPlacementDecision(in placement))
        {
            routes.TryRemove(handle, out _);
            Interlocked.Decrement(
                ref activeConnectionsPerShard[shardIndex]);
            runtime.TryClearUnconfirmedConnectionShardPlacementDecision(
                in placement);
            runtimeOwnership.TryRemove(runtime, out _);
            return false;
        }

        return true;
    }

    /// <summary>
    /// Removes the handle-to-runtime routing owned by this host.
    /// </summary>
    public bool TryUnregisterConnection(QuicConnectionHandle handle)
    {
        if (Volatile.Read(ref disposed) != 0)
        {
            return false;
        }

        if (!routes.TryRemove(handle, out QuicConnectionRuntimeRoute route))
        {
            return false;
        }

        Interlocked.Decrement(
            ref activeConnectionsPerShard[route.ShardIndex]);
        route.Runtime.CancelPendingCertificatePolicy();
        runtimeOwnership.TryRemove(route.Runtime, out _);
        return true;
    }

    /// <summary>
    /// Posts a connection event to the shard that owns the registered runtime.
    /// </summary>
    public bool TryPostEvent(QuicConnectionHandle handle, QuicConnectionEvent connectionEvent)
    {
        ArgumentNullException.ThrowIfNull(connectionEvent);

        if (Volatile.Read(ref disposed) != 0)
        {
            return false;
        }

        if (!routes.TryGetValue(handle, out QuicConnectionRuntimeRoute route))
        {
            return false;
        }

        if (route.Runtime.IsDisposed)
        {
            return false;
        }

        return shards[route.ShardIndex].TryPost(handle, route.Runtime, connectionEvent);
    }

    public bool TryPostPacketReceived(
        QuicConnectionHandle handle,
        QuicConnectionPacketReceivedContext packetReceived,
        byte[]? ownedDatagramBuffer,
        QuicReceiveBufferOwnership ownedDatagramBufferOwnership)
    {
        if (Volatile.Read(ref disposed) != 0)
        {
            return false;
        }

        if (!routes.TryGetValue(handle, out QuicConnectionRuntimeRoute route))
        {
            return false;
        }

        if (route.Runtime.IsDisposed)
        {
            return false;
        }

        return shards[route.ShardIndex].TryPostPacketReceived(
            handle,
            route.Runtime,
            packetReceived,
            ownedDatagramBuffer,
            ownedDatagramBufferOwnership);
    }

    public bool TryPostStreamCapacityRelease(QuicConnectionHandle handle)
    {
        if (Volatile.Read(ref disposed) != 0)
        {
            return false;
        }

        if (!routes.TryGetValue(handle, out QuicConnectionRuntimeRoute route))
        {
            return false;
        }

        if (route.Runtime.IsDisposed)
        {
            return false;
        }

        return shards[route.ShardIndex].TryPostStreamCapacityRelease(handle, route.Runtime);
    }

    public bool TryPostFlowControlCreditUpdate(QuicConnectionHandle handle)
    {
        if (Volatile.Read(ref disposed) != 0)
        {
            return false;
        }

        if (!routes.TryGetValue(handle, out QuicConnectionRuntimeRoute route))
        {
            return false;
        }

        if (route.Runtime.IsDisposed)
        {
            return false;
        }

        return shards[route.ShardIndex].TryPostFlowControlCreditUpdate(handle, route.Runtime);
    }

    public bool TryPostStreamOpen(
        QuicConnectionHandle handle,
        long requestId,
        QuicStreamType streamType)
    {
        if (Volatile.Read(ref disposed) != 0)
        {
            return false;
        }

        if (!routes.TryGetValue(handle, out QuicConnectionRuntimeRoute route))
        {
            return false;
        }

        if (route.Runtime.IsDisposed)
        {
            return false;
        }

        return shards[route.ShardIndex].TryPostStreamOpen(handle, route.Runtime, requestId, streamType);
    }

    public bool TryPostStreamWrite(
        QuicConnectionHandle handle,
        long requestId,
        QuicConnectionStreamActionKind actionKind,
        ulong streamId,
        ReadOnlyMemory<byte> streamData,
        ReadOnlyMemory<byte> streamDataSuffix = default)
    {
        if (Volatile.Read(ref disposed) != 0)
        {
            return false;
        }

        if (!routes.TryGetValue(handle, out QuicConnectionRuntimeRoute route))
        {
            return false;
        }

        if (route.Runtime.IsDisposed)
        {
            return false;
        }

        return shards[route.ShardIndex].TryPostStreamWrite(
            handle,
            route.Runtime,
            requestId,
            actionKind,
            streamId,
            streamData,
            streamDataSuffix);
    }

    /// <summary>
    /// Starts the shard consumers and returns a task that completes when all shards stop.
    /// </summary>
    public Task RunAsync(
        Action<QuicConnectionHandle, int, QuicConnectionTransitionResult>? transitionObserver = null,
        Action<QuicConnectionHandle, int, QuicConnectionEffect>? effectObserver = null,
        CancellationToken cancellationToken = default,
        Action<QuicConnectionHandle, int, QuicConnectionSendDatagramUpdate>? sendDatagramObserver = null,
        QuicConnectionRuntimeSendDatagramBatchObserver? sendDatagramBatchObserver = null)
    {
        ThrowIfDisposed();

        if (Interlocked.CompareExchange(ref consumerStarted, 1, 0) != 0)
        {
            throw new InvalidOperationException("The runtime host consumer can only be started once.");
        }

        Task[] processingTasks = new Task[shards.Length];
        for (int index = 0; index < shards.Length; index++)
        {
            int shardIndex = index;
            processingTasks[index] = shards[index].RunAsync(
                (handle, transition) => transitionObserver?.Invoke(handle, shardIndex, transition),
                (handle, effect) => effectObserver?.Invoke(handle, shardIndex, effect),
                cancellationToken,
                sendDatagramObserver is null
                    ? null
                    : (handle, update) => sendDatagramObserver(handle, shardIndex, update),
                sendDatagramBatchObserver is null
                    ? null
                    : (handle, updates) => sendDatagramBatchObserver(handle, shardIndex, updates));
        }

        Task processing = Task.WhenAll(processingTasks);
        // Cache the fan-out task so disposal can await the same completion path even if the caller discards it.
        processingTask = processing;
        return processing;
    }

    /// <summary>
    /// Stops all shards, clears routing state, and waits for the consumer fan-out to complete.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
        {
            return;
        }

        // CONTEXT: Shutdown closes the shard inboxes before clearing route state so each single-reader
        // loop observes completion and exits naturally. Waiting on the fan-out task afterward preserves
        // one disposal path even if the caller never awaited RunAsync.
        // SEE: code:src/Incursa.Quic/QuicConnectionRuntimeHost.cs#RunAsync
        // SEE: code:src/Incursa.Quic/QuicConnectionRuntimeHost.cs#DisposeAsync
        foreach (QuicConnectionRuntimeShard shard in shards)
        {
            await shard.DisposeAsync().ConfigureAwait(false);
        }

        routes.Clear();
        runtimeOwnership.Clear();
        Array.Clear(activeConnectionsPerShard);

        Task? processing = processingTask;
        if (processing is not null)
        {
            await processing.ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Synchronously disposes the host by waiting for the asynchronous shutdown path.
    /// </summary>
    public void Dispose()
    {
        DisposeAsync().GetAwaiter().GetResult();
    }

    private static int SelectShardIndex(QuicConnectionHandle handle, int shardCount)
    {
        // Handles are allocated sequentially by this host. Direct modulo preserves stable
        // ownership while keeping every contiguous allocation window evenly distributed.
        return (int)(handle.Value % (ulong)shardCount);
    }

    private void ThrowIfDisposed()
    {
        if (Volatile.Read(ref disposed) != 0)
        {
            throw new ObjectDisposedException(nameof(QuicConnectionRuntimeHost));
        }
    }
}
