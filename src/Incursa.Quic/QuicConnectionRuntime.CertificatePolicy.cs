// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

internal sealed partial class QuicConnectionRuntime
{
    internal QuicException? CertificateCallbackError { get; private set; }

    internal void CancelPendingCertificatePolicy() => tlsBridgeDriver.CancelCertificatePolicy();

    // Called by the effect consumer, never from the transition that produced it.
    // Return directly to the same reader. A handle alone can be reused by a host.
    internal void DispatchCertificatePolicy(
        QuicCertificatePolicyRequest request,
        QuicConnectionRuntimeShard? shard = null,
        QuicConnectionHandle handle = default)
    {
        ThreadPool.QueueUserWorkItem(
            static work =>
            {
                var (connection, pending, owner, route) = work;
                if (connection.IsDisposed)
                {
                    pending.Cancel();
                    return;
                }

                if (pending.Evaluate() is not { } decision || connection.IsDisposed)
                {
                    return;
                }

                var completed = new QuicConnectionCertificatePolicyCompletedEvent(connection.clock.Ticks, decision);
                if (owner is null)
                {
                    _ = connection.TryPostEvent(completed);
                }
                else
                {
                    _ = owner.TryPost(route, connection, completed);
                }
            },
            (this, request, shard, handle),
            preferLocal: false);
    }

    private bool ApplyCertificatePolicy(
        QuicCertificatePolicyRequest.Decision decision,
        long nowTicks,
        ref QuicConnectionEffectAccumulator effects)
    {
        if (IsDisposed || terminalState.HasValue
            || !tlsBridgeDriver.TryResumeCertificatePolicy(decision, out var updates))
        {
            return false;
        }

        CertificateCallbackError = decision.CallbackError;
        _ = ApplyTlsStateUpdates(updates, nowTicks, nowTicks, ref effects, true, out bool fatal);
        if (!fatal && !terminalState.HasValue)
        {
            _ = TryFlushInitialPackets(ref effects);
            _ = TryFlushHandshakePackets(ref effects);
            _ = TryFlushOneRttCryptoPackets(ref effects);
            if (HasDeferredPackets)
            {
                _ = ReplayReadyPackets(nowTicks, ref effects);
            }

            if (idleTimeoutState is not null && effects.PendingPeerClose is null && !terminalState.HasValue)
            {
                AppendLifecycleTimerEffects(ref effects);
            }
        }

        return true;
    }

    // The manually driven API has no effect consumer. Evaluate after reduction,
    // and combine the continuation effects into the caller's single result.
    private QuicConnectionTransitionResult CompleteManualHandshakeAndClose(QuicConnectionTransitionResult result)
    {
        if (result.PendingPeerClose is not null)
        {
            return CompletePeerClose(result, includeReply: true);
        }

        if (tlsBridgeDriver.PendingCertificatePolicy is not { } request)
        {
            return result;
        }

        QuicConnectionEffectAccumulator effects = default;
        bool found = false;
        for (int i = 0; i < result.EffectCount; i++)
        {
            var effect = result.GetEffect(i);
            if (effect is QuicConnectionEvaluateCertificatePolicyEffect work && work.Request == request)
            {
                found = true;
            }
            else
            {
                effects.Add(effect);
            }
        }

        if (!found || request.Evaluate() is not { } decision)
        {
            return result;
        }

        bool changed = ApplyCertificatePolicy(decision, result.ObservedAtTicks, ref effects);
        var completed = new QuicConnectionTransitionResult(
            result.Sequence, result.ObservedAtTicks, result.EventKind, result.PreviousPhase,
            phase, changed || result.StateChanged, effects);
        return completed.PendingPeerClose is null ? completed : CompletePeerClose(completed, includeReply: true);
    }
}
