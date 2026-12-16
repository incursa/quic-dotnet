// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

// The request object is also the identity of the suspended handshake step.
// Exactly one of cancellation or evaluation takes the captured policy inputs.
internal sealed class QuicCertificatePolicyRequest(Func<bool> evaluate)
{
    private Func<bool>? pending = evaluate;

    internal void Cancel() => Interlocked.Exchange(ref pending, null);

    internal Decision? Evaluate()
    {
        Func<bool>? action = Interlocked.Exchange(ref pending, null);
        if (action is null)
        {
            return null;
        }

        try
        {
            return new Decision(this, action(), null);
        }
        catch (QuicException error) when (error.QuicError == QuicError.CallbackError)
        {
            return new Decision(this, false, error);
        }
        catch (Exception)
        {
            // A platform failure cannot authorize a peer or escape a worker.
            return new Decision(this, false, null);
        }
    }

    internal sealed class Decision(QuicCertificatePolicyRequest request, bool accepted, QuicException? callbackError)
    {
        internal QuicCertificatePolicyRequest Request { get; } = request;
        internal bool Accepted { get; } = accepted;
        internal QuicException? CallbackError { get; } = callbackError;
    }
}

internal sealed record QuicConnectionEvaluateCertificatePolicyEffect(QuicCertificatePolicyRequest Request)
    : QuicConnectionEffect(QuicConnectionEffectKind.EvaluateCertificatePolicy);

internal sealed record QuicConnectionCertificatePolicyCompletedEvent(
    long ObservedAtTicks,
    QuicCertificatePolicyRequest.Decision Decision)
    : QuicConnectionEvent(QuicConnectionEventKind.CertificatePolicyCompleted, ObservedAtTicks);
