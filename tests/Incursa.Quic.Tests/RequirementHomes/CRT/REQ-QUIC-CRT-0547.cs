// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using static Incursa.Quic.Tests.QuicCoalescedPacketRuntimeTestSupport;

namespace Incursa.Quic.Tests;

public sealed class REQ_QUIC_CRT_0547
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(8);

    [Fact]
    [Requirement("REQ-QUIC-CRT-0547")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Client()
    {
        int calls = 0;
        using var runtime = Suspend((_, _, _, _) => ++calls == 1, out var work);
        Assert.Equal(0, calls);
        Assert.Equal(QuicConnectionPhase.Establishing, runtime.Phase);
        var decision = Assert.IsType<QuicCertificatePolicyRequest.Decision>(work.Evaluate());
        Assert.True(decision.Accepted);
        Assert.False(runtime.TlsState.PeerCertificatePolicyAccepted);
        Assert.Equal(1, calls);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0548")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Server()
    {
        byte[]? seen = null;
        var (driver, leaf, verify) = REQ_QUIC_CRT_0124.PrepareClientCertificate(
            (_, certificate, _, _) =>
            {
                seen = certificate!.GetRawCertData();
                return true;
            }, deferPolicy: true);
        _ = driver.ProcessCryptoFrame(QuicTlsEncryptionLevel.Handshake, verify);
        Assert.Null(seen);
        Assert.False(driver.State.PeerCertificatePolicyAccepted);
        var work = Assert.IsType<QuicCertificatePolicyRequest>(driver.PendingCertificatePolicy);
        var decision = Assert.IsType<QuicCertificatePolicyRequest.Decision>(work.Evaluate());
        Assert.Equal(leaf, seen);
        Assert.False(driver.State.PeerCertificatePolicyAccepted);
        Assert.True(driver.TryResumeCertificatePolicy(decision, out var updates));
        Assert.Contains(updates, u => u.Kind == QuicTlsUpdateKind.PeerCertificatePolicyAccepted);
        Assert.True(driver.State.PeerCertificatePolicyAccepted);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0549")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Hold()
    {
        using var runtime = Suspend(Accept, out var work);
        Assert.True(runtime.TlsState.PeerCertificateVerifyVerified);
        Assert.False(runtime.TlsState.PeerFinishedVerified);
        Assert.False(runtime.PeerHandshakeTranscriptCompleted);
        Assert.False(runtime.TlsState.OneRttKeysAvailable);
        Assert.NotNull(work.Evaluate());
        Assert.False(runtime.PeerHandshakeTranscriptCompleted);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0550")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Resume()
    {
        using var runtime = Suspend(Accept, out var work);
        var result = Complete(runtime, work.Evaluate()!);
        Assert.True(result.StateChanged);
        Assert.True(runtime.TlsState.PeerCertificatePolicyAccepted);
        Assert.True(runtime.TlsState.PeerFinishedVerified);
        Assert.True(runtime.PeerHandshakeTranscriptCompleted);
        Assert.Equal(QuicConnectionPhase.Active, runtime.Phase);
        Assert.Contains(result.Effects, effect => effect is QuicConnectionSendDatagramEffect);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0551")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Reject()
    {
        using var runtime = Suspend(static (_, _, _, _) => false, out var work);
        var result = Complete(runtime, work.Evaluate()!);
        Assert.True(result.StateChanged);
        Assert.NotNull(runtime.TerminalState);
        Assert.False(runtime.PeerHandshakeTranscriptCompleted);
        Assert.False(runtime.TlsState.PeerCertificatePolicyAccepted);
        Assert.Null(runtime.CertificateCallbackError);
        Assert.Equal(QuicTransportErrorCode.ProtocolViolation, runtime.TerminalState.Value.Close.TransportErrorCode);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0552")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Throwing()
    {
        using var certificate = QuicLoopbackEstablishmentTestSupport.CreateServerCertificate("localhost");
        var endpoint = QuicLoopbackEstablishmentTestSupport.GetUnusedLoopbackEndPoint();
        await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
        {
            ListenEndPoint = endpoint,
            ApplicationProtocols = [SslApplicationProtocol.Http3],
            ListenBacklog = 2,
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(
                QuicLoopbackEstablishmentTestSupport.CreateSupportedServerOptions(certificate)),
        });
        var options = QuicLoopbackEstablishmentTestSupport.CreateSupportedClientOptions(endpoint);
        var cause = new InvalidOperationException("policy failed");
        options.ClientAuthenticationOptions.RemoteCertificateValidationCallback = (_, _, _, _) => throw cause;
        var error = await Assert.ThrowsAsync<QuicException>(() => QuicConnection.ConnectAsync(options).AsTask().WaitAsync(Timeout));
        Assert.Equal(QuicError.CallbackError, error.QuicError);
        Assert.Same(cause, error.InnerException);

        options.ClientAuthenticationOptions.RemoteCertificateValidationCallback = Accept;
        await using var survivor = await QuicConnection.ConnectAsync(options).AsTask().WaitAsync(Timeout);
        await using var stream = await survivor.OpenOutboundStreamAsync(QuicStreamType.Bidirectional).AsTask().WaitAsync(Timeout);
        Assert.True(stream.CanWrite);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0553")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Once()
    {
        int calls = 0;
        using var runtime = Suspend((_, _, _, _) => Interlocked.Increment(ref calls) == 1, out var work);
        var attempts = await Task.WhenAll(Enumerable.Range(0, 32).Select(_ => Task.Run(work.Evaluate)));
        var winner = Assert.Single(attempts.OfType<QuicCertificatePolicyRequest.Decision>());
        Assert.Equal(1, calls);
        Assert.True(Complete(runtime, winner).StateChanged);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0554")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Identity()
    {
        using var first = Suspend(Accept, out var own);
        using var second = Suspend(Accept, out var other);
        var foreign = other.Evaluate()!;
        AssertIgnored(Complete(first, foreign));
        Assert.False(first.TlsState.PeerCertificatePolicyAccepted);
        Assert.True(Complete(second, foreign).StateChanged);
        Assert.True(Complete(first, own.Evaluate()!).StateChanged);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0555")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Replay()
    {
        using var runtime = Suspend(Accept, out var work);
        var decision = work.Evaluate()!;
        Assert.True(Complete(runtime, decision).StateChanged);
        AssertIgnored(Complete(runtime, decision));
        Assert.True(runtime.PeerHandshakeTranscriptCompleted);
        Assert.Null(runtime.TerminalState);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0556")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public async Task Cancel()
    {
        using var gate = new ManualResetEventSlim();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var runtime = Suspend((_, _, _, _) =>
        {
            entered.TrySetResult();
            return gate.Wait(Timeout);
        }, out var request);
        var worker = Task.Run(request.Evaluate);
        try
        {
            await entered.Task.WaitAsync(Timeout);
            QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(runtime);
            Assert.NotNull(runtime.TerminalState);
        }
        finally
        {
            gate.Set();
        }

        var decision = await worker.WaitAsync(Timeout);
        Assert.NotNull(decision);
        Assert.True(decision.Accepted);
        AssertIgnored(Complete(runtime, decision));
        Assert.False(runtime.PeerHandshakeTranscriptCompleted);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0557")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Dedicated()
    {
        await ExerciseReader(shared: false);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0558")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public async Task Shard()
    {
        await ExerciseReader(shared: true);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0559")]
    [CoverageType(RequirementCoverageType.Positive)]
    [Trait("Category", "Positive")]
    public void Inputs()
    {
        SslPolicyErrors observed = SslPolicyErrors.None;
        byte[]? raw = null;
        byte[]? leaf = null;
        using var runtime = Suspend((_, certificate, chain, errors) =>
        {
            observed = errors;
            raw = certificate!.GetRawCertData();
            leaf = chain!.ChainElements[0].Certificate.RawData;
            return true;
        }, out var work, "unrelated.example");
        Assert.True(work.Evaluate()!.Accepted);
        Assert.NotNull(raw);
        Assert.Equal(raw, leaf);
        Assert.True(observed.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch));
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0560")]
    [CoverageType(RequirementCoverageType.Edge)]
    [Trait("Category", "Edge")]
    public void Lifetime()
    {
        foreach (bool throws in new[] { false, true })
        {
            X509Certificate2? observed = null;
            X509Chain? seen = null;
            using var runtime = Suspend((_, certificate, chain, _) =>
            {
                observed = certificate as X509Certificate2;
                seen = chain;
                return throws ? throw new InvalidOperationException("validation error") : false;
            }, out var work);
            var result = work.Evaluate()!;
            Assert.False(result.Accepted);
            Assert.Equal(throws, result.CallbackError is not null);
            Assert.NotNull(observed);
            Assert.Equal(IntPtr.Zero, observed.Handle);
            Assert.NotNull(seen);
            Assert.Empty(seen.ChainElements);
            Assert.Null(work.Evaluate());
        }
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0561")]
    [CoverageType(RequirementCoverageType.Negative)]
    [Trait("Category", "Negative")]
    public void Abandon()
    {
        int calls = 0;
        var runtime = Suspend((_, _, _, _) => ++calls == 1, out var work);
        runtime.Dispose();
        Assert.Null(work.Evaluate());
        Assert.Equal(0, calls);
    }

    [Fact]
    [Requirement("REQ-QUIC-CRT-0562")]
    [CoverageType(RequirementCoverageType.Fuzz)]
    [Trait("Category", "Fuzz")]
    public void Orderings()
    {
        Random random = new(54_762);
        for (int trial = 0; trial < 24; trial++)
        {
            bool accept = (trial & 1) == 0;
            using var runtime = Suspend((_, _, _, _) => accept, out var work);
            QuicCertificatePolicyRequest.Decision? decision = null;
            int applied = 0;
            int[] steps = [0, 0, 1, 1, 1, 2];
            random.Shuffle(steps);
            foreach (int step in steps)
            {
                if (step == 0)
                {
                    var taken = work.Evaluate();
                    if (taken is not null)
                    {
                        Assert.Null(decision);
                        decision = taken;
                    }
                }
                else if (step == 1 && decision is not null)
                {
                    bool terminal = runtime.TerminalState.HasValue;
                    var result = Complete(runtime, decision);
                    if (terminal || applied > 0)
                    {
                        AssertIgnored(result);
                    }
                    else
                    {
                        Assert.True(result.StateChanged);
                        applied++;
                        Assert.Equal(accept, runtime.PeerHandshakeTranscriptCompleted);
                    }
                }
                else if (step == 2)
                {
                    QuicCrtLifecycleRequirementTestSupport.RequestLocalClose(runtime, 50);
                }
            }

            Assert.NotNull(runtime.TerminalState);
            Assert.InRange(applied, 0, 1);
            Assert.Null(work.Evaluate());
            if (decision is not null)
            {
                AssertIgnored(Complete(runtime, decision));
            }
        }
    }

    private static bool Accept(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors) => true;

    private static QuicConnectionRuntime Suspend(
        RemoteCertificateValidationCallback callback, out QuicCertificatePolicyRequest work, string? targetHost = null)
    {
        var flight = CreateClientRuntimeWithCoalescedServerFlight(callback, targetHost);
        using var server = flight.ServerRuntime;
        var runtime = flight.ClientRuntime;
        var packet = new QuicConnectionPacketReceivedEvent(20, flight.PathIdentity, flight.CoalescedDatagram);
        var turn = runtime.ReduceEvent(packet, 20);
        work = Assert.Single(turn.Effects.OfType<QuicConnectionEvaluateCertificatePolicyEffect>()).Request;
        return runtime;
    }

    private static QuicConnectionTransitionResult Complete(
        QuicConnectionRuntime runtime, QuicCertificatePolicyRequest.Decision decision) =>
        runtime.ReduceEvent(new QuicConnectionCertificatePolicyCompletedEvent(40, decision), 40);

    private static void AssertIgnored(QuicConnectionTransitionResult result)
    {
        Assert.False(result.StateChanged);
        Assert.Empty(result.Effects);
    }

    private static async Task ExerciseReader(bool shared)
    {
        using var gate = new ManualResetEventSlim();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finished = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var progressed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var flight = CreateClientRuntimeWithCoalescedServerFlight((_, _, _, _) =>
        {
            entered.TrySetResult();
            try
            {
                return gate.Wait(Timeout);
            }
            finally
            {
                finished.TrySetResult();
            }
        });
        await using var server = flight.ServerRuntime;
        await using var runtime = flight.ClientRuntime;
        using var stop = new CancellationTokenSource();
        await using var shard = shared ? new QuicConnectionRuntimeShard(0, new FakeMonotonicClock(1_000)) : null;
        var first = new QuicConnectionHandle(1);
        var second = new QuicConnectionHandle(2);
        var pump = shard is null
            ? runtime.RunAsync(Observe, cancellationToken: stop.Token)
            : shard.RunAsync((handle, turn) =>
            {
                if (handle == second)
                {
                    Observe(turn);
                }
            }, cancellationToken: stop.Token);

        try
        {
            var packet = new QuicConnectionPacketReceivedEvent(20, flight.PathIdentity, flight.CoalescedDatagram);
            Assert.True(shard is null ? runtime.TryPostNetworkEvent(packet)
                : shard.TryPostPacketReceived(first, runtime, new(packet), null, default));
            await entered.Task.WaitAsync(Timeout);
            var close = new QuicConnectionLocalCloseRequestedEvent(30, QuicCrtLifecycleRequirementTestSupport.CreateLocalClose());
            Assert.True(shard is null ? runtime.TryPostLocalApiEvent(close) : shard.TryPost(second, server, close));
            await progressed.Task.WaitAsync(Timeout);
            Assert.False(finished.Task.IsCompleted);
            Assert.NotNull((shared ? server : runtime).TerminalState);
        }
        finally
        {
            gate.Set();
            await stop.CancelAsync();
            await pump.WaitAsync(Timeout);
            if (entered.Task.IsCompleted)
            {
                await finished.Task.WaitAsync(Timeout);
            }
        }

        void Observe(QuicConnectionTransitionResult turn)
        {
            if (turn.EventKind == QuicConnectionEventKind.LocalCloseRequested)
            {
                progressed.TrySetResult();
            }
        }
    }
}
