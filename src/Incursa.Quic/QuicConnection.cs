// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Threading;

namespace Incursa.Quic;

/// <summary>
/// Consumer-facing connection facade over the internal runtime.
/// </summary>
public sealed class QuicConnection : IAsyncDisposable
{
    // CONTEXT: QUIC error codes are encoded as 62-bit varints, so this clamp preserves the
    // protocol maximum instead of accepting the full signed-long range.
    // SEE: QuicVariableLengthInteger.MaxValue
    private const long MaximumErrorCodeValue = (1L << 62) - 1;

    private readonly QuicConnectionRuntime runtime;
    private readonly QuicConnectionOptions options;
    private readonly IAsyncDisposable? lifetimeOwner;
    private readonly Lock closeGate = new();
    private Task? closeDispatch;
    private bool closeRejectedDuringShutdown;
    private Task? disposal;
    private Action<QuicConnection, QuicStreamCapacityChangedArgs>? streamCapacityCallback;
    private int resumptionOutcome = (int)QuicResumptionOutcome.NotAttempted;
    private int disposed;
    private byte[]? negotiatedProtocol;
    private byte[]? authenticatedLeaf;
    private X509Certificate2? remoteCertificate;

    internal QuicConnection(QuicConnectionRuntime runtime, QuicConnectionOptions options, IAsyncDisposable? lifetimeOwner = null)
    {
        this.runtime = runtime ?? throw new ArgumentNullException(nameof(runtime));
        this.options = options ?? throw new ArgumentNullException(nameof(options));
        this.lifetimeOwner = lifetimeOwner;
        UpdateStreamCapacityCallback(options.StreamCapacityCallback);
    }

    internal QuicConnectionRuntime Runtime => runtime;

    /// <summary>Gets the current remote endpoint. Each read returns a detached snapshot.</summary>
    public IPEndPoint RemoteEndPoint
    {
        get
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            return runtime.CopyRemoteEndPoint();
        }
    }

    /// <summary>Gets the protocol negotiated during establishment, or the default value before establishment.</summary>
    public SslApplicationProtocol NegotiatedApplicationProtocol
    {
        get
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            byte[]? protocol = Volatile.Read(ref negotiatedProtocol);
            return protocol is { Length: > 0 } ? new SslApplicationProtocol(protocol) : default;
        }
    }

    /// <summary>Gets the authenticated peer leaf, or null when the peer provided no certificate.</summary>
    /// <remarks>The connection owns this public certificate. Do not dispose it. Copy it for use beyond the connection lifetime.</remarks>
    public X509Certificate2? RemoteCertificate
    {
        get
        {
            lock (closeGate)
            {
                ObjectDisposedException.ThrowIf(disposed != 0, this);
                return authenticatedLeaf is null ? null : remoteCertificate ??= X509CertificateLoader.LoadCertificate(authenticatedLeaf);
            }
        }
    }

    internal void PublishPeerIdentity()
    {
        lock (closeGate)
        {
            if (disposed == 0 && negotiatedProtocol is null)
            {
                authenticatedLeaf = runtime.TlsBridgeDriver.AuthenticatedPeerLeaf;
                Volatile.Write(ref negotiatedProtocol, runtime.TlsBridgeDriver.NegotiatedApplicationProtocol.ToArray());
            }
        }
    }

    /// <summary>
    /// Gets whether the current runtime supports the repository's managed QUIC loopback slice.
    /// </summary>
    public static bool IsSupported => QuicRuntimeSupport.IsSupported;

    /// <summary>
    /// Creates and starts a client-side connection shell and completes only when the supported establishment boundary is reached.
    /// </summary>
    /// <remarks>
    /// Applications can provide an opaque resumption ticket on <see cref="QuicClientConnectionOptions.ResumptionTicket"/>
    /// to attempt transport resumption on the next connection, but this public entry point does not expose
    /// application 0-RTT or any early-data toggle.
    /// </remarks>
    public static ValueTask<QuicConnection> ConnectAsync(QuicClientConnectionOptions options, CancellationToken cancellationToken = default)
    {
        return ConnectAsync(
            options,
            detachedResumptionTicketSnapshot: null,
            cancellationToken: cancellationToken,
            diagnosticsSink: null);
    }

    /// <summary>
    /// Gets the public outcome of the connection's resumption attempt.
    /// </summary>
    public QuicResumptionOutcome ResumptionOutcome => (QuicResumptionOutcome)Volatile.Read(ref resumptionOutcome);

    internal static ValueTask<QuicConnection> ConnectAsync(
        QuicClientConnectionOptions options,
        QuicDetachedResumptionTicketSnapshot? detachedResumptionTicketSnapshot,
        CancellationToken cancellationToken = default,
        IQuicDiagnosticsSink? diagnosticsSink = null,
        ReadOnlyMemory<byte> localHandshakePrivateKey = default,
        QuicClientAddressValidationToken? addressValidationToken = null,
        bool allowClientPeerInitialReplacementBeforeTranscript = false,
        Action<QuicTlsKeyLogSecret>? tlsKeyLogSecretObserver = null,
        uint[]? supportedVersions = null)
    {
        QuicClientConnectionSettings settings = QuicClientConnectionOptionsValidator.Capture(
            options,
            nameof(options),
            detachedResumptionTicketSnapshot: detachedResumptionTicketSnapshot,
            localHandshakePrivateKey: localHandshakePrivateKey,
            addressValidationToken: addressValidationToken,
            supportedVersions: supportedVersions) with
        {
            AllowClientPeerInitialReplacementBeforeTranscript = allowClientPeerInitialReplacementBeforeTranscript,
        };
        cancellationToken.ThrowIfCancellationRequested();
        return new QuicClientConnectionHost(
            settings,
            diagnosticsSink is null ? null : () => diagnosticsSink,
            tlsKeyLogSecretObserver).ConnectAsync(cancellationToken);
    }

    /// <summary>
    /// Exports an opaque resumption ticket for later import.
    /// </summary>
    public bool TryExportResumptionTicket(out QuicResumptionTicket? ticket)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

        if (!runtime.TryExportDetachedResumptionTicketSnapshot(out QuicDetachedResumptionTicketSnapshot? detachedResumptionTicketSnapshot)
            || detachedResumptionTicketSnapshot is null)
        {
            ticket = null;
            return false;
        }

        ticket = new QuicResumptionTicket(detachedResumptionTicketSnapshot);
        return true;
    }

    /// <summary>
    /// Accepts the next inbound stream exposed by the supported active connection path.
    /// </summary>
    /// <remarks>
    /// QUIC streams are ordered, reliable byte streams. Application protocols are responsible for mapping
    /// control streams, request streams, and any higher-level message boundaries onto accepted streams.
    /// </remarks>
    public ValueTask<QuicStream> AcceptInboundStreamAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        return runtime.AcceptInboundStreamAsync(cancellationToken);
    }

    internal ValueTask<QuicStream?> TryAcceptInboundStreamAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref disposed) != 0)
        {
            return ValueTask.FromResult<QuicStream?>(null);
        }

        return runtime.TryAcceptInboundStreamAsync(cancellationToken);
    }

    /// <summary>
    /// Opens a new outbound stream on the supported active connection path.
    /// </summary>
    /// <remarks>
    /// Stream opening is subject to the peer's stream limits. Use <see cref="QuicConnectionOptions.StreamCapacityCallback"/>
    /// for application backpressure instead of assuming immediate stream availability.
    /// </remarks>
    public ValueTask<QuicStream> OpenOutboundStreamAsync(QuicStreamType streamType, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        return runtime.OpenOutboundStreamAsync(streamType, cancellationToken);
    }

    /// <summary>
    /// Sends one unreliable QUIC DATAGRAM payload on the supported active connection path.
    /// </summary>
    /// <remarks>
    /// This is the RFC 9221 QUIC DATAGRAM transport surface. It is not HTTP Datagrams, CONNECT-UDP, or MASQUE.
    /// </remarks>
    public ValueTask SendDatagramAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        return runtime.SendDatagramAsync(datagram, cancellationToken);
    }

    /// <summary>
    /// Receives one unreliable QUIC DATAGRAM payload from the supported active connection path.
    /// </summary>
    /// <remarks>
    /// Application protocols are responsible for any datagram payload format, loss tolerance, and multiplexing policy.
    /// </remarks>
    public ValueTask<ReadOnlyMemory<byte>> ReceiveDatagramAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        return runtime.ReceiveDatagramAsync(cancellationToken);
    }

    internal bool TryInitiateOneRttKeyUpdate()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        return runtime.TryInitiateOneRttKeyUpdate();
    }

    internal bool HasObservedOneRttKeyUpdate
    {
        get
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            return runtime.HasObservedOneRttKeyUpdate;
        }
    }

    internal bool TryExportDetachedResumptionTicketSnapshot(out QuicDetachedResumptionTicketSnapshot? detachedResumptionTicketSnapshot)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        return runtime.TryExportDetachedResumptionTicketSnapshot(out detachedResumptionTicketSnapshot);
    }

    internal QuicTlsResumptionAttemptDisposition ResumptionAttemptDisposition
    {
        get
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            return runtime.ResumptionAttemptDisposition;
        }
    }

    internal static QuicResumptionOutcome MapResumptionOutcome(QuicTlsResumptionAttemptDisposition disposition)
    {
        return disposition switch
        {
            QuicTlsResumptionAttemptDisposition.Accepted => QuicResumptionOutcome.Resumed,
            QuicTlsResumptionAttemptDisposition.Rejected => QuicResumptionOutcome.Rejected,
            _ => QuicResumptionOutcome.NotAttempted,
        };
    }

    /// <summary>
    /// Closes the connection with the provided application error code.
    /// </summary>
    /// <remarks>
    /// The error code is delivered as application close metadata. It is intended for the protocol layered over QUIC
    /// and is distinct from QUIC transport error codes.
    /// A hosted close completes after local effect dispatch. It does not wait for peer acknowledgement.
    /// Canceling a pending wait leaves the close in progress.
    /// </remarks>
    public ValueTask CloseAsync(long errorCode, CancellationToken cancellationToken = default)
    {
        Task dispatch;
        lock (closeGate)
        {
            ObjectDisposedException.ThrowIf(disposed != 0, this);
            ValidateErrorCode(errorCode);
            cancellationToken.ThrowIfCancellationRequested();
            dispatch = closeDispatch ??= StartClose(errorCode);
        }

        return new ValueTask(dispatch.WaitAsync(cancellationToken));
    }

    /// <summary>
    /// Waits for local close dispatch before releasing connection resources.
    /// </summary>
    public ValueTask DisposeAsync()
    {
        lock (closeGate)
        {
            Volatile.Write(ref disposed, 1);
            return new ValueTask(disposal ??= DisposeCoreAsync());
        }
    }

    private Task StartClose(long errorCode)
    {
        if (runtime.TerminalState is not null)
        {
            return Task.CompletedTask;
        }

        TaskCompletionSource? completion = runtime.LocalApiEventDispatcher is null
            ? null
            : new(TaskCreationOptions.RunContinuationsAsynchronously);
        QuicConnectionLocalCloseRequestedEvent closeEvent = new(
            runtime.Clock.Ticks,
            new QuicConnectionCloseMetadata(
                TransportErrorCode: null,
                ApplicationErrorCode: (ulong)errorCode,
                TriggeringFrameType: null,
                ReasonPhrase: null))
        {
            DispatchCompletion = completion,
        };

        if (completion is null)
        {
            // Standalone runtimes may have no inbox consumer to drive the transition.
            var projection = runtime.ProjectLocalCloseRequested(closeEvent, runtime.Clock.Ticks);
            _ = runtime.TryPostLocalApiEvent(closeEvent);
            return projection.Count == 0
                ? Task.CompletedTask
                : DeliverCloseDiagnosticsAsync(projection);
        }

        if (!runtime.TryPostLocalApiEvent(closeEvent))
        {
            closeRejectedDuringShutdown = runtime.IsDisposed || runtime.IsLocalApiHostStopped;
            completion.SetException(closeRejectedDuringShutdown
                ? new ObjectDisposedException(nameof(QuicConnection), "The connection host stopped before accepting the close.")
                : new InvalidOperationException("The runtime rejected the local close request."));
        }

        return completion.Task;
    }

    private Task DeliverCloseDiagnosticsAsync(QuicConnectionEffectAccumulator projection)
    {
        // A standalone close has no host effect loop. Include delivery in the
        // close task without entering a sink on the thread holding the close gate.
        return Task.Run(() =>
        {
            for (int i = 0; i < projection.Count; i++)
            {
                if (projection.GetEffect(i) is QuicConnectionEmitDiagnosticEffect item)
                {
                    QuicHostedDiagnostics.Deliver(runtime.DiagnosticsSink, item.Diagnostic);
                }
            }
        });
    }

    private async Task DisposeCoreAsync()
    {
        try
        {
            if (closeDispatch is null && runtime.TerminalState is null && options.DefaultCloseErrorCode >= 0)
            {
                ValidateErrorCode(options.DefaultCloseErrorCode);
                closeDispatch = StartClose(options.DefaultCloseErrorCode);
            }

            if (closeDispatch is not null)
            {
                await closeDispatch.ConfigureAwait(false);
            }
        }
        catch (ObjectDisposedException) when (closeRejectedDuringShutdown)
        {
            // CloseAsync reports the rejection. There is no admitted work for disposal to drain.
        }
        finally
        {
            try
            {
                await runtime.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
                remoteCertificate?.Dispose();
                if (lifetimeOwner is not null)
                {
                    await lifetimeOwner.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
    }

    private static void ValidateErrorCode(long errorCode)
    {
        if (errorCode < 0 || errorCode > MaximumErrorCodeValue)
        {
            throw new ArgumentOutOfRangeException(nameof(errorCode));
        }
    }

    internal void UpdateStreamCapacityCallback(Action<QuicConnection, QuicStreamCapacityChangedArgs>? callback)
    {
        Volatile.Write(ref streamCapacityCallback, callback);
        runtime.SetStreamCapacityObserver(callback is null ? null : OnRuntimeStreamCapacityIncreased);
    }

    internal void SetResumptionOutcome(QuicResumptionOutcome outcome)
    {
        Volatile.Write(ref resumptionOutcome, (int)outcome);
    }

    private async void OnRuntimeStreamCapacityIncreased(int bidirectionalIncrement, int unidirectionalIncrement)
    {
        Action<QuicConnection, QuicStreamCapacityChangedArgs>? callback = Volatile.Read(ref streamCapacityCallback);
        if (callback is null || (bidirectionalIncrement == 0 && unidirectionalIncrement == 0))
        {
            return;
        }

        // A manually driven observer may have a caller-supplied context.
        // Hosted effects already run on a worker without a context.
        if (SynchronizationContext.Current is not null)
        {
            await Task.Yield();
        }

        if (Volatile.Read(ref disposed) != 0)
        {
            return;
        }

        try
        {
            callback(
                this,
                new QuicStreamCapacityChangedArgs
                {
                    BidirectionalIncrement = bidirectionalIncrement,
                    UnidirectionalIncrement = unidirectionalIncrement,
                });
        }
        catch (Exception)
        {
            // A consumer failure cannot change the committed limits.
        }
    }
}
