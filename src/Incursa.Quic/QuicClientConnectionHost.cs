// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Collections.Concurrent;

namespace Incursa.Quic;

[SuppressMessage("Performance", "S1450", Justification = "The client host must retain its runtime, endpoint, socket-backed host, and connection objects across the async connect lifecycle.")]
internal sealed class QuicClientConnectionHost : IAsyncDisposable
{
    private const int RouteConnectionIdLength = 8;
    private const ulong MinimumActiveConnectionIdLimit = 2;
    // CONTEXT: These replay-validation outcome codes are stable because they are recorded in
    // transition history and diagnostics; 0 means success, 1 is missing header/fields, and 2 is
    // token mismatch.
    // SEE: RetryBootstrapReplayPacketValidationFailureCode
    private const int ReplayPacketValidationFailureMissingFieldsOrHeader = 1;
    private const int ReplayPacketValidationFailureTokenMismatch = 2;

    private readonly QuicClientConnectionSettings settings;
    private readonly Func<IQuicDiagnosticsSink>? diagnosticsSinkFactory;
    private readonly Action<QuicTlsKeyLogSecret>? tlsKeyLogSecretObserver;
    private readonly TaskCompletionSource<QuicConnection> establishedConnection = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly QuicConnectionRuntimeEndpoint endpoint;
    private readonly QuicConnectionRuntime runtime;
    private readonly QuicConnectionEndpointHost endpointHost;
    private readonly QuicConnection connection;
    private readonly QuicConnectionHandle handle;
    private readonly byte[] initialDestinationConnectionId;
    private readonly byte[] routeConnectionId;

    public ConcurrentQueue<QuicConnectionTransitionResult> TransitionHistory { get; } = new();

    internal QuicClientConnectionSettings Settings => settings;

    internal QuicConnection Connection => connection;

    internal int SocketReceiveBufferSize => endpointHost.Socket.ReceiveBufferSize;

    internal byte[] InitialDestinationConnectionId => initialDestinationConnectionId;

    internal byte[] RouteConnectionId => routeConnectionId;

    private int started;
    private int disposed;
    private int retryReceivedObserved;
    private int retryBootstrapReplayDatagramSent;
    private int retryBootstrapReplayPacketValidated;
    private int retryBootstrapReplayPacketValidationFailureCode;
    private int transitionHistoryClosed;
    private string? retryTokenFromRetryHex;
    private string? retryBootstrapReplayPacketTokenHex;

    public QuicClientConnectionHost(
        QuicClientConnectionSettings settings,
        Func<IQuicDiagnosticsSink>? diagnosticsSinkFactory = null,
        Action<QuicTlsKeyLogSecret>? tlsKeyLogSecretObserver = null)
    {
        this.diagnosticsSinkFactory = diagnosticsSinkFactory;
        this.tlsKeyLogSecretObserver = tlsKeyLogSecretObserver;
        this.settings = settings ?? throw new ArgumentNullException(nameof(settings));

        initialDestinationConnectionId = new byte[RouteConnectionIdLength];
        routeConnectionId = new byte[RouteConnectionIdLength];
        RandomNumberGenerator.Fill(initialDestinationConnectionId);
        RandomNumberGenerator.Fill(routeConnectionId);

        Socket socket = CreateSocket(settings);

        IPEndPoint localEndPoint = (IPEndPoint)socket.LocalEndPoint!;
        IPEndPoint remoteEndPoint = (IPEndPoint)socket.RemoteEndPoint!;
        QuicConnectionPathIdentity pathIdentity = new(
            remoteEndPoint.Address.ToString(),
            localEndPoint.Address.ToString(),
            remoteEndPoint.Port,
            localEndPoint.Port);

        endpoint = new QuicConnectionRuntimeEndpoint(
            1,
            suppressHostedTimerEffectObjects: true,
            placementObservationMode:
                settings.Options.ConnectionShardPlacementObservationMode,
            forcedPlacementValue:
                settings.Options.ForcedConnectionShardPlacementPolicyValue);
        IQuicDiagnosticsSink? diagnosticsSink = diagnosticsSinkFactory?.Invoke();
        QuicAdaptiveApplicationDatagramBatchPolicy
            applicationDatagramBatchPolicy = new(
                settings.Options
                    .ApplicationDatagramBatchTransportObservationMode,
                settings.Options
                    .ForcedApplicationDatagramBatchTransportPolicyValue);
        runtime = tlsKeyLogSecretObserver is null
            ? CreateRuntime(settings, diagnosticsSink, applicationDatagramBatchPolicy: applicationDatagramBatchPolicy)
            : CreateRuntime(
                settings,
                diagnosticsSink,
                tlsKeyLogSecretObserver,
                applicationDatagramBatchPolicy);
        runtime.ConfigureKeepAlive(settings.Options.KeepAliveInterval);
        runtime.ConfigureAdaptiveRuntimePolicy(settings.Options);
        connection = new QuicConnection(runtime, settings.Options, this);
        handle = endpoint.AllocateConnectionHandle();

        if (!runtime.TryConfigureInitialPacketProtection(runtime.VersionProfile.SelectedVersion, initialDestinationConnectionId)
            || !runtime.TrySetBootstrapOutboundPath(pathIdentity)
            || !runtime.TrySetHandshakeSourceConnectionId(routeConnectionId))
        {
            throw new InvalidOperationException("The client runtime could not configure its initial bootstrap state.");
        }

        if (!endpoint.TryRegisterConnection(handle, runtime)
            || !endpoint.TryRegisterConnectionId(handle, routeConnectionId, statelessResetConnectionId: 0UL)
            || !endpoint.TryUpdateEndpointBinding(handle, pathIdentity))
        {
            throw new InvalidOperationException("The client runtime shell could not register its connection state.");
        }

        runtime.SetLocalApiEventDispatcher(connectionEvent => endpoint.Host.TryPostEvent(handle, connectionEvent), endpoint.Host);
        runtime.SetStreamCapacityReleaseDispatcher(() => endpoint.Host.TryPostStreamCapacityRelease(handle));
        runtime.SetFlowControlCreditUpdateDispatcher(() => endpoint.Host.TryPostFlowControlCreditUpdate(handle));
        runtime.SetStreamOpenDispatcher((requestId, streamType) => endpoint.Host.TryPostStreamOpen(handle, requestId, streamType));
        runtime.SetStreamWriteDispatcher((requestId, actionKind, streamId, streamData, streamDataSuffix) => endpoint.Host.TryPostStreamWrite(handle, requestId, actionKind, streamId, streamData, streamDataSuffix));

        endpointHost = new QuicConnectionEndpointHost(
            endpoint,
            socket,
            pathIdentity,
            transitionObserver: ObserveTransition,
            ingressDatagramObserver: ObserveIngressDatagram,
            observeRoutedDatagrams: false,
            diagnosticsSink: diagnosticsSink,
            applicationDatagramBatchPolicy: applicationDatagramBatchPolicy,
            maxInboundBidirectionalStreams: settings.Options.MaxInboundBidirectionalStreams);
    }

    public ValueTask<QuicConnection> ConnectAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();

        if (Interlocked.CompareExchange(ref started, 1, 0) != 0)
        {
            throw new InvalidOperationException("The client host can only be started once.");
        }

        long startedAt = Stopwatch.GetTimestamp();
        return settings.SupportedVersions is { Length: > 1 }
            ? ConnectWithRestartAsync(startedAt, cancellationToken)
            : StartAttemptAsync(startedAt, cancellationToken);
    }

    private async ValueTask<QuicConnection> ConnectWithRestartAsync(long startedAt, CancellationToken cancellationToken)
    {
        try
        {
            return await StartAttemptAsync(startedAt, cancellationToken).ConfigureAwait(false);
        }
        catch (QuicException ex) when (ex.QuicError == QuicError.VersionNegotiationError
            && runtime.RestartVersion is uint version)
        {
            // The first attempt has released its socket, including any explicit local binding.
            cancellationToken.ThrowIfCancellationRequested();
            _ = RemainingTimeout(settings.Options.HandshakeTimeout, Stopwatch.GetElapsedTime(startedAt));
            var replacement = new QuicClientConnectionHost(settings.Restart(version), diagnosticsSinkFactory, tlsKeyLogSecretObserver);
            return await replacement.StartAttemptAsync(startedAt, cancellationToken).ConfigureAwait(false);
        }
    }

    private void StartHandshake()
    {
        Task runningTask = endpointHost.RunAsync();
        _ = ObserveCompletionAsync(runningTask);

        if (!endpoint.Host.TryPostEvent(
            handle,
            new QuicConnectionHandshakeBootstrapRequestedEvent(
                runtime.Clock.Ticks,
                CreateLocalTransportParameters(settings.Options, settings.SupportedVersions, routeConnectionId),
                settings.InitialAddressValidationToken)))
        {
            throw new InvalidOperationException("The client runtime could not bootstrap the handshake.");
        }
    }

    internal bool RetryBootstrapReplayDatagramSent => Volatile.Read(ref retryBootstrapReplayDatagramSent) != 0;

    internal bool RetryBootstrapReplayPacketValidated => Volatile.Read(ref retryBootstrapReplayPacketValidated) != 0;

    internal int RetryBootstrapReplayPacketValidationFailureCode => Volatile.Read(ref retryBootstrapReplayPacketValidationFailureCode);

    internal string? RetryTokenFromRetryHex => retryTokenFromRetryHex;

    internal string? RetryBootstrapReplayPacketTokenHex => retryBootstrapReplayPacketTokenHex;

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
        {
            return;
        }

        establishedConnection.TrySetException(new ObjectDisposedException(nameof(QuicClientConnectionHost)));

        try
        {
            await endpointHost.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            await endpoint.DisposeAsync().ConfigureAwait(false);
            await runtime.DisposeAsync().ConfigureAwait(false);
        }
    }

    internal static TimeSpan RemainingTimeout(TimeSpan timeout, TimeSpan elapsed)
    {
        if (!IsHandshakeTimeoutEnabled(timeout))
        {
            return Timeout.InfiniteTimeSpan;
        }

        return elapsed < timeout ? timeout - elapsed : throw CreateHandshakeTimeoutException(timeout, new TimeoutException());
    }

    private async ValueTask<QuicConnection> StartAttemptAsync(long startedAt, CancellationToken cancellationToken)
    {
        TimeSpan handshakeTimeout = settings.Options.HandshakeTimeout;

        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            _ = RemainingTimeout(handshakeTimeout, Stopwatch.GetElapsedTime(startedAt));
            StartHandshake();
            if (IsHandshakeTimeoutEnabled(handshakeTimeout))
            {
                return await establishedConnection.Task.WaitAsync(
                    RemainingTimeout(handshakeTimeout, Stopwatch.GetElapsedTime(startedAt)), cancellationToken).ConfigureAwait(false);
            }

            return await establishedConnection.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException exception)
        {
            await DisposeAsync().ConfigureAwait(false);
            throw CreateHandshakeTimeoutException(handshakeTimeout, exception);
        }
        catch
        {
            await DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async Task ObserveCompletionAsync(Task task)
    {
        try
        {
            await task.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (Volatile.Read(ref disposed) != 0)
        {
            // Shutdown path owns the pending-connect outcome.
        }
        catch (Exception ex)
        {
            establishedConnection.TrySetException(MapRunFailure(ex));
        }
    }

    private void ObserveTransition(QuicConnectionTransitionResult transition)
    {
        if (Volatile.Read(ref transitionHistoryClosed) == 0)
        {
            TransitionHistory.Enqueue(transition);
        }

        if (transition.EventKind == QuicConnectionEventKind.RetryReceived
            && transition.StateChanged
            && runtime.AcceptedRetryToken is { } token)
        {
            retryTokenFromRetryHex = Convert.ToHexString(token.Span);
            Interlocked.Exchange(ref retryReceivedObserved, 1);
            for (int index = 0; index < transition.EffectCount; index++)
            {
                if (transition.GetEffect(index) is QuicConnectionSendDatagramEffect sendDatagramEffect
                    && IsReplayInitialPacket(sendDatagramEffect.Datagram))
                {
                    Interlocked.Exchange(ref retryBootstrapReplayDatagramSent, 1);
                    break;
                }
            }
        }

        if (runtime.TerminalState is QuicConnectionTerminalState terminalState)
        {
            establishedConnection.TrySetException(runtime.CertificateCallbackError ?? MapTerminalState(terminalState));
            return;
        }

        if (transition.CurrentPhase == QuicConnectionPhase.Active
            && runtime.PeerHandshakeTranscriptCompleted)
        {
            connection.PublishPeerIdentity();
            UpdateResumptionOutcome();
            Interlocked.Exchange(ref transitionHistoryClosed, 1);
            establishedConnection.TrySetResult(connection);
        }
    }

    private void UpdateResumptionOutcome()
    {
        if (settings.ResumptionTicketProvided && settings.DetachedResumptionTicketSnapshot is null)
        {
            connection.SetResumptionOutcome(QuicResumptionOutcome.InvalidTicket);
            return;
        }

        connection.SetResumptionOutcome(QuicConnection.MapResumptionOutcome(runtime.ResumptionAttemptDisposition));
    }

    private void ObserveIngressDatagram(ReadOnlyMemory<byte> datagram, QuicConnectionIngressResult ingressResult)
    {
        if (ingressResult.Disposition != QuicConnectionIngressDisposition.EndpointHandling)
        {
            return;
        }

        if (ingressResult.HandlingKind == QuicConnectionEndpointHandlingKind.VersionNegotiation)
        {
            byte[] versionNegotiationDatagram = datagram.ToArray();
            _ = endpoint.Host.TryPostEvent(
                handle,
                new QuicConnectionVersionNegotiationReceivedEvent(
                    runtime.Clock.Ticks,
                    versionNegotiationDatagram));
            return;
        }

        if (ingressResult.HandlingKind == QuicConnectionEndpointHandlingKind.Retry)
        {
            // The connection validates the datagram against its current attempt in event order.
            _ = endpoint.Host.TryPostEvent(
                handle,
                new QuicConnectionRetryReceivedEvent(runtime.Clock.Ticks, default, default, datagram.ToArray()));
        }
    }

    private bool IsReplayInitialPacket(ReadOnlyMemory<byte> datagram)
    {
        if (runtime.AcceptedRetrySourceConnectionId is not { } retrySource
            || runtime.AcceptedRetryToken is not { } token
            || !QuicPacketParser.TryParseLongHeader(datagram.Span, out QuicLongHeaderPacket sentPacket)
            || sentPacket.Version != runtime.VersionProfile.SelectedVersion
            || !QuicVersionNegotiation.IsSupportedTransportVersion(sentPacket.Version)
            || !QuicVersionNegotiation.TryGetLongHeaderPacketType(
                sentPacket.Version,
                sentPacket.LongPacketTypeBits,
                out QuicLongPacketType packetType)
            || packetType != QuicLongPacketType.Initial
            || !sentPacket.DestinationConnectionId.SequenceEqual(retrySource.Span)
            || !TryParseInitialRetryToken(sentPacket.VersionSpecificData, out byte[] replayToken))
        {
            Interlocked.Exchange(ref retryBootstrapReplayPacketValidationFailureCode, ReplayPacketValidationFailureMissingFieldsOrHeader);
            return false;
        }

        if (!replayToken.AsSpan().SequenceEqual(token.Span))
        {
            Interlocked.Exchange(ref retryBootstrapReplayPacketValidationFailureCode, ReplayPacketValidationFailureTokenMismatch);
            return false;
        }

        retryBootstrapReplayPacketTokenHex = Convert.ToHexString(replayToken);
        Interlocked.Exchange(ref retryBootstrapReplayPacketValidationFailureCode, 0);
        Interlocked.Exchange(ref retryBootstrapReplayPacketValidated, 1);
        return true;
    }

    private static bool TryParseInitialRetryToken(ReadOnlySpan<byte> versionSpecificData, out byte[] retryToken)
    {
        retryToken = [];

        if (!QuicVariableLengthInteger.TryParse(versionSpecificData, out ulong tokenLength, out int tokenLengthBytes)
            || tokenLength > (ulong)(versionSpecificData.Length - tokenLengthBytes))
        {
            return false;
        }

        retryToken = versionSpecificData.Slice(tokenLengthBytes, (int)tokenLength).ToArray();
        return true;
    }

    private static Socket CreateSocket(QuicClientConnectionSettings settings)
    {
        Socket socket = new(settings.RemoteEndPoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        QuicSocketFragmentationControl.TryEnableDontFragmentIfPossible(socket);

        try
        {
            if (settings.LocalEndPoint is not null)
            {
                socket.Bind(settings.LocalEndPoint);
            }

            socket.Connect(settings.RemoteEndPoint);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    internal static QuicConnectionRuntime CreateRuntime(
        QuicClientConnectionSettings settings,
        IQuicDiagnosticsSink? diagnosticsSink = null,
        IQuicApplicationDatagramBatchPolicy? applicationDatagramBatchPolicy = null)
        => CreateRuntime(
            settings,
            diagnosticsSink,
            tlsKeyLogSecretObserver: null,
            applicationDatagramBatchPolicy);

    internal static QuicConnectionRuntime CreateRuntime(
        QuicClientConnectionSettings settings,
        IQuicDiagnosticsSink? diagnosticsSink,
        Action<QuicTlsKeyLogSecret>? tlsKeyLogSecretObserver,
        IQuicApplicationDatagramBatchPolicy? applicationDatagramBatchPolicy = null)
    {
        QuicClientConnectionOptions options = settings.Options;
        QuicReceiveWindowSizes receiveWindowSizes = options.InitialReceiveWindowSizes;
        QuicConnectionStreamState bookkeeping = new(new QuicConnectionStreamStateOptions(
            IsServer: false,
            InitialConnectionReceiveLimit: (ulong)Math.Max(0, receiveWindowSizes.Connection),
            InitialConnectionSendLimit: 0,
            InitialIncomingBidirectionalStreamLimit: (ulong)Math.Max(0, options.MaxInboundBidirectionalStreams),
            InitialIncomingUnidirectionalStreamLimit: (ulong)Math.Max(0, options.MaxInboundUnidirectionalStreams),
            InitialPeerBidirectionalStreamLimit: 0,
            InitialPeerUnidirectionalStreamLimit: 0,
            InitialLocalBidirectionalReceiveLimit: (ulong)Math.Max(0, receiveWindowSizes.LocallyInitiatedBidirectionalStream),
            InitialPeerBidirectionalReceiveLimit: (ulong)Math.Max(0, receiveWindowSizes.RemotelyInitiatedBidirectionalStream),
            InitialPeerUnidirectionalReceiveLimit: (ulong)Math.Max(0, receiveWindowSizes.UnidirectionalStream),
            InitialLocalBidirectionalSendLimit: (ulong)Math.Max(0, receiveWindowSizes.LocallyInitiatedBidirectionalStream),
            InitialLocalUnidirectionalSendLimit: (ulong)Math.Max(0, receiveWindowSizes.UnidirectionalStream),
            InitialPeerBidirectionalSendLimit: 0));
        diagnosticsSink = QuicDiagnostics.ResolveConnectionSink(diagnosticsSink);

        return new QuicConnectionRuntime(
            bookkeeping,
            localHandshakePrivateKey: settings.LocalHandshakePrivateKey,
            tlsRole: QuicTlsRole.Client,
            clientCertificatePolicySnapshot: settings.ClientCertificatePolicySnapshot,
            remoteCertificateValidationCallback: options.ClientAuthenticationOptions.RemoteCertificateValidationCallback,
            clientAuthenticationOptions: options.ClientAuthenticationOptions,
            detachedResumptionTicketSnapshot: settings.DetachedResumptionTicketSnapshot,
            diagnosticsSink: diagnosticsSink,
            enableRandomizedSpinBitSelection: true,
            supportedVersions: settings.SupportedVersions,
            originalVersionPreferences: settings.OriginalVersionPreferences,
            allowClientPeerInitialReplacementBeforeTranscript: settings.AllowClientPeerInitialReplacementBeforeTranscript,
            selectedCipherSuite: settings.SelectedCipherSuite,
            tlsKeyLogSecretObserver: tlsKeyLogSecretObserver,
            maximumInboundDatagramQueueSize: GetEffectiveInboundDatagramQueueSize(options),
            applicationDatagramBatchPolicy: applicationDatagramBatchPolicy,
            congestionPacingProfileObservationMode:
                options.CongestionPacingProfileObservationMode,
            forcedCongestionPacingProfilePolicyValue:
                options.ForcedCongestionPacingProfilePolicyValue);
    }

    private static int GetEffectiveInboundDatagramQueueSize(QuicConnectionOptions options)
        => options.MaxDatagramFrameSize > 0 ? options.MaxInboundDatagramQueueSize : 0;

    private static QuicTransportParameters CreateLocalTransportParameters(
        QuicClientConnectionOptions options,
        uint[]? supportedVersions,
        ReadOnlySpan<byte> routeConnectionId)
    {
        QuicReceiveWindowSizes receiveWindowSizes = options.InitialReceiveWindowSizes;
        uint[] availableVersions = supportedVersions is { Length: > 0 }
            ? (uint[])supportedVersions.Clone()
            : [QuicVersionNegotiation.Version1];
        uint chosenVersion = availableVersions[0];

        return new QuicTransportParameters
        {
            MaxIdleTimeout = QuicTransportParameterTimeUnits.IdleTimeoutToMaxIdleTimeoutMilliseconds(options.IdleTimeout),
            InitialMaxData = (ulong)Math.Max(0, receiveWindowSizes.Connection),
            InitialMaxStreamDataBidiLocal = (ulong)Math.Max(0, receiveWindowSizes.LocallyInitiatedBidirectionalStream),
            InitialMaxStreamDataBidiRemote = (ulong)Math.Max(0, receiveWindowSizes.RemotelyInitiatedBidirectionalStream),
            InitialMaxStreamDataUni = (ulong)Math.Max(0, receiveWindowSizes.UnidirectionalStream),
            InitialMaxStreamsBidi = (ulong)Math.Max(0, options.MaxInboundBidirectionalStreams),
            InitialMaxStreamsUni = (ulong)Math.Max(0, options.MaxInboundUnidirectionalStreams),
            ActiveConnectionIdLimit = MinimumActiveConnectionIdLimit,
            InitialSourceConnectionId = routeConnectionId.ToArray(),
            VersionInformation = new QuicVersionInformation
            {
                ChosenVersion = chosenVersion,
                AvailableVersions = availableVersions,
            },
            GreaseQuicBit = true,
            MaxDatagramFrameSize = options.MaxDatagramFrameSize > 0
                ? (ulong)options.MaxDatagramFrameSize
                : null,
        };
    }

    private static bool IsHandshakeTimeoutEnabled(TimeSpan handshakeTimeout)
    {
        if (handshakeTimeout == Timeout.InfiniteTimeSpan || handshakeTimeout == TimeSpan.Zero)
        {
            return false;
        }

        if (handshakeTimeout < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(handshakeTimeout),
                "HandshakeTimeout must be non-negative, zero, or Timeout.InfiniteTimeSpan.");
        }

        return true;
    }

    private static QuicException CreateHandshakeTimeoutException(TimeSpan handshakeTimeout, Exception innerException)
    {
        return new QuicException(
            QuicError.ConnectionTimeout,
            null,
            $"The client connection handshake timed out after {handshakeTimeout}.",
            innerException);
    }

    internal static Exception MapTerminalState(QuicConnectionTerminalState terminalState)
    {
        if (terminalState.Close.TransportErrorCode.HasValue)
        {
            return new QuicException(
                terminalState.Close.TransportErrorCode == QuicVersionNegotiation.NegotiationError
                    ? QuicError.VersionNegotiationError
                    : QuicError.TransportError,
                null,
                (long)terminalState.Close.TransportErrorCode.Value,
                terminalState.Close.ReasonPhrase ?? "The client connection terminated during establishment.");
        }

        if (terminalState.Origin == QuicConnectionCloseOrigin.IdleTimeout)
        {
            return new QuicException(
                QuicError.ConnectionIdle,
                null,
                terminalState.Close.ReasonPhrase ?? "The client connection idled before establishment completed.");
        }

        if (terminalState.Origin == QuicConnectionCloseOrigin.VersionNegotiation)
        {
            return new QuicException(
                QuicError.VersionNegotiationError,
                null,
                terminalState.Close.ReasonPhrase ?? "The client connection could not negotiate a compatible version.");
        }

        long? applicationErrorCode = terminalState.Close.ApplicationErrorCode.HasValue
            ? checked((long)terminalState.Close.ApplicationErrorCode.Value)
            : null;

        return new QuicException(
            QuicError.ConnectionAborted,
            applicationErrorCode,
            terminalState.Close.ReasonPhrase ?? "The client connection terminated during establishment.");
    }

    private static Exception MapRunFailure(Exception exception)
    {
        if (exception is QuicException quicException)
        {
            return quicException;
        }

        return new QuicException(
            QuicError.InternalError,
            null,
            "The client connection runtime failed.",
            exception);
    }

    private void ThrowIfDisposed()
    {
        if (Volatile.Read(ref disposed) != 0)
        {
            throw new ObjectDisposedException(nameof(QuicClientConnectionHost));
        }
    }
}
