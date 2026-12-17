// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Incursa.Quic;

// CONTEXT: The listener owns the host shell, so startup failure must dispose the host immediately
// to avoid leaking sockets or background work.
// SEE: QuicListenerHost
/// <summary>
/// Consumer-facing listener facade over the internal runtime shell.
/// </summary>
public sealed class QuicListener : IAsyncDisposable
{
    internal const int MaximumDefaultRuntimeShardCount = 8;

    private readonly QuicListenerHost host;
    private int disposed;

    private QuicListener(QuicListenerHost host)
    {
        this.host = host ?? throw new ArgumentNullException(nameof(host));
    }

    internal QuicListenerHost Host => host;

    /// <summary>
    /// Gets whether the current runtime supports the repository's managed QUIC loopback slice.
    /// </summary>
    public static bool IsSupported => QuicRuntimeSupport.IsSupported;

    /// <summary>
    /// Creates and starts a listener. The cancellation token applies only to creation.
    /// After this operation returns, dispose the listener to stop it.
    /// </summary>
    public static ValueTask<QuicListener> ListenAsync(QuicListenerOptions options, CancellationToken cancellationToken = default)
    {
        return ListenAsync(options, cancellationToken, diagnosticsSinkFactory: null);
    }

    internal static ValueTask<QuicListener> ListenAsync(
        QuicListenerOptions options,
        CancellationToken cancellationToken,
        Func<IQuicDiagnosticsSink>? diagnosticsSinkFactory,
        Action<QuicTlsKeyLogSecret>? tlsKeyLogSecretObserver = null,
        Func<IQuicApplicationSendTurnPlanner>? applicationSendTurnPlannerFactory = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate(nameof(options));
        cancellationToken.ThrowIfCancellationRequested();

        QuicListenerHost host = new(
            options.ListenEndPoint,
            options.ApplicationProtocols,
            options.ConnectionOptionsCallback,
            options.ListenBacklog,
            retryBootstrapEnabled: false,
            diagnosticsSinkFactory: diagnosticsSinkFactory,
            tlsKeyLogSecretObserver: tlsKeyLogSecretObserver,
            runtimeShardCount: SelectDefaultRuntimeShardCount(Environment.ProcessorCount),
            applicationSendTurnPlannerFactory: applicationSendTurnPlannerFactory,
            connectionShardPlacementObservationMode:
                options.ConnectionShardPlacementObservationMode,
            forcedConnectionShardPlacementPolicyValue:
                options.ForcedConnectionShardPlacementPolicyValue,
            applicationDatagramBatchTransportObservationMode:
                options.ApplicationDatagramBatchTransportObservationMode,
            forcedApplicationDatagramBatchTransportPolicyValue:
                options.ForcedApplicationDatagramBatchTransportPolicyValue,
            congestionPacingProfileObservationMode:
                options.CongestionPacingProfileObservationMode,
            forcedCongestionPacingProfilePolicyValue:
                options.ForcedCongestionPacingProfilePolicyValue);

        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            host.RunAsync();
            return ValueTask.FromResult(new QuicListener(host));
        }
        catch
        {
            host.Dispose();
            throw;
        }
    }

    internal static int SelectDefaultRuntimeShardCount(int processorCount)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(processorCount);
        return Math.Min(processorCount, MaximumDefaultRuntimeShardCount);
    }

    /// <summary>
    /// Accepts the next connection handed to the listener shell.
    /// </summary>
    public ValueTask<QuicConnection> AcceptConnectionAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        return host.AcceptConnectionAsync(cancellationToken);
    }

    /// <summary>
    /// Disposes the listener.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
        {
            return;
        }

        await host.DisposeAsync().ConfigureAwait(false);
    }

}
