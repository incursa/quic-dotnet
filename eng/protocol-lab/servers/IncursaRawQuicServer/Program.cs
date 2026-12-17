// Copyright (c) 2026 Incursa LLC.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading.Channels;
using Incursa.Quic;

var port = args.Length > 0 && int.TryParse(args[0], out var parsedPort) ? parsedPort : 0;
var listenPort = port > 0 ? port : GetFreePort();
var bindAddressText = Environment.GetEnvironmentVariable("PROTOCOL_LAB_TARGET_BIND_ADDRESS") ?? "127.0.0.1";
if (!IPAddress.TryParse(bindAddressText, out var bindAddress))
{
    throw new InvalidOperationException($"PROTOCOL_LAB_TARGET_BIND_ADDRESS is not a valid IP address: {bindAddressText}");
}

var advertisedHost = Environment.GetEnvironmentVariable("PROTOCOL_LAB_TARGET_ADVERTISE_HOST");
if (string.IsNullOrWhiteSpace(advertisedHost))
{
    advertisedHost = bindAddress.Equals(IPAddress.Any) ? "127.0.0.1" : bindAddress.ToString();
}

var alpn = Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_ALPN") ?? "plab-raw-quic";
var certSubject = Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_CERT_SUBJECT") ?? "CN=Incursa-RawQuic-Local";
var payloadDirection = Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_PAYLOAD_DIRECTION") ?? "bidirectional";
var behavior = Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_BEHAVIOR");
var payloadSizeText = Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_PAYLOAD_SIZE_BYTES");
var adaptiveRuntimePolicy = ResolveAdaptiveRuntimePolicy(
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_RECEIVE_CREDIT_POLICY"));
var applicationSendTurnPolicy = ResolveApplicationSendTurnPolicy(
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_APPLICATION_SEND_TURN_POLICY"));
var applicationSendBatchPolicy = ResolveApplicationSendBatchPolicy(
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_APPLICATION_SEND_BATCH_POLICY"));
var queuedSendBurstPolicy = ResolveQueuedSendBurstPolicy(
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_QUEUED_SEND_BURST_POLICY"));
var oversizedWriteAdmissionPolicy = ResolveOversizedWriteAdmissionPolicy(
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_OVERSIZED_WRITE_ADMISSION_POLICY"));
var bufferCopyPolicy = ResolveBufferCopyPolicy(
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_BUFFER_COPY_POLICY"));
var admissionPerformanceAuthorization = ResolveAdmissionPerformanceAuthorization(
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_ADMISSION_PERFORMANCE_CAMPAIGN_ID"),
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_ADMISSION_PERFORMANCE_MANIFEST_CONTENT_SHA256"),
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_ADMISSION_PERFORMANCE_CELL_ID"),
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_ADMISSION_PERFORMANCE_CELL_CONTENT_SHA256"),
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_ADMISSION_PERFORMANCE_OVERSIZED_WRITE_ADMISSION_POLICY"),
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_ADMISSION_PERFORMANCE_APPLICATION_SEND_BATCH_POLICY"),
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_ADMISSION_PERFORMANCE_BUFFER_COPY_POLICY"));
var queuedSendPerformanceAuthorization = ResolveQueuedSendPerformanceAuthorization(
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_QUEUED_SEND_PERFORMANCE_CAMPAIGN_ID"),
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_QUEUED_SEND_PERFORMANCE_MANIFEST_CONTENT_SHA256"),
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_QUEUED_SEND_PERFORMANCE_CELL_ID"),
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_QUEUED_SEND_PERFORMANCE_CELL_CONTENT_SHA256"),
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_QUEUED_SEND_PERFORMANCE_QUEUED_SEND_BURST_POLICY"));
var evidenceMode = ResolveAdaptiveRuntimeEvidenceMode(
    Environment.GetEnvironmentVariable(
        "PROTOCOL_LAB_INCURSA_RAW_QUIC_EVIDENCE_MODE"));
if (evidenceMode == AdaptiveRuntimeEvidenceMode.BoundedAggregate
    && admissionPerformanceAuthorization is null
    && queuedSendPerformanceAuthorization is null)
{
    throw new InvalidOperationException(
        "Bounded aggregate adaptive-runtime evidence requires an exact admission-performance or queued-send package-path authorization.");
}
if (admissionPerformanceAuthorization is not null
    && queuedSendPerformanceAuthorization is not null)
{
    throw new InvalidOperationException(
        "Admission-performance and queued-send performance package-path authorizations are mutually exclusive.");
}
var adaptiveBackpressurePolicy = ResolveAdaptiveBackpressurePolicy(
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_ADAPTIVE_BACKPRESSURE_POLICY"));
var packetFlushCadencePolicy = ResolvePacketFlushCadencePolicy(
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_PACKET_FLUSH_CADENCE_POLICY"));
var receiveDeliveryQuantumPolicy = ResolveReceiveDeliveryQuantumPolicy(
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_RECEIVE_DELIVERY_QUANTUM_POLICY"));
var connectionShardPlacementPolicy = ResolveConnectionShardPlacementPolicy(
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_CONNECTION_SHARD_PLACEMENT_POLICY"));
var applicationDatagramBatchTransportPolicy =
    ResolveApplicationDatagramBatchTransportPolicy(
        Environment.GetEnvironmentVariable(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_APPLICATION_DATAGRAM_BATCH_TRANSPORT_POLICY"));
var congestionPacingProfilePolicy =
    ResolveCongestionPacingProfilePolicy(
        Environment.GetEnvironmentVariable(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_CONGESTION_PACING_PROFILE_POLICY"));
var stage1AxisSelected =
    applicationSendTurnPolicy.ForcedMode is not null
    || applicationSendTurnPolicy.ObservationMode != QuicApplicationSendTurnObservationMode.Disabled
    || applicationSendBatchPolicy.ForcedMode is not null
    || applicationSendBatchPolicy.ObservationMode != QuicApplicationSendBatchObservationMode.Disabled
    || queuedSendBurstPolicy.ForcedMode is not null
    || queuedSendBurstPolicy.ObservationMode != QuicQueuedSendBurstObservationMode.Disabled
    || oversizedWriteAdmissionPolicy.ForcedMode is not null
    || oversizedWriteAdmissionPolicy.ObservationMode != QuicOversizedWriteAdmissionObservationMode.Disabled;
var forcedStage1AxisCount =
    (applicationSendTurnPolicy.ForcedMode is null ? 0 : 1)
    + (applicationSendBatchPolicy.ForcedMode is null ? 0 : 1)
    + (queuedSendBurstPolicy.ForcedMode is null ? 0 : 1)
    + (oversizedWriteAdmissionPolicy.ForcedMode is null ? 0 : 1);
var bufferCopyAxisSelected =
    bufferCopyPolicy.ForcedValue is not null
    || bufferCopyPolicy.ObservationMode
        != QuicBufferCopyObservationMode.Disabled;
var adaptiveBackpressureAxisSelected =
    adaptiveBackpressurePolicy.ForcedValue is not null
    || adaptiveBackpressurePolicy.ObservationMode
        != QuicAdaptiveBackpressureObservationMode.Disabled;
var packetFlushCadenceAxisSelected =
    packetFlushCadencePolicy.ForcedValue is not null
    || packetFlushCadencePolicy.ObservationMode
        != QuicPacketFlushCadenceObservationMode.Disabled;
var receiveDeliveryQuantumAxisSelected =
    receiveDeliveryQuantumPolicy.ForcedValue is not null
    || receiveDeliveryQuantumPolicy.ObservationMode
        != QuicReceiveDeliveryQuantumObservationMode.Disabled;
var connectionShardPlacementAxisSelected =
    connectionShardPlacementPolicy.ForcedValue is not null
    || connectionShardPlacementPolicy.ObservationMode
        != QuicConnectionShardPlacementObservationMode.Disabled;
var applicationDatagramBatchTransportAxisSelected =
    applicationDatagramBatchTransportPolicy.ForcedValue is not null
    || applicationDatagramBatchTransportPolicy.ObservationMode
        != QuicApplicationDatagramBatchTransportObservationMode.Disabled;
var congestionPacingProfileAxisSelected =
    congestionPacingProfilePolicy.ForcedValue is not null
    || congestionPacingProfilePolicy.ObservationMode
        != QuicCongestionPacingProfileObservationMode.Disabled;
var sendAdaptiveAxisSelected =
    stage1AxisSelected
    || bufferCopyAxisSelected
    || adaptiveBackpressureAxisSelected
    || packetFlushCadenceAxisSelected
    || applicationDatagramBatchTransportAxisSelected;
var adjacentReceiveCreditMustRemainLegacy =
    sendAdaptiveAxisSelected
    || receiveDeliveryQuantumAxisSelected
    || connectionShardPlacementAxisSelected
    || congestionPacingProfileAxisSelected;
var forcedAdaptiveAxisCount =
    forcedStage1AxisCount
    + (bufferCopyPolicy.ForcedValue is null ? 0 : 1)
    + (adaptiveBackpressurePolicy.ForcedValue is null ? 0 : 1)
    + (packetFlushCadencePolicy.ForcedValue is null ? 0 : 1)
    + (receiveDeliveryQuantumPolicy.ForcedValue is null ? 0 : 1)
    + (connectionShardPlacementPolicy.ForcedValue is null ? 0 : 1)
    + (applicationDatagramBatchTransportPolicy.ForcedValue
        is null ? 0 : 1)
    + (congestionPacingProfilePolicy.ForcedValue is null ? 0 : 1);
if (forcedAdaptiveAxisCount > 1
    && admissionPerformanceAuthorization is null)
{
    throw new InvalidOperationException(
        "Only one adaptive-runtime policy axis can be forced by a raw QUIC host process.");
}

if (sendAdaptiveAxisSelected
    && adaptiveRuntimePolicy.ForcedMode is not null
        and not QuicReceiveCreditPolicyMode.LegacyCurrent)
{
    throw new InvalidOperationException(
        "Adaptive send-path evidence requires receive_credit_publication=legacy_current.");
}

if (receiveDeliveryQuantumAxisSelected
    && adaptiveRuntimePolicy.ForcedMode is not null
        and not QuicReceiveCreditPolicyMode.LegacyCurrent)
{
    throw new InvalidOperationException(
        "Receive-delivery evidence requires receive_credit_publication=legacy_current.");
}

if (connectionShardPlacementAxisSelected
    && adaptiveRuntimePolicy.ForcedMode is not null
        and not QuicReceiveCreditPolicyMode.LegacyCurrent)
{
    throw new InvalidOperationException(
        "Connection-shard placement evidence requires receive_credit_publication=legacy_current.");
}

if (congestionPacingProfileAxisSelected
    && adaptiveRuntimePolicy.ForcedMode is not null
        and not QuicReceiveCreditPolicyMode.LegacyCurrent)
{
    throw new InvalidOperationException(
        "Congestion-pacing profile evidence requires receive_credit_publication=legacy_current.");
}

var adaptiveInstrumentationEnabled =
    adaptiveRuntimePolicy.ForcedMode is not null
    || adaptiveRuntimePolicy.ShadowEnabled
    || stage1AxisSelected
    || bufferCopyAxisSelected
    || adaptiveBackpressureAxisSelected
    || packetFlushCadenceAxisSelected
    || receiveDeliveryQuantumAxisSelected
    || connectionShardPlacementAxisSelected
    || applicationDatagramBatchTransportAxisSelected
    || congestionPacingProfileAxisSelected;
var sendTurnObservationMode = adaptiveInstrumentationEnabled
    ? EnableUnifiedSendTurnObservation(applicationSendTurnPolicy.ObservationMode)
    : applicationSendTurnPolicy.ObservationMode;
var sendBatchObservationMode = adaptiveInstrumentationEnabled
    ? EnableUnifiedSendBatchObservation(applicationSendBatchPolicy.ObservationMode)
    : applicationSendBatchPolicy.ObservationMode;
var burstObservationMode = adaptiveInstrumentationEnabled
    ? EnableUnifiedBurstObservation(queuedSendBurstPolicy.ObservationMode)
    : queuedSendBurstPolicy.ObservationMode;
var oversizedObservationMode = adaptiveInstrumentationEnabled
    ? EnableUnifiedOversizedObservation(oversizedWriteAdmissionPolicy.ObservationMode)
    : oversizedWriteAdmissionPolicy.ObservationMode;
var bufferObservationMode = adaptiveInstrumentationEnabled
    ? EnableUnifiedBufferCopyObservation(
        bufferCopyPolicy.ObservationMode)
    : bufferCopyPolicy.ObservationMode;
var adaptiveBackpressureObservationMode =
    adaptiveInstrumentationEnabled
        ? EnableUnifiedAdaptiveBackpressureObservation(
            adaptiveBackpressurePolicy.ObservationMode)
        : adaptiveBackpressurePolicy.ObservationMode;
var packetFlushCadenceObservationMode =
    adaptiveInstrumentationEnabled
        ? EnableUnifiedPacketFlushCadenceObservation(
            packetFlushCadencePolicy.ObservationMode)
        : packetFlushCadencePolicy.ObservationMode;
var receiveDeliveryQuantumObservationMode =
    adaptiveInstrumentationEnabled
        ? EnableUnifiedReceiveDeliveryQuantumObservation(
            receiveDeliveryQuantumPolicy.ObservationMode)
        : receiveDeliveryQuantumPolicy.ObservationMode;
var connectionShardPlacementObservationMode =
    adaptiveInstrumentationEnabled
        ? EnableUnifiedConnectionShardPlacementObservation(
            connectionShardPlacementPolicy.ObservationMode)
        : connectionShardPlacementPolicy.ObservationMode;
var applicationDatagramBatchTransportObservationMode =
    adaptiveInstrumentationEnabled
        ? EnableUnifiedApplicationDatagramBatchTransportObservation(
            applicationDatagramBatchTransportPolicy.ObservationMode)
        : applicationDatagramBatchTransportPolicy.ObservationMode;
var congestionPacingProfileObservationMode =
    adaptiveInstrumentationEnabled
        ? EnableUnifiedCongestionPacingProfileObservation(
            congestionPacingProfilePolicy.ObservationMode)
        : congestionPacingProfilePolicy.ObservationMode;
QuicAdaptiveRuntimeStage1PolicySnapshot? configuredStage1Policy =
    adaptiveInstrumentationEnabled
        ? admissionPerformanceAuthorization is { } admissionAuthorization
            ? QuicAdaptiveRuntimeStage1ConfiguredPolicy
                .CreateForAdmissionPerformance(
                    admissionAuthorization,
                    applicationSendTurnPolicy.ForcedMode,
                    sendTurnObservationMode,
                    applicationSendBatchPolicy.ForcedMode,
                    sendBatchObservationMode,
                    queuedSendBurstPolicy.ForcedMode,
                    burstObservationMode,
                    oversizedWriteAdmissionPolicy.ForcedMode,
                    oversizedObservationMode,
                    bufferCopyPolicy.ForcedValue)
            : queuedSendPerformanceAuthorization is { } queuedSendAuthorization
                ? QuicAdaptiveRuntimeStage1ConfiguredPolicy
                    .CreateForQueuedSendPerformance(
                        queuedSendAuthorization,
                        applicationSendTurnPolicy.ForcedMode,
                        sendTurnObservationMode,
                        applicationSendBatchPolicy.ForcedMode,
                        sendBatchObservationMode,
                        queuedSendBurstPolicy.ForcedMode,
                        burstObservationMode,
                        oversizedWriteAdmissionPolicy.ForcedMode,
                        oversizedObservationMode,
                        bufferCopyPolicy.ForcedValue)
            : QuicAdaptiveRuntimeStage1ConfiguredPolicy.Create(
                applicationSendTurnPolicy.ForcedMode,
                sendTurnObservationMode,
                applicationSendBatchPolicy.ForcedMode,
                sendBatchObservationMode,
                queuedSendBurstPolicy.ForcedMode,
                burstObservationMode,
                oversizedWriteAdmissionPolicy.ForcedMode,
                oversizedObservationMode)
        : null;
QuicBufferCopyConfiguredPolicySnapshot? configuredBufferCopyPolicy =
    adaptiveInstrumentationEnabled
        ? QuicBufferCopyPolicy.CreateConfiguredSnapshot(
            bufferObservationMode,
            bufferCopyPolicy.ForcedValue)
        : null;
QuicAdaptiveBackpressureConfiguredPolicySnapshot?
    configuredAdaptiveBackpressurePolicy =
        adaptiveInstrumentationEnabled
            ? QuicAdaptiveBackpressurePolicy.CreateConfiguredSnapshot(
                adaptiveBackpressureObservationMode,
                adaptiveBackpressurePolicy.ForcedValue)
            : null;
QuicPacketFlushCadenceConfiguredPolicySnapshot?
    configuredPacketFlushCadencePolicy =
        adaptiveInstrumentationEnabled
            ? QuicPacketFlushCadencePolicy.CreateConfiguredSnapshot(
                packetFlushCadenceObservationMode,
                packetFlushCadencePolicy.ForcedValue)
            : null;
QuicReceiveDeliveryQuantumConfiguredPolicySnapshot?
    configuredReceiveDeliveryQuantumPolicy =
        adaptiveInstrumentationEnabled
            ? QuicReceiveDeliveryQuantumPolicy.CreateConfiguredSnapshot(
                receiveDeliveryQuantumObservationMode,
                receiveDeliveryQuantumPolicy.ForcedValue)
            : null;
var boundedAggregateInterval = queuedSendPerformanceAuthorization is not null
    ? TimeSpan.FromSeconds(5)
    : TimeSpan.FromSeconds(1);
var epochPublisher = adaptiveInstrumentationEnabled
    ? new AdaptiveRuntimeEpochPublisher(
        configuredStage1Policy,
        configuredBufferCopyPolicy,
        configuredAdaptiveBackpressurePolicy,
        configuredPacketFlushCadencePolicy,
        configuredReceiveDeliveryQuantumPolicy,
        evidenceMode,
        boundedAggregateInterval)
    : null;
var streamOutcomePublisher =
    evidenceMode == AdaptiveRuntimeEvidenceMode.BoundedAggregate
        ? new RawQuicBoundedStreamOutcomePublisher()
        : null;
var echoResponses = string.Equals(payloadDirection, "bidirectional", StringComparison.OrdinalIgnoreCase);
var downloadPayload = string.Equals(payloadDirection, "server-to-client", StringComparison.OrdinalIgnoreCase)
    ? CreateDownloadPayload(payloadSizeText)
    : null;
var downloadWriteSizeBytes = ResolveDownloadWriteSizeBytes(behavior, downloadPayload);
const int RawQuicConcurrentBidirectionalStreamLimit = 256;
const int RawQuicReceiveWindowBytes = 16 * 1024 * 1024;
const int RawQuicEchoBufferBytes = 64 * 1024;
const int RawQuicDownloadChunkBytes = 64 * 1024;
const int SmallApplicationWriteSizeBytes = 1024;
const int SmallSustainedDownloadPayloadLength = 4 * 1024 * 1024;
const int FixedTotalSmallSustainedDownloadPayloadLength = 16 * 1024 * 1024;
const string SmallSustainedDownloadBehavior = "sustained-download-4096x1kb";
const string FixedTotalSmallSustainedDownloadBehavior = "sustained-download-16384x1kb";
const string DownloadRequestMagic = "PLAB-DL1";
const int DownloadRequestLength = 16;
const int MaximumDownloadPayloadLength = 64 * 1024 * 1024;
var boundedFinalEchoBytes = ResolveBoundedFinalEchoBytes(echoResponses, behavior, payloadSizeText);

var certificate = GenerateSelfSignedCertificate(certSubject);
var alpnProtocol = new SslApplicationProtocol(alpn);
var debugLogging = string.Equals(Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_DEBUG"), "1", StringComparison.Ordinal);
var summaryLogging = debugLogging
    || string.Equals(Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_SUMMARY"), "1", StringComparison.Ordinal);
var capacitySummaryLogging = string.Equals(
    Environment.GetEnvironmentVariable("PROTOCOL_LAB_INCURSA_RAW_QUIC_CAPACITY_SUMMARY"),
    "1",
    StringComparison.Ordinal);
var connectionCount = 0;

var listenerOptions = new QuicListenerOptions
{
    ListenEndPoint = new IPEndPoint(bindAddress, listenPort),
    ApplicationProtocols = [alpnProtocol],
    ConnectionShardPlacementObservationMode =
        connectionShardPlacementObservationMode,
    ForcedConnectionShardPlacementPolicyValue =
        connectionShardPlacementPolicy.ForcedValue,
    ApplicationDatagramBatchTransportObservationMode =
        applicationDatagramBatchTransportObservationMode,
    ForcedApplicationDatagramBatchTransportPolicyValue =
        applicationDatagramBatchTransportPolicy.ForcedValue,
    CongestionPacingProfileObservationMode =
        congestionPacingProfileObservationMode,
    ForcedCongestionPacingProfilePolicyValue =
        congestionPacingProfilePolicy.ForcedValue,
    ConnectionOptionsCallback = (_, _, _) =>
    {
        var connectionSinks = epochPublisher?.CreateConnectionSinks();
        if (debugLogging)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer accepted handshake proposal for ALPN '{alpn}'");
        }

        return ValueTask.FromResult(new QuicServerConnectionOptions
        {
            DefaultStreamErrorCode = 0,
            DefaultCloseErrorCode = 0,
            MaxInboundBidirectionalStreams = RawQuicConcurrentBidirectionalStreamLimit,
            InitialReceiveWindowSizes = new QuicReceiveWindowSizes
            {
                Connection = RawQuicReceiveWindowBytes,
                LocallyInitiatedBidirectionalStream = RawQuicReceiveWindowBytes,
                RemotelyInitiatedBidirectionalStream = RawQuicReceiveWindowBytes,
                UnidirectionalStream = RawQuicReceiveWindowBytes,
            },
            ForcedReceiveCreditPolicyMode =
                stage1AxisSelected
                    || bufferCopyAxisSelected
                    || adaptiveBackpressureAxisSelected
                    || packetFlushCadenceAxisSelected
                    || receiveDeliveryQuantumAxisSelected
                    || connectionShardPlacementAxisSelected
                    || congestionPacingProfileAxisSelected
                ? QuicReceiveCreditPolicyMode.LegacyCurrent
                : adaptiveRuntimePolicy.ForcedMode,
            ForcedApplicationSendTurnPolicyMode = applicationSendTurnPolicy.ForcedMode,
            ForcedApplicationSendBatchPolicyMode = applicationSendBatchPolicy.ForcedMode,
            ForcedQueuedSendBurstPolicyMode = queuedSendBurstPolicy.ForcedMode,
            ForcedOversizedWriteAdmissionPolicyMode =
                oversizedWriteAdmissionPolicy.ForcedMode,
            ForcedBufferCopyPolicyValue =
                bufferCopyPolicy.ForcedValue,
            SendAdmissionPerformanceAuthorization =
                admissionPerformanceAuthorization,
            QueuedSendPerformanceAuthorization =
                queuedSendPerformanceAuthorization,
            AdaptiveRuntimeShadowEnabled = adaptiveInstrumentationEnabled,
            AdaptiveRuntimeShadowEpochInterval = !adaptiveInstrumentationEnabled
                ? TimeSpan.Zero
                : TimeSpan.FromMilliseconds(250),
            AdaptiveRuntimeShadowEpochSink = !adaptiveInstrumentationEnabled
                ? null
                : connectionSinks?.EpochSink,
            ApplicationSendTurnPolicyProvenanceSink = applicationSendTurnPolicy.ForcedMode is null
                ? null
                : connectionSinks?.ApplicationSendTurnPolicySink,
            ApplicationSendTurnObservationMode = sendTurnObservationMode,
            ApplicationSendTurnEvidenceSink =
                sendTurnObservationMode == QuicApplicationSendTurnObservationMode.Disabled
                    ? null
                    : connectionSinks?.ApplicationSendTurnEvidenceSink,
            ApplicationSendBatchObservationMode = sendBatchObservationMode,
            ApplicationSendBatchEvidenceSink =
                sendBatchObservationMode == QuicApplicationSendBatchObservationMode.Disabled
                    ? null
                    : connectionSinks?.ApplicationSendBatchEvidenceSink,
            QueuedSendBurstObservationMode = burstObservationMode,
            QueuedSendBurstEvidenceSink =
                burstObservationMode == QuicQueuedSendBurstObservationMode.Disabled
                    ? null
                    : connectionSinks?.QueuedSendBurstEvidenceSink,
            OversizedWriteAdmissionObservationMode = oversizedObservationMode,
            OversizedWriteAdmissionEvidenceSink =
                oversizedObservationMode == QuicOversizedWriteAdmissionObservationMode.Disabled
                    ? null
                    : connectionSinks?.OversizedWriteAdmissionEvidenceSink,
            ActorServiceObservationMode = adaptiveInstrumentationEnabled
                ? QuicActorServiceObservationMode.ObserveOnly
                : QuicActorServiceObservationMode.Disabled,
            ActorServiceEvidenceSink = adaptiveInstrumentationEnabled
                ? connectionSinks?.ActorServiceEvidenceSink
                : null,
            BufferCopyObservationMode = bufferObservationMode,
            BufferCopyEvidenceSink =
                bufferObservationMode
                    != QuicBufferCopyObservationMode.Disabled
                ? connectionSinks?.BufferCopyEvidenceSink
                : null,
            ForcedAdaptiveBackpressurePolicyValue =
                adaptiveBackpressurePolicy.ForcedValue,
            AdaptiveBackpressureObservationMode =
                adaptiveBackpressureObservationMode,
            AdaptiveBackpressureEvidenceSink =
                adaptiveBackpressureObservationMode
                    != QuicAdaptiveBackpressureObservationMode.Disabled
                ? connectionSinks?.AdaptiveBackpressureEvidenceSink
                : null,
            ForcedPacketFlushCadencePolicyValue =
                packetFlushCadencePolicy.ForcedValue,
            PacketFlushCadenceObservationMode =
                packetFlushCadenceObservationMode,
            PacketFlushCadenceEvidenceSink =
                packetFlushCadenceObservationMode
                    != QuicPacketFlushCadenceObservationMode.Disabled
                ? connectionSinks?.PacketFlushCadenceEvidenceSink
                : null,
            ForcedReceiveDeliveryQuantumPolicyValue =
                receiveDeliveryQuantumPolicy.ForcedValue,
            ReceiveDeliveryQuantumObservationMode =
                receiveDeliveryQuantumObservationMode,
            ReceiveDeliveryQuantumEvidenceSink =
                receiveDeliveryQuantumObservationMode
                    != QuicReceiveDeliveryQuantumObservationMode.Disabled
                ? connectionSinks?.ReceiveDeliveryQuantumEvidenceSink
                : null,
            ConnectionShardPlacementEvidenceSink =
                connectionSinks?.ConnectionShardPlacementEvidenceSink,
            ApplicationDatagramBatchTransportEvidenceSink =
                connectionSinks?
                    .ApplicationDatagramBatchTransportEvidenceSink,
            CongestionPacingProfileEvidenceSink =
                connectionSinks?.CongestionPacingProfileEvidenceSink,
            ServerAuthenticationOptions = new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
                ApplicationProtocols = [alpnProtocol],
                EnabledSslProtocols = SslProtocols.Tls13,
                EncryptionPolicy = EncryptionPolicy.RequireEncryption
            }
        });
    }
};

var listener = await QuicListener.ListenAsync(listenerOptions);

Console.Error.WriteLine($"IncursaRawQuicServer listening on {bindAddress}:{listenPort} with ALPN '{alpn}'");
Console.WriteLine($"QUIC_ENDPOINT={advertisedHost}:{listenPort}");
Console.WriteLine($"QUIC_PORT={listenPort}");
Console.WriteLine($"QUIC_ALPN={alpn}");
Console.WriteLine($"QUIC_IMPLEMENTATION=incursa-raw-quic");
Console.WriteLine(
    $"QUIC_RECEIVE_CREDIT_POLICY={(adjacentReceiveCreditMustRemainLegacy ? "legacy_current" : adaptiveRuntimePolicy.Name)}");
Console.WriteLine($"QUIC_APPLICATION_SEND_TURN_POLICY={applicationSendTurnPolicy.Name}");
Console.WriteLine($"QUIC_APPLICATION_SEND_BATCH_POLICY={applicationSendBatchPolicy.Name}");
Console.WriteLine($"QUIC_QUEUED_SEND_BURST_POLICY={queuedSendBurstPolicy.Name}");
Console.WriteLine($"QUIC_OVERSIZED_WRITE_ADMISSION_POLICY={oversizedWriteAdmissionPolicy.Name}");
Console.WriteLine($"QUIC_ADAPTIVE_BACKPRESSURE_POLICY={adaptiveBackpressurePolicy.Name}");
Console.WriteLine($"QUIC_PACKET_FLUSH_CADENCE_POLICY={packetFlushCadencePolicy.Name}");
Console.WriteLine($"QUIC_RECEIVE_DELIVERY_QUANTUM_POLICY={receiveDeliveryQuantumPolicy.Name}");
Console.WriteLine($"QUIC_CONNECTION_SHARD_PLACEMENT_POLICY={connectionShardPlacementPolicy.Name}");
Console.WriteLine($"QUIC_APPLICATION_DATAGRAM_BATCH_TRANSPORT_POLICY={applicationDatagramBatchTransportPolicy.Name}");
Console.WriteLine($"QUIC_CONGESTION_PACING_PROFILE_POLICY={congestionPacingProfilePolicy.Name}");
if (adaptiveInstrumentationEnabled)
{
    Console.WriteLine(
        $"QUIC_ADAPTIVE_RUNTIME_EVIDENCE_MODE={evidenceMode.ToContractValue()}");
    if (evidenceMode == AdaptiveRuntimeEvidenceMode.BoundedAggregate)
    {
        Console.WriteLine(
            "QUIC_ADAPTIVE_RUNTIME_BOUNDED_AGGREGATE_EPOCH_CONTRACT=adaptive-runtime-bounded-aggregate-epoch-v1");
        Console.WriteLine(
            $"QUIC_ADAPTIVE_RUNTIME_BOUNDED_AGGREGATE_INTERVAL_SECONDS={boundedAggregateInterval.TotalSeconds:R}");
        Console.WriteLine(
            "QUIC_RAW_QUIC_BOUNDED_STREAM_AGGREGATE_CONTRACT=raw-quic-bounded-stream-aggregate-v1");
    }
    else
    {
        Console.WriteLine("QUIC_ADAPTIVE_RUNTIME_EPOCH_CONTRACT=adaptive-runtime-epoch-raw-v2");
        Console.WriteLine("QUIC_ADAPTIVE_RUNTIME_UNIFIED_EPOCH_CONTRACT=adaptive-runtime-unified-epoch-raw-v13");
        Console.WriteLine("QUIC_ACTOR_SERVICE_EVIDENCE_CONTRACT=quic-actor-service-epoch-v5");
        Console.WriteLine("QUIC_BUFFER_COPY_EVIDENCE_CONTRACT=quic-buffer-copy-epoch-v4");
        Console.WriteLine("QUIC_BUFFER_COPY_OPERATION_EVIDENCE_CONTRACT=quic-buffer-copy-raw-v4");
        Console.WriteLine("QUIC_BUFFER_RELEASE_EVIDENCE_CONTRACT=quic-buffer-release-raw-v7");
        Console.WriteLine("QUIC_ADAPTIVE_BACKPRESSURE_EVIDENCE_CONTRACT=quic-adaptive-backpressure-raw-v1");
        Console.WriteLine("QUIC_PACKET_FLUSH_CADENCE_EVIDENCE_CONTRACT=quic-packet-flush-cadence-raw-v1");
        Console.WriteLine("QUIC_RECEIVE_DELIVERY_QUANTUM_EVIDENCE_CONTRACT=quic-receive-delivery-quantum-raw-v1");
    }
}
if (evidenceMode == AdaptiveRuntimeEvidenceMode.Raw)
{
    if (applicationSendTurnPolicy.ForcedMode is not null)
    {
        Console.WriteLine("QUIC_APPLICATION_SEND_TURN_POLICY_CONTRACT=adaptive-runtime-application-send-turn-provenance-v1");
    }
    if (sendTurnObservationMode != QuicApplicationSendTurnObservationMode.Disabled)
    {
        Console.WriteLine("QUIC_APPLICATION_SEND_TURN_EVIDENCE_CONTRACT=adaptive-runtime-application-send-turn-raw-v1");
    }
    if (sendBatchObservationMode != QuicApplicationSendBatchObservationMode.Disabled)
    {
        Console.WriteLine("QUIC_APPLICATION_SEND_BATCH_EVIDENCE_CONTRACT=adaptive-runtime-application-send-batch-raw-v1");
    }
    if (burstObservationMode != QuicQueuedSendBurstObservationMode.Disabled)
    {
        Console.WriteLine("QUIC_QUEUED_SEND_BURST_EVIDENCE_CONTRACT=adaptive-runtime-queued-send-burst-raw-v1");
    }
    if (oversizedObservationMode != QuicOversizedWriteAdmissionObservationMode.Disabled)
    {
        Console.WriteLine("QUIC_OVERSIZED_WRITE_ADMISSION_EVIDENCE_CONTRACT=adaptive-runtime-oversized-write-admission-raw-v1");
    }
    if (adaptiveInstrumentationEnabled)
    {
        Console.WriteLine("QUIC_ADAPTIVE_RUNTIME_STAGE1_UNIFIED_CONTRACT=adaptive-runtime-stage1-unified-epoch-raw-v1");
    }
}

try
{
    while (true)
    {
        QuicConnection connection;
        try
        {
            connection = await listener.AcceptConnectionAsync(default);
        }
        catch (QuicException ex)
        {
            if (debugLogging)
            {
                Console.Error.WriteLine($"IncursaRawQuicServer ignored failed inbound establishment: {ex.Message}");
            }

            continue;
        }

        var connectionIndex = Interlocked.Increment(ref connectionCount);
        if (debugLogging)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer accepted connection #{connectionIndex} for ALPN '{alpn}'");
        }

        _ = HandleConnectionAsync(connection, connectionIndex, default, debugLogging, summaryLogging, capacitySummaryLogging, echoResponses, downloadPayload, downloadWriteSizeBytes, boundedFinalEchoBytes, streamOutcomePublisher);
    }
}
catch (OperationCanceledException)
{
}
catch (ObjectDisposedException)
{
}
catch (QuicException ex)
{
    if (debugLogging)
    {
        Console.Error.WriteLine($"IncursaRawQuicServer listener stopped with QUIC error: {ex.Message}");
    }
}
finally
{
    await listener.DisposeAsync();
}

static QuicAdaptiveRuntimeQueuedSendPerformanceAuthorization? ResolveQueuedSendPerformanceAuthorization(
    string? campaignId,
    string? manifestContentSha256,
    string? cellId,
    string? cellContentSha256,
    string? queuedSendBurstPolicyValue)
{
    bool anyValueSpecified =
        !string.IsNullOrWhiteSpace(campaignId)
        || !string.IsNullOrWhiteSpace(manifestContentSha256)
        || !string.IsNullOrWhiteSpace(cellId)
        || !string.IsNullOrWhiteSpace(cellContentSha256)
        || !string.IsNullOrWhiteSpace(queuedSendBurstPolicyValue);
    if (!anyValueSpecified)
    {
        return null;
    }

    if (string.IsNullOrWhiteSpace(campaignId)
        || string.IsNullOrWhiteSpace(manifestContentSha256)
        || string.IsNullOrWhiteSpace(cellId)
        || string.IsNullOrWhiteSpace(cellContentSha256)
        || string.IsNullOrWhiteSpace(queuedSendBurstPolicyValue))
    {
        throw new InvalidOperationException(
            "Queued-send performance package-path environment variables must be supplied together.");
    }

    var queuedSendBurstPolicy =
        ResolveQueuedSendBurstPolicy(queuedSendBurstPolicyValue);
    if (queuedSendBurstPolicy.ForcedMode is not { } queuedBurstMode)
    {
        throw new InvalidOperationException(
            "Queued-send performance package-path authorization requires a forced legacy_current or single_datagram queued-send burst policy.");
    }

    return QuicAdaptiveRuntimeQueuedSendPerformanceAuthorization.CreateForReviewedPackagePath(
        campaignId,
        manifestContentSha256,
        cellId,
        cellContentSha256,
        queuedBurstMode);
}

static QuicAdaptiveRuntimeAdmissionPerformanceAuthorization? ResolveAdmissionPerformanceAuthorization(
    string? campaignId,
    string? manifestContentSha256,
    string? cellId,
    string? cellContentSha256,
    string? oversizedWriteAdmissionPolicyValue,
    string? applicationSendBatchPolicyValue,
    string? bufferCopyPolicyValue)
{
    bool anyValueSpecified =
        !string.IsNullOrWhiteSpace(campaignId)
        || !string.IsNullOrWhiteSpace(manifestContentSha256)
        || !string.IsNullOrWhiteSpace(cellId)
        || !string.IsNullOrWhiteSpace(cellContentSha256)
        || !string.IsNullOrWhiteSpace(oversizedWriteAdmissionPolicyValue)
        || !string.IsNullOrWhiteSpace(applicationSendBatchPolicyValue)
        || !string.IsNullOrWhiteSpace(bufferCopyPolicyValue);
    if (!anyValueSpecified)
    {
        return null;
    }

    if (string.IsNullOrWhiteSpace(campaignId)
        || string.IsNullOrWhiteSpace(manifestContentSha256)
        || string.IsNullOrWhiteSpace(cellId)
        || string.IsNullOrWhiteSpace(cellContentSha256)
        || string.IsNullOrWhiteSpace(oversizedWriteAdmissionPolicyValue)
        || string.IsNullOrWhiteSpace(applicationSendBatchPolicyValue)
        || string.IsNullOrWhiteSpace(bufferCopyPolicyValue))
    {
        throw new InvalidOperationException(
            "Admission-performance package-path environment variables must be supplied together.");
    }

    var oversizedWriteAdmissionPolicy =
        ResolveOversizedWriteAdmissionPolicy(oversizedWriteAdmissionPolicyValue);
    var applicationSendBatchPolicy =
        ResolveApplicationSendBatchPolicy(applicationSendBatchPolicyValue);
    var bufferCopyPolicy = ResolveBufferCopyPolicy(bufferCopyPolicyValue);

    if (oversizedWriteAdmissionPolicy.ForcedMode is not { } oversizedMode
        || applicationSendBatchPolicy.ForcedMode is not { } batchMode
        || bufferCopyPolicy.ForcedValue is not { } bufferValue)
    {
        throw new InvalidOperationException(
            "Admission-performance package-path authorization requires forced legacy_current/single_fragment oversized admission, forced legacy_current/single_eligible application-send batch, and forced legacy_current/memory_conservative buffer-copy policies.");
    }

    return QuicAdaptiveRuntimeAdmissionPerformanceAuthorization.CreateForReviewedPackagePath(
        campaignId,
        manifestContentSha256,
        cellId,
        cellContentSha256,
        oversizedMode,
        batchMode,
        bufferValue);
}

static AdaptiveRuntimeEvidenceMode ResolveAdaptiveRuntimeEvidenceMode(
    string? value)
{
    return value?.Trim().ToLowerInvariant() switch
    {
        null or "" or "raw" => AdaptiveRuntimeEvidenceMode.Raw,
        "bounded_aggregate" =>
            AdaptiveRuntimeEvidenceMode.BoundedAggregate,
        _ => throw new InvalidOperationException(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_EVIDENCE_MODE must be unset, raw, or bounded_aggregate."),
    };
}

static (string Name, QuicReceiveCreditPolicyMode? ForcedMode, bool ShadowEnabled) ResolveAdaptiveRuntimePolicy(string? value)
{
    return value?.Trim().ToLowerInvariant() switch
    {
        null or "" => ("unset", null, false),
        "legacy_current" => ("legacy_current", QuicReceiveCreditPolicyMode.LegacyCurrent, false),
        "immediate" => ("immediate", QuicReceiveCreditPolicyMode.Immediate, false),
        "read_dominant_batch" => ("read_dominant_batch", QuicReceiveCreditPolicyMode.ReadDominantBatch, false),
        "shadow" => ("shadow", QuicReceiveCreditPolicyMode.LegacyCurrent, true),
        _ => throw new InvalidOperationException(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_RECEIVE_CREDIT_POLICY must be unset, legacy_current, immediate, read_dominant_batch, or shadow."),
    };
}

static (
    string Name,
    QuicApplicationSendTurnPolicyMode? ForcedMode,
    QuicApplicationSendTurnObservationMode ObservationMode) ResolveApplicationSendTurnPolicy(string? value)
{
    return value?.Trim().ToLowerInvariant() switch
    {
        null or "" => ("unset", null, QuicApplicationSendTurnObservationMode.Disabled),
        "legacy_current" => (
            "legacy_current",
            QuicApplicationSendTurnPolicyMode.LegacyCurrent,
            QuicApplicationSendTurnObservationMode.Disabled),
        "conservative" => (
            "conservative",
            QuicApplicationSendTurnPolicyMode.Conservative,
            QuicApplicationSendTurnObservationMode.Disabled),
        "observe_only" => (
            "observe_only",
            null,
            QuicApplicationSendTurnObservationMode.ObserveOnly),
        "shadow" => (
            "shadow",
            null,
            QuicApplicationSendTurnObservationMode.Shadow),
        _ => throw new InvalidOperationException(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_APPLICATION_SEND_TURN_POLICY must be unset, legacy_current, conservative, observe_only, or shadow."),
    };
}

static (
    string Name,
    QuicApplicationDatagramBatchTransportPolicyValue? ForcedValue,
    QuicApplicationDatagramBatchTransportObservationMode ObservationMode)
    ResolveApplicationDatagramBatchTransportPolicy(string? value)
{
    return value?.Trim().ToLowerInvariant() switch
    {
        null or "" => (
            "unset",
            null,
            QuicApplicationDatagramBatchTransportObservationMode.Disabled),
        "legacy_current" => (
            "legacy_current",
            QuicApplicationDatagramBatchTransportPolicyValue.LegacyCurrent,
            QuicApplicationDatagramBatchTransportObservationMode.Disabled),
        "segmented_batch" => (
            "segmented_batch",
            QuicApplicationDatagramBatchTransportPolicyValue.SegmentedBatch,
            QuicApplicationDatagramBatchTransportObservationMode.Disabled),
        "ordinary_datagrams" => (
            "ordinary_datagrams",
            QuicApplicationDatagramBatchTransportPolicyValue
                .OrdinaryDatagrams,
            QuicApplicationDatagramBatchTransportObservationMode.Disabled),
        "observe_only" => (
            "observe_only",
            null,
            QuicApplicationDatagramBatchTransportObservationMode.ObserveOnly),
        "shadow" => (
            "shadow",
            null,
            QuicApplicationDatagramBatchTransportObservationMode.Shadow),
        _ => throw new InvalidOperationException(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_APPLICATION_DATAGRAM_BATCH_TRANSPORT_POLICY must be unset, legacy_current, segmented_batch, ordinary_datagrams, observe_only, or shadow."),
    };
}

static (
    string Name,
    QuicCongestionPacingProfilePolicyValue? ForcedValue,
    QuicCongestionPacingProfileObservationMode ObservationMode)
    ResolveCongestionPacingProfilePolicy(string? value)
{
    return value?.Trim().ToLowerInvariant() switch
    {
        null or "" => (
            "unset",
            null,
            QuicCongestionPacingProfileObservationMode.Disabled),
        "legacy_current" => (
            "legacy_current",
            QuicCongestionPacingProfilePolicyValue.LegacyCurrent,
            QuicCongestionPacingProfileObservationMode.Disabled),
        "cubic" => (
            "cubic",
            QuicCongestionPacingProfilePolicyValue.Cubic,
            QuicCongestionPacingProfileObservationMode.Disabled),
        "observe_only" => (
            "observe_only",
            null,
            QuicCongestionPacingProfileObservationMode.ObserveOnly),
        "shadow" => (
            "shadow",
            null,
            QuicCongestionPacingProfileObservationMode.Shadow),
        _ => throw new InvalidOperationException(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_CONGESTION_PACING_PROFILE_POLICY must be unset, legacy_current, cubic, observe_only, or shadow."),
    };
}

static (
    string Name,
    QuicApplicationSendBatchPolicyMode? ForcedMode,
    QuicApplicationSendBatchObservationMode ObservationMode) ResolveApplicationSendBatchPolicy(
    string? value)
{
    return value?.Trim().ToLowerInvariant() switch
    {
        null or "" => ("unset", null, QuicApplicationSendBatchObservationMode.Disabled),
        "legacy_current" => (
            "legacy_current",
            QuicApplicationSendBatchPolicyMode.LegacyCurrent,
            QuicApplicationSendBatchObservationMode.Disabled),
        "single_eligible" => (
            "single_eligible",
            QuicApplicationSendBatchPolicyMode.SingleEligible,
            QuicApplicationSendBatchObservationMode.Disabled),
        "observe_only" => (
            "observe_only",
            null,
            QuicApplicationSendBatchObservationMode.ObserveOnly),
        "shadow" => (
            "shadow",
            null,
            QuicApplicationSendBatchObservationMode.Shadow),
        _ => throw new InvalidOperationException(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_APPLICATION_SEND_BATCH_POLICY must be unset, legacy_current, single_eligible, observe_only, or shadow."),
    };
}

static (
    string Name,
    QuicQueuedSendBurstPolicyMode? ForcedMode,
    QuicQueuedSendBurstObservationMode ObservationMode) ResolveQueuedSendBurstPolicy(
    string? value)
{
    return value?.Trim().ToLowerInvariant() switch
    {
        null or "" => ("unset", null, QuicQueuedSendBurstObservationMode.Disabled),
        "legacy_current" => (
            "legacy_current",
            QuicQueuedSendBurstPolicyMode.LegacyCurrent,
            QuicQueuedSendBurstObservationMode.Disabled),
        "single_datagram" => (
            "single_datagram",
            QuicQueuedSendBurstPolicyMode.SingleDatagram,
            QuicQueuedSendBurstObservationMode.Disabled),
        "observe_only" => (
            "observe_only",
            null,
            QuicQueuedSendBurstObservationMode.ObserveOnly),
        "shadow" => (
            "shadow",
            null,
            QuicQueuedSendBurstObservationMode.Shadow),
        _ => throw new InvalidOperationException(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_QUEUED_SEND_BURST_POLICY must be unset, legacy_current, single_datagram, observe_only, or shadow."),
    };
}

static (
    string Name,
    QuicOversizedWriteAdmissionPolicyMode? ForcedMode,
    QuicOversizedWriteAdmissionObservationMode ObservationMode) ResolveOversizedWriteAdmissionPolicy(
    string? value)
{
    return value?.Trim().ToLowerInvariant() switch
    {
        null or "" => ("unset", null, QuicOversizedWriteAdmissionObservationMode.Disabled),
        "legacy_current" => (
            "legacy_current",
            QuicOversizedWriteAdmissionPolicyMode.LegacyCurrent,
            QuicOversizedWriteAdmissionObservationMode.Disabled),
        "single_fragment" => (
            "single_fragment",
            QuicOversizedWriteAdmissionPolicyMode.SingleFragment,
            QuicOversizedWriteAdmissionObservationMode.Disabled),
        "bounded_multi_fragment" => (
            "bounded_multi_fragment",
            QuicOversizedWriteAdmissionPolicyMode.BoundedMultiFragment,
            QuicOversizedWriteAdmissionObservationMode.Disabled),
        "observe_only" => (
            "observe_only",
            null,
            QuicOversizedWriteAdmissionObservationMode.ObserveOnly),
        "shadow" => (
            "shadow",
            null,
            QuicOversizedWriteAdmissionObservationMode.Shadow),
        _ => throw new InvalidOperationException(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_OVERSIZED_WRITE_ADMISSION_POLICY must be unset, legacy_current, single_fragment, bounded_multi_fragment, observe_only, or shadow."),
    };
}

static (
    string Name,
    QuicBufferCopyPolicyValue? ForcedValue,
    QuicBufferCopyObservationMode ObservationMode) ResolveBufferCopyPolicy(
    string? value)
{
    return value?.Trim().ToLowerInvariant() switch
    {
        null or "" => (
            "unset",
            null,
            QuicBufferCopyObservationMode.Disabled),
        "legacy_current" => (
            "legacy_current",
            QuicBufferCopyPolicyValue.LegacyCurrent,
            QuicBufferCopyObservationMode.Disabled),
        "memory_conservative" => (
            "memory_conservative",
            QuicBufferCopyPolicyValue.MemoryConservative,
            QuicBufferCopyObservationMode.Disabled),
        "observe_only" => (
            "observe_only",
            null,
            QuicBufferCopyObservationMode.ObserveOnly),
        "shadow" => (
            "shadow",
            null,
            QuicBufferCopyObservationMode.Shadow),
        _ => throw new InvalidOperationException(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_BUFFER_COPY_POLICY must be unset, legacy_current, memory_conservative, observe_only, or shadow."),
    };
}

static (
    string Name,
    QuicAdaptiveBackpressurePolicyValue? ForcedValue,
    QuicAdaptiveBackpressureObservationMode ObservationMode)
    ResolveAdaptiveBackpressurePolicy(string? value)
{
    return value?.Trim().ToLowerInvariant() switch
    {
        null or "" => (
            "unset",
            null,
            QuicAdaptiveBackpressureObservationMode.Disabled),
        "legacy_current" => (
            "legacy_current",
            QuicAdaptiveBackpressurePolicyValue.LegacyCurrent,
            QuicAdaptiveBackpressureObservationMode.Disabled),
        "early_delay" => (
            "early_delay",
            QuicAdaptiveBackpressurePolicyValue.EarlyDelay,
            QuicAdaptiveBackpressureObservationMode.Disabled),
        "observe_only" => (
            "observe_only",
            null,
            QuicAdaptiveBackpressureObservationMode.ObserveOnly),
        "shadow" => (
            "shadow",
            null,
            QuicAdaptiveBackpressureObservationMode.Shadow),
        _ => throw new InvalidOperationException(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_ADAPTIVE_BACKPRESSURE_POLICY must be unset, legacy_current, early_delay, observe_only, or shadow."),
    };
}

static (
    string Name,
    QuicPacketFlushCadencePolicyValue? ForcedValue,
    QuicPacketFlushCadenceObservationMode ObservationMode)
    ResolvePacketFlushCadencePolicy(string? value)
{
    return value?.Trim().ToLowerInvariant() switch
    {
        null or "" => (
            "unset",
            null,
            QuicPacketFlushCadenceObservationMode.Disabled),
        "legacy_current" => (
            "legacy_current",
            QuicPacketFlushCadencePolicyValue.LegacyCurrent,
            QuicPacketFlushCadenceObservationMode.Disabled),
        "prompt" => (
            "prompt",
            QuicPacketFlushCadencePolicyValue.Prompt,
            QuicPacketFlushCadenceObservationMode.Disabled),
        "observe_only" => (
            "observe_only",
            null,
            QuicPacketFlushCadenceObservationMode.ObserveOnly),
        "shadow" => (
            "shadow",
            null,
            QuicPacketFlushCadenceObservationMode.Shadow),
        _ => throw new InvalidOperationException(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_PACKET_FLUSH_CADENCE_POLICY must be unset, legacy_current, prompt, observe_only, or shadow."),
    };
}

static (
    string Name,
    QuicReceiveDeliveryQuantumPolicyValue? ForcedValue,
    QuicReceiveDeliveryQuantumObservationMode ObservationMode)
    ResolveReceiveDeliveryQuantumPolicy(string? value)
{
    return value?.Trim().ToLowerInvariant() switch
    {
        null or "" => (
            "unset",
            null,
            QuicReceiveDeliveryQuantumObservationMode.Disabled),
        "legacy_current" => (
            "legacy_current",
            QuicReceiveDeliveryQuantumPolicyValue.LegacyCurrent,
            QuicReceiveDeliveryQuantumObservationMode.Disabled),
        "single_segment" => (
            "single_segment",
            QuicReceiveDeliveryQuantumPolicyValue.SingleSegment,
            QuicReceiveDeliveryQuantumObservationMode.Disabled),
        "observe_only" => (
            "observe_only",
            null,
            QuicReceiveDeliveryQuantumObservationMode.ObserveOnly),
        "shadow" => (
            "shadow",
            null,
            QuicReceiveDeliveryQuantumObservationMode.Shadow),
        _ => throw new InvalidOperationException(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_RECEIVE_DELIVERY_QUANTUM_POLICY must be unset, legacy_current, single_segment, observe_only, or shadow."),
    };
}

static (
    string Name,
    QuicConnectionShardPlacementPolicyValue? ForcedValue,
    QuicConnectionShardPlacementObservationMode ObservationMode)
    ResolveConnectionShardPlacementPolicy(string? value)
{
    return value?.Trim().ToLowerInvariant() switch
    {
        null or "" => (
            "unset",
            null,
            QuicConnectionShardPlacementObservationMode.Disabled),
        "legacy_current" => (
            "legacy_current",
            QuicConnectionShardPlacementPolicyValue.LegacyCurrent,
            QuicConnectionShardPlacementObservationMode.Disabled),
        "bounded_power_of_two_choices" => (
            "bounded_power_of_two_choices",
            QuicConnectionShardPlacementPolicyValue
                .BoundedPowerOfTwoChoices,
            QuicConnectionShardPlacementObservationMode.Disabled),
        "observe_only" => (
            "observe_only",
            null,
            QuicConnectionShardPlacementObservationMode.ObserveOnly),
        "shadow" => (
            "shadow",
            null,
            QuicConnectionShardPlacementObservationMode.Shadow),
        _ => throw new InvalidOperationException(
            "PROTOCOL_LAB_INCURSA_RAW_QUIC_CONNECTION_SHARD_PLACEMENT_POLICY must be unset, legacy_current, bounded_power_of_two_choices, observe_only, or shadow."),
    };
}

static QuicApplicationSendTurnObservationMode EnableUnifiedSendTurnObservation(
    QuicApplicationSendTurnObservationMode mode)
    => mode == QuicApplicationSendTurnObservationMode.Disabled
        ? QuicApplicationSendTurnObservationMode.Shadow
        : mode;

static QuicApplicationSendBatchObservationMode EnableUnifiedSendBatchObservation(
    QuicApplicationSendBatchObservationMode mode)
    => mode == QuicApplicationSendBatchObservationMode.Disabled
        ? QuicApplicationSendBatchObservationMode.Shadow
        : mode;

static QuicQueuedSendBurstObservationMode EnableUnifiedBurstObservation(
    QuicQueuedSendBurstObservationMode mode)
    => mode == QuicQueuedSendBurstObservationMode.Disabled
        ? QuicQueuedSendBurstObservationMode.Shadow
        : mode;

static QuicOversizedWriteAdmissionObservationMode EnableUnifiedOversizedObservation(
    QuicOversizedWriteAdmissionObservationMode mode)
    => mode == QuicOversizedWriteAdmissionObservationMode.Disabled
        ? QuicOversizedWriteAdmissionObservationMode.Shadow
        : mode;

static QuicBufferCopyObservationMode EnableUnifiedBufferCopyObservation(
    QuicBufferCopyObservationMode mode)
    => mode == QuicBufferCopyObservationMode.Disabled
        ? QuicBufferCopyObservationMode.Shadow
        : mode;

static QuicAdaptiveBackpressureObservationMode
    EnableUnifiedAdaptiveBackpressureObservation(
        QuicAdaptiveBackpressureObservationMode mode)
    => mode == QuicAdaptiveBackpressureObservationMode.Disabled
        ? QuicAdaptiveBackpressureObservationMode.Shadow
        : mode;

static QuicPacketFlushCadenceObservationMode
    EnableUnifiedPacketFlushCadenceObservation(
        QuicPacketFlushCadenceObservationMode mode)
    => mode == QuicPacketFlushCadenceObservationMode.Disabled
        ? QuicPacketFlushCadenceObservationMode.Shadow
        : mode;

static QuicReceiveDeliveryQuantumObservationMode
    EnableUnifiedReceiveDeliveryQuantumObservation(
        QuicReceiveDeliveryQuantumObservationMode mode)
    => mode == QuicReceiveDeliveryQuantumObservationMode.Disabled
        ? QuicReceiveDeliveryQuantumObservationMode.Shadow
        : mode;

static QuicConnectionShardPlacementObservationMode
    EnableUnifiedConnectionShardPlacementObservation(
        QuicConnectionShardPlacementObservationMode mode)
    => mode == QuicConnectionShardPlacementObservationMode.Disabled
        ? QuicConnectionShardPlacementObservationMode.Shadow
        : mode;

static QuicApplicationDatagramBatchTransportObservationMode
    EnableUnifiedApplicationDatagramBatchTransportObservation(
        QuicApplicationDatagramBatchTransportObservationMode mode)
    => mode
        == QuicApplicationDatagramBatchTransportObservationMode.Disabled
        ? QuicApplicationDatagramBatchTransportObservationMode.Shadow
        : mode;

static QuicCongestionPacingProfileObservationMode
    EnableUnifiedCongestionPacingProfileObservation(
        QuicCongestionPacingProfileObservationMode mode)
    => mode == QuicCongestionPacingProfileObservationMode.Disabled
        ? QuicCongestionPacingProfileObservationMode.Shadow
        : mode;

static async Task HandleConnectionAsync(QuicConnection connection, int connectionIndex, CancellationToken cancellationToken, bool debugLogging, bool summaryLogging, bool capacitySummaryLogging, bool echoResponses, byte[]? downloadPayload, int downloadWriteSizeBytes, int? boundedFinalEchoBytes, RawQuicBoundedStreamOutcomePublisher? streamOutcomePublisher)
{
    try
    {
        var streamIndex = 0;
        var streamTasks = new List<Task>();
        while (!cancellationToken.IsCancellationRequested)
        {
            var stream = await connection.TryAcceptInboundStreamAsync(cancellationToken);
            if (stream is null)
            {
                break;
            }

            var acceptedStreamIndex = Interlocked.Increment(ref streamIndex);
            if (debugLogging)
            {
                Console.Error.WriteLine($"IncursaRawQuicServer accepted inbound stream #{acceptedStreamIndex} on connection #{connectionIndex}");
            }

            streamTasks.Add(
                HandleStreamAsync(
                    stream,
                    connectionIndex,
                    acceptedStreamIndex,
                    cancellationToken,
                    debugLogging,
                    summaryLogging,
                    echoResponses,
                    downloadPayload,
                    downloadWriteSizeBytes,
                    boundedFinalEchoBytes,
                    streamOutcomePublisher));
            if ((acceptedStreamIndex & 63) == 0)
            {
                for (var index = streamTasks.Count - 1; index >= 0; index--)
                {
                    if (streamTasks[index].IsCompleted)
                    {
                        streamTasks.RemoveAt(index);
                    }
                }
            }
        }

        if (streamTasks.Count > 0)
        {
            await Task.WhenAll(streamTasks);
        }
    }
    catch (OperationCanceledException)
    {
        if (debugLogging)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer connection #{connectionIndex} stopped: cancellation requested");
        }
    }
    catch (QuicException ex)
    {
        if (debugLogging)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer connection #{connectionIndex} stopped with QUIC error: {ex.Message}");
        }
    }
    catch (ObjectDisposedException ex)
    {
        if (debugLogging)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer connection #{connectionIndex} disposed: {ex.Message}");
        }
    }
    finally
    {
        if (capacitySummaryLogging)
        {
            QuicPeerStreamCapacityStateSnapshot snapshot =
                connection.Runtime.StreamRegistry.Bookkeeping.CapturePeerStreamCapacityStateSnapshot();
            Console.Error.WriteLine(
                $"IncursaRawQuicServer capacity-summary connection={connectionIndex} " +
                $"incomingBidiLimit={snapshot.IncomingBidirectionalLimit} incomingUniLimit={snapshot.IncomingUnidirectionalLimit} " +
                $"trackedBidi={snapshot.TrackedBidirectional} trackedUni={snapshot.TrackedUnidirectional} " +
                $"releasedBidi={snapshot.ReleaseReportedBidirectional} releasedUni={snapshot.ReleaseReportedUnidirectional} " +
                $"fullyClosedUnreleasedBidi={snapshot.FullyClosedUnreleasedBidirectional} " +
                $"fullyClosedUnreleasedUni={snapshot.FullyClosedUnreleasedUnidirectional} " +
                $"receiveOpenUnreleasedBidi={snapshot.ReceiveOpenUnreleasedBidirectional} " +
                $"receiveOpenUnreleasedUni={snapshot.ReceiveOpenUnreleasedUnidirectional} " +
                $"sendOpenUnreleasedBidi={snapshot.SendOpenUnreleasedBidirectional} " +
                $"sendOpenUnreleasedUni={snapshot.SendOpenUnreleasedUnidirectional}");
        }

        if (debugLogging)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer closing connection #{connectionIndex}");
        }

        await connection.DisposeAsync();
    }
}

static async Task HandleStreamAsync(QuicStream stream, int connectionIndex, int streamIndex, CancellationToken cancellationToken, bool debugLogging, bool summaryLogging, bool echoResponses, byte[]? downloadPayload, int downloadWriteSizeBytes, int? boundedFinalEchoBytes, RawQuicBoundedStreamOutcomePublisher? streamOutcomePublisher)
{
    var reachedEof = false;
    var completedWrites = false;
    long bytesReadTotal = 0;
    long bytesSentTotal = 0;
    var outcome = "completed";
    var error = string.Empty;
    var errorType = string.Empty;
    var errorStack = string.Empty;

    try
    {
        if (debugLogging)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer handling stream #{streamIndex} on connection #{connectionIndex}");
        }

        var buffer = ArrayPool<byte>.Shared.Rent(RawQuicEchoBufferBytes);
        try
        {
            if (downloadPayload is not null)
            {
                var requestLength = 0;
                while (requestLength <= DownloadRequestLength)
                {
                    var bytesRead = await stream.TryReadTerminalAsync(
                        buffer.AsMemory(requestLength, DownloadRequestLength + 1 - requestLength),
                        cancellationToken);
                    if (bytesRead <= 0)
                    {
                        reachedEof = true;
                        break;
                    }

                    requestLength += bytesRead;
                    bytesReadTotal += bytesRead;
                }

                if (!IsValidDownloadRequest(buffer.AsSpan(0, requestLength), downloadPayload.Length))
                {
                    throw new InvalidDataException($"Invalid raw QUIC download request length or payload size ({requestLength} bytes).");
                }

                for (var offset = 0; offset < downloadPayload.Length; offset += downloadWriteSizeBytes)
                {
                    var count = Math.Min(downloadWriteSizeBytes, downloadPayload.Length - offset);
                    await stream.WriteAsync(downloadPayload.AsMemory(offset, count), cancellationToken);
                    bytesSentTotal += count;
                }
            }
            else
            {
                if (boundedFinalEchoBytes is int expectedEchoBytes && stream.CanWrite)
                {
                    var received = 0;
                    while (received < expectedEchoBytes)
                    {
                        var bytesRead = await stream.TryReadTerminalAsync(
                            buffer.AsMemory(received, expectedEchoBytes - received),
                            cancellationToken);
                        if (bytesRead <= 0)
                        {
                            throw new InvalidDataException(
                                $"Raw QUIC request ended after {received} of {expectedEchoBytes} declared bytes.");
                        }

                        received += bytesRead;
                        bytesReadTotal += bytesRead;
                    }

                    var trailingBytes = await stream.TryReadTerminalAsync(buffer.AsMemory(0, 1), cancellationToken);
                    if (trailingBytes > 0)
                    {
                        throw new InvalidDataException(
                            $"Raw QUIC request exceeded its declared {expectedEchoBytes}-byte payload.");
                    }

                    reachedEof = true;
                    await stream.WriteFinalAsync(buffer.AsMemory(0, expectedEchoBytes), cancellationToken);
                    bytesSentTotal += expectedEchoBytes;
                    completedWrites = true;

                    if (debugLogging)
                    {
                        Console.Error.WriteLine(
                            $"IncursaRawQuicServer stream #{streamIndex} on connection #{connectionIndex} " +
                            $"echoed and completed {expectedEchoBytes} declared byte(s)");
                    }
                }
                else
                {
                    while (true)
                    {
                        var bytesRead = await stream.TryReadTerminalAsync(buffer.AsMemory(0, RawQuicEchoBufferBytes), cancellationToken);
                        if (bytesRead <= 0)
                        {
                            reachedEof = true;
                            if (debugLogging)
                            {
                                Console.Error.WriteLine($"IncursaRawQuicServer stream #{streamIndex} on connection #{connectionIndex} reached EOF after read loop");
                            }
                            break;
                        }

                        if (debugLogging)
                        {
                            Console.Error.WriteLine($"IncursaRawQuicServer stream #{streamIndex} on connection #{connectionIndex} read {bytesRead} byte(s)");
                        }

                        bytesReadTotal += bytesRead;
                        if (echoResponses && stream.CanWrite)
                        {
                            await stream.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken);
                            bytesSentTotal += bytesRead;

                            if (debugLogging)
                            {
                                Console.Error.WriteLine($"IncursaRawQuicServer stream #{streamIndex} on connection #{connectionIndex} echoed {bytesRead} byte(s)");
                            }
                        }
                    }
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        if (stream.CanWrite && !completedWrites)
        {
            await stream.CompleteWritesAsync(cancellationToken);
            completedWrites = true;
            if (debugLogging)
            {
                Console.Error.WriteLine($"IncursaRawQuicServer stream #{streamIndex} on connection #{connectionIndex} completed writes");
            }
        }
    }
    catch (OperationCanceledException)
    {
        outcome = "canceled";
        if (debugLogging)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer stream #{streamIndex} on connection #{connectionIndex} canceled");
        }
    }
    catch (QuicException ex)
    {
        outcome = "quic-error";
        error = ex.Message;
        errorType = ex.GetType().FullName ?? ex.GetType().Name;
        errorStack = ex.StackTrace ?? string.Empty;
        if (debugLogging)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer stream #{streamIndex} on connection #{connectionIndex} failed with QUIC error: {ex.Message}");
        }
    }
    catch (Exception ex)
    {
        outcome = "error";
        error = ex.Message;
        errorType = ex.GetType().FullName ?? ex.GetType().Name;
        errorStack = ex.StackTrace ?? string.Empty;
        if (debugLogging)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer stream #{streamIndex} on connection #{connectionIndex} failed: {ex}");
        }
    }
    finally
    {
        streamOutcomePublisher?.Record(
            bytesReadTotal,
            bytesSentTotal,
            reachedEof,
            completedWrites,
            outcome,
            error,
            errorType,
            errorStack);

        if (summaryLogging)
        {
            Console.Error.WriteLine(
                $"IncursaRawQuicServer stream-summary connection={connectionIndex} stream={streamIndex} " +
                $"readBytes={bytesReadTotal} sentBytes={bytesSentTotal} reachedEof={reachedEof} " +
                $"completedWrites={completedWrites} outcome={outcome} error=\"{error}\"");
        }

        if (debugLogging)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer closing stream #{streamIndex} on connection #{connectionIndex}");
        }

        // The connection runtime owns sent-packet recovery after the public facade completes.
        // Dispose promptly so completed streams no longer count as live runtime observers.
        await stream.DisposeAsync();
    }
}

static int? ResolveBoundedFinalEchoBytes(bool echoResponses, string? behavior, string? payloadSizeText)
{
    if (!echoResponses
        || behavior?.StartsWith("duplex-streams", StringComparison.OrdinalIgnoreCase) == true
        || !int.TryParse(payloadSizeText, out var payloadSize)
        || payloadSize is <= 0 or > RawQuicEchoBufferBytes)
    {
        return null;
    }

    return payloadSize;
}

static byte[] CreateDownloadPayload(string? payloadLengthText)
{
    if (!int.TryParse(payloadLengthText, out var payloadLength) ||
        payloadLength is <= 0 or > MaximumDownloadPayloadLength)
    {
        throw new InvalidOperationException(
            $"PROTOCOL_LAB_INCURSA_RAW_QUIC_PAYLOAD_SIZE_BYTES must be between 1 and {MaximumDownloadPayloadLength} for server-to-client workloads.");
    }

    var payload = GC.AllocateUninitializedArray<byte>(payloadLength);
    for (var index = 0; index < payload.Length; index++)
    {
        payload[index] = (byte)(index % 251);
    }

    return payload;
}

static int ResolveDownloadWriteSizeBytes(string? behavior, byte[]? downloadPayload)
{
    var expectedPayloadLength = behavior?.ToLowerInvariant() switch
    {
        SmallSustainedDownloadBehavior => SmallSustainedDownloadPayloadLength,
        FixedTotalSmallSustainedDownloadBehavior => FixedTotalSmallSustainedDownloadPayloadLength,
        _ => 0,
    };

    if (expectedPayloadLength == 0)
    {
        return RawQuicDownloadChunkBytes;
    }

    if (downloadPayload?.Length != expectedPayloadLength)
    {
        throw new InvalidOperationException(
            $"Behavior '{behavior}' requires server-to-client payload size {expectedPayloadLength} bytes.");
    }

    return SmallApplicationWriteSizeBytes;
}

static bool IsValidDownloadRequest(ReadOnlySpan<byte> request, int expectedPayloadLength)
{
    return request.Length == DownloadRequestLength &&
        request[..DownloadRequestMagic.Length].SequenceEqual("PLAB-DL1"u8) &&
        BinaryPrimitives.ReadUInt64BigEndian(request[DownloadRequestMagic.Length..]) == (ulong)expectedPayloadLength;
}

static X509Certificate2 GenerateSelfSignedCertificate(string subject)
{
    using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var request = new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
    var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));
    return X509CertificateLoader.LoadPkcs12(
        cert.Export(X509ContentType.Pfx),
        (string?)null,
        X509KeyStorageFlags.Exportable | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.UserKeySet);
}

static int GetFreePort()
{
    using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
    return ((IPEndPoint)socket.LocalEndPoint!).Port;
}

internal sealed class RawQuicBoundedStreamOutcomePublisher
{
    private const string OutputPrefix =
        "QUIC_RAW_QUIC_BOUNDED_STREAM_AGGREGATE_JSON=";
    private const string ErrorOutputPrefix =
        "QUIC_RAW_QUIC_BOUNDED_STREAM_ERROR_JSON=";
    private static readonly TimeSpan SnapshotInterval =
        TimeSpan.FromSeconds(5);
    private long activityCount;
    private long sequence;
    private long streamCount;
    private long completedStreamCount;
    private long canceledStreamCount;
    private long quicErrorStreamCount;
    private long errorStreamCount;
    private long reachedEofCount;
    private long completedWriteCount;
    private long zeroReadStreamCount;
    private long zeroSentStreamCount;
    private long incompleteRequestStreamCount;
    private long readBytes;
    private long sentBytes;
    private string? firstErrorOutcome;
    private string? firstErrorMessage;
    private string? firstErrorType;
    private string? firstErrorStack;

    internal RawQuicBoundedStreamOutcomePublisher()
    {
        _ = WriteSnapshotsAsync();
    }

    internal void Record(
        long streamReadBytes,
        long streamSentBytes,
        bool reachedEof,
        bool completedWrites,
        string outcome,
        string error,
        string errorType,
        string errorStack)
    {
        Interlocked.Increment(ref streamCount);
        Interlocked.Add(ref readBytes, Math.Max(0, streamReadBytes));
        Interlocked.Add(ref sentBytes, Math.Max(0, streamSentBytes));
        if (reachedEof)
        {
            Interlocked.Increment(ref reachedEofCount);
        }

        if (completedWrites)
        {
            Interlocked.Increment(ref completedWriteCount);
        }

        if (streamReadBytes == 0)
        {
            Interlocked.Increment(ref zeroReadStreamCount);
        }

        if (streamSentBytes == 0)
        {
            Interlocked.Increment(ref zeroSentStreamCount);
        }

        switch (outcome)
        {
            case "completed":
                Interlocked.Increment(ref completedStreamCount);
                break;
            case "canceled":
                Interlocked.Increment(ref canceledStreamCount);
                break;
            case "quic-error":
                Interlocked.Increment(ref quicErrorStreamCount);
                break;
            default:
                Interlocked.Increment(ref errorStreamCount);
                break;
        }

        if (error.StartsWith(
                "Raw QUIC request ended after ",
                StringComparison.Ordinal))
        {
            Interlocked.Increment(ref incompleteRequestStreamCount);
        }

        Interlocked.Increment(ref activityCount);
        if (!string.Equals(outcome, "completed", StringComparison.Ordinal)
            && Interlocked.CompareExchange(
                ref firstErrorOutcome,
                outcome,
                comparand: null) is null)
        {
            Interlocked.CompareExchange(
                ref firstErrorMessage,
                error.Length <= 256 ? error : error[..256],
                comparand: null);
            Interlocked.CompareExchange(
                ref firstErrorType,
                errorType.Length <= 256 ? errorType : errorType[..256],
                comparand: null);
            Interlocked.CompareExchange(
                ref firstErrorStack,
                errorStack.Length <= 2048 ? errorStack : errorStack[..2048],
                comparand: null);
            Console.Error.WriteLine(
                ErrorOutputPrefix
                + JsonSerializer.Serialize(
                    new RawQuicBoundedStreamErrorRecord(
                        "raw-quic-bounded-stream-error-v1",
                        DateTimeOffset.UtcNow,
                        outcome,
                        error.Length <= 256 ? error : error[..256],
                        errorType.Length <= 256 ? errorType : errorType[..256],
                        errorStack.Length <= 2048 ? errorStack : errorStack[..2048]),
                    AdaptiveRuntimeEpochJsonContext.Default
                        .RawQuicBoundedStreamErrorRecord));
            WriteSnapshot();
        }
    }

    private async Task WriteSnapshotsAsync()
    {
        try
        {
            using PeriodicTimer timer = new(SnapshotInterval);
            long lastPublishedActivityCount = 0;
            while (await timer.WaitForNextTickAsync())
            {
                long currentActivityCount =
                    Volatile.Read(ref activityCount);
                if (currentActivityCount == lastPublishedActivityCount)
                {
                    continue;
                }

                lastPublishedActivityCount = currentActivityCount;
                WriteSnapshot();
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(
                $"IncursaRawQuicServer bounded stream aggregate writer stopped: {ex.Message}");
        }
    }

    private void WriteSnapshot()
    {
        RawQuicBoundedStreamOutcomeRecord snapshot = new(
            "raw-quic-bounded-stream-aggregate-v1",
            Interlocked.Increment(ref sequence),
            DateTimeOffset.UtcNow,
            Volatile.Read(ref streamCount),
            Volatile.Read(ref completedStreamCount),
            Volatile.Read(ref canceledStreamCount),
            Volatile.Read(ref quicErrorStreamCount),
            Volatile.Read(ref errorStreamCount),
            Volatile.Read(ref reachedEofCount),
            Volatile.Read(ref completedWriteCount),
            Volatile.Read(ref zeroReadStreamCount),
            Volatile.Read(ref zeroSentStreamCount),
            Volatile.Read(ref incompleteRequestStreamCount),
            Volatile.Read(ref readBytes),
            Volatile.Read(ref sentBytes),
            Volatile.Read(ref firstErrorOutcome) ?? string.Empty,
            Volatile.Read(ref firstErrorMessage) ?? string.Empty,
            Volatile.Read(ref firstErrorType) ?? string.Empty,
            Volatile.Read(ref firstErrorStack) ?? string.Empty);
        Console.WriteLine(
            OutputPrefix
            + JsonSerializer.Serialize(
                snapshot,
                AdaptiveRuntimeEpochJsonContext.Default
                    .RawQuicBoundedStreamOutcomeRecord));
    }
}

internal sealed class AdaptiveRuntimeEpochPublisher
{
    private const string OutputPrefix = "QUIC_ADAPTIVE_RUNTIME_EPOCH_JSON=";
    private const string ApplicationSendTurnProvenanceOutputPrefix = "QUIC_APPLICATION_SEND_TURN_POLICY_JSON=";
    private const string ApplicationSendTurnEvidenceOutputPrefix = "QUIC_APPLICATION_SEND_TURN_EVIDENCE_JSON=";
    private const string ApplicationSendBatchEvidenceOutputPrefix = "QUIC_APPLICATION_SEND_BATCH_EVIDENCE_JSON=";
    private const string QueuedSendBurstEvidenceOutputPrefix = "QUIC_QUEUED_SEND_BURST_EVIDENCE_JSON=";
    private const string OversizedWriteAdmissionEvidenceOutputPrefix = "QUIC_OVERSIZED_WRITE_ADMISSION_EVIDENCE_JSON=";
    private const string Stage1UnifiedEpochOutputPrefix = "QUIC_ADAPTIVE_RUNTIME_STAGE1_UNIFIED_EPOCH_JSON=";
    private const string UnifiedEpochOutputPrefix = "QUIC_ADAPTIVE_RUNTIME_UNIFIED_EPOCH_JSON=";
    private const string UnifiedEpochFailureOutputPrefix = "QUIC_ADAPTIVE_RUNTIME_UNIFIED_EPOCH_FAILURE_JSON=";
    private const string BoundedAggregateEpochOutputPrefix =
        "QUIC_ADAPTIVE_RUNTIME_BOUNDED_AGGREGATE_EPOCH_JSON=";
    private const string ActorServiceOutputPrefix = "QUIC_ACTOR_SERVICE_OBSERVATION_JSON=";
    private const string ActorServiceFailureOutputPrefix = "QUIC_ACTOR_SERVICE_OBSERVATION_FAILURE_JSON=";
    private const string BufferCopyOutputPrefix = "QUIC_BUFFER_COPY_OPERATION_EVIDENCE_JSON=";
    private const string BufferReleaseOutputPrefix = "QUIC_BUFFER_RELEASE_EVIDENCE_JSON=";
    private const string BufferEvidenceFailureOutputPrefix = "QUIC_BUFFER_EVIDENCE_FAILURE_JSON=";
    private const string AdaptiveBackpressureOutputPrefix =
        "QUIC_ADAPTIVE_BACKPRESSURE_EVIDENCE_JSON=";
    private const string PacketFlushCadenceOutputPrefix =
        "QUIC_PACKET_FLUSH_CADENCE_EVIDENCE_JSON=";
    private const string ReceiveDeliveryQuantumOutputPrefix =
        "QUIC_RECEIVE_DELIVERY_QUANTUM_EVIDENCE_JSON=";
    private readonly QuicAdaptiveRuntimeStage1PolicySnapshot? configuredStage1Policy;
    private readonly QuicBufferCopyConfiguredPolicySnapshot?
        configuredBufferCopyPolicy;
    private readonly QuicAdaptiveBackpressureConfiguredPolicySnapshot?
        configuredAdaptiveBackpressurePolicy;
    private readonly QuicPacketFlushCadenceConfiguredPolicySnapshot?
        configuredPacketFlushCadencePolicy;
    private readonly QuicReceiveDeliveryQuantumConfiguredPolicySnapshot?
        configuredReceiveDeliveryQuantumPolicy;
    private readonly AdaptiveRuntimeEvidenceMode evidenceMode;
    private readonly TimeSpan boundedAggregateInterval;
    private readonly Channel<AdaptiveRuntimeEpochRecord> epochs = Channel.CreateBounded<AdaptiveRuntimeEpochRecord>(
        new BoundedChannelOptions(4096)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false,
        });
    private readonly Channel<ApplicationSendTurnPolicyProvenanceRecord> applicationSendTurnProvenance = Channel.CreateBounded<ApplicationSendTurnPolicyProvenanceRecord>(
        new BoundedChannelOptions(4096)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false,
        });
    private readonly Channel<ApplicationSendTurnEvidenceRecord> applicationSendTurnEvidence =
        Channel.CreateBounded<ApplicationSendTurnEvidenceRecord>(
            new BoundedChannelOptions(4096)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.Wait,
                AllowSynchronousContinuations = false,
            });
    private readonly Channel<ApplicationSendBatchEvidenceRecord> applicationSendBatchEvidence =
        CreateEvidenceChannel<ApplicationSendBatchEvidenceRecord>();
    private readonly Channel<QueuedSendBurstEvidenceRecord> queuedSendBurstEvidence =
        CreateEvidenceChannel<QueuedSendBurstEvidenceRecord>();
    private readonly Channel<OversizedWriteAdmissionEvidenceRecord> oversizedWriteAdmissionEvidence =
        CreateEvidenceChannel<OversizedWriteAdmissionEvidenceRecord>();
    private readonly Channel<Stage1UnifiedEpochRecord> stage1UnifiedEpochs =
        CreateEvidenceChannel<Stage1UnifiedEpochRecord>();
    private readonly Channel<UnifiedAdaptiveRuntimeEpochRecord> unifiedEpochs =
        CreateEvidenceChannel<UnifiedAdaptiveRuntimeEpochRecord>();
    private readonly Channel<ActorServiceEvidenceRecord> actorServiceObservations =
        CreateEvidenceChannel<ActorServiceEvidenceRecord>();
    private readonly Channel<BufferCopyEvidenceRecord> bufferCopies =
        CreateEvidenceChannel<BufferCopyEvidenceRecord>();
    private readonly Channel<BufferReleaseEvidenceRecord> bufferReleases =
        CreateEvidenceChannel<BufferReleaseEvidenceRecord>();
    private readonly Channel<AdaptiveBackpressureEvidenceRecord>
        adaptiveBackpressureObservations =
            CreateEvidenceChannel<AdaptiveBackpressureEvidenceRecord>();
    private readonly Channel<PacketFlushCadenceEvidenceRecord>
        packetFlushCadenceObservations =
            CreateEvidenceChannel<PacketFlushCadenceEvidenceRecord>();
    private readonly Channel<ReceiveDeliveryQuantumEvidenceRecord>
        receiveDeliveryQuantumObservations =
            CreateEvidenceChannel<ReceiveDeliveryQuantumEvidenceRecord>();
    private long nextConnectionKey;
    private long boundedAggregateSequence;
    private long boundedAggregateActivityCount;
    private long boundedConnectionCount;
    private long boundedUnifiedEpochCount;
    private long boundedApplicationSendTurnEvidenceCount;
    private long boundedApplicationSendBatchEvidenceCount;
    private long boundedApplicationSendBatchAppliedWriteCount;
    private long boundedQueuedSendBurstEvidenceCount;
    private long boundedQueuedSendBurstLegalBudgetGreaterThanOneCount;
    private long boundedOversizedWriteEvidenceCount;
    private long boundedOversizedCommittedFragments;
    private long boundedOversizedCommittedBytes;
    private long boundedOversizedContinuationPosts;
    private long boundedOversizedCompletionCount;
    private long boundedActorServiceObservationCount;
    private long boundedBufferCopyOperationCount;
    private long boundedBufferLogicalBytes;
    private long boundedBufferCopiedBytes;
    private long boundedBufferRetainedCapacityBytes;
    private long boundedOwnerReleaseCount;
    private long boundedReleasedCapacityBytes;
    private long boundedAdaptiveBackpressureObservationCount;
    private long boundedPacketFlushCadenceObservationCount;
    private long boundedReceiveDeliveryQuantumObservationCount;
    private int boundedArithmeticSaturated;

    internal AdaptiveRuntimeEpochPublisher(
        QuicAdaptiveRuntimeStage1PolicySnapshot? configuredStage1Policy,
        QuicBufferCopyConfiguredPolicySnapshot?
            configuredBufferCopyPolicy,
        QuicAdaptiveBackpressureConfiguredPolicySnapshot?
            configuredAdaptiveBackpressurePolicy,
        QuicPacketFlushCadenceConfiguredPolicySnapshot?
            configuredPacketFlushCadencePolicy,
        QuicReceiveDeliveryQuantumConfiguredPolicySnapshot?
            configuredReceiveDeliveryQuantumPolicy,
        AdaptiveRuntimeEvidenceMode evidenceMode,
        TimeSpan boundedAggregateInterval)
    {
        this.configuredStage1Policy = configuredStage1Policy;
        this.configuredBufferCopyPolicy =
            configuredBufferCopyPolicy;
        this.configuredAdaptiveBackpressurePolicy =
            configuredAdaptiveBackpressurePolicy;
        this.configuredPacketFlushCadencePolicy =
            configuredPacketFlushCadencePolicy;
        this.configuredReceiveDeliveryQuantumPolicy =
            configuredReceiveDeliveryQuantumPolicy;
        this.evidenceMode = evidenceMode;
        this.boundedAggregateInterval = boundedAggregateInterval;
        _ = WriteEpochsAsync();
        _ = WriteApplicationSendTurnProvenanceAsync();
        _ = WriteApplicationSendTurnEvidenceAsync();
        _ = WriteApplicationSendBatchEvidenceAsync();
        _ = WriteQueuedSendBurstEvidenceAsync();
        _ = WriteOversizedWriteAdmissionEvidenceAsync();
        _ = WriteStage1UnifiedEpochsAsync();
        _ = WriteUnifiedEpochsAsync();
        if (evidenceMode == AdaptiveRuntimeEvidenceMode.BoundedAggregate)
        {
            _ = WriteBoundedAggregateEpochsAsync();
        }

        _ = WriteActorServiceObservationsAsync();
        _ = WriteBufferCopiesAsync();
        _ = WriteBufferReleasesAsync();
        _ = WriteAdaptiveBackpressureObservationsAsync();
        _ = WritePacketFlushCadenceObservationsAsync();
        _ = WriteReceiveDeliveryQuantumObservationsAsync();
    }

    internal ConnectionSinks CreateConnectionSinks()
    {
        if (evidenceMode == AdaptiveRuntimeEvidenceMode.BoundedAggregate)
        {
            RecordBoundedCount(ref boundedConnectionCount);
        }

        ConnectionSink sink = new(
            this,
            $"connection-{Interlocked.Increment(ref nextConnectionKey):D4}",
            configuredStage1Policy
                ?? throw new InvalidOperationException(
                    "Unified adaptive-runtime evidence requires a configured Stage 1 policy snapshot."),
            configuredBufferCopyPolicy
                ?? throw new InvalidOperationException(
                    "Unified adaptive-runtime evidence requires a configured buffer-copy policy snapshot."),
            configuredAdaptiveBackpressurePolicy
                ?? throw new InvalidOperationException(
                    "Unified adaptive-runtime evidence requires a configured adaptive-backpressure policy snapshot."),
            configuredPacketFlushCadencePolicy
                ?? throw new InvalidOperationException(
                    "Unified adaptive-runtime evidence requires a configured packet-flush cadence policy snapshot."),
            configuredReceiveDeliveryQuantumPolicy
                ?? throw new InvalidOperationException(
                    "Unified adaptive-runtime evidence requires a configured receive-delivery quantum policy snapshot."));
        return sink.CreateSinks();
    }

    private static Channel<T> CreateEvidenceChannel<T>()
        => Channel.CreateBounded<T>(
            new BoundedChannelOptions(4096)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.Wait,
                AllowSynchronousContinuations = false,
            });

    private async Task WriteEpochsAsync()
    {
        try
        {
            await foreach (AdaptiveRuntimeEpochRecord epoch in epochs.Reader.ReadAllAsync())
            {
                Console.WriteLine(OutputPrefix + JsonSerializer.Serialize(epoch, AdaptiveRuntimeEpochJsonContext.Default.AdaptiveRuntimeEpochRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer adaptive-runtime epoch writer stopped: {ex.Message}");
        }
    }

    private async Task WriteApplicationSendTurnProvenanceAsync()
    {
        try
        {
            await foreach (ApplicationSendTurnPolicyProvenanceRecord provenance in applicationSendTurnProvenance.Reader.ReadAllAsync())
            {
                Console.WriteLine(ApplicationSendTurnProvenanceOutputPrefix + JsonSerializer.Serialize(
                    provenance,
                    AdaptiveRuntimeEpochJsonContext.Default.ApplicationSendTurnPolicyProvenanceRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer application-send turn provenance writer stopped: {ex.Message}");
        }
    }

    private async Task WriteApplicationSendTurnEvidenceAsync()
    {
        try
        {
            await foreach (ApplicationSendTurnEvidenceRecord evidence in applicationSendTurnEvidence.Reader.ReadAllAsync())
            {
                Console.WriteLine(ApplicationSendTurnEvidenceOutputPrefix + JsonSerializer.Serialize(
                    evidence,
                    AdaptiveRuntimeEpochJsonContext.Default.ApplicationSendTurnEvidenceRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer application-send turn evidence writer stopped: {ex.Message}");
        }
    }

    private async Task WriteApplicationSendBatchEvidenceAsync()
    {
        try
        {
            await foreach (ApplicationSendBatchEvidenceRecord evidence in applicationSendBatchEvidence.Reader.ReadAllAsync())
            {
                Console.WriteLine(ApplicationSendBatchEvidenceOutputPrefix + JsonSerializer.Serialize(
                    evidence,
                    AdaptiveRuntimeEpochJsonContext.Default.ApplicationSendBatchEvidenceRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer application-send batch evidence writer stopped: {ex.Message}");
        }
    }

    private async Task WriteQueuedSendBurstEvidenceAsync()
    {
        try
        {
            await foreach (QueuedSendBurstEvidenceRecord evidence in queuedSendBurstEvidence.Reader.ReadAllAsync())
            {
                Console.WriteLine(QueuedSendBurstEvidenceOutputPrefix + JsonSerializer.Serialize(
                    evidence,
                    AdaptiveRuntimeEpochJsonContext.Default.QueuedSendBurstEvidenceRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer queued-send burst evidence writer stopped: {ex.Message}");
        }
    }

    private async Task WriteOversizedWriteAdmissionEvidenceAsync()
    {
        try
        {
            await foreach (OversizedWriteAdmissionEvidenceRecord evidence in oversizedWriteAdmissionEvidence.Reader.ReadAllAsync())
            {
                Console.WriteLine(OversizedWriteAdmissionEvidenceOutputPrefix + JsonSerializer.Serialize(
                    evidence,
                    AdaptiveRuntimeEpochJsonContext.Default.OversizedWriteAdmissionEvidenceRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer oversized-write admission evidence writer stopped: {ex.Message}");
        }
    }

    private async Task WriteStage1UnifiedEpochsAsync()
    {
        try
        {
            await foreach (Stage1UnifiedEpochRecord epoch in stage1UnifiedEpochs.Reader.ReadAllAsync())
            {
                Console.WriteLine(Stage1UnifiedEpochOutputPrefix + JsonSerializer.Serialize(
                    epoch,
                    AdaptiveRuntimeEpochJsonContext.Default.Stage1UnifiedEpochRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer Stage 1 unified epoch writer stopped: {ex.Message}");
        }
    }

    private async Task WriteUnifiedEpochsAsync()
    {
        try
        {
            await foreach (UnifiedAdaptiveRuntimeEpochRecord epoch in unifiedEpochs.Reader.ReadAllAsync())
            {
                Console.WriteLine(UnifiedEpochOutputPrefix + JsonSerializer.Serialize(
                    epoch,
                    AdaptiveRuntimeEpochJsonContext.Default.UnifiedAdaptiveRuntimeEpochRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer unified adaptive-runtime epoch writer stopped: {ex.Message}");
        }
    }

    private async Task WriteBoundedAggregateEpochsAsync()
    {
        try
        {
            using PeriodicTimer timer = new(boundedAggregateInterval);
            long lastPublishedActivityCount = 0;
            while (await timer.WaitForNextTickAsync())
            {
                long activityCount =
                    Volatile.Read(ref boundedAggregateActivityCount);
                if (activityCount == lastPublishedActivityCount)
                {
                    continue;
                }

                lastPublishedActivityCount = activityCount;
                BoundedAdaptiveRuntimeEpochRecord epoch = new(
                    "adaptive-runtime-bounded-aggregate-epoch-v1",
                    Interlocked.Increment(ref boundedAggregateSequence),
                    DateTimeOffset.UtcNow,
                    Volatile.Read(ref boundedConnectionCount),
                    Volatile.Read(ref boundedUnifiedEpochCount),
                    Volatile.Read(
                        ref boundedApplicationSendTurnEvidenceCount),
                    Volatile.Read(
                        ref boundedApplicationSendBatchEvidenceCount),
                    Volatile.Read(
                        ref boundedApplicationSendBatchAppliedWriteCount),
                    Volatile.Read(
                        ref boundedQueuedSendBurstEvidenceCount),
                    Volatile.Read(
                        ref boundedQueuedSendBurstLegalBudgetGreaterThanOneCount),
                    Volatile.Read(
                        ref boundedOversizedWriteEvidenceCount),
                    Volatile.Read(
                        ref boundedOversizedCommittedFragments),
                    Volatile.Read(
                        ref boundedOversizedCommittedBytes),
                    Volatile.Read(
                        ref boundedOversizedContinuationPosts),
                    Volatile.Read(
                        ref boundedOversizedCompletionCount),
                    Volatile.Read(
                        ref boundedActorServiceObservationCount),
                    Volatile.Read(
                        ref boundedBufferCopyOperationCount),
                    Volatile.Read(
                        ref boundedBufferLogicalBytes),
                    Volatile.Read(
                        ref boundedBufferCopiedBytes),
                    Volatile.Read(
                        ref boundedBufferRetainedCapacityBytes),
                    Volatile.Read(
                        ref boundedOwnerReleaseCount),
                    Volatile.Read(
                        ref boundedReleasedCapacityBytes),
                    Volatile.Read(
                        ref boundedAdaptiveBackpressureObservationCount),
                    Volatile.Read(
                        ref boundedPacketFlushCadenceObservationCount),
                    Volatile.Read(
                        ref boundedReceiveDeliveryQuantumObservationCount),
                    Volatile.Read(ref boundedArithmeticSaturated) != 0);
                Console.WriteLine(
                    BoundedAggregateEpochOutputPrefix
                    + JsonSerializer.Serialize(
                        epoch,
                        AdaptiveRuntimeEpochJsonContext.Default
                            .BoundedAdaptiveRuntimeEpochRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(
                $"IncursaRawQuicServer bounded aggregate epoch writer stopped: {ex.Message}");
        }
    }

    private void RecordBoundedCount(ref long target)
    {
        SaturatingAddBounded(ref target, 1);
        SaturatingAddBounded(ref boundedAggregateActivityCount, 1);
    }

    private void RecordBoundedValue(ref long target, ulong value)
    {
        if (value == 0)
        {
            return;
        }

        SaturatingAddBounded(
            ref target,
            value > long.MaxValue ? long.MaxValue : (long)value);
    }

    private void RecordBoundedValue(ref long target, long value)
    {
        if (value <= 0)
        {
            return;
        }

        SaturatingAddBounded(ref target, value);
    }

    private void CompleteBoundedEvidenceEvent()
        => SaturatingAddBounded(
            ref boundedAggregateActivityCount,
            1);

    private void SaturatingAddBounded(ref long target, long value)
    {
        while (true)
        {
            long current = Volatile.Read(ref target);
            if (current == long.MaxValue)
            {
                Volatile.Write(
                    ref boundedArithmeticSaturated,
                    1);
                return;
            }

            long next = value > long.MaxValue - current
                ? long.MaxValue
                : current + value;
            if (Interlocked.CompareExchange(
                    ref target,
                    next,
                    current)
                == current)
            {
                if (next == long.MaxValue)
                {
                    Volatile.Write(
                        ref boundedArithmeticSaturated,
                        1);
                }

                return;
            }
        }
    }

    private void RecordBoundedUnifiedEpoch()
        => RecordBoundedCount(ref boundedUnifiedEpochCount);

    private void RecordBoundedApplicationSendTurn()
        => RecordBoundedCount(
            ref boundedApplicationSendTurnEvidenceCount);

    private void RecordBoundedApplicationSendBatch(
        in QuicApplicationSendBatchEvidence evidence)
    {
        RecordBoundedValue(
            ref boundedApplicationSendBatchEvidenceCount,
            1);
        RecordBoundedValue(
            ref boundedApplicationSendBatchAppliedWriteCount,
            evidence.AppliedWriteCount);
        CompleteBoundedEvidenceEvent();
    }

    private void RecordBoundedQueuedSendBurst(
        in QuicQueuedSendBurstEvidence evidence)
    {
        RecordBoundedValue(
            ref boundedQueuedSendBurstEvidenceCount,
            1);
        if (QuicQueuedSendBurstEvidenceGate.HasLegalBudgetGreaterThanOne(
                in evidence))
        {
            RecordBoundedValue(
                ref boundedQueuedSendBurstLegalBudgetGreaterThanOneCount,
                1);
        }

        CompleteBoundedEvidenceEvent();
    }

    private void RecordBoundedOversizedWrite(
        in QuicOversizedWriteAdmissionEvidence evidence)
    {
        RecordBoundedValue(
            ref boundedOversizedWriteEvidenceCount,
            1);
        RecordBoundedValue(
            ref boundedOversizedCommittedFragments,
            evidence.CommittedFragments);
        RecordBoundedValue(
            ref boundedOversizedCommittedBytes,
            evidence.CommittedBytes);
        RecordBoundedValue(
            ref boundedOversizedContinuationPosts,
            evidence.ContinuationPosts);
        RecordBoundedValue(
            ref boundedOversizedCompletionCount,
            evidence.CompletionCount);
        CompleteBoundedEvidenceEvent();
    }

    private void RecordBoundedActorService()
        => RecordBoundedCount(
            ref boundedActorServiceObservationCount);

    private void RecordBoundedBufferCopy(
        in QuicBufferCopyObservation observation)
    {
        RecordBoundedValue(
            ref boundedBufferCopyOperationCount,
            1);
        RecordBoundedValue(
            ref boundedBufferLogicalBytes,
            observation.LogicalBytes);
        RecordBoundedValue(
            ref boundedBufferCopiedBytes,
            observation.CopiedBytes);
        RecordBoundedValue(
            ref boundedBufferRetainedCapacityBytes,
            observation.RetainedCapacityBytes);
        CompleteBoundedEvidenceEvent();
    }

    private void RecordBoundedBufferRelease(
        in QuicBufferReleaseObservation observation)
    {
        RecordBoundedValue(
            ref boundedOwnerReleaseCount,
            1);
        RecordBoundedValue(
            ref boundedReleasedCapacityBytes,
            observation.ReleasedCapacityBytes);
        CompleteBoundedEvidenceEvent();
    }

    private void RecordBoundedAdaptiveBackpressure()
        => RecordBoundedCount(
            ref boundedAdaptiveBackpressureObservationCount);

    private void RecordBoundedPacketFlushCadence()
        => RecordBoundedCount(
            ref boundedPacketFlushCadenceObservationCount);

    private void RecordBoundedReceiveDeliveryQuantum()
        => RecordBoundedCount(
            ref boundedReceiveDeliveryQuantumObservationCount);

    private async Task WriteActorServiceObservationsAsync()
    {
        try
        {
            await foreach (ActorServiceEvidenceRecord observation in actorServiceObservations.Reader.ReadAllAsync())
            {
                Console.WriteLine(ActorServiceOutputPrefix + JsonSerializer.Serialize(
                    observation,
                    AdaptiveRuntimeEpochJsonContext.Default.ActorServiceEvidenceRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer actor-service observation writer stopped: {ex.Message}");
        }
    }

    private async Task WriteBufferReleasesAsync()
    {
        try
        {
            await foreach (BufferReleaseEvidenceRecord release in bufferReleases.Reader.ReadAllAsync())
            {
                Console.WriteLine(BufferReleaseOutputPrefix + JsonSerializer.Serialize(
                    release,
                    AdaptiveRuntimeEpochJsonContext.Default.BufferReleaseEvidenceRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer buffer-release evidence writer stopped: {ex.Message}");
        }
    }

    private async Task WriteBufferCopiesAsync()
    {
        try
        {
            await foreach (BufferCopyEvidenceRecord copy in bufferCopies.Reader.ReadAllAsync())
            {
                Console.WriteLine(BufferCopyOutputPrefix + JsonSerializer.Serialize(
                    copy,
                    AdaptiveRuntimeEpochJsonContext.Default.BufferCopyEvidenceRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"IncursaRawQuicServer buffer-copy evidence writer stopped: {ex.Message}");
        }
    }

    private async Task WriteAdaptiveBackpressureObservationsAsync()
    {
        try
        {
            await foreach (AdaptiveBackpressureEvidenceRecord observation
                in adaptiveBackpressureObservations.Reader.ReadAllAsync())
            {
                Console.WriteLine(
                    AdaptiveBackpressureOutputPrefix
                    + JsonSerializer.Serialize(
                        observation,
                        AdaptiveRuntimeEpochJsonContext.Default
                            .AdaptiveBackpressureEvidenceRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(
                $"IncursaRawQuicServer adaptive-backpressure evidence writer stopped: {ex.Message}");
        }
    }

    private async Task WritePacketFlushCadenceObservationsAsync()
    {
        try
        {
            await foreach (PacketFlushCadenceEvidenceRecord observation
                in packetFlushCadenceObservations.Reader.ReadAllAsync())
            {
                Console.WriteLine(
                    PacketFlushCadenceOutputPrefix
                    + JsonSerializer.Serialize(
                        observation,
                        AdaptiveRuntimeEpochJsonContext.Default
                            .PacketFlushCadenceEvidenceRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(
                $"IncursaRawQuicServer packet-flush cadence evidence writer stopped: {ex.Message}");
        }
    }

    private async Task WriteReceiveDeliveryQuantumObservationsAsync()
    {
        try
        {
            await foreach (ReceiveDeliveryQuantumEvidenceRecord observation
                in receiveDeliveryQuantumObservations.Reader.ReadAllAsync())
            {
                Console.WriteLine(
                    ReceiveDeliveryQuantumOutputPrefix
                    + JsonSerializer.Serialize(
                        observation,
                        AdaptiveRuntimeEpochJsonContext.Default
                            .ReceiveDeliveryQuantumEvidenceRecord));
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(
                $"IncursaRawQuicServer receive-delivery quantum evidence writer stopped: {ex.Message}");
        }
    }

    private sealed class ConnectionSink :
        IQuicApplicationSendTurnPolicyProvenanceSink,
        IQuicApplicationSendTurnEvidenceSink,
        IQuicApplicationSendBatchEvidenceSink,
        IQuicQueuedSendBurstEvidenceSink,
        IQuicOversizedWriteAdmissionEvidenceSink,
        IQuicActorServiceEvidenceSink,
        IQuicBufferCopyEvidenceSink,
        IQuicBufferReleaseEvidenceSink,
        IQuicAdaptiveBackpressureEvidenceSink,
        IQuicPacketFlushCadenceEvidenceSink,
        IQuicReceiveDeliveryQuantumEvidenceSink,
        IQuicConnectionShardPlacementEvidenceSink,
        IQuicApplicationDatagramBatchTransportEvidenceSink,
        IQuicCongestionPacingProfileEvidenceSink,
        IQuicAdaptiveRuntimeUnifiedEpochEvidenceSink
    {
        private readonly AdaptiveRuntimeEpochPublisher owner;
        private readonly string connectionKey;
        private readonly QuicAdaptiveRuntimeUnifiedEpochEvidenceAccumulator
            unifiedAccumulator;

        internal ConnectionSink(
            AdaptiveRuntimeEpochPublisher owner,
            string connectionKey,
            QuicAdaptiveRuntimeStage1PolicySnapshot configuredStage1Policy,
            QuicBufferCopyConfiguredPolicySnapshot
                configuredBufferCopyPolicy,
            QuicAdaptiveBackpressureConfiguredPolicySnapshot
                configuredAdaptiveBackpressurePolicy,
            QuicPacketFlushCadenceConfiguredPolicySnapshot
                configuredPacketFlushCadencePolicy,
            QuicReceiveDeliveryQuantumConfiguredPolicySnapshot
                configuredReceiveDeliveryQuantumPolicy)
        {
            this.owner = owner;
            this.connectionKey = connectionKey;
            unifiedAccumulator = new(
                in configuredStage1Policy,
                in configuredBufferCopyPolicy,
                in configuredAdaptiveBackpressurePolicy,
                in configuredPacketFlushCadencePolicy,
                in configuredReceiveDeliveryQuantumPolicy,
                this);
        }

        internal ConnectionSinks CreateSinks()
            => new(
                unifiedAccumulator,
                this,
                this,
                this,
                this,
                this,
                this,
                this,
                this,
                this,
                this,
                this,
                this,
                this);

        public void ReportUnavailable(ulong epochSequence)
            => owner.TryReportUnifiedEpochExportFailure(
                connectionKey, epochSequence,
                rawEpochPublished: false, stage1EpochPublished: false, unifiedEpochPublished: false);

        public bool TryPublish(
            in QuicAdaptiveRuntimeUnifiedEpochEvidence evidence)
        {
            if (owner.evidenceMode
                == AdaptiveRuntimeEvidenceMode.BoundedAggregate)
            {
                owner.RecordBoundedUnifiedEpoch();
                return true;
            }

            bool rawPublished = owner.epochs.Writer.TryWrite(
                new AdaptiveRuntimeEpochRecord(
                "adaptive-runtime-epoch-raw-v2",
                connectionKey,
                evidence.ConnectionObservation,
                evidence.ReceiveCreditSnapshot,
                evidence.PostServiceBoundary));
            bool stage1Published = owner.stage1UnifiedEpochs.Writer.TryWrite(
                new Stage1UnifiedEpochRecord(
                    "adaptive-runtime-stage1-unified-epoch-raw-v1",
                    connectionKey,
                    evidence.Stage1));
            bool unifiedPublished = owner.unifiedEpochs.Writer.TryWrite(
                new UnifiedAdaptiveRuntimeEpochRecord(
                    "adaptive-runtime-unified-epoch-raw-v13",
                    connectionKey,
                    evidence));
            if (!rawPublished || !stage1Published || !unifiedPublished)
            {
                owner.TryReportUnifiedEpochExportFailure(
                    connectionKey,
                    evidence.ConnectionEpochSequence,
                    rawPublished,
                    stage1Published,
                    unifiedPublished);
            }

            return rawPublished && stage1Published && unifiedPublished;
        }

        public bool TryPublish(in QuicApplicationSendTurnPolicyProvenance provenance)
            => owner.evidenceMode
                == AdaptiveRuntimeEvidenceMode.BoundedAggregate
                || owner.applicationSendTurnProvenance.Writer.TryWrite(
                    new ApplicationSendTurnPolicyProvenanceRecord(
                        provenance.SchemaVersion,
                        connectionKey,
                        provenance.AxisId,
                        provenance.RuleVersion,
                        provenance.AppliedPolicy));

        public bool TryPublish(
            in QuicConnectionShardPlacementDecision decision)
            => unifiedAccumulator.TryPublish(in decision);

        public bool TryPublish(
            in QuicApplicationDatagramBatchTransportConfiguredPolicySnapshot
                snapshot)
            => unifiedAccumulator.TryPublish(in snapshot);

        public bool TryPublish(
            in QuicApplicationDatagramBatchTransportCapability capability)
            => unifiedAccumulator.TryPublish(in capability);

        public bool TryPublish(
            in QuicApplicationDatagramBatchTransportDecision decision)
            => unifiedAccumulator.TryPublish(in decision);

        public bool TryPublish(
            in QuicApplicationDatagramBatchTransportOutcome outcome)
            => unifiedAccumulator.TryPublish(in outcome);

        public bool TryPublish(
            in QuicCongestionPacingProfileDecision decision)
            => unifiedAccumulator.TryPublish(in decision);

        public bool TryPublish(in QuicApplicationSendTurnEvidence evidence)
        {
            bool accumulated = unifiedAccumulator.TryPublish(in evidence);
            if (owner.evidenceMode
                == AdaptiveRuntimeEvidenceMode.BoundedAggregate)
            {
                owner.RecordBoundedApplicationSendTurn();
                return accumulated;
            }

            return owner.applicationSendTurnEvidence.Writer.TryWrite(new ApplicationSendTurnEvidenceRecord(
                "adaptive-runtime-application-send-turn-raw-v1",
                connectionKey,
                evidence.Mode,
                evidence.Observation,
                evidence.HasRecommendation,
                evidence.HasRecommendation ? evidence.Snapshot : null)) && accumulated;
        }

        public bool TryPublish(in QuicApplicationSendBatchEvidence evidence)
        {
            bool accumulated = unifiedAccumulator.TryPublish(in evidence);
            if (owner.evidenceMode
                == AdaptiveRuntimeEvidenceMode.BoundedAggregate)
            {
                owner.RecordBoundedApplicationSendBatch(in evidence);
                return accumulated;
            }

            return owner.applicationSendBatchEvidence.Writer.TryWrite(
                new ApplicationSendBatchEvidenceRecord(
                    "adaptive-runtime-application-send-batch-raw-v1",
                    connectionKey,
                    evidence)) && accumulated;
        }

        public bool TryPublish(in QuicQueuedSendBurstEvidence evidence)
        {
            bool accumulated = unifiedAccumulator.TryPublish(in evidence);
            if (owner.evidenceMode
                == AdaptiveRuntimeEvidenceMode.BoundedAggregate)
            {
                owner.RecordBoundedQueuedSendBurst(in evidence);
                return accumulated;
            }

            return owner.queuedSendBurstEvidence.Writer.TryWrite(
                new QueuedSendBurstEvidenceRecord(
                    "adaptive-runtime-queued-send-burst-raw-v1",
                    connectionKey,
                    evidence)) && accumulated;
        }

        public bool TryPublish(in QuicOversizedWriteAdmissionEvidence evidence)
        {
            bool accumulated = unifiedAccumulator.TryPublish(in evidence);
            if (owner.evidenceMode
                == AdaptiveRuntimeEvidenceMode.BoundedAggregate)
            {
                owner.RecordBoundedOversizedWrite(in evidence);
                return accumulated;
            }

            return owner.oversizedWriteAdmissionEvidence.Writer.TryWrite(
                new OversizedWriteAdmissionEvidenceRecord(
                    "adaptive-runtime-oversized-write-admission-raw-v1",
                    connectionKey,
                    evidence)) && accumulated;
        }

        public bool TryPublish(in QuicActorServiceObservation observation)
        {
            bool accumulated = unifiedAccumulator.TryPublish(in observation);
            if (owner.evidenceMode
                == AdaptiveRuntimeEvidenceMode.BoundedAggregate)
            {
                owner.RecordBoundedActorService();
                return accumulated;
            }

            bool rawPublished = owner.actorServiceObservations.Writer.TryWrite(
                new ActorServiceEvidenceRecord(
                    "adaptive-runtime-actor-service-raw-v4",
                    connectionKey,
                    observation));
            if (!rawPublished)
            {
                owner.TryReportActorServiceExportFailure(
                    connectionKey,
                    observation.ServiceSequence);
            }

            return accumulated && rawPublished;
        }

        public bool TryPublish(in QuicBufferCopyObservation observation)
        {
            bool accumulated =
                unifiedAccumulator.TryPublish(in observation);
            if (owner.evidenceMode
                == AdaptiveRuntimeEvidenceMode.BoundedAggregate)
            {
                owner.RecordBoundedBufferCopy(in observation);
                return accumulated;
            }

            bool terminalReleaseTracked =
                (observation.Validity
                    & QuicBufferCopyValidity
                        .MissingTerminalReleaseCorrelation)
                == 0;
            bool rawPublished =
                !terminalReleaseTracked
                || owner.bufferCopies.Writer.TryWrite(
                    new BufferCopyEvidenceRecord(
                        "quic-buffer-copy-raw-v4",
                        connectionKey,
                        observation));
            if (!rawPublished)
            {
                owner.TryReportBufferEvidenceExportFailure(
                    connectionKey,
                    "copy",
                    observation.OperationSequence,
                    releaseSequence: null);
            }

            return accumulated && rawPublished;
        }

        public bool TryPublish(in QuicBufferReleaseObservation observation)
        {
            if (owner.evidenceMode
                == AdaptiveRuntimeEvidenceMode.BoundedAggregate)
            {
                owner.RecordBoundedBufferRelease(in observation);
                return true;
            }

            bool published = owner.bufferReleases.Writer.TryWrite(
                new BufferReleaseEvidenceRecord(
                    "quic-buffer-release-raw-v7",
                    connectionKey,
                    observation));
            if (!published)
            {
                owner.TryReportBufferEvidenceExportFailure(
                    connectionKey,
                    "release",
                    observation.OperationSequence,
                    observation.ReleaseSequence);
            }

            return published;
        }

        public bool TryPublish(
            in QuicAdaptiveBackpressureObservation observation)
        {
            bool accumulated =
                unifiedAccumulator.TryPublish(in observation);
            if (owner.evidenceMode
                == AdaptiveRuntimeEvidenceMode.BoundedAggregate)
            {
                owner.RecordBoundedAdaptiveBackpressure();
                return accumulated;
            }

            bool rawPublished =
                owner.adaptiveBackpressureObservations.Writer.TryWrite(
                    new AdaptiveBackpressureEvidenceRecord(
                        "quic-adaptive-backpressure-raw-v1",
                        connectionKey,
                        observation));
            return accumulated && rawPublished;
        }

        public bool TryPublish(
            in QuicPacketFlushCadenceObservation observation)
        {
            bool accumulated =
                unifiedAccumulator.TryPublish(in observation);
            if (owner.evidenceMode
                == AdaptiveRuntimeEvidenceMode.BoundedAggregate)
            {
                owner.RecordBoundedPacketFlushCadence();
                return accumulated;
            }

            bool rawPublished =
                owner.packetFlushCadenceObservations.Writer.TryWrite(
                    new PacketFlushCadenceEvidenceRecord(
                        "quic-packet-flush-cadence-raw-v1",
                        connectionKey,
                        observation));
            return accumulated && rawPublished;
        }

        public bool TryPublish(
            in QuicReceiveDeliveryQuantumObservation observation)
        {
            bool accumulated =
                unifiedAccumulator.TryPublish(in observation);
            if (owner.evidenceMode
                == AdaptiveRuntimeEvidenceMode.BoundedAggregate)
            {
                owner.RecordBoundedReceiveDeliveryQuantum();
                return accumulated;
            }

            bool rawPublished =
                owner.receiveDeliveryQuantumObservations.Writer.TryWrite(
                new ReceiveDeliveryQuantumEvidenceRecord(
                    "quic-receive-delivery-quantum-raw-v1",
                    connectionKey,
                    observation));
            return accumulated && rawPublished;
        }
    }

    private void TryReportUnifiedEpochExportFailure(
        string connectionKey,
        ulong connectionEpochSequence,
        bool rawEpochPublished,
        bool stage1EpochPublished,
        bool unifiedEpochPublished)
    {
        try
        {
            UnifiedAdaptiveRuntimeEpochExportFailureRecord failure = new(
                "adaptive-runtime-unified-epoch-export-failure-v1",
                connectionKey,
                connectionEpochSequence,
                rawEpochPublished,
                stage1EpochPublished,
                unifiedEpochPublished);
            Console.Error.WriteLine(
                UnifiedEpochFailureOutputPrefix
                + JsonSerializer.Serialize(
                    failure,
                    AdaptiveRuntimeEpochJsonContext.Default
                        .UnifiedAdaptiveRuntimeEpochExportFailureRecord));
        }
        catch (Exception)
        {
            // Evidence reporting remains behavior-neutral even when the
            // fallback diagnostic stream is unavailable.
        }
    }

    private void TryReportBufferEvidenceExportFailure(
        string connectionKey,
        string evidenceKind,
        ulong operationSequence,
        ulong? releaseSequence)
    {
        try
        {
            BufferEvidenceExportFailureRecord failure = new(
                "quic-buffer-evidence-export-failure-v1",
                connectionKey,
                evidenceKind,
                operationSequence,
                releaseSequence);
            Console.Error.WriteLine(
                BufferEvidenceFailureOutputPrefix
                + JsonSerializer.Serialize(
                    failure,
                    AdaptiveRuntimeEpochJsonContext.Default
                        .BufferEvidenceExportFailureRecord));
        }
        catch (Exception)
        {
            // Evidence reporting remains behavior-neutral even when the
            // fallback diagnostic stream is unavailable.
        }
    }

    private void TryReportActorServiceExportFailure(
        string connectionKey,
        ulong serviceSequence)
    {
        try
        {
            ActorServiceEvidenceExportFailureRecord failure = new(
                "adaptive-runtime-actor-service-export-failure-v1",
                connectionKey,
                serviceSequence);
            Console.Error.WriteLine(
                ActorServiceFailureOutputPrefix
                + JsonSerializer.Serialize(
                    failure,
                    AdaptiveRuntimeEpochJsonContext.Default
                        .ActorServiceEvidenceExportFailureRecord));
        }
        catch (Exception)
        {
            // Evidence reporting remains behavior-neutral even when the
            // fallback diagnostic stream is unavailable.
        }
    }

    internal readonly record struct ConnectionSinks(
        IQuicAdaptiveRuntimeShadowEpochSink EpochSink,
        IQuicApplicationSendTurnPolicyProvenanceSink ApplicationSendTurnPolicySink,
        IQuicApplicationSendTurnEvidenceSink ApplicationSendTurnEvidenceSink,
        IQuicApplicationSendBatchEvidenceSink ApplicationSendBatchEvidenceSink,
        IQuicQueuedSendBurstEvidenceSink QueuedSendBurstEvidenceSink,
        IQuicOversizedWriteAdmissionEvidenceSink OversizedWriteAdmissionEvidenceSink,
        IQuicActorServiceEvidenceSink ActorServiceEvidenceSink,
        IQuicBufferCopyEvidenceSink BufferCopyEvidenceSink,
        IQuicAdaptiveBackpressureEvidenceSink
            AdaptiveBackpressureEvidenceSink,
        IQuicPacketFlushCadenceEvidenceSink
            PacketFlushCadenceEvidenceSink,
        IQuicReceiveDeliveryQuantumEvidenceSink
            ReceiveDeliveryQuantumEvidenceSink,
        IQuicConnectionShardPlacementEvidenceSink
            ConnectionShardPlacementEvidenceSink,
        IQuicApplicationDatagramBatchTransportEvidenceSink
            ApplicationDatagramBatchTransportEvidenceSink,
        IQuicCongestionPacingProfileEvidenceSink
            CongestionPacingProfileEvidenceSink);
}

internal readonly record struct AdaptiveRuntimeEpochRecord(
    string SchemaVersion,
    string ConnectionKey,
    QuicAdaptiveRuntimeConnectionObservation Observation,
    QuicReceiveCreditPolicySnapshot Snapshot,
    QuicAdaptiveRuntimePostServiceBoundary PostServiceBoundary);

internal readonly record struct ApplicationSendTurnPolicyProvenanceRecord(
    string SchemaVersion,
    string ConnectionKey,
    string AxisId,
    string RuleVersion,
    QuicApplicationSendTurnPolicyMode AppliedPolicy);

internal readonly record struct ApplicationSendTurnEvidenceRecord(
    string SchemaVersion,
    string ConnectionKey,
    QuicApplicationSendTurnObservationMode Mode,
    QuicApplicationSendTurnObservation Observation,
    bool HasRecommendation,
    QuicApplicationSendTurnPolicySnapshot? Snapshot);

internal readonly record struct ApplicationSendBatchEvidenceRecord(
    string SchemaVersion,
    string ConnectionKey,
    QuicApplicationSendBatchEvidence Evidence);

internal readonly record struct QueuedSendBurstEvidenceRecord(
    string SchemaVersion,
    string ConnectionKey,
    QuicQueuedSendBurstEvidence Evidence);

internal readonly record struct OversizedWriteAdmissionEvidenceRecord(
    string SchemaVersion,
    string ConnectionKey,
    QuicOversizedWriteAdmissionEvidence Evidence);

internal readonly record struct Stage1UnifiedEpochRecord(
    string SchemaVersion,
    string ConnectionKey,
    QuicAdaptiveRuntimeStage1EpochEvidence Epoch);

internal readonly record struct UnifiedAdaptiveRuntimeEpochRecord(
    string SchemaVersion,
    string ConnectionKey,
    QuicAdaptiveRuntimeUnifiedEpochEvidence Epoch);

internal readonly record struct BoundedAdaptiveRuntimeEpochRecord(
    string SchemaVersion,
    long Sequence,
    DateTimeOffset ObservedAtUtc,
    long ConnectionCount,
    long UnifiedEpochCount,
    long ApplicationSendTurnEvidenceCount,
    long ApplicationSendBatchEvidenceCount,
    long ApplicationSendBatchAppliedWriteCount,
    long QueuedSendBurstEvidenceCount,
    long QueuedSendBurstLegalBudgetGreaterThanOneCount,
    long OversizedWriteEvidenceCount,
    long OversizedCommittedFragments,
    long OversizedCommittedBytes,
    long OversizedContinuationPosts,
    long OversizedCompletionCount,
    long ActorServiceObservationCount,
    long BufferCopyOperationCount,
    long BufferLogicalBytes,
    long BufferCopiedBytes,
    long BufferRetainedCapacityBytes,
    long OwnerReleaseCount,
    long ReleasedCapacityBytes,
    long AdaptiveBackpressureObservationCount,
    long PacketFlushCadenceObservationCount,
    long ReceiveDeliveryQuantumObservationCount,
    bool ArithmeticSaturated);

internal readonly record struct RawQuicBoundedStreamOutcomeRecord(
    string SchemaVersion,
    long Sequence,
    DateTimeOffset ObservedAtUtc,
    long StreamCount,
    long CompletedStreamCount,
    long CanceledStreamCount,
    long QuicErrorStreamCount,
    long ErrorStreamCount,
    long ReachedEofCount,
    long CompletedWriteCount,
    long ZeroReadStreamCount,
    long ZeroSentStreamCount,
    long IncompleteRequestStreamCount,
    long ReadBytes,
    long SentBytes,
    string FirstErrorOutcome,
    string FirstErrorMessage,
    string FirstErrorType,
    string FirstErrorStack);

internal readonly record struct RawQuicBoundedStreamErrorRecord(
    string SchemaVersion,
    DateTimeOffset ObservedAtUtc,
    string Outcome,
    string Message,
    string ExceptionType,
    string Stack);

internal readonly record struct ActorServiceEvidenceRecord(
    string SchemaVersion,
    string ConnectionKey,
    QuicActorServiceObservation Observation);

internal readonly record struct ActorServiceEvidenceExportFailureRecord(
    string SchemaVersion,
    string ConnectionKey,
    ulong ServiceSequence);

internal readonly record struct UnifiedAdaptiveRuntimeEpochExportFailureRecord(
    string SchemaVersion,
    string ConnectionKey,
    ulong ConnectionEpochSequence,
    bool RawEpochPublished,
    bool Stage1EpochPublished,
    bool UnifiedEpochPublished);

internal readonly record struct BufferReleaseEvidenceRecord(
    string SchemaVersion,
    string ConnectionKey,
    QuicBufferReleaseObservation Observation);

internal readonly record struct BufferCopyEvidenceRecord(
    string SchemaVersion,
    string ConnectionKey,
    QuicBufferCopyObservation Observation);

internal readonly record struct AdaptiveBackpressureEvidenceRecord(
    string SchemaVersion,
    string ConnectionKey,
    QuicAdaptiveBackpressureObservation Observation);

internal readonly record struct PacketFlushCadenceEvidenceRecord(
    string SchemaVersion,
    string ConnectionKey,
    QuicPacketFlushCadenceObservation Observation);

internal readonly record struct ReceiveDeliveryQuantumEvidenceRecord(
    string SchemaVersion,
    string ConnectionKey,
    QuicReceiveDeliveryQuantumObservation Observation);

internal readonly record struct BufferEvidenceExportFailureRecord(
    string SchemaVersion,
    string ConnectionKey,
    string EvidenceKind,
    ulong OperationSequence,
    ulong? ReleaseSequence);

[System.Text.Json.Serialization.JsonSerializable(typeof(AdaptiveRuntimeEpochRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(ApplicationSendTurnPolicyProvenanceRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(ApplicationSendTurnEvidenceRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(ApplicationSendBatchEvidenceRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(QueuedSendBurstEvidenceRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(OversizedWriteAdmissionEvidenceRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(Stage1UnifiedEpochRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(UnifiedAdaptiveRuntimeEpochRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(BoundedAdaptiveRuntimeEpochRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(RawQuicBoundedStreamOutcomeRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(RawQuicBoundedStreamErrorRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(UnifiedAdaptiveRuntimeEpochExportFailureRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(ActorServiceEvidenceRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(ActorServiceEvidenceExportFailureRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(BufferCopyEvidenceRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(BufferReleaseEvidenceRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(AdaptiveBackpressureEvidenceRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(PacketFlushCadenceEvidenceRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(ReceiveDeliveryQuantumEvidenceRecord))]
[System.Text.Json.Serialization.JsonSerializable(typeof(BufferEvidenceExportFailureRecord))]
[System.Text.Json.Serialization.JsonSourceGenerationOptions(
    PropertyNamingPolicy = System.Text.Json.Serialization.JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true)]
internal sealed partial class AdaptiveRuntimeEpochJsonContext : System.Text.Json.Serialization.JsonSerializerContext;

internal enum AdaptiveRuntimeEvidenceMode
{
    Raw,
    BoundedAggregate,
}

internal static class AdaptiveRuntimeEvidenceModeExtensions
{
    internal static string ToContractValue(
        this AdaptiveRuntimeEvidenceMode mode)
        => mode switch
        {
            AdaptiveRuntimeEvidenceMode.Raw => "raw",
            AdaptiveRuntimeEvidenceMode.BoundedAggregate =>
                "bounded_aggregate",
            _ => throw new ArgumentOutOfRangeException(nameof(mode)),
        };
}
