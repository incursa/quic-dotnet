# Benchmarks

Permanent BenchmarkDotNet suites for `Incursa.Quic`.

## Baseline Path

The reusable baseline surface for current product-viability checks is the
set of hot paths that most directly affect congestion control, RTT estimation,
sender-adjacent stream state, and send-priority ordering:

- `QuicCongestionControlBenchmarks`
- `QuicPathCongestionBenchmarks` exercises full-window ACKs, bounded loss history and queued burst admission.
- `QuicRttEstimatorBenchmarks`
- `QuicResetMatchingBenchmarks` exercises flat token lists and keyed endpoint lookup with candidate confirmation.
- `QuicEndpointBindingBenchmarks` covers registration, retirement and path changes on a shared endpoint.
- `QuicApplicationFrameTypeBenchmarks` measures classification of 1-RTT frame types and full-width decoding for errors.
- `QuicCertificatePolicyBenchmarks` measures one-shot certificate decisions and cancellation independently of platform chain building.
- `QuicReadNotificationBenchmarks` covers producer coalescing and owner detachment for stream capacity and receive credit.
- `QuicAdaptiveAdmissionBenchmarks` exercises the stage-one and unified adaptive collectors for packet planning.
- `QuicPendingWriteBenchmarks` exercises write selection, cancellation and retry removal with different numbers of unrelated pending requests.
- `QuicSendStorageBenchmarks` covers established priority lookup and reservation, observation and rollback across streams sharing connection credit.
- `QuicReceiveObservationBenchmarks` exercises delivery and reset with optional receive copy and release observation.
- `QuicStreamWaiterBenchmarks` covers one arrival shared by several readers and cancellation of queued writers.
- `QuicStreamWriteOwnershipBenchmarks` measures registration and cancellation, full and partial reservations, contiguous raw range sizing, and stream-scoped notice checks.
- `QuicPublicWriteWindowBenchmarks` exercises reservations at the available stream window and across a short grant.
- `QuicStreamObserverSnapshotBenchmarks` covers registration changes, targeted notification and broadcast.
- `QuicPlacementEvidenceBenchmarks` compares route publication with and without an observer.
- `QuicStreamControlClaimBenchmarks`, `QuicOpenClaimBenchmarks` and `QuicDatagramClaimBenchmarks` exercise selection of pending requests by identity.
- `QuicStreamDeliveryBenchmarks` measures ordered and FIN-first delivery, retirement, abandoned reads and delayed reset handling.
- `QuicPeerStreamOpeningBenchmarks` exercises sequential and sparse openings, peer reset before data and lookups of implicitly opened streams.
- `QuicStreamControlRuntimeBenchmarks` measures peer credit before data, first reset serialization and delayed stop replay.
- `QuicPathValidationRuntimeBenchmarks` covers protected datagram sizing, retry deadlines and outstanding challenge lookup.
- `QuicTransportSchedulingBenchmarks` exercises repair partitioning, mixed-stream cancellation, pacing with the recovery RTT, path-size trial eligibility and sparse credit accounting.
- `QuicPathSelectionBenchmarks` measures non-probing packet selection across reordered protected traffic.
- `QuicStreamMemoryBenchmarks` compares submission of array slices and caller-managed stream memory.
- `QuicObserverBenchmarks` covers diagnostic and capacity effects, unpublished notifications and empty publication turns.
- `QuicRuntimeInboxBenchmarks` covers standalone runtime startup, ordered cancellation and disposal with empty and preloaded queues.
- `QuicLocalSignatureBenchmarks` exercises per-handshake provider handles and client and server CertificateVerify encoding for ECDSA and RSA-PSS.
- `QuicTlsClientSignatureBenchmarks` exercises managed ClientHello encoding and RSA server proof verification with and without an initial certificate request.
- `QuicMetricDeliveryBenchmarks` measures the producer with and without an application send histogram subscription.
- `QuicBlockedNoticeBenchmarks` exercises reminder scheduling under repeated flow control feedback.
- `QuicMigratedDeliveryBenchmarks` measures repair queue migration with exact probes and late receipts.
- `QuicPacketDeliveryBenchmarks` exercises late acknowledgment, repair cancellation and outstanding copies.
- `QuicRecoveryDispatchBenchmarks` exercises ACK encoding and loss and probe deadline selection.
- `QuicConnectionStreamStateBenchmarks`
- `QuicStreamWritePreparationBenchmarks`
- `QuicApplicationSendPriorityBenchmarks`

Run them through the launcher:

```powershell
.\scripts\benchmarks\Invoke-QuicBaseline.ps1 -Job Dry
.\scripts\benchmarks\Invoke-QuicBaseline.ps1 -Job Short
```

`Dry` validates the harness quickly. `Short` is the recommended repeatable
baseline measurement for the current Incursa-only internal suites. It is not a
public `System.Net.Quic` or direct MSQUIC comparison.

## Performance Lane Surface Mapping

`scripts/perf/Invoke-QuicPerformanceLane.ps1` uses the permanent BenchmarkDotNet
suites as local developer-feedback companions to ProtocolLab source-reference
runs:

- `RawQuicMultiplex` runs `QuicApplicationSendPriorityBenchmarks`,
  `QuicApplicationSendQueueSortingBenchmarks`,
  `QuicApplicationSendBatchPayloadBenchmarks`, and
  `QuicStreamParsingBenchmarks`.
- `RawQuicStreamThroughput` runs the same send/parsing suites with
  ProtocolLab `quic.transport.stream-throughput.1mb` for transport-only
  throughput isolation.
- `RawQuicDuplex` runs the same send/parsing suites plus
  `QuicConnectionStreamStateBenchmarks`.
- `RawQuicSendCore` runs send-priority, queue-sorting, batch-payload,
  distinct-stream-id, outstanding-sent-stream-packet lookup/bookkeeping/
  lifecycle, deadline-scheduler, congestion-control, and congestion-discard
  suites without a ProtocolLab run unless the caller supplies a raw QUIC
  scenario.
- `CryptoCore` runs packet-protection, key-phase, crypto-buffer, and managed
  X25519 suites without a ProtocolLab run. It is a local microbenchmark surface
  for cryptographic hot paths, not an end-to-end transport benchmark.
- `PublicApiStream` runs `QuicPublicApiStreamTransferBenchmarks` and
  `QuicPublicApiSteadyStateStreamBenchmarks` through the public comparison
  launcher and does not claim equivalence with ProtocolLab raw QUIC or HTTP/3
  scenarios.

The `Smoke` lane uses BDN `Dry`. The `Confidence` lane uses BDN `Short` and is
report-only until stable baselines and thresholds are established.

## Public Comparison

The benchmark project also carries a bounded public-facade comparison suite:

- `QuicPublicApiLoopbackBenchmarks`
- `QuicPublicApiStreamTransferBenchmarks`
- `QuicPublicApiSteadyStateStreamBenchmarks`
- `QuicPublicApiLifecyclePhaseBenchmarks`

Run it through the launcher when the goal is a like-for-like local comparison
between the Incursa public facade and `System.Net.Quic`:

```powershell
.\scripts\benchmarks\Invoke-QuicPublicComparison.ps1 -Job Dry
.\scripts\benchmarks\Invoke-QuicPublicComparison.ps1 -Job Short
```

These suites are intentionally narrow. The current proven floor for
`QuicPublicApiLoopbackBenchmarks` compares only public-facade loopback
connection establishment plus disposal. `QuicPublicApiStreamTransferBenchmarks`
compares bounded public-facade loopback upload-only, download-only,
request/response, and sequential and concurrent many-stream request/response
workloads.
`QuicPublicApiSteadyStateStreamBenchmarks` keeps a connection established across
iterations so per-stream request/response and queued-write costs can be separated
from connection setup and handshake cost.
`QuicPublicApiLifecyclePhaseBenchmarks` keeps the public-facade phase split honest
by attributing listener setup, connect/accept/handshake, stream open/accept,
request write/read, FIN, connection close, and disposal separately. The rows are
still matched across Incursa.Quic and System.Net.Quic only when both public APIs
report support.
`System.Net.Quic` omits the standalone `StreamOpenAccept` row and the later
stream-lifecycle rows because inbound accept does not complete in isolation in
this benchmark surface and would otherwise hang the smoke run.
Unsupported implementations are omitted when either public support marker
(`QuicConnection.IsSupported` or `QuicListener.IsSupported`) is false, and the
results must not be treated as equivalent to the repo's internal helper
benchmarks or as full internet, HTTP/3, or interop-runner performance claims.
The public stream-transfer comparison is traced under `REQ-QUIC-API-0016` and
now has its own bounded benchmark suite.

For a faster non-BDN allocation probe of the established-connection
request/response path, run:

```powershell
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --profile-stream 200 --json .artifacts/perf/public-stream-profile/local-profile-stream.json
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --profile-stream 200 --target incursa --json .artifacts/perf/public-stream-profile/local-profile-stream-incursa.json
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --profile-stream-phases 200 --json .artifacts/perf/public-stream-profile/local-profile-stream-phases.json
```

`--profile-stream` reuses one connected pair per implementation and reports two
passes of managed bytes, working set, private bytes, and elapsed time per
request/response stream operation. Use `--target incursa`, `--target systemnet`,
or `--target all` when tracing one implementation is more useful than the
default comparison run.

`--profile-stream-phases` reuses one Incursa connected pair and breaks the same
established request/response stream operation into public API phases such as
open, write, complete-writes, read, EOF, and dispose. Open, write, and
complete-writes are split into API-start and await-completion buckets so setup
cost can be separated from runtime completion cost. Treat the phase output as
diagnostic attribution for choosing the next code-review target, not as a
standalone performance claim.

## Local QUIC Transport Loopback

Use `--transport-loopback` for repeated exact public QUIC transfers against
Incursa.Quic, System.Net.Quic, or both. The harness supports independent or
shared listeners, multiple established connections, per-connection
concurrency, worker-tail reporting, and opt-in runtime diagnostics:

```powershell
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- `
  --transport-loopback `
  --implementations incursa,systemnet `
  --scenarios download,upload,duplex `
  --payload-sizes 1024,65536,1048576 `
  --connections 16 `
  --shared-listener true `
  --concurrency 1 `
  --samples 5 `
  --duration-seconds 2 `
  --warmup-seconds 1 `
  --json .artifacts/perf/quic-transport/local.json
```

`connections * concurrency` is the total worker count. The JSON records both
the requested and actual Incursa listener UDP receive-buffer size plus the
slowest workers in every sample. `--incursa-listener-receive-buffer-bytes` and
`--incursa-receive-window-bytes` are diagnostic overrides for matched causal
experiments; they are not recommended production configuration. Add
`--diagnostics true` only for attribution because meter collection perturbs
timing and allocation.

## Local HTTP/3 Loopback

Use the local HTTP/3 harness for repeated end-to-end development measurements
before escalating a candidate to ProtocolLab:

```powershell
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- `
  --http3-loopback `
  --scenarios fixed,streaming,upload,duplex `
  --payload-sizes 1024,65536,1048576 `
  --concurrency 1,4,16 `
  --samples 5 `
  --duration-seconds 3 `
  --warmup-seconds 1 `
  --label candidate `
  --json .artifacts/perf/http3-local/candidate.json
```

`--concurrency` retains the original one-connection behavior: each value is the
number of concurrent streams on one established HTTP/3 connection. To reproduce
ProtocolLab connection fanout explicitly, replace it with both topology options:

```powershell
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- `
  --http3-loopback `
  --scenarios fixed,streaming `
  --payload-sizes 1048576 `
  --connections 1,4,16 `
  --streams-per-connection 1 `
  --samples 5 `
  --duration-seconds 3 `
  --warmup-seconds 1 `
  --json .artifacts/perf/http3-local/connection-fanout.json
```

The topology lists form a Cartesian product. Each connection owns a separate
`SocketsHttpHandler`, every connection is warmed before measurement, and the
JSON records connections, streams per connection, and total concurrency.

For a locally hosted external HTTP/3 target, add `--target-base-url`. This
client-only mode supports fixed and streaming deterministic downloads, sink
uploads, and simultaneous duplex echo while keeping target startup and target
allocations outside the measured process:

```powershell
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- `
  --http3-loopback `
  --scenarios fixed,streaming,upload,duplex `
  --payload-sizes 1048576 `
  --connections 1 `
  --streams-per-connection 1,4,16 `
  --target-base-url https://127.0.0.1:5444 `
  --samples 5 `
  --duration-seconds 3 `
  --warmup-seconds 1 `
  --json .artifacts/perf/http3-local/external-target.json
```

The external target contract uses `/bytes/{size}`, `/stream/bytes`, `/sink`,
and `/duplex/echo` with the ProtocolLab deterministic `index % 251` payload.
Client-only runs still require exact HTTP/3, status, EOF, and payload
validation. Content length is also exact where the endpoint declares it;
streaming downloads intentionally validate exact bytes and EOF without
requiring that header. Runtime diagnostics and listener socket controls are
rejected in this mode because they would describe the client process, not the
external target.

For a separate instrumented attribution run, add `--diagnostics true`. For
example:

```powershell
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- `
  --http3-loopback `
  --scenarios duplex `
  --payload-sizes 1048576 `
  --concurrency 16 `
  --samples 1 `
  --duration-seconds 5 `
  --warmup-seconds 1 `
  --diagnostics true `
  --json .artifacts/perf/http3-local/duplex-diagnostics.json
```

`--listener-receive-buffer-bytes` provides the same benchmark-only UDP receive
buffer override for matched HTTP/3 controls. Leave it at zero to exercise the
runtime default.

Certificate generation, listener startup, and connection warmup are outside
measured samples. Every response must use exact HTTP/3, declare the expected
content length, and match every expected payload byte. Upload handlers also
validate every received request byte, while duplex responses echo the streaming
request body and therefore prove both directions. Throughput counts response
bytes for fixed/streaming downloads, request bytes for uploads, and both
directions for duplex. The JSON report includes
per-sample throughput, request rate, p50/p95/p99 latency, process-wide managed
allocation, collection counts, median/range, and coefficient of variation.
Diagnostics are disabled by default. The
opt-in diagnostics mode adds bounded summaries for the existing runtime and
buffer-pool metric series, including queue delay, wakeups, work per wake,
stream-write completion, delayed sends, retained send state, and outstanding
pooled buffers. Its output is explicitly marked diagnostic-only because metric
instrumentation affects timing and allocation; use the normal mode for A/B
performance decisions.
The client and server share one process and host, so use the harness for rapid
A/B development evidence rather than isolated-hardware or peer claims. When
separate source roots are required, build each benchmark binary and run them in
an interleaved A/B/B/A order before comparing results.

## Black-Box External Lane

For public cross-implementation work, use an external client-driven benchmark
such as [`h2load`](https://nghttp2.org/documentation/h2load.1.html) against an
HTTP/3 endpoint. `h2load` has an `--h3` mode and reports connection, request,
throughput, and allocation-adjacent transport statistics from the outside.

There is no active QUIC-specific standard benchmark to anchor this lane on.
The closest public protocolization attempt is the IETF QUIC Performance
Internet-Draft, but it is expired and no longer active. Treat that draft as a
historical reference only. Keep this lane separate from the repo-native BDN
suites above.

## Other Suites

The benchmark project also contains the following permanent suites:

- `QuicByteBufferAllocationBenchmarks`, including terminal STREAM receive
  rows that guard exact retained capacity when final size is known.
- `QuicPublicApiLoopbackBenchmarks`
- `QuicPublicApiStreamTransferBenchmarks`
- `QuicPublicApiSteadyStateStreamBenchmarks`
- `QuicFrameCodecBenchmarks`
- `Http3AllocationPathBenchmarks`
- `QuicPathValidationBenchmarks`
- `QuicEcnValidationBenchmarks`
- `QuicCryptoBufferBenchmarks`
- `QuicDplpmtudStateBenchmarks`
- `QuicAeadUsageLimitCalculatorBenchmarks`
- `QuicAeadKeyLifecycleBenchmarks`
- `QuicTransportParametersBenchmarks`
- `QuicHeaderParsingBenchmarks`
- `QuicReceivedPacketHistoryBenchmarks`
- `QuicStreamParsingBenchmarks`
- `QuicVariableLengthIntegerBenchmarks`
- `QuicInitialPacketProtectionBenchmarks`
- `QuicInitialPacketOpenBenchmarks`
- `QuicHandshakePacketProtectionBenchmarks`
- `QuicRetryIntegrityBenchmarks`
- `QuicAddressValidationTokenBenchmarks`
- `DoqPaddingBenchmarks`
- `DnsServiceBindingWireRecordBenchmarks`
- `QuicTlsServerHelloRetryRequestBenchmarks`
- `QuicTlsX25519Benchmarks`
- `QuicTlsServerFinishedPublicationBenchmarks`
- `QuicTlsClientFinishedPublicationBenchmarks`
- `QuicApplicationPacketKeyPhaseBenchmarks`
- `QuicRepeatedKeyUpdateControlBenchmarks`
- `QuicTlsClientZeroRttEmissionBenchmarks`
- `QuicTlsClientZeroRttRejectionCleanupBenchmarks`
- `QuicStatelessResetBenchmarks`
- `QuicAckPiggybackPolicyBenchmarks`
- `QuicAckPiggybackPayloadBenchmarks`
- `QuicLongHeaderAckPiggybackPayloadBenchmarks`
- `QuicAckFrameSentRangeStorageBenchmarks`
- `QuicAckGenerationStateRangeEnumerationBenchmarks`
- `QuicDiagnosticsBenchmarks`
- `QuicDatagramFrameBenchmarks`
- `QuicApplicationSendDistinctStreamIdBenchmarks`
- `QuicApplicationDatagramBatchPolicyBenchmarks`
- `QuicApplicationDatagramPressureBenchmarks`
- `QuicApplicationSendQueueSortingBenchmarks`
- `QuicApplicationSendTurnPlannerBenchmarks`
- `QuicApplicationSendPressureClassifierBenchmarks`
- `QuicDeadlineSchedulerBenchmarks`
- `QuicRuntimeCollectionBenchmarks`
- `QuicConnectionSnapshotBenchmarks`
- `QuicRetransmissionQueueRemovalBenchmarks`
- `QuicOutstandingSentStreamPacketLookupBenchmarks`
- `QuicOutstandingSentStreamPacketBookkeepingBenchmarks`
- `QuicOutstandingSentStreamPacketLifecycleBenchmarks`
- `QuicCongestionControlDiscardBenchmarks`

Target a specific suite with `--filter` when iterating locally:

```powershell
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicFrameCodecBenchmarks*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*Http3AllocationPathBenchmarks*" --inProcess
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicAckPiggybackPolicyBenchmarks*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicAckPiggybackPayloadBenchmarks*" --inProcess
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicLongHeaderAckPiggybackPayloadBenchmarks*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicPublicApiLifecyclePhaseBenchmarks*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicAckFrameSentRangeStorageBenchmarks*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicAckGenerationStateRangeEnumerationBenchmarks*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicDiagnosticsBenchmarks*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicApplicationSendPriorityBenchmarks*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicApplicationSendDistinctStreamIdBenchmarks*" --inProcess
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicApplicationDatagram*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicApplicationSendQueueSortingBenchmarks*" --inProcess
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicApplicationSendTurnPlannerBenchmarks*" --inProcess

dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicApplicationSendPressureClassifierBenchmarks*" --inProcess

Run the behavior-neutral one-connection cardinality matrix with exact fixed-total and fixed-per-stream payload validation:

```powershell
pwsh -NoProfile -File scripts/perf/Invoke-QuicCardinalityMatrix.ps1
```

Use a comma-delimited override for a bounded subset, for example `-Cardinality "1,4,16,32"`.

The default fixed-total ladder covers 1, 4, 8, 16, 24, 32, 64, 128, 256, 512, and 1,024 simultaneous streams while keeping three MiB in flight per logical wave. The c1-c32 cells are regression-ready candidates; c64 and above are explicitly stress-only. Fixed-per-stream one-MiB cells stop at c128 unless `-IncludeExtremeFixedPerStream` is supplied.
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicDeadlineSchedulerBenchmarks*" --inProcess
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicRuntimeCollectionBenchmarks*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicConnectionSnapshotBenchmarks*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicRetransmissionQueueRemovalBenchmarks*" --inProcess
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicOutstandingSentStreamPacket*" --inProcess
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicCongestionControlDiscardBenchmarks*" --inProcess
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicAddressValidationTokenBenchmarks*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*DoqPaddingBenchmarks*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*DnsServiceBindingWireRecordBenchmarks*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicInitialPacketOpenBenchmarks*"
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicDatagramFrameBenchmarks*" --inProcess
dotnet run -c Release --project benchmarks/Incursa.Quic.Benchmarks.csproj -- --job Dry --filter "*QuicTlsX25519Benchmarks*"
```

BenchmarkDotNet writes reports under `.artifacts/bdn/results` by default.
The baseline launcher writes each filtered suite under
`.artifacts/bdn/baseline/<Job>/<Suite>/` unless `-ArtifactsRoot` is supplied.
