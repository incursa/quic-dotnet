---
title: "Incursa QUIC and HTTP/3 Metrics"
---

# Incursa QUIC and HTTP/3 Metrics

Incursa exposes standard `System.Diagnostics.Metrics` instruments. The library does not add OpenTelemetry package dependencies, exporters, ETW, EventSource, or EventCounters. Collectors can subscribe to the meters by name.

Use these signals for operational diagnostics. Use the BenchmarkDotNet suites under `benchmarks/` for performance comparisons.

## Delivery during connection processing

Counter updates and histogram samples recorded while a connection applies a transition reach listeners asynchronously after reduction. A connection queues individual values with their tags and delivers each batch in order. A listener can observe a sample after the connection closes. Wait for the observation when testing a listener. A listener exception cannot interrupt the connection or prevent delivery of later samples.

Each connection retains at most 1,024 samples across active, queued and partially built batches. While that limit is reached, the connection drops new samples. The cumulative observable counter `incursa.quic.runtime.measurements.omitted` reports the number dropped across connections in measurements. Treat deltas and histogram distributions as incomplete when it increases. Instruments recorded outside connection reduction use ordinary synchronous delivery.

## Meters

- `Incursa.Quic`
- `Incursa.Quic.Http3`

## QUIC Instruments

Call `MeterListener.RecordObservableInstruments()` to collect observable counters and gauges. Take differences between consecutive counter samples for interval counts. A gauge reports the current value. Flow control and stream limit blocked counts accumulate attempts while enabled. An ACK that only schedules a reminder does not count as another send attempt.

Retention histograms sample individual connections on a shard. Aggregate shard counters can include multiple connections.

### Connections and streams

| Instrument | Type | Meaning | Tags |
| --- | --- | --- | --- |
| `incursa.quic.connections.started` | Counter | Connection runtime instances started. | `role` |
| `incursa.quic.connections.active` | UpDownCounter | Connection runtime instances currently active. | `role` |
| `incursa.quic.connections.closed` | Counter | Connection runtime instances closed or disposed. | `role`, `close_reason` |
| `incursa.quic.streams.opened` | Counter | QUIC streams opened through the stream facade. | `role`, `direction`, `initiator` |
| `incursa.quic.streams.active` | UpDownCounter | QUIC streams currently active through the stream facade. | `role`, `direction`, `initiator` |
| `incursa.quic.streams.closed` | Counter | QUIC streams disposed through the stream facade. | `role`, `direction`, `initiator` |

### Datagrams, packets and recovery

Use `incursa.quic.udp.errors` with `direction=send` and `socket_error=message_size` to distinguish a local size rejection from a loss declared by recovery. A failed probe and a failed application send share this label.

| Instrument | Type | Meaning | Tags |
| --- | --- | --- | --- |
| `incursa.quic.datagrams.received` | ObservableCounter | UDP datagrams received at the QUIC endpoint socket boundary. | `role` |
| `incursa.quic.datagrams.sent` | ObservableCounter | UDP datagrams sent at the QUIC endpoint socket boundary. | `role` |
| `incursa.quic.bytes.received` | ObservableCounter | UDP datagram bytes received at the QUIC endpoint socket boundary. | `role` |
| `incursa.quic.bytes.sent` | ObservableCounter | UDP datagram bytes sent at the QUIC endpoint socket boundary. | `role` |
| `incursa.quic.udp.errors` | Counter | Socket operations that reported a UDP error. A rejected send does not count as a sent datagram. | `role`, `direction`, `socket_error` |
| `incursa.quic.aead.open_failures` | Counter | Failed attempts to authenticate and open protected packet data. | `algorithm` |
| `incursa.quic.packets.dropped` | Counter | Datagrams classified as dropped before connection processing. | `role`, `packet_type` |
| `incursa.quic.flow_control.blocked` | ObservableCounter | Runtime attempts to emit DATA_BLOCKED or STREAM_DATA_BLOCKED signals. | `role` |
| `incursa.quic.stream_limit.blocked` | ObservableCounter | Runtime attempts to emit STREAMS_BLOCKED signals. | `role`, `direction` |
| `incursa.quic.anti_amplification.blocked` | Counter | Path-validation sends blocked by anti-amplification budget. | `role` |
| `incursa.quic.pto.count` | Counter | Recovery probe timeout expirations. | `role`, `packet_type` |
| `incursa.quic.runtime.losses.detected` | Counter | Packets that recovery declared lost, grouped by packet number space. | `role`, `packet_number_space` |
| `incursa.quic.rtt.ms` | Histogram | Latest RTT samples observed from ACK processing, in milliseconds. | `role` |

### Buffer pool

| Instrument | Type | Meaning | Tags |
| --- | --- | --- | --- |
| `incursa.quic.buffer_pool.rents` | ObservableCounter | Buffers rented through the central QUIC buffer pool wrapper. | `size_bucket` |
| `incursa.quic.buffer_pool.requested_rents` | ObservableCounter | Buffer rent requests grouped by requested minimum size before `ArrayPool<byte>` expands the rent. | `requested_size_bucket` |
| `incursa.quic.buffer_pool.returns` | ObservableCounter | Buffers returned through the central QUIC buffer pool wrapper. | `size_bucket` |
| `incursa.quic.buffer_pool.bytes.requested` | ObservableCounter | Requested minimum bytes for central QUIC buffer pool rents before `ArrayPool<byte>` expands the rent. | `requested_size_bucket` |
| `incursa.quic.buffer_pool.bytes.rented` | ObservableCounter | Actual array bytes rented through the central QUIC buffer pool wrapper. | `size_bucket` |
| `incursa.quic.buffer_pool.bytes.returned` | ObservableCounter | Actual array bytes returned through the central QUIC buffer pool wrapper. | `size_bucket` |
| `incursa.quic.buffer_pool.outstanding.buffers` | ObservableGauge | Net outstanding buffers observed while the metrics listener is active. | `size_bucket` |
| `incursa.quic.buffer_pool.outstanding.bytes` | ObservableGauge | Net outstanding rented bytes observed while the metrics listener is active. | `size_bucket` |
| `incursa.quic.buffer_pool.oversized_rents` | ObservableCounter | Rents where the actual array length is larger than the requested length. | `size_bucket` |
| `incursa.quic.buffer_pool.owner.rents` | ObservableCounter | Buffer rents attributed to each owner. | `owner` |
| `incursa.quic.buffer_pool.owner.bytes.requested` | ObservableCounter | Minimum bytes requested by each owner before pool rounding. | `owner` |
| `incursa.quic.buffer_pool.owner.bytes.rented` | ObservableCounter | Physical array bytes handed to each owner. | `owner` |

### Runtime shards and measurement delivery

| Instrument | Type | Meaning | Tags |
| --- | --- | --- | --- |
| `incursa.quic.runtime.measurements.omitted` | ObservableCounter | Measurements omitted when connection delivery queues reach their limits. | None |
| `incursa.quic.runtime.shard.inbox.depth` | ObservableGauge | Work items currently queued for a runtime shard. | `shard_index` |
| `incursa.quic.runtime.shard.work_item.depth` | ObservableGauge | Queued work items by kind across registered shards with the same index. | `shard_index`, `work_item_kind` |
| `incursa.quic.runtime.shard.work_items.enqueued` | Counter | Work items successfully admitted to a runtime shard inbox. | `shard_index`, `work_item_kind` |
| `incursa.quic.runtime.shard.work_items.dequeued` | Counter | Work items removed from a runtime shard inbox for processing or shutdown cleanup. | `shard_index`, `work_item_kind` |
| `incursa.quic.runtime.shard.queue_delay.ms` | Histogram | Time from successful shard-inbox admission until dequeue, in milliseconds. | `shard_index`, `work_item_kind` |
| `incursa.quic.runtime.shard.service_time.ms` | Histogram | Time spent processing one dequeued shard work item, including inline effects, in milliseconds. | `shard_index`, `work_item_kind` |
| `incursa.quic.runtime.shard.phase_time.ms` | Histogram | Elapsed time for a shard processing phase in milliseconds. | `shard_index`, `work_item_kind`, `phase` |
| `incursa.quic.runtime.shard.wakeups` | Counter | Completed shard wake cycles. | `shard_index`, `completion` |
| `incursa.quic.runtime.shard.empty_wakeups` | Counter | Wake cycles with zero productive work items. | `shard_index`, `completion` |
| `incursa.quic.runtime.shard.work_items_per_wake` | Histogram | Productive work items per wake cycle, including zero. | `shard_index`, `completion` |
| `incursa.quic.runtime.shard.packet_run_length` | Histogram | Consecutive packets processed before the specified boundary. | `shard_index`, `boundary` |
| `incursa.quic.packet.application.receive.phase_time.ms` | Histogram | Time in each application packet receive phase in milliseconds. | `role`, `phase` |
| `incursa.quic.runtime.follow_on_flush.items` | Counter | Pending application sends, flow-control updates, or stream-capacity releases flushed inline while processing a shard work item. | `shard_index`, `work_item_kind`, `flush_kind` |

### Application sends and stream writes

| Instrument | Type | Meaning | Tags |
| --- | --- | --- | --- |
| `incursa.quic.runtime.delayed_application_sends` | Histogram | Sampled application-send queue length for the connection being processed on a shard. Values are per connection, not aggregate shard totals. | `shard_index` |
| `incursa.quic.runtime.application_send.phase_time.ms` | Histogram | Time in each application send phase in milliseconds. | `role`, `phase` |
| `incursa.quic.runtime.application_send.batch_streams` | Histogram | Streams in each single or combined write batch. | `role`, `batch_kind` |
| `incursa.quic.runtime.application_send.pressure.shadow.observations` | Counter | Send pressure observations while the shadow policy runs. | `role`, `mode`, `burst_limit_reached` |
| `incursa.quic.runtime.application_send.pressure.shadow.transitions` | Counter | Changes in the shadow policy's pressure classification. | `role`, `from`, `to` |
| `incursa.quic.runtime.application_send.pressure.shadow.queue_delay_ewma.ms` | Histogram | Exponentially weighted moving average of queue delay in milliseconds. | `role`, `mode`, `burst_limit_reached` |
| `incursa.quic.runtime.application_send.pressure.shadow.distinct_streams` | Histogram | Distinct streams with queued data at each observation. | `role`, `mode`, `burst_limit_reached` |
| `incursa.quic.runtime.application_send.retained_buffers` | Histogram | Sampled queued application-send owner count for the connection being processed on a shard. | `shard_index` |
| `incursa.quic.runtime.application_send.retained_bytes` | Histogram | Sampled queued application-send owner array capacity for the connection being processed on a shard. | `shard_index` |
| `incursa.quic.runtime.application_send.cause.retained_buffers` | Histogram | Sampled queued application-send owner count grouped by the bounded initial queue cause. | `shard_index`, `queue_cause` |
| `incursa.quic.runtime.application_send.cause.retained_bytes` | Histogram | Sampled queued application-send owner array capacity grouped by the bounded initial queue cause. | `shard_index`, `queue_cause` |
| `incursa.quic.runtime.application_send.cause.oldest_age.ms` | Histogram | Oldest first-enqueue age for queued application sends in one bounded initial-cause group. Empty groups emit no age sample. | `shard_index`, `queue_cause` |
| `incursa.quic.runtime.stream_write.completion.ms` | Histogram | Runtime stream-action completion latency, in milliseconds. A large write can produce multiple `write` samples because the runtime processes bounded chunks. | `role`, `action`, `outcome` |

### Sent packets and retransmissions

| Instrument | Type | Meaning | Tags |
| --- | --- | --- | --- |
| `incursa.quic.runtime.sent_packets.retained` | Histogram | Sampled recovery-ledger packet count for the connection being processed on a shard. Values are per connection, not aggregate shard totals. | `shard_index` |
| `incursa.quic.runtime.sent_packets.retained_buffers` | Histogram | Buffers held in the recovery ledger. | `shard_index` |
| `incursa.quic.runtime.sent_packets.retained_bytes` | Histogram | Physical capacity of buffers in the recovery ledger, in bytes. | `shard_index` |
| `incursa.quic.runtime.sent_packets.oldest_age.ms` | Histogram | Age of the oldest retained sent packet in milliseconds. | `shard_index` |
| `incursa.quic.runtime.sent_packets.application_packet_number_span` | Histogram | Span of application packet numbers in the recovery ledger. | `shard_index` |
| `incursa.quic.runtime.sent_packets.storage.capacity` | Histogram | Allocated capacity of sent packet storage in entries. | `shard_index` |
| `incursa.quic.runtime.retransmissions.pending` | Histogram | Sampled pending retransmission count for the connection being processed on a shard. Values are per connection, not aggregate shard totals. | `shard_index` |
| `incursa.quic.runtime.retransmissions.retained_buffers` | Histogram | Buffers retained for retransmission. | `shard_index` |
| `incursa.quic.runtime.retransmissions.retained_bytes` | Histogram | Physical capacity of buffers retained for retransmission, in bytes. | `shard_index` |
| `incursa.quic.runtime.retransmissions.oldest_age.ms` | Histogram | Age of the oldest pending retransmission in milliseconds. | `shard_index` |

### Receive storage

Use `incursa.quic.runtime.receive.buffered_bytes` for unread payload and `incursa.quic.runtime.receive.retained_bytes` for memory held by receive buffers. A terminal segment requests only the missing payload length. The array pool can return a larger buffer, and a partial read can leave the full array in use.

| Instrument | Type | Meaning | Tags |
| --- | --- | --- | --- |
| `incursa.quic.runtime.receive.retained_buffers` | Histogram | Receive segments held by one connection, including out-of-order data. | `shard_index` |
| `incursa.quic.runtime.receive.retained_bytes` | Histogram | Physical bytes in rented receive arrays, including unused space. | `shard_index` |
| `incursa.quic.runtime.receive.buffered_bytes` | Histogram | Unread stream bytes, counting each buffered stream offset once. | `shard_index` |
| `incursa.quic.runtime.receive.buffered_streams` | Histogram | Streams with unread bytes, including streams waiting for a gap to fill. | `shard_index` |

### Application acknowledgments

| Instrument | Type | Meaning | Tags |
| --- | --- | --- | --- |
| `incursa.quic.runtime.application_ack.sends` | Counter | Application ACKs sent on their own or with other frames. | `role`, `packet_kind`, `queued_application_data` |
| `incursa.quic.runtime.application_ack.queued_writes` | Histogram | Queued application writes observed at each ACK send. | `role`, `packet_kind`, `queued_application_data` |
| `incursa.quic.runtime.application_ack.immediate_triggers` | Counter | Events that triggered an immediate application ACK. | `role`, `trigger`, `packet_relation` |
| `incursa.quic.runtime.application_ack.packet_number_distance` | Histogram | Absolute distance from the preceding largest observed packet number, or zero on first observation. | `role`, `trigger`, `packet_relation` |

### Sends during recovery

| Instrument | Type | Meaning | Tags |
| --- | --- | --- | --- |
| `incursa.quic.runtime.application_send.recovery.flushes` | Counter | Recovery-progress send-release decisions. | `role`, `outcome`, `blocked_reason` |
| `incursa.quic.runtime.application_send.recovery.congestion_window.bytes` | Histogram | Congestion window at the measured recovery send decision. | `role`, `outcome`, `blocked_reason` |
| `incursa.quic.runtime.application_send.recovery.bytes_in_flight.bytes` | Histogram | Bytes in flight at the measured recovery send decision. | `role`, `outcome`, `blocked_reason` |
| `incursa.quic.runtime.application_send.recovery.available_send.bytes` | Histogram | Congestion- and anti-amplification-bounded bytes available at the measured recovery send decision. | `role`, `outcome`, `blocked_reason` |
| `incursa.quic.runtime.application_send.recovery.budget.datagrams` | Histogram | Maximum datagrams allowed by the final measured send-policy decision. | `role`, `outcome`, `blocked_reason` |
| `incursa.quic.runtime.application_send.recovery.flushed.datagrams` | Histogram | Datagrams actually released by the recovery-progress flush. | `role`, `outcome`, `blocked_reason` |
| `incursa.quic.runtime.application_send.recovery.queue.before` | Histogram | Queued application writes before recovery-driven release. | `role`, `outcome`, `blocked_reason` |
| `incursa.quic.runtime.application_send.recovery.queue.after` | Histogram | Queued application writes after recovery-driven release. | `role`, `outcome`, `blocked_reason` |

## HTTP/3 Instruments

| Instrument | Type | Meaning | Tags |
| --- | --- | --- | --- |
| `incursa.http3.requests.started` | Counter | HTTP/3 requests started after request headers are available. | `role` |
| `incursa.http3.requests.completed` | Counter | HTTP/3 requests completed with a response status. | `role`, `status_class` |
| `incursa.http3.requests.failed` | Counter | HTTP/3 requests that fail after request handling starts. | `role`, `failure_reason` |
| `incursa.http3.request.duration.ms` | Histogram | Request duration from request start to completion or failure, in milliseconds. | `role` |

## Tag Contract

Use only the dimensions listed for each instrument. A key shared by different instruments can have a different set of values in each context.

| Dimension | Values |
| --- | --- |
| `role` | `client`, `server` |
| `direction` | Stream metrics use `bidirectional` or `unidirectional`. UDP errors use `send`, `receive` or `unknown`. |
| `initiator` | `local`, `remote` |
| `packet_type` | `initial`, `handshake`, `1rtt`, `retry`, `version_negotiation`, `unknown` |
| `close_reason` | `local`, `remote`, `stateless_reset`, `idle_timeout`, `protocol_violation`, `application`, `version_negotiation`, `disposed`, `unknown` |
| `failure_reason` | `canceled`, `quic`, `qpack`, `http3`, `argument`, `exception` |
| `status_class` | `1xx`, `2xx`, `3xx`, `4xx`, `5xx`, `unknown` |
| `size_bucket` | `le_1kb`, `le_4kb`, `le_16kb`, `le_64kb`, `le_256kb`, `gt_256kb` |
| `requested_size_bucket` | `le_1kb`, `le_4kb`, `le_16kb`, `le_64kb`, `le_256kb`, `gt_256kb` |
| `shard_index` | zero-based index within the bounded runtime-shard set |
| `work_item_kind` | `event`, `packet_received`, `stream_capacity_release`, `flow_control_credit_update`, `stream_open`, `stream_write`, `deadline_wake`, `unknown` |
| `action` | `write`, `finish` |
| `outcome` | Stream actions use `succeeded`, `failed`, `terminal`, `canceled`. Recovery flushes use `queue_drained`, `burst_limit_reached`, `planner_deferred`, `budget_blocked`, `retransmission_pending`, `flush_blocked`, `flush_failed`. |
| `flush_kind` | `application_send`, `flow_control`, `stream_capacity` |
| `queue_cause` | `pending_retransmission`, `oversized_write`, `small_write_delay`, `direct_send_blocked` |
| `owner` | `other`, `acknowledgment`, `handshake`, `inbound_datagram`, `receive_segment`, `stream_write_request`, `outbound_stream_payload`, `queued_raw_stream_data`, `formatted_stream_payload`, `combined_application_send`, `inbound_packet_protection`, `outbound_packet_protection`, `sent_packet_retention`, `retransmission`, `control_frame`, `listener_response` |
| `packet_number_space` | `initial`, `handshake`, `application_data`, `unknown` |
| `algorithm` | `aes-128-gcm`, `aes-256-gcm`, `aes-128-ccm`, `chacha20-poly1305`, `unknown` |
| `socket_error` | `connection_reset`, `connection_aborted`, `connection_refused`, `timed_out`, `message_size`, `network_down`, `network_unreachable`, `host_unreachable`, `no_buffer_space`, `interrupted`, `operation_aborted`, `would_block`, `access_denied`, `other` |
| `completion` | `sync`, `async` |
| `boundary` | `deadline_wake`, `drain_end`, `single_read`, `work_item`, `runtime_change` |
| `phase` | A fixed shard, packet receive or application send step, such as `transition`, `frame_ack` or `fragment_format`. |
| `mode`, `from`, `to` | `sparse`, `cooperative`, `saturated` |
| `burst_limit_reached` | `true`, `false` |
| `batch_kind` | `single_write`, `combined_write` |
| `blocked_reason` | `none`, `no_queued_application_data`, `no_active_path`, `ordinary_packets_unavailable`, `one_rtt_protection_unavailable`, `application_data_retransmission_pending`, `invalid_payload_budget`, `congestion_limited`, `anti_amplification_limited`, `invalid_queued_application_send` |
| `packet_kind` | `standalone`, `piggybacked` |
| `queued_application_data` | `present`, `empty` |
| `trigger` | `ack_eliciting_reordered`, `ack_eliciting_gap`, `handshake_packet`, `congestion_experienced`, `none` |
| `packet_relation` | `first`, `contiguous`, `forward_gap`, `duplicate`, `reordered` |

The metrics surface must not tag by connection ID, stream ID, endpoint, peer address, URL path, exception message, or raw error text.

## Boundary Notes

The core transport remains qlog-free. Metrics are emitted directly through `System.Diagnostics.Metrics` instruments and do not require an `IQuicDiagnosticsSink`, an `IHttp3DiagnosticsSink`, or any qlog capture helper. When no `MeterListener` or collector is subscribed, hot socket datagram paths check instrument enablement before building tag lists.
