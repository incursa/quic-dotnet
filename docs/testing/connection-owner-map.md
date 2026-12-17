# QUIC connection ownership and verification

Use this map when changing connection transitions. The contracts in [SPEC-QUIC-CRT](../../specs/requirements/quic/SPEC-QUIC-CRT.json) distinguish three questions. Does reduction invoke external code or perform I/O (0039)? Can it wait while it owns connection state (0040)? Does a transition need a lock shared with another owner (0041)? The inbox posting test for 0095 answers a narrower question.

## Follow the event

1. Trace each producer to the dedicated inbox, the shared shard or a manual driver. Include packet input, local API operations, cancellation, timer expiration, certificate completion, peer replacement and shutdown.
2. Start at `ReduceEvent` or the specialized packet or stream transition. Follow synchronous calls through retry and teardown. Treat an interface call, property getter on supplied memory, metric recording and task completion as possible callback boundaries.
3. Check the result on the dedicated reader, `QuicConnectionRuntimeShard` and the manual driver. A returned effect separates mutation from execution. A handler invoked on the reader after reduction can still delay another event. Verify those properties independently.
4. Pause the consumer with a bounded test gate. Drive a second event on the same reader and on another connection sharing its shard. Release the gate in cleanup. Check stale results after disposal, repeated input, faults and resource return.

## Effect and callback boundaries

| Boundary | Ownership and proof |
| --- | --- |
| Socket output, routing and deadlines | The reducer describes the send, path, registration or deadline change. The driver owns the endpoint and scheduler. Check scheduled generations and cancellation with the recovery and blocked reminder suites. Include paths where the host suppresses timer effect objects. |
| Certificate policy | Dispatch validation after reduction. Deliver the decision through the owning inbox and validate the pending request before advancing TLS. A stale decision cannot reopen a terminal connection. |
| Metric listeners | Capture enabled instruments inside the synchronous transition. Publish batches after leaving reduction, without waiting for listeners. Check the per-connection bound, omission counter and nested scopes in [metric delivery](../../specs/verification/quic/VER-QUIC-METRIC-OWNER-0001.json). |
| Connection diagnostics | `QuicConnectionDiagnosticsState` appends a snapshot. A hosted connection has one drain with space for 256 queued items plus a possible active delivery. Excess observations increment the omission count. Manual delivery follows reduction. Standalone close includes delivery in its completion task. Exercise [diagnostic delivery](../../specs/verification/quic/VER-QUIC-DIAGNOSTIC-OWNER-0001.json). |
| Peer stream limits | Commit peer parameters or MAX_STREAMS before producing a directional increment. The reader dispatches the effect to a worker. Recheck facade disposal before invoking the application. Exercise [capacity publication](../../specs/verification/quic/VER-QUIC-CAPACITY-OWNER-0001.json). |
| Stream notification and completion | The observer directory snapshots registrations under its own lock. Its production stream observer updates terminal state and signals readers. Inspect direct completions and the continuations separately. Gate release actions are internal to the stream facade. Caller memory managers require [a separate read and write boundary](../../specs/verification/quic/VER-QUIC-BUFFER-OWNER-0001.json). |
| Flow control and stream limit counters | Increment a bounded set of role and direction totals. Only collection calls the measurement listener. Check [counter ownership](../../specs/verification/quic/VER-QUIC-BLOCKED-METRICS-0001.json) alongside [reminder timing](../../specs/verification/quic/VER-QUIC-BLOCKED-CADENCE-0001.json). |
| [Adaptive collectors](../../specs/verification/quic/VER-QUIC-ADAPTIVE-0001.json) | Decline an observation on a busy collector. Account for omissions and withhold incomplete aggregates. Release the collector monitor before exporting a sealed epoch. |
| [Listener startup](../../specs/verification/quic/VER-QUIC-LISTENER-LIFETIME-0001.json) | The public listen operation owns its cancellation token until startup commits. Listener disposal owns endpoint shutdown and cancellation of pending options callbacks. |
| Other instrumentation | Follow enabled synchronous counters, histograms, custom evidence sinks and the opt-in TLS observer separately. A listener can run on the recording thread. Keep TLS material out of logs, tests and audit output. |
| Host observations | The transition observer, effect observer and endpoint operations can run on the consuming thread after reduction. Bound host work and test progress under stalled consumers separately from the pure transition. |

## Shared storage

| Coordination point | Contention to exercise |
| --- | --- |
| `pendingStreamActionRequestsGate` | Producers register and cancel pending writes. The reducer [claims an exact request](../../specs/verification/quic/VER-QUIC-WRITE-CLAIM-0001.json) under this gate and releases it before stream reservation, packet work, dispatch or completion. On a partial admission, check terminal state and cancellation under the gate before making the remainder visible. Select retry IDs in order and claim each separately. |
| `QuicConnectionStreamState` | The facade reads buffered bytes and the owner receives data and reserves credit. Account for the shared monitor on read, reservation, reset and reclamation. A detached buffer removes a callback, while the monitor still coordinates both sides. |
| [Read credit and capacity](../../specs/verification/quic/VER-QUIC-HANDOFF-0001.json) | Producers replace an immutable batch. The connection owner detaches the entire batch with a single exchange. A producer with a rejected post can rearm its own reservation, including updates joined during dispatch. A stale failure cannot release a newer reservation. |
| Stream observer directory, read signal and write gate | Follow registration, notification, cancellation and disposal. Check asynchronous continuations, including a stream already waiting for data at shutdown. |
| Placement evidence and send policy | Inspect `connectionShardPlacementEvidenceGate`, policy snapshots and application batch policy synchronization with the enabled options. Distinguish producer-only serialization from a gate acquired by the reader. |

### Following a write across path changes

1. Inspect the stream bookkeeping monitor separately from the request gate. [Reserve a credited prefix](../../specs/verification/quic/VER-QUIC-CREDIT-PROGRESS-0001.json) and advance both the stream and connection totals exactly once. Leave FIN with the final byte.
2. A locally queued prefix can still make progress. [Check for queued data in the blocked scope](../../specs/verification/quic/VER-QUIC-QUEUED-NOTICES-0001.json) before signaling the peer. Keep an earlier reminder deadline and let peer credit wake the writer.
3. At packet selection, [combine adjacent raw ranges](../../specs/verification/quic/VER-QUIC-RAW-TAIL-0001.json) only when ordering, policy and the current payload budget permit it. Preserve both queue entries until protection and accounting accept the packet. A join creates one new range before the first transmission. [Check the encoded ACK size](../../specs/verification/quic/VER-QUIC-ACK-FIT-0001.json) against the selected path after choosing the destination connection ID. If the prefix no longer fits, verify that the pending ACK deadline survives the data send.
4. [Exercise concurrent final writes](../../specs/verification/quic/VER-QUIC-MIGRATED-WRITES-0001.json) across promotion and fallback. Check each stream's final offset and delivery separately, including cancellation, an ACK for the old path and close.

For each gate, identify the acquiring threads, the data protected, nested calls and any consumer callback before release. Record proof for each contract in its owning verification artifact. Keep cross-cutting decisions in the [requirements ledger](../../specs/requirements/quic/REQUIREMENT-GAPS.md).
