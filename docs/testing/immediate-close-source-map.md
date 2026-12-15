---
title: "Immediate close source map"
---

# Immediate close source map

Use this map to review the connection termination behavior of a QUIC v1 endpoint. Read
[RFC 9000 §10.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.2)
together with [§19.19](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.19)
and the [verified errata](https://www.rfc-editor.org/rfc/inline-errata/rfc9000.html).

## How to read the mapping

- Block numbers follow the RFC XML paragraph IDs. Prefix each block with
  `RFC9000:section-` to look up its source record.
- The Manager column uses the `quic` project. Append each suffix to
  `REQ-RFC9000-S10-N2-`. The three entries under 10.2.3-2 use history
  version 2. Other RFC 9000 entries use version 1.
  Recheck the mappings when the source or a requirement changes.
- Local IDs refer to [transport](../../specs/requirements/quic/SPEC-QUIC-RFC9000.json)
  and [runtime](../../specs/requirements/quic/SPEC-QUIC-CRT.json) clauses.
  A row identifies related behavior. It does not transfer proof between records.
  A dash indicates no separate entry in this comparison. Context, restatements
  and alternatives can share an obligation.
- Keep the local [hosted CloseAsync guarantees](../../specs/requirements/quic/SPEC-QUIC-API.json)
  (`REQ-QUIC-API-0018` through `0024`) separate from peer receipt and
  protocol lifetime. The local caller can stop waiting while dispatch continues.

## Source decisions

| Block | Manager suffix | Local requirements | Interpretation |
| --- | --- | --- | --- |
| 10.2-1 | `P1-S2-R-0001` | `REQ-QUIC-RFC9000-0562`, `REQ-QUIC-RFC9000-S10P2-0007`, `REQ-QUIC-RFC9000-S10P2-0008` | Separate the immediate-close mechanism, the effect on every live stream and the local observer promise. The implicit-reset interpretation permits an implementation choice. |
| 10.2-2 | `P2-S1-R-0001`, `P2-S2-R-0001` | `RFC9000-S10-2-P2-S1-R01`, `RFC9000-S10-2-P2-S2-R01`, `REQ-QUIC-CRT-0025`, `REQ-QUIC-CRT-0026` | Separate send and receive transitions. Apply the no-state and already-closing qualifications below. |
| 10.2-3 | `P3-S1-R-0001` | `RFC9000-S10-2-P3-S1-R01` | Read together with §11 and §10.2.3. Do not generalize a protocol violation into a requirement to reply to every unauthenticated packet. |
| 10.2-4 | — | `REQ-QUIC-RFC9000-S10P2-0012` | Local option. Graceful negotiation belongs to the application. Track the supplied error through close and the handshake conversion exception. |
| 10.2-5 | `P5-S2-R-0001` | `RFC9000-S10-2-P5-S2-R01`, `REQ-QUIC-CRT-0101` | Three PTOs is a recommended minimum. Timer inheritance is separate from initial lifetime selection. |
| 10.2-6 | `P6-S2-R-0001`, `P6-S3-R-0001` | `RFC9000-S10-2-P6-S2-R01`, `RFC9000-S10-2-P6-S3-R01` | Separate alternative suppression of late responses from the advice against early exit on an open listening socket. |
| 10.2-7 | `P7-S1-R-0001`, `P7-S2-R-0001` | `RFC9000-S10-2-P7-S1-R01`, `RFC9000-S10-2-P7-S2-R01`, `REQ-QUIC-CRT-0030` | Distinguish endpoint disposal from the optional reset after the period. Generation of stateless resets belongs to §10.3. |
| 10.2.1-1 | — | `REQ-QUIC-RFC9000-0572`, `REQ-QUIC-CRT-0025` | Restates the start of Closing. Cross-check the send transition at 10.2-2 and the no-state exception. |
| 10.2.1-2 | `N1-P2-S1-R-0001`, `N1-P2-S2-R-0001` | `RFC9000-S10-2-1-P2-S1-R01`, `RFC9000-S10-2-1-P2-S2-R01`, `REQ-QUIC-CRT-0028` | Review the two local MUST statements against the descriptive source. Retention and reply policy vary independently. Apply the rate constraint below. |
| 10.2.1-3 | `N1-P3-S1-R-0001` | `RFC9000-S10-2-1-P3-S1-R01` | Retain the rate recommendation. The example backoff schedule is one possible implementation. |
| 10.2.1-4 | `N1-P4-S1-R-0001`, `N1-P4-S2-R-0001`, `N1-P4-S3-R-0001` | `RFC9000-S10-2-1-P4-S1-R01`, `RFC9000-S10-2-1-P4-S3-R01` | Discarding state and retaining keys are options. No corresponding local obligation to process arbitrary frames follows. Do not invent one for the permission to ignore them. |
| 10.2.1-5 | `N1-P5-R-0001`, `N1-P5-S2-R-0001`, `N1-P5-S3-R-0001` | `RFC9000-S10-2-1-P5-R01`, `RFC9000-S10-2-1-P5-S2-R01`, `RFC9000-S10-2-1-P5-S3-R01` | Scope the cumulative limit to a closer that dropped protection keys. Reusing the exact final packet is optional. |
| 10.2.1-6.1 | — | `RFC9000-S10-2-1-P5-S3-R01` | The packet number exception explains the retransmission option. Do not apply it to normal sends. |
| 10.2.1-7 | `N1-P7-S1-R-0001` | `RFC9000-S10-2-1-P7-S1-R01`, `REQ-QUIC-CRT-0066`, `REQ-QUIC-CRT-0067` | Discard other paths during Closing. Apply cumulative accounting to the retained unvalidated path. The limit after dropping keys is a separate rule. |
| 10.2.1-8 | — | — | Context. A key update can prevent recognition of peer close. It creates no new obligation to update keys in Closing. |
| 10.2.2-1 | `N2-P1-S1-R-0001` | `REQ-QUIC-RFC9000-S10P2P2-0001`, `REQ-QUIC-RFC9000-S10P2P2-0005`, `REQ-QUIC-CRT-0076` | Distinguish entering Draining from its no-send invariant. Check the duplicate peer-entry statements against the optional transition from Closing. |
| 10.2.2-2 | `N2-P2-S1-R-0001`, `N2-P2-S2-R-0001` | `RFC9000-S10-2-2-P2-S1-R01`, `RFC9000-S10-2-2-P2-S2-R01`, `REQ-QUIC-CRT-0076` | The endpoint may send one reply before Draining. The prohibition on further sends applies even when the endpoint chooses silence. |
| 10.2.2-3 | `N2-P3-S1-R-0001`, `N2-P3-S2-R-0001` | `RFC9000-S10-2-2-P3-S1-R01`, `REQ-QUIC-CRT-0078` | Two separate decisions. Entering Draining from Closing is permitted. Taking the transition preserves the previous deadline. |
| 10.2.3-1 | `N3-P1-S3-R-0001`, `N3-P1-S4-R-0001` | `REQ-QUIC-RFC9000-S10P2P3-0001`, `REQ-QUIC-RFC9000-S10P2P3-0002`, `REQ-QUIC-RFC9000-S10P2P3-0008`, `REQ-QUIC-RFC9000-S10P2P3-0009` | Keep the confirmed 1-RTT rule separate from pre-confirmation fallback. Review the two pairs of overlapping local clauses before retirement. |
| 10.2.3-2.1 | `N3-P2-N1-S2-R-0001` | `REQ-QUIC-RFC9000-S10P2P3-0003` | Server recommendation is conditional on uncertainty about client Handshake keys. Test both levels while Initial is live. |
| 10.2.3-2.2 | — | — | Context on uncertain 0-RTT acceptance. An Initial packet can improve reachability. No guaranteed application-code delivery follows. |
| 10.2.3-2.3 | `N3-P2-N3-S1-R-0001`, `N3-P2-N3-S2-R-0001` | `REQ-QUIC-RFC9000-S10P2P3-0004`, `REQ-QUIC-RFC9000-S10P2P3-0005`, `REQ-QUIC-RFC9000-S10P2P3-0010` | Before confirmation, distinguish general dual-level advice from the additional server Initial recommendation. Apply key retirement first. |
| 10.2.3-3 | `N3-P3-S2-R-0001`, `N3-P3-S4-R-0001`, `N3-P3-S4-R-0002` | `RFC9000-S10-2-3-P3-S2-R01`, `REQ-QUIC-RFC9000-S10P2P3-0011`, `REQ-QUIC-RFC9000-S10P2P3-0012`, `REQ-QUIC-RFC9000-S10P2P3-0013` | Review the duplicate conversion clauses. Keep mandatory type conversion and reason clearing distinct from the recommended error code. |
| 10.2.3-4 | — | — | Permitted coalescing is governed by §12.2. It does not mandate packing all levels into one datagram. |
| 10.2.3-5 | `N3-P5-S6-R-0001` | `REQ-QUIC-RFC9000-S10P2P3-0007` | Discard of unauthenticated errors is permitted. Constrain the general immediate-close wording at 10.2-3 accordingly. |
| 10.2.3-6 | `N3-P6-S1-R-0001`, `N3-P6-S2-R-0001` | — | Manager-only within this comparison. An endpoint lacking state starts neither lifetime. Verify stateless response paths outside the connection actor. |
| 19.19-2 | — | `REQ-QUIC-RFC9000-S10P2-0007`, `REQ-QUIC-RFC9000-S10P2-0008` | Corroborates closure of outstanding streams. Local error representation is a product choice. |

## Proof boundaries

[VER-QUIC-CLOSE-0001](../../specs/verification/quic/VER-QUIC-CLOSE-0001.json)
covers three local obligations. For either endpoint initiating an application close,
observe both sides of two bidirectional streams. A direction already completed by FIN
keeps its successful result. The remaining directions close with the connection error.
The observer test checks the local application error separately. These tests do not
infer a per-stream RESET_STREAM frame or bound peer delivery time.

For a closing endpoint that takes the transition to Draining, measure the original
terminal deadline, the new phase entry time and the actual expiry independently.
Repeat peer close and verify that neither timer generation nor deadline changes.

[VER-QUIC-CLOSE-0002](../../specs/verification/quic/VER-QUIC-CLOSE-0002.json)
checks the phase at send handoff in the shard and inbox consumers. The local
policy selects one protected NO_ERROR packet after handshake confirmation when
the path and budget permit. An unconfirmed connection or a connection already
in Closing stays silent. Earlier unsent datagrams from the receive turn are
canceled, including path responses. Verify that even a failed handoff leaves
the connection in Draining. Local initiation of close has separate rules for
packet protection. Socket handoff cannot establish peer receipt.

[VER-QUIC-CLOSE-0003](../../specs/verification/quic/VER-QUIC-CLOSE-0003.json)
checks the address-specific rule during Closing. The RFC permits discarding
traffic from an unvalidated address. The runtime keeps one path fixed, even
on a port change or a return to a previous path. If no path exists, the first
attributed datagram establishes it. On an unvalidated retained path, count the
actual bytes sent, including the initial close and later replies, against three
times the bytes received there. A different path cannot supply credit or
trigger validation.

## Handshake and lifecycle boundaries

[VER-QUIC-CLOSE-0004](../../specs/verification/quic/VER-QUIC-CLOSE-0004.json)
connects the public cancellation contract and runtime ownership rules to
the narrower protocol decisions. The product IDs below use the `REQ-QUIC-`
prefix. They do not extend the scope of the corresponding Manager clauses.

| Product contract | What to observe |
| --- | --- |
| CRT-0021, CRT-0022, CRT-0103, CRT-0107 | Drive the TLS bridge with ordered fragments in both roles. Keep staging, commitment, transcript completion and confirmation distinct. A confirmed local close requires a protected 1-RTT packet. Suppress the send if it cannot be built. |
| CRT-0028, CRT-0029, CRT-0043 | Inspect pending candidates before the transition and the actual destination of any final send. On entry release migration records and deferred Handshake packets. Retain the reply path in Closing and drop it in Draining. Late TLS or validation events cannot replace the terminal outcome. |
| CRT-0101 | Compare the absolute deadline with three probe timeouts rounded up to ticks. An early notification must leave the timer armed. Transitioning to Draining preserves the deadline. |
| API-0008 | Check cancellation before and during pending work, the listener-owned callback token, the client handshake timeout and disposal. During terminal publication, optional accept returns no stream and public accept reports a QUIC error. Once a close has been submitted, cancellation only stops that caller's wait. |
| API-0020 | Separate rejection by a stopped host from a live dispatcher failure. An explicit close reports the rejection. Disposal still releases the connection and waits for any admitted work. |

The two local pairs 0001 and 0008, and 0002 and 0009 under
`REQ-QUIC-RFC9000-S10P2P3-` share their respective source clauses.
The shorter forms carry the version mappings. Preserve the longer forms'
context and separate tests when reviewing duplicates. Before confirmation
the additional lower protection level is optional under paragraph 1.
Check the conditional recommendations in paragraph 2 separately.

## Protection before confirmation

[Initial key lifetime](../../specs/requirements/quic/SPEC-QUIC-CRT-INITIAL.json)
and [the close tests](../../specs/verification/quic/VER-QUIC-CLOSE-0005.json)
connect paragraph 2 to [RFC 9001 §4.9.1](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.9.1).
Read Manager records `REQ-RFC9001-S4-N9-N1-P2-S2-R-0001`, `S2-R-0002` and
`S3-R-0001` (same prefix, version 1) together. The last record's prohibition
starts at a different event for each role.

- A client retires Initial when it sends its first Handshake packet. A blocked
  send leaves the keys live. With only Initial protection, use the destination
  and token for the current attempt, including after Retry.
- A server retires Initial when it first processes a Handshake packet successfully.
  Until then it can send both Initial and Handshake, including during recovery.
- An endpoint with no usable keys sends nothing. A close at Initial or Handshake
  converts application errors to transport errors and clears the reason. Check
  each protected datagram against the remaining path budget independently.
