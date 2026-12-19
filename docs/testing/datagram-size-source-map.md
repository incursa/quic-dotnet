# QUIC datagram size and path feedback

Use [RFC 9000 §14](https://www.rfc-editor.org/rfc/rfc9000.html#section-14) with
[the transport requirements](../../specs/requirements/quic/SPEC-QUIC-RFC9000.json).
The RFC column gives a section and paragraph. A SpecAttest identity pins the
source interpretation used by the repository. Check the actor, condition and
normative strength before changing either side of a link. The test references
in the local requirement identify the exercised behavior.

| RFC paragraph | What to verify | SpecAttest requirement and version | Repository requirement |
| --- | --- | --- | --- |
| 14-2 | Minimum usable path size | `REQ-RFC9000-S14-P2-S2-R-0001` v2 | `REQ-QUIC-RFC9000-0856` |
| 14-7 | Prevent IP fragmentation | `REQ-RFC9000-S14-P7-S1-R-0001` v2 | `REQ-QUIC-RFC9000-0857` |
| 14-7 | Request IPv4 DF where available | `REQ-RFC9000-S14-P7-S2-R-0001` v1 | `REQ-QUIC-RFC9000-S14-0008` |
| 14-8 | Keep a connection on a size mismatch | `REQ-RFC9000-S14-P8-S4-R-0001` v2 | `REQ-QUIC-RFC9000-S14-0010` |
| 14-8 | Permit discarding a datagram on a size mismatch | `REQ-RFC9000-S14-P8-S4-R-0002` v1 | `REQ-QUIC-RFC9000-S14-0011` |
| 14.1-1 | Client expansion of every Initial datagram | `REQ-RFC9000-S14-N1-P1-S1-R-0001` v1 | `RFC9000-S14-1-P1-S1-R01` |
| 14.1-1 | Server expansion for ack-eliciting Initials | `REQ-RFC9000-S14-N1-P1-S3-R-0001` v1 | `RFC9000-S14-1-P1-S3-R01` |
| 14.1-3 | Larger Initials under the path and peer limits | `REQ-RFC9000-S14-N1-P3-S1-R-0001` v1 | `RFC9000-S14-1-P3-S1-R01` |
| 14.1-4 | Server discard below the Initial minimum | `REQ-RFC9000-S14-N1-P4-S1-R-0001` v1 | `RFC9000-S14-1-P4-S1-R01` |
| 14.1-4 | Server option to signal a protocol violation | `REQ-RFC9000-S14-N1-P4-S2-R-0001` v1 | `RFC9000-S14-1-P4-S2-R01` |
| 14.1-5 | Server amplification limit before validation | `REQ-RFC9000-S14-N1-P5-S1-R-0001` v1 | `RFC9000-S14-1-P5-S1-R01` |
| 14.2-2 | Discover support for a desired size | `REQ-RFC9000-S14-N2-P2-S1-R-0001` v1 | `RFC9000-S14-2-P2-S1-R01` |
| 14.2-2 | Conservative sends without discovery | `REQ-RFC9000-S14-N2-P2-S2-R-0001` v2 | `RFC9000-S14-2-P2-S2-R01` |
| 14.2-3 | Fit ordinary traffic to the current ceiling | `REQ-RFC9000-S14-N2-P3-S2-R-0001` v1 | `REQ-QUIC-RFC9000-S14P2-0006` |
| 14.2-4 | Stop ordinary traffic below the floor | `REQ-RFC9000-S14-N2-P4-S1-R-0001` v1 | `RFC9000-S14-2-P4-S1-R01` |
| 14.2-4 | Termination when no alternative path exists | `REQ-RFC9000-S14-N2-P4-S2-R-0001` v1 | `RFC9000-S14-2-P4-S2-R01` |
| 14.2-5 | Track size per address pair | `REQ-RFC9000-S14-N2-P5-S2-R-0001` v1 | `RFC9000-S14-2-P5-S2-R01` |
| 14.2-6 | Allow extra overhead | `REQ-RFC9000-S14-N2-P6-S1-R-0001` v1 | `RFC9000-S14-2-P6-S1-R01` |
| 14.2.1-2 | Ignore reductions below the QUIC floor | `REQ-RFC9000-S14-N2-N1-P2-S1-R-0001` v1 | `RFC9000-S14-2-1-P2-S1-R01` |
| 14.2.1-4 | Validate feedback used by PMTUD | `REQ-RFC9000-S14-N2-N1-P4-S1-R-0001` v1 | `RFC9000-S14-2-1-P4-S1-R01` |
| 14.2.1-4 | Associate the quote with its connection | `REQ-RFC9000-S14-N2-N1-P4-S2-R-0001` v1 | `RFC9000-S14-2-1-P4-S2-R01` |
| 14.2.1-4 | Check the endpoint pair and available connection IDs | `REQ-RFC9000-S14-N2-N1-P4-S3-R-0001` v1 | `RFC9000-S14-2-1-P4-S3-R01` |
| 14.2.1-4 | Ignore a failed validation | `REQ-RFC9000-S14-N2-N1-P4-S4-R-0001` v1 | `RFC9000-S14-2-1-P4-S4-R01` |
| 14.2.1-5 | Never raise the ceiling from ICMP | `REQ-RFC9000-S14-N2-N1-P5-S1-R-0001` v1 | `RFC9000-S14-2-1-P5-S1-R01` |
| 14.2.1-5 | Apply a reduction provisionally | `REQ-RFC9000-S14-N2-N1-P5-S2-R-0001` v1 | `RFC9000-S14-2-1-P5-S2-R01` |
| 14.3-2 | Select an initial base size | `REQ-RFC9000-S14-N3-P2-S1-R-0001` v1 | `RFC9000-S14-3-P2-S1-R01` |
| 14.3-3 | Track DPLPMTUD state by address pair | `REQ-RFC9000-S14-N3-P3-S1-R-0001` v1 | `RFC9000-S14-3-P3-S1-R01` |
| 14.3.2-1 | No periodic confirmation in SEARCH_COMPLETE | `REQ-RFC9000-S14-N3-N2-P1-S1-R-0001` v1 | `REQ-QUIC-RFC9000-S14P3P2-0001` |
| 14.3.3-1 | Check Packet Too Big reports before use | `REQ-RFC9000-S14-N3-N3-P1-S1-R-0001` v1 | `REQ-QUIC-RFC9000-S14P3P3-0001` |
| 14.4-2 | Exclude discovery probe loss from congestion response | `REQ-RFC9000-S14-N4-P2-S2-R-0001` v2 | `RFC9000-S14-4-P2-S2-R01` |

## How to interpret the boundary tests

* Count UDP payload bytes, including every QUIC header, protected payload and
  padding byte. Exclude UDP and IP headers. Route limits apply to the sum of the
  coalesced packets. A single received length cannot establish the return path's
  capacity. Enforce the peer's [advertised limit](https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2)
  independently of the path ceiling, including during discovery.
* The 1,200-byte minimum describes path capability. Ordinary short datagrams
  are allowed. For a receive-size mismatch, check both the disposition of the
  datagram and continued use of the route. In the [server Initial case](https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1),
  discard the undersized Initial and check the separate permission to close
  with `PROTOCOL_VIOLATION`. A valid first packet can survive an invalid later
  member under [§12.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.2).
  The budget for expanding a PATH_CHALLENGE comes from [§8.2.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.2.1).
* Distinguish the initial base size, a successful probe and recovery after a
  reduction. [§14.3.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-14.3.1)
  allows entry into BASE after the handshake. A confirmed path has no periodic confirmation
  timer under [§14.3.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-14.3.2).
  After a reduction the [upward search policy](../../specs/requirements/quic/SPEC-QUIC-CRT-PATH-RAISE.json)
  permits a later attempt on fresh stream progress. Exercise these timers
  separately from recovery probes.
* For [quoted feedback](../../specs/requirements/quic/SPEC-QUIC-CRT-PATH-FEEDBACK.json)
  use the complete local and remote address and port pair, the active path
  lifetime and the visible outgoing connection IDs. A short header's low five
  bits are [protected](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4.1).
  Their values cannot establish whether the original flags were valid.
  The implementation declines to act when the quote provides no usable ID.
  Matching associates a quote with a connection. It cannot authenticate ICMP.
  These tests supply feedback to the connection owner and make no assumption
  about raw ICMP delivery by the operating system.
* The long-header prefix in [§14.4.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-14.4.1)
  illustrates a routing option. It imposes no universal probe format.

## Related repository rules

The following identities preserve definitions, cross-references and local
implementation choices. Their strength applies to the implementation. They
do not introduce extra source clauses in §14.

| Local requirement | Interpretation |
| --- | --- |
| `REQ-QUIC-RFC9000-0851` | UDP datagrams may carry multiple QUIC packets |
| `REQ-QUIC-RFC9000-S14-0002` | Count complete QUIC packets at the UDP boundary |
| `REQ-QUIC-RFC9000-S14-0003` | Express the path ceiling in UDP payload bytes |
| `REQ-QUIC-RFC9000-S14-0005` | Discover a path ceiling above the minimum |
| `REQ-QUIC-RFC9000-S14-0006` | Bound outgoing datagrams by the known peer limit |
| `REQ-QUIC-RFC9000-S14-0009` | Keep observed datagram sizes separate from path capacity |
| `REQ-QUIC-RFC9000-S14P1-0002` | Keep a complete Initial separate from an invalid trailing packet |
| `REQ-QUIC-RFC9000-S14P1-0004` | Exercise the minimum path size within the validation budget |
| `REQ-QUIC-RFC9000-S14P2-0001` | Compose the UDP payload from complete QUIC packets |
| `REQ-QUIC-RFC9000-S14P2-0002` | Use the current ceiling for ordinary traffic |
| `REQ-QUIC-RFC9000-S14P2-0005` | Distinguish upward probes from ordinary datagrams |
| `REQ-QUIC-RFC9000-S14P3-0001` | Use acknowledgment or loss to resolve a PMTU probe |
| `REQ-QUIC-RFC9000-S14P3-0002` | Include padding in the discovery probe size |
| `REQ-QUIC-RFC9000-S14P4-0001` | Request acknowledgment of discovery probes |

Keep the [size tests](../../specs/verification/quic/VER-QUIC-DATAGRAM-SIZE-0001.json)
and the [feedback tests](../../specs/verification/quic/VER-QUIC-PATH-FEEDBACK-0001.json)
separate. An accepted size report can cancel an obsolete probe. A rejected one
must preserve that probe, its deadline and the established ceiling.
