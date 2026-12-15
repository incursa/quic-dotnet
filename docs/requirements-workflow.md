---
title: "Requirements And Quality Workflow"
---

# Requirements And Quality Workflow

This guide captures the expected order for RFC-derived QUIC work in `Incursa.Quic`. Canonical behavior still lives in the owning requirement and verification artifacts.

## Order Of Operations

1. Capture source material.
   - Record the RFC section, extracted behavior, open questions, and any interoperability or wire-format concern.
   - If a rule is unclear, add it to [`../specs/requirements/quic/REQUIREMENT-GAPS.md`](../specs/requirements/quic/REQUIREMENT-GAPS.md) before implementation.
   - If a requirement family already has a migration crosswalk, check the derived live-to-staged report and retired-ID ledger before renaming references.
2. Draft the smallest stable requirement slice.
   - Keep each spec narrow and grouped by stable technical concern.
   - Keep normative statements separate from notes, examples, and rationale.
3. Add architecture only after the requirement slice is stable enough to design against.
4. Add work items after the requirement and design shape are clear.
5. Add verification artifacts before implementation reaches review.
6. Implement code, tests, fuzzing, and benchmarks in the same slice when they affect the same behavior.
7. Revisit gaps whenever implementation uncovers new edge cases.
8. Remove a gap-ledger entry once the owning requirement, architecture, work item, and verification artifacts carry the closed evidence.

## Quality Expectations

- Positive tests prove expected behavior on valid inputs.
- Negative tests cover malformed, truncated, out-of-range, unsupported, and forbidden inputs.
- Fuzz or property tests should target untrusted input paths, length handling, state machines, and any parser that accepts attacker-controlled bytes.
- Benchmarks should cover parsing, serialization, encoding, decoding, and other allocation-sensitive or throughput-sensitive code paths.
- Add regression tests for every bug found during implementation or fuzzing.
- Requirement-backed proofs should live in `tests/Incursa.Quic.Tests/RequirementHomes/<RFC>/REQ-....cs` files. Keep those files narrow and requirement-specific.

## Canonical Paths

- Requirements: [`../specs/requirements/quic/README.md`](../specs/requirements/quic/README.md)
- Architecture: [`../specs/architecture/quic/README.md`](../specs/architecture/quic/README.md)
- Work items: [`../specs/work-items/quic/README.md`](../specs/work-items/quic/README.md)
- Verification: [`../specs/verification/quic/README.md`](../specs/verification/quic/README.md)
- Generated outputs: [`../specs/generated/README.md`](../specs/generated/README.md)

Canonical artifacts in those families are authored as sibling `.json` files.

## Local Validation During RFC Migration

`scripts/Validate-SpecTraceJson.ps1` uses the repo-local
[`model/model.schema.json`](../model/model.schema.json) by default. Its existing
RFC candidate-ID compatibility branch accepts nested numeric paragraph
components such as `RFC9298-S2-P4-2-R01`, matching the coverage-triage reader.
This keeps historical candidate references readable while requirements are
reconciled with SpecTrace Manager; syntax acceptance does not approve a mapping,
change a statement, or carry verification to a Manager identity.

CI checks the local schema and validates the complete canonical graph. Run
both checks locally after changing requirements or trace links. Workbench
uses a separate embedded schema that can reject RFC candidate IDs and
coverage fields during migration.

```powershell
pwsh -NoProfile -File scripts/spec-trace/Test-SpecTraceCandidateIdCompatibility.ps1
pwsh -NoProfile -File scripts/Validate-SpecTraceJson.ps1 -Profiles core
```

The compatibility check covers current and legacy IDs, malformed candidates, and the existing
normative-clause rules. The local compatibility branch does not change the
public SpecTrace standard or the Manager schema.

Coverage triage's `trace_clean` label concerns test coverage and source test
references. It does not replace the schema and artifact-link checks in the
`core`, `traceable`, and `auditable` validation profiles.
