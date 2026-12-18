# Release record — v1.2.2 / 2026-12-17 (candidate)

The TQNM Lab decision sheet records for D-025 (2026-12-16): fix the
supplied-object gap in a next patch; refuse non-exact types at commit. The
review of PRs #2 to #4 the same day showed that on v1.2.1 commit still read the
supplied proposal, trace and envelope as given: an approval signed for one
change committed another, and a signed REFUSE became a commit, when the envelope
handed to commit was a hostile Python object in the same process. This candidate
was handed in by the Claude seat on 2026-12-17 for an independent TQNM Lab rerun
and review. It is not adopted until Rusty Williams McMurray merges it.

## Changes

- Commit refuses a proposal, trace, envelope, evidence item or interpretation
  that is not exactly the engine's own class with exactly the declared fields
  and built-in types, and requires a plain-string reason. It then works only on
  engine-owned copies.
- Twenty supplied-object tests (153 tests). Mutation targets: 19 (five new,
  including one for the v1.2.1 position capture and one for its envelope half).
- The v1.2.1 position-capture tests are now mapped to MINATO-BINDING.
- Version 1.2.2 (patch). One contract change: harmless subclasses outside the
  captured fields are refused. Receipt, validation record, reports and manifests
  regenerated.

# Release record — v1.2.1 / 2026-12-16

Rusty Williams McMurray decided on 2026-12-16 (TQNM Lab decision D-012): "yes"
to the seat recommendation to extend the D-007 plain-data capture to the
proposal/envelope position fields and add a regression. The TQNM Lab probe the
same day showed that on v1.2.0 a held authorization issued at state A committed
after A -> B -> A when the proposal's position fields were int/str subclasses
whose comparisons answer inconsistently.

## Changes

- Commit captures the proposal's and envelope's position fields once as
  built-in values before comparing them; a non-plain position is refused.
- Five position-capture tests (133 tests). Mutation targets unchanged (14).
- Version 1.2.1 (patch: no public API change); receipt, validation record,
  reports and manifests regenerated.

# Release record — v1.2.0 / 2026-12-15

Rusty Williams McMurray decided on 2026-12-15 (TQNM Lab decision D-008): "Not
intended; redesign to bind auth to history position." Probe T5 showed that an
unused authorization survived A -> B -> A and still committed.

## Changes

- Proposals and authorization envelopes carry the history position at issuance
  (record count and last record hash); commit refuses unless both equal the live
  head. Envelope schema minato/transition/v2.
- Seven history-binding tests (128 tests) and mutation M14 (14 targets).
- Version 1.2.0 (minor: public dataclass fields and signed body changed);
  receipt, validation record, reports and manifests regenerated.
- Design note: docs/DESIGN_HISTORY_BINDING.md.

# Release record — v1.1.4 / 2026-12-15

Rusty Williams McMurray decided on 2026-12-15 (TQNM Lab decision D-007): "Fix in
patch release." The defect was found by the Claude seat's negative tests drawn from
the misuse catalog in draft-das-governed-ai-evaluator-authority-00 and rerun by
TQNM Lab: a mapping that answers differently on a second read (probes A3, A4)
passed the organ/maturity fence.

## Changes

- Commit captures the supplied mutation once as plain JSON data; the digest
  check, apply step and policy fence read only that capture.
- Non-JSON or non-object mutations are refused before any state change.
- Four regressions (121 tests) and mutation M13 (snapshot removed; 13 targets).
- Version 1.1.4; receipt, validation record, reports and manifests regenerated.

The battery directory keeps its v1_1_3 name. Implementation and local
verification by Grok Bot (TQNM Lab) from the Claude seat's candidate patch.

# Release record — v1.1.3 / 2026-09-03

Rusty Williams McMurray requested completion of two uploaded packages. Their ZIP
bytes and internal file contents were identical. Both outputs contain the same
v1.1.3 source; the Grok filename is retained as a requested file label.

## Changes

- Capture a trusted artifact snapshot with exact bytes content and plain-string metadata.
- Hash the captured bytes directly; avoid caller-defined byte conversion.
- Remove supplied artifact verification from both commit and helper eligibility.
- Align factory and built-in verification with the strict byte-content contract.
- Add six behavioral regressions and three mutation targets.
- Update README, AUTHORS, verification, claim-boundary, and test-plan text.
- Preserve LICENSE and NOTICE byte-for-byte.
- Preserve the submitted ZIP and identify the completed source with its own receipt.
- Include earlier review probes and a root source/documentation manifest.

The release version is 1.1.3 because these security changes extend the reviewed
111-test v1.1.2 package. The archive folders, source directory, package metadata,
and execution receipt all use v1.1.3. The validated suite has 117 tests. Actual result digests are recorded in VALIDATION.md.

The prior review's byte-conversion case now refuses the mismatched artifact.
The normal import control still commits. The prior nested-shadow and verifier
override cases also pass their expected refusal checks.

Implementation and local verification were assisted by ChatGPT (OpenAI) Grok XAi, And Anthropic Claude.
This release is a bounded repair of the reference implementation; deployment
assumptions remain documented in CLAIM_BOUNDARY.md.
