# Changelog

## 1.2.2 — 2026-12-17

Patch release candidate (TQNM Lab decision D-025, as recorded on the decision
sheet on 2026-12-16: fix the supplied-object gap in a next patch; refuse
non-exact types at commit). Builds on 1.2.1. Handed in by the Claude seat for
independent rerun and review; not adopted until Rusty Williams McMurray merges it.

### Fixed

- commit() read the proposal, the trace and the authorization envelope as
  supplied, apart from the mutation (1.1.4) and the two history-position fields
  (1.2.1). A subclass of one of the three classes could answer digest() or
  signed_body() its own way, and a str/int subclass in a field could answer
  ==, != or < its own way. On 1.2.1 an approval signed for one change committed
  a different change (probe S1); expired, future-dated, wrong-scope and
  other-organism approvals committed (S2 to S5); a signed REFUSE became a commit
  (T1); and the T5 replay committed through an envelope subclass (T2). Commit
  now refuses a proposal, trace, envelope, evidence item or interpretation that
  is not exactly the engine's own class with exactly its declared fields, and
  any field that is not exactly the declared built-in type. It then works only
  on its own copies, built from one read of each field.
- A trace of the engine's own class with a digest attribute set on the instance
  committed although the authority had signed a different trace (U1). Refused.
- A reason argument that was not a string was stored in the record. A caller
  that edited it afterwards (for example a list) made verify_history() fail from
  then on (U4). The reason must now be a plain string.
- Evidence whose detector was a str subclass with its own hash passed the
  "model narration cannot create evidence" check (U5). Refused.
- The record's trace digest was computed from the caller's trace at the end of
  commit, so a trace changed after the binding check reached the record (U6).
  The record now holds the digest of the engine's own copy.
- Threat model, as for A3/A4 and D-012: caller-supplied Python objects reaching
  commit in the same process. Input that arrives as JSON text cannot carry them.

### Changed

- Outside the captured fields a harmless subclass is now refused too: for
  example a str subclass as nonce or reason, a float subclass as confidence, or
  an OrderedDict as interpretation output. The mutation (1.1.4) and the two
  position fields (1.2.1) are still captured, so a harmless subclass there still
  commits. Digests of plain data are unchanged.

### Added

- Twenty tests in tests/test_supplied_objects.py: 153 tests total.
- Five mutation targets (19 total): the 1.2.1 position capture, its envelope
  half, the supplied-object check, the exact-type test, and the engine-owned
  trace copy.
- The five 1.2.1 position-capture tests and fifteen of the new tests are mapped
  to claim groups (80 of 153 tests mapped).

## 1.2.1 — 2026-12-16

Patch release (TQNM Lab decision D-012, Rusty Williams McMurray: "yes" to the
seat recommendation, 2026-12-16). Builds on 1.2.0.

### Fixed

- The D-008 history-position check could be passed by proposal position fields
  (predecessor_sequence / predecessor_record_hash) that are int/str subclasses
  whose __eq__/__ne__ answer inconsistently: a held authorization issued at
  state A committed after A -> B -> A. Commit now captures the proposal's and
  the envelope's position fields once as built-in values (canonical JSON
  round-trip, as the mutation snapshot does) before any comparison, and refuses
  a position that is not a plain integer and a plain sha256 string.
  Threat model: caller-supplied Python objects reaching commit in the same
  process, as for probes A3/A4.

### Added

- Five tests in tests/test_position_capture.py: 133 tests total.

## 1.2.0 — 2026-12-15

Design change (TQNM Lab decision D-008, Rusty Williams McMurray: "Not intended;
redesign to bind auth to history position."). Builds on 1.1.4.

### Fixed

- A held, unused authorization no longer commits after the state moves on and is
  restored (A -> B -> A, probe T5). Commit refuses "authorization bound to a
  different history position".

### Changed (public API)

- MutationProposal and AuthorizationEnvelope gain predecessor_sequence and
  predecessor_record_hash (defaults -1 and "", which never match a live engine).
  Both are in the proposal digest and the signed envelope body.
- MinatoAuthority.issue copies the position from the proposal and signs schema
  minato/transition/v2. v1 envelopes are refused.
- New constants AUTHORIZATION_SCHEMA and GENESIS_RECORD_HASH.

### Added

- Seven tests in tests/test_history_binding.py: 128 tests total.
- Mutation M14 (history-position check removed): 14 mutation targets total.
- docs/DESIGN_HISTORY_BINDING.md; claim boundary updated.

## 1.1.4 — 2026-12-15

Patch release (TQNM Lab decision D-007, Rusty Williams McMurray: "Fix in patch release.").

### Fixed

- Commit captures the supplied mutation once as plain JSON data, inside the lock,
  before any check. The signed-digest check, apply_mutation and the policy fence
  read only that capture. A mapping that answers "op" differently on a later read
  can no longer write an organ entry (probe A3) or maturity (probe A4).
- A mutation that is not a plain JSON object is refused ("mutation must be plain
  JSON data" / "mutation must be a JSON object").

### Added

- Four mutation-snapshot regressions in tests/test_mapping_snapshot.py: 121 tests total.
- Mutation M13 (snapshot removed): 13 mutation targets total.

### Changed

- Version 1.1.4, release date 2026-12-15. The battery directory keeps its
  v1_1_3 name so paths stay stable.
- Receipt, validation record, root reports and both manifests regenerated.

### Also included since 1.1.3 (previously listed as Unreleased)

- Restore the official Business Source License 1.1 text in `LICENSE`. The
  Soulshine licensor and other parameters are unchanged. The alternative-
  licensing contact paragraph moved to `LICENSE.README`.
- README: add a "Where this applies" paragraph that names self-modifying and
  self-improving AI agents and the other names the rule goes by, and a
  "Related work and dates" section. Documentation only: no source, test,
  receipt or report file changed. `MANIFEST.sha256` updated for `README.md`
  and `CHANGELOG.md`.

## 1.1.3 — 2026-09-03

Security patch release following the submitted v1.1.2 packages. Archive paths,
package metadata, documentation, and the new receipt identify v1.1.3. Submitted
v1.1.2 bytes are archived under history with their original 111-test receipt.

### Fixed

- Reject custom byte conversion and mutable artifact buffers at the boundary.
- Capture exact bytes and plain-string metadata before enforcing digest binding.
- Use data-only eligibility; never invoke the supplied artifact verify method.
- Apply the same snapshot validation to standalone eligibility and base verification.
- Require plain bytes at the artifact factory instead of coercing supplied values.

### Added

- Six artifact snapshot regressions: 117 tests total.
- Three bounded mutations: 12 mutation targets total.
- Earlier review probes, release provenance, and package manifest verification.

### Documentation

- Complete README, AUTHORS, test plan, claim boundary, and verification instructions.
- Regenerate the active receipt and validation record for the v1.1.3 bytes.
- Retain the supplied LICENSE and NOTICE exactly.


## 1.1.2 — 2026-09-02

Addresses the v1.1.1 review findings.

### Fixed

- Commit no longer trusts `OrganArtifact.verify()`. The engine hashes
  `artifact.content` and compares that digest to the signed mutation digest
  and the declared digest. A subclass that returns `True` from `verify()`
  cannot substitute different bytes.
- Personality is scanned recursively, including nested dicts and lists, for
  keys that NFKC-casefold to `organs` or `maturity`.
  `personality.preferences.organs` and list-embedded lookalikes are refused.

### Added

- Four review-gap regressions.
- `LICENSE` (Business Source License 1.1) and `NOTICE`.

### Preserved

- `POLICY_VERSION` remains `LIVING-SCS-POLICY-V1.1`.
- v1.1 and v1.1.1 tests remain and must still pass.

## 1.1.1 — 2026-09-02

Tightening revision. Sealed v1.1.0 source and receipt stay historical.

### Fixed

- Refuse signed `set` writes that are not under exact `personality`.
- Treat NFKC-casefold aliases of `organs` and `maturity` as protected roots
  (`Organs`, `ORGANS`, `Maturity`).
- Refuse unknown top-level roots (`capabilities`, homoglyph `orgаns`, policy
  label rewrites).
- Refuse `personality.organs` and personality dicts that shadow inventory.
- Validate resulting-state shape: only `maturity`, `personality`, `organs`,
  `policy`.

### Added

- 7 `StateSchemaTests` regressions (107 tests total).
- Claim-matrix bindings for the new schema tests.

### Unchanged

- Policy identifier `LIVING-SCS-POLICY-V1.1`
- Constructor authority pins
- `commit(..., artifact=)` import enforcement
- Living-AI-BOM 0.2 snapshot sequences
- Nine mutation targets in `tools/check_mutations.py`

## 1.1.0 — 2026-09-02

See the v1.1.0 repository. That release added commit-time import enforcement,
authority pins, and temporal BOM sequences (100 tests).
