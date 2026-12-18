# Claim-facing test plan — v1.2.2 — 2026-12-17

The active suite contains 153 tests: the submitted 111, six artifact snapshot
regressions (v1.1.3), four mutation snapshot regressions (v1.1.4), seven
history-position binding tests (v1.2.0), five position-capture tests (v1.2.1),
and twenty supplied-object tests (v1.2.2). The
original ten claim groups are retained. The v1.1.3 tests and the v1.1.4 A3/A4
tests are mapped to MATURITY-IMPORT; the v1.1.4 signed-value test is mapped to
MINATO-BINDING. Of the v1.2.0 tests, the T5 and envelope-position tests are mapped
to MINATO-BINDING and the restore-then-fresh test to CAUSAL-LINEAGE. From v1.2.2
the five v1.2.1 position-capture tests are mapped to MINATO-BINDING. Of the
v1.2.2 tests, S1 to S5, T2, T3b, U3 and the envelope-position test are mapped to
MINATO-BINDING; T1 and U2 to INV-6; U5 to INV-2; U1, U4 and U6 to INV-5. Five
v1.2.2 tests back no claim group.

## Mutation snapshot (v1.1.4, D-007)

- A3: a signed generic set whose mapping answers op differently on a later read
  cannot write an organ entry.
- A4: the same trick cannot write maturity.
- A mapping that scripts a different value on read cannot change what lands;
  the signed value is applied.
- A mutation that is not plain JSON data is refused before any state change.

## History-position binding (v1.2.0, D-008)

- T5: an unused, unexpired authorization issued at state A is refused after
  A -> B -> A, although the state digest matches again.
- Freshly issued authorizations still commit, one per step, across a chain.
- After an authorized restore, an authorization issued at the new head commits.
- A refused attempt does not move the history position.
- Proposals and envelopes carry the live head (record count, last record hash).
- An envelope whose signed position differs from the proposal is refused; an
  unsigned edit of the position breaks the signature.
- A proposal built without a position fails closed.

## Position capture (v1.2.1, D-012)

- After A -> B -> A, a held authorization whose proposal position fields are
  always-equal int/str subclasses is refused; the same with the subclasses on
  both the proposal and the envelope.
- A stateful subclass that answers honestly on its first comparison and "equal"
  afterwards is refused.
- Always-equal subclasses on the envelope only are refused.
- Plain int/str subclasses at the current position still commit.

## Supplied objects (v1.2.2, D-025)

- S1: an approval signed for one change cannot be spent on a different change
  through envelope fields that answer "equal".
- S2 to S5: an expired, a future-dated, a wrong-scope and another organism's
  approval are refused when the field that would expose them is a subclass.
- T1: a signed REFUSE cannot become a commit through an envelope subclass whose
  signed_body() recites it. T2: the T5 replay is refused through the same kind
  of subclass. T3b: a proposal subclass whose digest() names another proposal
  is refused.
- U1 to U3: a trace, envelope or proposal of the engine's own class with a
  digest or signed_body attribute set on the instance is refused.
- U4: the reason must be a plain string, so a caller cannot later edit what a
  record holds. U5: a detector that is a str subclass cannot hide model
  narration. U6: a trace changed while commit runs does not reach the record.
- An envelope the authority signed for another history position is refused
  when its position fields answer "equal" (the envelope half of the v1.2.1 capture).
- Plain objects still commit with unchanged digests, including evidence values
  with integer keys and tuples. Harmless subclasses still commit in the three
  captured fields and are refused everywhere else.
- Evidence items and the interpretation must be the engine's own classes, and
  the field table must name every field of the five supplied classes.

## Artifact boundary

- A byte subclass returning approved data from __bytes__ cannot substitute a different buffer.
- Byte subclasses are refused even when their raw buffer matches the signed content.
- Neither commit nor the eligibility helper calls a supplied verify method.
- A lying verification method cannot make the policy helper accept mismatched content.
- The artifact factory rejects custom byte conversion without calling it.
- Mutable byte buffers are refused; a failed import leaves state and history unchanged.

Existing regressions continue to cover exact signed metadata, substituted bytes,
missing content, live maturity checks, and successful authorized imports.

## State and authority

Existing tests cover recursive protected names, alias roots, exact external
bindings, replay/expiry, authority pins, persistence failures, rollback, and
sequence-based temporal BOM exports.

## Supplementary checks

Nineteen bounded mutations include the original nine plus restoration of unsafe
byte conversion, delegation to supplied artifact verification, removal of
the recursive protected-name scan, (v1.1.4) removal of the mutation snapshot, (v1.2.0) removal of the
history-position check, and (v1.2.2) removal of the position capture, removal of its envelope half,
removal of the supplied-object check, weakening of the exact-type test to isinstance, and keeping the
caller's trace instead of the engine's copy. Each must trigger its named failing test.
The tool treats named FAIL and ERROR outcomes as caught.

The six original reviewer probes and the three byte-conversion cases also run
against the completed source. These tests are bounded executable checks; the
suite is not a formal proof or production certification.
