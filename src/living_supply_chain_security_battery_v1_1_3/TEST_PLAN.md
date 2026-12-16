# Claim-facing test plan — v1.1.4 — 2026-12-15

The active suite contains 121 tests: the submitted 111, six artifact snapshot
regressions (v1.1.3), and four mutation snapshot regressions (v1.1.4). The
original ten claim groups are retained. The v1.1.3 tests and the v1.1.4 A3/A4
tests are mapped to MATURITY-IMPORT; the v1.1.4 signed-value test is mapped to
MINATO-BINDING.

## Mutation snapshot (v1.1.4, D-007)

- A3: a signed generic set whose mapping answers op differently on a later read
  cannot write an organ entry.
- A4: the same trick cannot write maturity.
- A mapping that scripts a different value on read cannot change what lands;
  the signed value is applied.
- A mutation that is not plain JSON data is refused before any state change.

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

Thirteen bounded mutations include the original nine plus restoration of unsafe
byte conversion, delegation to supplied artifact verification, removal of
the recursive protected-name scan, and (v1.1.4) removal of the mutation snapshot. Each must trigger its named failing test.
The tool treats named FAIL and ERROR outcomes as caught.

The six original reviewer probes and the three byte-conversion cases also run
against the completed source. These tests are bounded executable checks; the
suite is not a formal proof or production certification.
