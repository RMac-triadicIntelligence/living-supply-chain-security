# Living Supply-Chain Security v1.2.2

**Release date: 2026-12-17**

An executable reference for an enforcement layer around systems that update
their own state, configuration, or capability inventory.

**The rule:** a system may propose a change. Commitment requires an external
signed authorization bound to that exact transition.

**Where this applies.** Any system that updates its own state, configuration,
or capability inventory, including self-modifying and self-improving AI
agents. The same property is discussed under other names: external
authorization, non-self-authorization, propose ≠ authorize, and separation of
proposal from approval.

v1.2.2 is a patch release candidate on v1.2.1 (TQNM Lab decision D-025). Commit
refuses a proposal, trace or authorization envelope that is not exactly the
engine's own class carrying exactly the declared built-in types, and then works
only on its own copies, so a subclass that answers digest(), signed_body() or a
comparison its own way can no longer show the signature one thing and the
checks another. It records its own 153-test execution receipt.

v1.2.1 was a patch release on v1.2.0 (TQNM Lab decision D-012). It captures the
history-position fields of the proposal and the authorization envelope once as
built-in values before commit compares them, so a position field that is an
int/str subclass with inconsistent comparisons cannot pass the history-position
check. It recorded a 133-test receipt.

v1.2.0 added history-position binding (TQNM Lab decision D-008): every proposal
and authorization carries the record count and last record hash at issuance,
and commit refuses unless both equal the live head, so a held authorization
cannot be replayed after the state is restored (probe T5). The signed envelope
schema is now minato/transition/v2; see docs/DESIGN_HISTORY_BINDING.md. It
recorded a 128-test receipt.

v1.1.4 was a patch release on v1.1.3. It closes the mapping re-read bypass found
by the TQNM Lab Das-catalog probes A3/A4: commit now captures the supplied
mutation once as plain JSON data, and the digest check, apply step and policy
fence read only that capture. It recorded a 121-test receipt.
v1.1.3 was the security patch release following the reviewed v1.1.2; it closed
the custom-byte-conversion bypass.
The submitted v1.1.2 ZIP and its 111-test receipt are preserved byte-for-byte
under history/submitted-v1.1.2.zip.

## Security changes

- Refuse supplied objects that are not exactly the engine's own types, and work on engine-owned copies (v1.2.2).
- Capture the history-position fields as built-in values before comparing them (v1.2.1).
- Bind each authorization to its exact history position (v1.2.0).
- Capture the supplied mutation once as plain JSON data inside the boundary (v1.1.4).
- Capture immutable artifact data and hash plain bytes inside the enforcement boundary.
- Refuse bytes subclasses and mutable buffers without invoking conversion hooks.
- Check import eligibility from validated data without calling supplied verify methods.
- Recursively refuse organs/maturity aliases in personality mappings and lists.
- Preserve configured authority pins, exact signed bindings, and temporal BOM history.

Artifact content must have the exact built-in bytes type. Artifact metadata
must contain non-empty plain strings. The factory follows the same content
type contract. Actual module storage and loading belong to a deployment adapter.

## Verify

Tested with Python 3.12.13 and cryptography 46.0.0.

~~~bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r src/living_supply_chain_security_battery_v1_1_3/requirements.txt
python tools/verify_manifest.py
python src/living_supply_chain_security_battery_v1_1_3/run_all.py
python tools/check_mutations.py
python tools/review_probes_v1_1_1.py .
python tools/review_probe_byte_conversion.py .
~~~

Expected results: 153/153 battery tests; 10/10 mapped groups; 19/19 mutation
checks caught with baseline_unchanged true; 6/6 previous review probes;
3/3 byte-conversion probe expectations met. All commands exit 0.

**Claim coverage.** The claim-test matrix binds 80 of the 153 tests to the ten
claim groups (81 matrix entries; one test backs two groups). The remaining 73 are regression and internal-consistency tests
that back no stated claim. They are not defects and they are not evidence for
any claim group. To evaluate a specific property, read the tests the matrix
names for it rather than the suite total.

Package metadata and the current receipt identify v1.2.2. The battery directory
keeps its v1_1_3 name so that paths, tools and earlier reviews stay stable. Historical v1.1.2 references identify the retained predecessor.

## Package contents

| Path | Purpose |
|---|---|
| src/living_supply_chain_security_battery_v1_1_3/ | Engine, tests, matrix, runner, battery manifest |
| tools/ | Mutation checks, manifest verification, prior review probes |
| docs/ | Verification, claim boundary, release and validation records |
| reports/ | Recorded supplementary verification results |
| history/ | Submitted v1.1.2 archive and its provenance |
| MANIFEST.sha256 | Package source/documentation hashes |
| LICENSE and NOTICE | Supplied license terms and attribution |

The root manifest excludes generated reports and local interpreter caches;
rerunning validation may refresh report timestamps. Its source and documentation
hashes remain verifiable after a normal rerun.

See docs/CLAIM_BOUNDARY.md for the tested API and deployment assumptions.
A PASS is executable evidence for named cases, not production certification.

## Related work and dates

- 2026-01-13: the principle is stated in the TQNM paper in
  [triadic-quantum-nonlinear-memory](https://github.com/RMac-triadicIntelligence/triadic-quantum-nonlinear-memory)
  (`paper.txt`, unchanged since that day): "automation may recommend, never
  authorize", and "a refusal to allow any component to self-authorize closure".
- 2026-07-05: the original battery, v1, was frozen. `AUTHORS.md` has recorded
  that date since this repository's first day. That package is not published
  here.
- 2026-09-03: this repository was first published. Its first commits, like the
  January commit above, were made through GitHub's web interface and carry
  GitHub's own signature and timestamp.

Related work by others, by date of first posting:

- 2026-07-14: Yang, "Self-Aware Recursively Self-Improving Agents for Personal
  Singularity", arXiv:2607.12254.
- 2026-07-30: Zhao and Zhao, "Code Is the Body: Agent-Owned Software Bodies
  for Recursive Evolution and Descent" (OurArk), arXiv:2607.28691.
- 2026-09-29: Zhu and Wang, "Authorization for Self-Modifying AI Agent
  Populations: Conserving Authority across Replacement, Forking, and
  Rollback", arXiv:2610.00347.

This work was developed independently of all three.

## License

Business Source License 1.1. Non-production use is free — clone it, run the
battery, reproduce the receipt, disable an enforcement line and watch it go red.
All of that is permitted and encouraged, because a security claim you cannot
check is worth nothing.

Production use requires a commercial license from the Licensor. On 2030-09-02
this work converts to the Apache License, Version 2.0.

See `LICENSE`, `NOTICE`, and `ABOUT_SOULSHINE.md`. There are no per-file license
headers: they would change hashes covered by `MANIFEST.sha256` and invalidate
the reproduction record.

Architecture, governing invariants, and paper: **Rusty Williams McMurray**.
All rights held by **Soulshine**, a 501(c)(3) nonprofit (Tulsa, Oklahoma).

