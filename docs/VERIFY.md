# Verification — v1.2.2 — 2026-12-17

From the package root, use Python 3.12 with the battery's requirements installed:

~~~bash
python tools/verify_manifest.py
python src/living_supply_chain_security_battery_v1_1_3/run_all.py
python tools/check_mutations.py
python tools/review_probes_v1_1_1.py .
python tools/review_probe_byte_conversion.py .
~~~

Expected battery summary:

~~~text
RELEASE DATE: 2026-12-17
VERDICT: PASS
TESTS: 153  PASS: 153  FAIL: 0  ERROR: 0  SKIP: 0
CLAIMS: 10  CLAIMS PASS: 10  MATRIX MISSING: 0
~~~

The mutation tool must report PASS, baseline_unchanged true, and nineteen caught
mutations. The earlier review suite must report six passes. The byte-conversion
probe must report three cases and three expectations met. All exit codes are 0.

The review assertions are retained from the earlier reviews, with package paths
updated for v1.1.3. References to historical failing outcomes describe old source. The current
expected outcomes are those above.

The authoritative current receipt and supplementary results are summarized in
VALIDATION.md. Source changes require a new receipt. The release_version field
distinguishes v1.2.2 from v1.2.1, v1.2.0, v1.1.4, v1.1.3 and from the submitted v1.1.2 package; the
battery identifier keeps its v1_1_3 directory name.

The root manifest covers source, documentation, licenses, the battery manifest,
and the preserved historical archive. Generated reports and caches are excluded.
After intentional source edits, rerun the battery, update the validation record,
and regenerate the root manifest with python tools/verify_manifest.py --write.
