# Living Supply-Chain Security Falsification Battery v1.2.2

**Release date:** 2026-12-17  
**Paper:** Living Supply-Chain Security for Persistent AI Organisms  
**Principle:** proposals require external signed authorization before commitment.

This release has 153 tests and ten mapped claim groups. It includes
recursive inventory-name protections, an artifact snapshot boundary that
hashes plain immutable bytes without supplied conversion or verification hooks,
and (v1.1.4) a mutation snapshot: commit captures the supplied mutation once as
plain JSON data and every later check reads only that capture; and (v1.2.0) history-position
binding: an authorization holds only at the exact record count and last record
hash it was issued for; and (v1.2.1) position capture: the proposal's and
envelope's position fields are captured once as built-in values before they are compared;
and (v1.2.2) supplied objects: commit refuses a proposal, trace or envelope that is not
exactly the engine's own class with exactly the declared built-in types, and works on its own copies.

From this battery directory:

~~~bash
python -m pip install -r requirements.txt
python run_all.py
~~~

Artifact content must be exact built-in bytes, and metadata must be non-empty
plain strings. The factory enforces the content-type rule; commit and policy
eligibility validate a captured immutable value. An artifact subclass's verify
method is not invoked by those enforcement paths.

Constructor authority pins, commit-time signed artifact binding, the policy
identifier LIVING-SCS-POLICY-V1.1, and Living-AI-BOM sequence semantics are retained.
Package metadata and the receipt identify v1.2.2, released on 2026-12-17.
The battery directory name keeps its v1_1_3 suffix so paths stay stable.

See the package-root docs for verification commands, the claim boundary, and
current receipts. The submitted 111-test source is retained under root history.
