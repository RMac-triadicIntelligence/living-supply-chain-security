# Claim boundary — v1.2.1 — 2026-12-16

## What the current checks establish

The supplied reference implementation passes 133 named tests and ten mapped
test groups at the source hashes in its current receipt. Fourteen bounded
mutations are caught on disposable copies. The six earlier review probes and
all three byte-conversion probe expectations pass. See VALIDATION.md.

The exercised API checks exact external signed authorization, configured
identity/key pins, live maturity, artifact metadata and bytes, recursive
protected state names, and history across repeated state digests.

## Mutation contract (v1.1.4)

Commit captures the supplied mutation once, inside the lock, as plain JSON data
(canonical JSON encoded and decoded). The proposal digest checked against the
signed authorization, apply_mutation, and the policy fence all read that capture,
never the caller's object. A mapping that answers differently on a later read
(probes A3/A4, 2026-12-15) therefore cannot show one act to the signature and
another to the fence; a scripted value (probe A2) cannot change what lands. A
mutation that is not a plain JSON object is refused. Other proposal fields are
expected to be the engine's own frozen types; str or int subclasses with custom
behavior in those fields were not probed when v1.1.4 was written; v1.2.1
captures the history-position fields the same way (see below).

## History-position binding (v1.2.0)

An authorization is bound to the exact history position it was issued for:
the number of committed records and the hash of the last record (64 zeros at
genesis). Both are in the proposal digest and in the signed envelope body
(schema minato/transition/v2). Commit refuses unless they equal the live head,
with "authorization bound to a different history position". Any commit since
issuance moves the head, including a commit that restores identical state, so
an unused authorization issued at state A is refused after A -> B -> A (probe
T5). Refused attempts do not move the head. Expiry still applies on top.

The binding is local to one engine instance. A second instance started from
the same initial state has the same genesis position, so an authorization
consumed on one instance is still accepted on the other (probe T6). That is
unchanged and remains a deployment responsibility, as stated below. Envelopes
from earlier signers (schema v1, no position) are refused.

## Position capture (v1.2.1)

Commit captures the proposal's and the envelope's predecessor_sequence and
predecessor_record_hash once, as built-in values, by the same canonical-JSON
round-trip used for the mutation, before the envelope is checked against the
proposal and before the proposal is checked against the live head. A position
that is not a plain integer and a plain sha256 string after capture is refused.
An int/str subclass whose __eq__/__ne__ answers inconsistently therefore cannot
make a held authorization pass the history-position check (TQNM Lab D-012
probe, 2026-12-16). The threat model is the in-process one of probes A3/A4:
caller-supplied Python objects reaching commit in the same process.

## Artifact and adapter contract

The artifact factory and engine require exact built-in bytes content. The
engine captures content and non-empty plain-string metadata into an immutable
base value, computes SHA-256 from the captured bytes, compares it with the
signed digest, and applies eligibility to the checked data. It does not invoke
a supplied artifact's __bytes__ or verify method. Byte subclasses and mutable
buffers are refused. The standalone eligibility helper uses the same trusted
snapshot validation.

Artifact subclasses with ordinary immutable data can still pass, but their
custom verification behavior supplies no authority. This Python API is not an
isolation boundary against arbitrary code executing in the trusted process.
The deployment must protect the engine, constructor, and trusted configuration.

Personality is checked recursively through mappings, lists, and tuples for keys
whose NFKC-casefold form is organs or maturity. Generic set is confined to exact
personality. Consumers should use BOM components or the exact inventory fields;
interpretation of arbitrary text or unrelated nested values remains an adapter
choice, not an additional source of authority.

## Trust and deployment assumptions

- Authority pins and initial state are trusted deployment inputs. The governed
  system must not choose its own expected key or replace enforcement code.
- The deterministic fixture signing key is public test data. Production signing
  keys require protected external custody.
- This is an inventory/state-transition engine. It does not execute modules or
  implement a durable artifact store. A loader must validate the bytes it
  actually loads against the authorized digest and use a stable snapshot.
- Restores use known snapshots from trusted initial state and successful commits.
  Retrieval and loading after a restart remain deployment responsibilities.
- History, time, and replay tracking are local. Hash chaining is not an external
  transparency log, and a party able to rewrite the entire store is outside the
  stated model. Within one instance, an authorization holds only at its
  issuance position (see above). Cross-instance replay protection and recovery require deployment
  mechanisms beyond this reference.
- Persistence-hook tests exercise bounded in-memory behavior. They do not
  establish a transactional database or crash-recovery protocol.
- Evidence checks are structural. Declared identifiers and digests do not
  independently establish evidence truth. The accumulation test uses 100,000
  additions, not mathematical infinity.
- Exports are reference formats. No in-toto, SPDX, or CycloneDX conformance
  certification is claimed. A sequence identifies a commit occurrence; digest
  selection alone returns its latest occurrence.
- A passing suite or mutation check is not exhaustive security analysis, formal
  proof, or production certification, and does not validate historical targets.

## Provenance

The submitted v1.1.2 ZIP is preserved byte-for-byte under history, including its
111-test source and receipt. Both supplied ZIPs were identical. The current
package is v1.1.3, dated 2026-09-03, with its own release_version and battery
identifier in the receipt. Its current digest applies only to the v1.1.3 source.

Earlier v1/v1.1 records are historical context; this package does not newly
rerun or authenticate those earlier releases. The root manifest additionally
covers documentation, licensing files, and the retained submitted archive.

## Licensing

The supplied LICENSE and NOTICE are retained exactly. The release does not
change their terms or resolve prior licensing provenance. AUTHORS.md identifies
architectural attribution and the assistance used for this release.
