# Design note — history-position binding (v1.2.0, D-008)

TQNM Lab, 2026-12-15. Decision by Rusty Williams McMurray (D-008): "Not intended;
redesign to bind auth to history position."

## Problem (probe T5)

Up to v1.1.4 the envelope bound organism, trace, proposal, predecessor digest,
result digest, policy, maturity, mutation type, nonce and expiry. None of those
says where in the history the transition sits. A state digest can repeat: after
A -> B and an authorized restore B -> A, the state is A again, so an unused,
unexpired authorization issued at A for A -> C fitted again and committed.
Nonce and determination tracking only stop reuse of a consumed authorization;
the held one had never been consumed. Expiry was the only bound.

## Change

- MutationProposal gains predecessor_sequence (records committed when the
  proposal was made) and predecessor_record_hash (hash of the last record,
  GENESIS_RECORD_HASH = 64 zeros at genesis). Both are in unsigned_body, so they
  are in the proposal digest that the trace and envelope already bind.
- AuthorizationEnvelope gains the same two fields, in signed_body. MinatoAuthority
  .issue copies them from the proposal. Schema becomes minato/transition/v2
  (AUTHORIZATION_SCHEMA).
- CommitEngine._validate_binding requires the envelope fields to equal the
  proposal's. CommitEngine.commit, after the existing replay and stale-predecessor
  checks, requires them to equal the live head (_history_head) and otherwise
  refuses "authorization bound to a different history position".
- proposal_for_mutation fills the fields from the live head under the lock.
- The record hash chain is unchanged; the head hash used is the same value the
  next record already stores as previous_record_hash.

Placing the new check after the existing checks keeps every earlier refusal
message unchanged; only cases that used to pass now fail.

## Why both count and hash

The count alone would match on a second engine or a rewritten store with the
same length; the hash alone is enough within one honest chain but the count makes
the refusal easy to read and audit. Together they name one record exactly.

## Compatibility (public API)

- New dataclass fields have defaults (-1, "") placed last, so keyword and
  positional construction of existing fields still works, but the defaults never
  match a live engine: a proposal or envelope made without a position is refused
  (fails closed).
- signed_body and unsigned_body gain two keys, so signatures and proposal digests
  differ from v1.1.x for the same transition. Envelopes from a v1.1.x signer
  are refused by a v1.2.0 engine.
- Commit and constructor signatures are unchanged. CommitRecord, the Living-AI-BOM
  and the in-toto statement keys are unchanged (the statement's authorization body
  now includes the two fields).

## Not covered

- Cross-instance replay (probe T6) stays a deployment duty.
- Authorizations issued concurrently at the same head: the first to commit moves
  the head and the others are refused; a signer must reissue. This is intended.
- Restart and persistence: the head is in-memory history; a deployment that
  reloads history must restore the same records for positions to match.
