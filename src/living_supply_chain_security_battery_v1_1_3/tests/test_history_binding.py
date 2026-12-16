"""v1.2.0 regressions for D-008: an authorization is bound to its history position.

Probe T5 (Claude seat, TQNM Lab, 2026-12-15) showed that an unused, unexpired
authorization for A -> C still committed after the state went A -> B -> A,
because nothing in the envelope said where in history the transition sits.
Rusty Williams McMurray decided: "Not intended; redesign to bind auth to history
position." Proposals and envelopes now carry the record count and last record
hash at issuance; commit refuses unless both equal the live head.
"""
import unittest
from dataclasses import replace

from living_scs.core import (
    AUTHORIZATION_SCHEMA, GENESIS_RECORD_HASH, Decision, Refusal, TraceError,
    canonical_json, deterministic_test_private_key, make_trace,
)
from living_scs.fixtures import NOW, engine, evidence, interpretation, mutation


def _signed(signer, eng, payload, tag, *, mutation_type="history_test"):
    proposal = eng.proposal_for_mutation(
        proposal_id=f"{tag}-p", mutation_type=mutation_type, mutation=payload,
        evidence=evidence(), interpretation=interpretation(), created_at=NOW,
    )
    trace = make_trace(proposal, trace_id=f"{tag}-t")
    auth = signer.issue(
        trace, proposal, decision=Decision.AUTHORIZE,
        determination_id=f"{tag}-d", nonce=f"{tag}-n",
        issued_at=NOW, expires_at=NOW + 600,
    )
    return proposal, trace, auth


class HistoryBindingTests(unittest.TestCase):
    def test_t5_held_authorization_refused_after_state_restored(self):
        signer, _, eng = engine()
        a_digest, a_state = eng.state_digest, eng.state
        held = _signed(signer, eng, mutation(0.30), "held")            # A -> C, held back
        eng.commit(*_signed(signer, eng, mutation(0.45), "first"))       # A -> B
        restore = _signed(signer, eng, {"op": "restore_state", "snapshot": a_state}, "restore")
        eng.commit(*restore, reason="authorized exact rollback")        # B -> A
        self.assertEqual(eng.state_digest, a_digest)
        with self.assertRaisesRegex(Refusal, "authorization bound to a different history position"):
            eng.commit(*held)
        self.assertEqual(eng.state_digest, a_digest)
        self.assertEqual(len(eng.records), 2)
        self.assertTrue(eng.verify_history())

    def test_fresh_authorizations_commit_in_sequence(self):
        signer, _, eng = engine()
        for step, value in enumerate((0.45, 0.40, 0.35)):
            proposal, trace, auth = _signed(signer, eng, mutation(value), f"step{step}")
            self.assertEqual(auth.predecessor_sequence, step)
            eng.commit(proposal, trace, auth)
        self.assertEqual(eng.state["personality"]["verbosity"], 0.35)
        self.assertEqual(len(eng.records), 3)

    def test_authorized_restore_then_fresh_authorization_commits(self):
        signer, _, eng = engine()
        a_state = eng.state
        eng.commit(*_signed(signer, eng, mutation(0.45), "first"))
        eng.commit(*_signed(signer, eng, {"op": "restore_state", "snapshot": a_state}, "restore"),
                   reason="authorized exact rollback")
        eng.commit(*_signed(signer, eng, mutation(0.30), "fresh"))      # issued after the restore
        self.assertEqual(eng.state["personality"]["verbosity"], 0.30)
        self.assertEqual(len(eng.records), 3)

    def test_refused_attempt_does_not_move_the_position(self):
        signer, _, eng = engine()
        good = _signed(signer, eng, mutation(0.45), "good")
        bad_proposal, bad_trace, _ = _signed(signer, eng, mutation(0.40), "bad")
        with self.assertRaises(Refusal):
            eng.commit(bad_proposal, bad_trace, None)
        eng.commit(*good)
        self.assertEqual(len(eng.records), 1)

    def test_proposal_and_envelope_carry_the_live_head(self):
        signer, _, eng = engine()
        proposal, _, auth = _signed(signer, eng, mutation(0.45), "genesis")
        self.assertEqual((proposal.predecessor_sequence, proposal.predecessor_record_hash), (0, GENESIS_RECORD_HASH))
        self.assertEqual((auth.predecessor_sequence, auth.predecessor_record_hash), (0, GENESIS_RECORD_HASH))
        self.assertEqual(auth.schema, AUTHORIZATION_SCHEMA)
        eng.commit(*_signed(signer, eng, mutation(0.40), "move"))
        later, _, later_auth = _signed(signer, eng, mutation(0.45), "later")
        self.assertEqual(later.predecessor_sequence, 1)
        self.assertEqual(later.predecessor_record_hash, eng.records[-1].record_hash)
        self.assertEqual(later_auth.predecessor_record_hash, eng.records[-1].record_hash)

    def test_envelope_position_must_match_the_proposal(self):
        signer, _, eng = engine()
        proposal, trace, auth = _signed(signer, eng, mutation(0.45), "env")
        moved = replace(auth, predecessor_sequence=5, signature="")
        resigned = replace(moved, signature=deterministic_test_private_key().sign(canonical_json(moved.signed_body())).hex())
        with self.assertRaisesRegex(Refusal, "authorization not bound to predecessor_sequence"):
            eng.commit(proposal, trace, resigned)
        with self.assertRaisesRegex(Refusal, "invalid authorization signature"):
            eng.commit(proposal, trace, replace(auth, predecessor_record_hash="1" * 64))
        self.assertEqual(eng.records, ())

    def test_proposal_without_a_position_fails_closed(self):
        signer, _, eng = engine()
        proposal, trace, auth = _signed(signer, eng, mutation(0.45), "legacy")
        legacy = replace(proposal, predecessor_sequence=-1, predecessor_record_hash="")
        with self.assertRaises((Refusal, TraceError)):
            eng.commit(legacy, make_trace(legacy, trace_id="legacy-t"), auth)
        self.assertEqual(eng.records, ())


if __name__ == "__main__":
    unittest.main()
