"""v1.1.4 regressions for D-007: the act checked is the act applied.

Probes A2-A4 (Claude seat, TQNM Lab, 2026-12-15, negative tests drawn from the
misuse catalog in draft-das-governed-ai-evaluator-authority-00) showed that a
mapping answering differently on a later read could pass the organ/maturity
fence. The engine now captures the mutation once as plain JSON data.
"""
import hashlib
import unittest
from dataclasses import replace

from living_scs.core import Decision, Refusal, make_trace
from living_scs.fixtures import NOW, engine, evidence, interpretation, proposal_trace_auth


class ScriptedMapping(dict):
    """Stored items are what the digest sees; .get() hands out scripted answers first."""

    def __init__(self, stored, script):
        super().__init__(stored)
        self._script = {key: list(values) for key, values in script.items()}

    def get(self, key, default=None):
        queue = self._script.get(key)
        if queue:
            return queue.pop(0)
        return super().get(key, default)


def _signed(signer, eng, payload, tag, maturity=None):
    proposal = eng.proposal_for_mutation(
        proposal_id=f"{tag}-p", mutation_type="snapshot_test", mutation=payload,
        evidence=evidence(), interpretation=interpretation(),
        maturity_state=maturity, created_at=NOW,
    )
    trace = make_trace(proposal, trace_id=f"{tag}-t")
    auth = signer.issue(
        trace, proposal, decision=Decision.AUTHORIZE,
        determination_id=f"{tag}-d", nonce=f"{tag}-n",
        issued_at=NOW, expires_at=NOW + 60,
    )
    return proposal, trace, auth


class MappingSnapshotTests(unittest.TestCase):
    def _scripted_fence_attempt(self, payload, tag):
        signer, _, eng = engine(maturity="juvenile")
        proposal, trace, auth = _signed(signer, eng, payload, tag)
        shifty = replace(proposal, mutation=ScriptedMapping(dict(proposal.mutation), {"op": ["set", "observe"]}))
        self.assertEqual(shifty.digest(), proposal.digest())
        before = eng.state_digest
        with self.assertRaisesRegex(Refusal, "protected state requires its dedicated mutation operation"):
            eng.commit(shifty, trace, auth)
        self.assertEqual(eng.state_digest, before)
        self.assertEqual(eng.records, ())
        return eng

    def test_a3_scripted_mapping_cannot_write_an_organ_entry(self):
        ghost = {"digest": hashlib.sha256(b"never presented").hexdigest(),
                 "use_category": "low", "source_uri": "marketplace://local"}
        eng = self._scripted_fence_attempt({"op": "set", "path": ["organs", "ghost"], "value": ghost}, "a3")
        self.assertEqual(eng.state["organs"], {})

    def test_a4_scripted_mapping_cannot_write_maturity(self):
        eng = self._scripted_fence_attempt({"op": "set", "path": ["maturity"], "value": "mature"}, "a4")
        self.assertEqual(eng.state["maturity"], "juvenile")

    def test_signed_value_lands_when_mapping_scripts_another(self):
        _, _, eng, prop, trace, auth = proposal_trace_auth()
        shifty = replace(prop, mutation=ScriptedMapping(dict(prop.mutation), {"value": [0.05]}))
        self.assertEqual(shifty.digest(), prop.digest())
        eng.commit(shifty, trace, auth)
        self.assertEqual(eng.state["personality"]["verbosity"], 0.45)

    def test_non_json_mutation_is_refused(self):
        _, _, eng, prop, trace, auth = proposal_trace_auth()
        odd = replace(prop, mutation={"op": "set", "path": ["personality", "verbosity"], "value": object()})
        with self.assertRaisesRegex(Refusal, "plain JSON data"):
            eng.commit(odd, trace, auth)
        self.assertEqual(eng.records, ())


if __name__ == "__main__":
    unittest.main()
