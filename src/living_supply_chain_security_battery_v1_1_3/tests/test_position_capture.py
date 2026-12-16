"""v1.2.1 regressions for D-012: position fields that compare inconsistently cannot pass the history check.

Proposed in PR #4 (v1.2.1), stacked on PR #3; merging is Rusty Williams McMurray's decision.
"""
import unittest
from dataclasses import replace

from living_scs.core import Decision, Refusal, TraceError, make_trace
from living_scs.fixtures import NOW, engine, evidence, interpretation, mutation


class AlwaysEqInt(int):
    def __eq__(self, other): return True
    def __ne__(self, other): return False
    __hash__ = int.__hash__


class AlwaysEqStr(str):
    def __eq__(self, other): return True
    def __ne__(self, other): return False
    __hash__ = str.__hash__


class StatefulEqInt(int):
    """Honest on the first equality query (envelope vs proposal), 'equal' afterwards (vs head)."""
    def __new__(cls, v):
        o = int.__new__(cls, v); o.n = 0; return o
    def __eq__(self, other):
        self.n += 1
        return True if self.n > 1 else int.__eq__(self, other)
    def __ne__(self, other): return not self.__eq__(other)
    __hash__ = int.__hash__


class StatefulEqStr(str):
    def __new__(cls, v):
        o = str.__new__(cls, v); o.n = 0; return o
    def __eq__(self, other):
        self.n += 1
        return True if self.n > 1 else str.__eq__(self, other)
    def __ne__(self, other): return not self.__eq__(other)
    __hash__ = str.__hash__


def _signed(signer, eng, payload, tag):
    proposal = eng.proposal_for_mutation(
        proposal_id=f"{tag}-p", mutation_type="d012_test", mutation=payload,
        evidence=evidence(), interpretation=interpretation(), created_at=NOW,
    )
    trace = make_trace(proposal, trace_id=f"{tag}-t")
    auth = signer.issue(trace, proposal, decision=Decision.AUTHORIZE,
                        determination_id=f"{tag}-d", nonce=f"{tag}-n",
                        issued_at=NOW, expires_at=NOW + 600)
    return proposal, trace, auth


def _held_after_restore():
    signer, _, eng = engine()
    a_digest, a_state = eng.state_digest, eng.state
    held = _signed(signer, eng, mutation(0.30), "held")
    eng.commit(*_signed(signer, eng, mutation(0.45), "first"))
    eng.commit(*_signed(signer, eng, {"op": "restore_state", "snapshot": a_state}, "restore"),
               reason="authorized exact rollback")
    return eng, held, a_digest


class PositionCaptureTests(unittest.TestCase):
    def _refused(self, eng, triple, a_digest):
        with self.assertRaises((Refusal, TraceError)):
            eng.commit(*triple)
        self.assertEqual(eng.state_digest, a_digest)
        self.assertEqual(len(eng.records), 2)
        self.assertTrue(eng.verify_history())

    def test_always_equal_proposal_position_refused_after_restore(self):
        eng, (p, t, a), d = _held_after_restore()
        p = replace(p, predecessor_sequence=AlwaysEqInt(p.predecessor_sequence),
                    predecessor_record_hash=AlwaysEqStr(p.predecessor_record_hash))
        self._refused(eng, (p, t, a), d)

    def test_always_equal_proposal_and_envelope_position_refused_after_restore(self):
        eng, (p, t, a), d = _held_after_restore()
        p = replace(p, predecessor_sequence=AlwaysEqInt(p.predecessor_sequence),
                    predecessor_record_hash=AlwaysEqStr(p.predecessor_record_hash))
        a = replace(a, predecessor_sequence=AlwaysEqInt(a.predecessor_sequence),
                    predecessor_record_hash=AlwaysEqStr(a.predecessor_record_hash))
        self._refused(eng, (p, t, a), d)

    def test_stateful_proposal_position_refused_after_restore(self):
        eng, (p, t, a), d = _held_after_restore()
        p = replace(p, predecessor_sequence=StatefulEqInt(p.predecessor_sequence),
                    predecessor_record_hash=StatefulEqStr(p.predecessor_record_hash))
        self._refused(eng, (p, t, a), d)

    def test_always_equal_envelope_position_refused_after_restore(self):
        eng, (p, t, a), d = _held_after_restore()
        a = replace(a, predecessor_sequence=AlwaysEqInt(a.predecessor_sequence),
                    predecessor_record_hash=AlwaysEqStr(a.predecessor_record_hash))
        self._refused(eng, (p, t, a), d)

    def test_plain_subclasses_at_current_position_still_commit(self):
        signer, _, eng = engine()
        p, t, a = _signed(signer, eng, mutation(0.45), "here")
        class PlainInt(int): pass
        class PlainStr(str): pass
        p = replace(p, predecessor_sequence=PlainInt(p.predecessor_sequence),
                    predecessor_record_hash=PlainStr(p.predecessor_record_hash))
        eng.commit(p, t, a)
        self.assertEqual(len(eng.records), 1)


if __name__ == "__main__":
    unittest.main()
