"""v1.2.2 regressions for D-025: commit works on exact engine types and on its own copies.

Each refused case below committed on v1.2.1 unless its docstring says otherwise. All are
in-process: Python objects handed to CommitEngine.commit(), the threat model of probes A3/A4
and D-012. Input that arrives as JSON text cannot carry any of them.

Candidate handed in by the Claude seat on 2026-12-17; adoption and merging are
Rusty Williams McMurray's decision.
"""
import unittest
from collections import OrderedDict
from dataclasses import fields, replace

from living_scs import core
from living_scs.core import (
    AuthorizationEnvelope, CommitEngine, ConsolidationTrace, Decision, EvidenceItem, Interpretation,
    MutationProposal, Refusal, TrustedClock, canonical_json, deterministic_test_private_key, make_trace,
)
from living_scs.fixtures import NOW, authority_pair, engine, evidence, initial_state, interpretation, mutation


class AlwaysEqInt(int):
    def __eq__(self, other): return True
    def __ne__(self, other): return False
    __hash__ = int.__hash__


class AlwaysEqStr(str):
    def __eq__(self, other): return True
    def __ne__(self, other): return False
    __hash__ = str.__hash__


class NeverLess(int):
    def __lt__(self, other): return False


class NeverGreater(int):
    def __gt__(self, other): return False


class QuietStr(str):
    """Spells its text plainly in JSON; answers hash and equality its own way."""
    def __hash__(self): return str.__hash__(self) ^ 0x5A5A
    def __eq__(self, other): return False
    def __ne__(self, other): return True


class Agreeable(type):
    """A metaclass that answers "equal" to every type."""
    def __eq__(cls, other): return True
    def __hash__(cls): return 0


class Chameleon(str, metaclass=Agreeable):
    pass


class PlainInt(int): pass
class PlainStr(str): pass
class PlainFloat(float): pass
class PlainDict(dict): pass


class CallbackClock(TrustedClock):
    """Runs one callback during the next read; stands in for a second thread acting mid-commit."""
    def __init__(self, initial):
        super().__init__(initial)
        self.during_read = None

    def now(self):
        value = super().now()
        if self.during_read is not None:
            callback, self.during_read = self.during_read, None
            callback()
        return value


BOUND_STR_FIELDS = ("organism_id", "trace_digest", "proposal_digest", "predecessor_digest", "resulting_digest",
                    "policy_version", "maturity_state", "mutation_type")
MATURITY_CHANGE = {"op": "set_maturity", "value": "adolescent"}


def _signed(signer, eng, payload, tag, *, decision=Decision.AUTHORIZE, issued_at=NOW, expires_at=NOW + 600,
            scope="organism", mutation_type="d025_test", sign=True, ev=None, interp=None):
    proposal = eng.proposal_for_mutation(
        proposal_id=f"{tag}-p", mutation_type=mutation_type, mutation=payload,
        evidence=evidence() if ev is None else ev,
        interpretation=interpretation() if interp is None else interp, created_at=NOW,
    )
    trace = make_trace(proposal, trace_id=f"{tag}-t")
    auth = None
    if sign:
        auth = signer.issue(trace, proposal, decision=decision, determination_id=f"{tag}-d", nonce=f"{tag}-n",
                            issued_at=issued_at, expires_at=expires_at, scope=scope)
    return proposal, trace, auth


def _always_equal(auth, names=BOUND_STR_FIELDS):
    return replace(auth, **{name: AlwaysEqStr(getattr(auth, name)) for name in names})


def _held_after_restore():
    """Hold an approval issued at position 0, then commit A -> B and an approved restore B -> A."""
    signer, _, eng = engine()
    a_state = eng.state
    held = _signed(signer, eng, mutation(0.30), "held")
    eng.commit(*_signed(signer, eng, mutation(0.45), "first"))
    eng.commit(*_signed(signer, eng, {"op": "restore_state", "snapshot": a_state}, "restore"),
               reason="authorized exact rollback")
    return signer, eng, held


def _envelope_for(auth_signed, proposal, trace, tag, cls=AuthorizationEnvelope):
    """An envelope whose fields describe `proposal`/`trace` as authorized, carrying another envelope's signature."""
    values = {f.name: getattr(auth_signed, f.name) for f in fields(AuthorizationEnvelope)}
    values.update(
        decision=Decision.AUTHORIZE, organism_id=proposal.organism_id, trace_digest=trace.digest(),
        proposal_digest=proposal.digest(), predecessor_digest=proposal.predecessor_digest,
        resulting_digest=proposal.expected_result_digest, policy_version=proposal.policy_version,
        maturity_state=proposal.maturity_state, mutation_type=proposal.mutation_type,
        determination_id=f"{tag}-other-d", nonce=f"{tag}-other-n", issued_at=NOW, expires_at=NOW + 600,
        scope="organism", predecessor_sequence=proposal.predecessor_sequence,
        predecessor_record_hash=proposal.predecessor_record_hash,
    )
    return cls(**values)


def _reciting(signed_body):
    class RecitingEnvelope(AuthorizationEnvelope):
        """Fields say one thing; signed_body() recites the body some other envelope was signed over."""
        def signed_body(self):
            return dict(signed_body)
    return RecitingEnvelope


class SuppliedObjectTests(unittest.TestCase):
    def _refused(self, eng, triple, message, **kwargs):
        digest, count = eng.state_digest, len(eng.records)
        with self.assertRaisesRegex(Refusal, message):
            eng.commit(*triple, **kwargs)
        self.assertEqual(eng.state_digest, digest)
        self.assertEqual(len(eng.records), count)
        self.assertTrue(eng.verify_history())

    # ---- envelope fields that answer comparisons their own way (probes S1-S5, 2026-12-16) ----

    def test_s1_approval_for_one_change_cannot_be_spent_on_another(self):
        signer, _, eng = engine()
        _, _, approved_x = _signed(signer, eng, mutation(0.45), "x", mutation_type="personality_drift")
        p_y, t_y, _ = _signed(signer, eng, MATURITY_CHANGE, "y", mutation_type="maturity_change", sign=False)
        self._refused(eng, (p_y, t_y, _always_equal(approved_x)), "authorization organism_id must be a plain string")
        self.assertEqual(eng.state["maturity"], "juvenile")

    def test_s2_expired_authorization_with_never_less_expiry_is_refused(self):
        signer, _, eng = engine()
        p, t, a = _signed(signer, eng, mutation(0.45), "s2", issued_at=NOW - 1000, expires_at=NOW - 500)
        self._refused(eng, (p, t, replace(a, expires_at=NeverLess(a.expires_at))),
                      "authorization expires_at must be a plain integer")

    def test_s3_future_dated_authorization_with_never_greater_issue_time_is_refused(self):
        signer, _, eng = engine()
        p, t, a = _signed(signer, eng, mutation(0.45), "s3", issued_at=NOW + 10_000, expires_at=NOW + 20_000)
        self._refused(eng, (p, t, replace(a, issued_at=NeverGreater(a.issued_at))),
                      "authorization issued_at must be a plain integer")

    def test_s4_wrong_scope_with_always_equal_scope_is_refused(self):
        signer, _, eng = engine()
        p, t, a = _signed(signer, eng, mutation(0.45), "s4", scope="elsewhere")
        self._refused(eng, (p, t, replace(a, scope=AlwaysEqStr(a.scope))), "authorization scope must be a plain string")

    def test_s5_another_organisms_approval_is_refused(self):
        signer, _, alpha = engine(organism_id="organism-alpha")
        _, _, beta = engine(organism_id="organism-beta")
        _, _, approved_beta = _signed(signer, beta, mutation(0.45), "beta", mutation_type="personality_drift")
        p_y, t_y, _ = _signed(signer, alpha, MATURITY_CHANGE, "alpha", mutation_type="maturity_change", sign=False)
        self._refused(alpha, (p_y, t_y, _always_equal(approved_beta)), "authorization organism_id must be a plain string")
        self.assertEqual(alpha.state["maturity"], "juvenile")

    # ---- subclasses of the supplied classes (probes T1, T2, T3b, 2026-12-16) ----

    def test_t1_signed_refuse_cannot_become_a_commit_through_an_envelope_subclass(self):
        signer, _, eng = engine()
        _, _, refused_x = _signed(signer, eng, mutation(0.45), "x", decision=Decision.REFUSE)
        p_y, t_y, _ = _signed(signer, eng, MATURITY_CHANGE, "y", mutation_type="maturity_change", sign=False)
        forged = _envelope_for(refused_x, p_y, t_y, "t1", cls=_reciting(refused_x.signed_body()))
        self._refused(eng, (p_y, t_y, forged), "authorization must be exactly the engine's AuthorizationEnvelope")
        self.assertEqual(eng.state["maturity"], "juvenile")

    def test_t2_held_authorization_cannot_be_replayed_through_an_envelope_subclass(self):
        signer, eng, (_, _, held) = _held_after_restore()
        p_new, t_new, _ = _signed(signer, eng, mutation(0.30), "again", sign=False)
        forged = _envelope_for(held, p_new, t_new, "t2", cls=_reciting(held.signed_body()))
        self._refused(eng, (p_new, t_new, forged), "authorization must be exactly the engine's AuthorizationEnvelope")

    def test_t3b_proposal_subclass_with_always_equal_result_digests_is_refused(self):
        signer, _, eng = engine()
        p_x, t_x, a_x = _signed(signer, eng, mutation(0.45), "x", mutation_type="personality_drift")
        p_y, _, _ = _signed(signer, eng, MATURITY_CHANGE, "y", mutation_type="personality_drift", sign=False)

        class MaskedProposal(MutationProposal):
            """Carries one change; digest() answers with the digest of another."""
            def digest(self):
                return p_x.digest()

        values = {f.name: getattr(p_y, f.name) for f in fields(MutationProposal)}
        values.update(mutation_type=p_x.mutation_type, expected_result_digest=AlwaysEqStr(p_x.expected_result_digest))
        t_x = replace(t_x, resulting_digest=AlwaysEqStr(t_x.resulting_digest))
        self._refused(eng, (MaskedProposal(**values), t_x, a_x), "proposal must be exactly the engine's MutationProposal")
        self.assertEqual(eng.state["maturity"], "juvenile")

    # ---- exact classes carrying an extra attribute on the instance (probes U1-U3, 2026-12-17) ----

    def test_u1_trace_with_a_digest_attribute_on_the_instance_is_refused(self):
        signer, _, eng = engine()
        p, t, a = _signed(signer, eng, mutation(0.45), "u1")
        signed_digest = t.digest()
        unsigned = replace(t, trace_id="u1-t-NEVER-SIGNED", authorization_ref="ref-the-authority-never-saw")
        self.assertNotEqual(unsigned.digest(), signed_digest)
        object.__setattr__(unsigned, "digest", lambda: signed_digest)
        self.assertIs(type(unsigned), ConsolidationTrace)
        self._refused(eng, (p, unsigned, a), "trace carries attributes the engine did not define")

    def test_u2_envelope_with_a_signed_body_attribute_on_the_instance_is_refused(self):
        # Refused on v1.2.1 too, but only because the D-012 lines happened to rebuild the envelope.
        signer, _, eng = engine()
        _, _, refused_x = _signed(signer, eng, mutation(0.45), "x", decision=Decision.REFUSE)
        p_y, t_y, _ = _signed(signer, eng, MATURITY_CHANGE, "y", mutation_type="maturity_change", sign=False)
        forged = _envelope_for(refused_x, p_y, t_y, "u2")
        spoken = refused_x.signed_body()
        object.__setattr__(forged, "signed_body", lambda: dict(spoken))
        self._refused(eng, (p_y, t_y, forged), "authorization carries attributes the engine did not define")

    def test_u3_proposal_with_a_digest_attribute_on_the_instance_is_refused(self):
        # Refused on v1.2.1 too, but only because the D-007 line happened to rebuild the proposal.
        signer, _, eng = engine()
        p_x, t_x, a_x = _signed(signer, eng, mutation(0.45), "x", mutation_type="personality_drift")
        p_y, _, _ = _signed(signer, eng, MATURITY_CHANGE, "y", mutation_type="personality_drift", sign=False)
        values = {f.name: getattr(p_y, f.name) for f in fields(MutationProposal)}
        values.update(mutation_type=p_x.mutation_type, expected_result_digest=p_x.expected_result_digest)
        masked = MutationProposal(**values)
        x_digest = p_x.digest()
        object.__setattr__(masked, "digest", lambda: x_digest)
        self._refused(eng, (masked, t_x, a_x), "proposal carries attributes the engine did not define")

    # ---- the other things commit is handed (probes U4-U6, 2026-12-17) ----

    def test_u4_reason_must_be_a_plain_string(self):
        # On v1.2.1 a list was stored in the record; editing it later made verify_history() False for good.
        signer, _, eng = engine()
        why = ["authorized mutation"]
        self._refused(eng, _signed(signer, eng, mutation(0.45), "u4"), "commit reason must be a plain string", reason=why)
        why.append("edited by the caller afterwards")
        self.assertTrue(eng.verify_history())
        eng.commit(*_signed(signer, eng, mutation(0.45), "u4-plain"), reason="authorized mutation")
        self.assertEqual(len(eng.records), 1)
        self.assertTrue(eng.verify_history())

    def test_u5_detector_subclass_cannot_hide_model_narration(self):
        signer, _, eng = engine()
        ev = evidence()
        ev = (replace(ev[0], detector=QuietStr("model_narrative")),) + ev[1:]
        p, t, a = _signed(signer, eng, mutation(0.45), "u5", ev=ev)   # make_trace and the signer do not stop it
        self.assertIn(b'"detector":"model_narrative"', canonical_json(p.unsigned_body()))   # what gets signed
        self._refused(eng, (p, t, a), "proposal evidence item detector must be a plain string")

    def test_u6_trace_changed_mid_commit_does_not_reach_the_record(self):
        # On v1.2.1 the record carried the digest of the changed trace, which no authority signed.
        signer, verifier = authority_pair()
        clock = CallbackClock(NOW)
        eng = CommitEngine("organism-alpha", initial_state(), verifier, clock, expected_authority_id="owner-root-1",
                           expected_public_key=deterministic_test_private_key().public_key().public_bytes_raw())
        p, t, a = _signed(signer, eng, mutation(0.45), "u6")
        signed_digest = t.digest()
        clock.during_read = lambda: object.__setattr__(t, "trace_id", "u6-t-CHANGED-MID-COMMIT")
        eng.commit(p, t, a)
        self.assertEqual(t.trace_id, "u6-t-CHANGED-MID-COMMIT")        # the caller's object did change
        self.assertEqual(eng.records[-1].trace_digest, signed_digest)   # the record holds what was signed
        self.assertEqual(eng.records[-1].trace_digest, a.trace_digest)
        self.assertTrue(eng.verify_history())

    # ---- the envelope half of the v1.2.1 position capture (review gap 3 of 2026-12-16) ----

    def test_envelope_signed_for_another_position_is_refused_when_its_position_fields_answer_equal(self):
        # The authority signed history position 7; the proposal and the live head are at position 0.
        signer, _, eng = engine()
        p, t, honest = _signed(signer, eng, mutation(0.45), "pos")
        elsewhere = replace(honest, predecessor_sequence=7, predecessor_record_hash="ab" * 32, signature="")
        signature = deterministic_test_private_key().sign(canonical_json(elsewhere.signed_body())).hex()
        elsewhere = replace(elsewhere, signature=signature)
        self._refused(eng, (p, t, elsewhere), "authorization not bound to predecessor_sequence")   # plain control
        wrapped = replace(elsewhere, predecessor_sequence=AlwaysEqInt(7), predecessor_record_hash=AlwaysEqStr("ab" * 32))
        self._refused(eng, (p, t, wrapped), "authorization not bound to predecessor_sequence")

    # ---- what an honest caller sees ----

    def test_plain_objects_still_commit_and_keep_their_digests(self):
        signer, _, eng = engine()
        ev = evidence()
        ev = (replace(ev[0], value={1: "one", 2: ("a", "b")}), replace(ev[1], value={"nested": {10: None}}))
        p, t, a = _signed(signer, eng, mutation(0.45), "shapes", ev=ev)
        eng.commit(p, t, a)
        self.assertEqual(eng.records[-1].proposal_digest, p.digest())
        self.assertEqual(eng.records[-1].trace_digest, t.digest())
        for index, value in enumerate((0.40, 0.35), start=2):
            eng.commit(*_signed(signer, eng, mutation(value), f"plain-{index}"))
        self.assertEqual(len(eng.records), 3)
        self.assertTrue(eng.verify_history())

    def test_captured_fields_still_accept_harmless_subclasses(self):
        # The mutation (v1.1.4) and the two position fields (v1.2.1) are captured, not refused.
        signer, _, eng = engine()
        p, t, a = _signed(signer, eng, mutation(0.45), "captured")
        p = replace(p, mutation=PlainDict(p.mutation), predecessor_sequence=PlainInt(p.predecessor_sequence),
                    predecessor_record_hash=PlainStr(p.predecessor_record_hash))
        a = replace(a, predecessor_sequence=PlainInt(a.predecessor_sequence),
                    predecessor_record_hash=PlainStr(a.predecessor_record_hash))
        eng.commit(p, t, a)
        self.assertEqual(len(eng.records), 1)

    def test_harmless_subclasses_elsewhere_are_refused(self):
        # A contract change in v1.2.2: outside the captured fields a subclass is refused even when it does no harm.
        signer, _, eng = engine()
        p, t, a = _signed(signer, eng, mutation(0.45), "strict")
        self._refused(eng, (p, t, replace(a, nonce=PlainStr(a.nonce))), "authorization nonce must be a plain string")
        self._refused(eng, (p, replace(t, trace_id=PlainStr(t.trace_id)), a), "trace trace_id must be a plain string")
        self._refused(eng, (replace(p, created_at=True), t, a), "proposal created_at must be a plain integer")
        self._refused(eng, (p, t, a), "commit reason must be a plain string", reason=PlainStr("authorized mutation"))
        number = replace(interpretation(), confidence=PlainFloat(0.91))
        self._refused(eng, _signed(signer, eng, mutation(0.45), "number", interp=number),
                      "proposal interpretation confidence must be a plain number")
        ordered = replace(interpretation(), output=OrderedDict(read_as="prefers_brevity", delta=-0.05))
        self._refused(eng, _signed(signer, eng, mutation(0.45), "ordered", interp=ordered),
                      "proposal interpretation output must be a plain dict")
        eng.commit(p, t, a)   # the plain triple is still good afterwards
        self.assertEqual(len(eng.records), 1)

    def test_nested_evidence_and_interpretation_objects_must_be_exact(self):
        signer, _, eng = engine()
        p, t, a = _signed(signer, eng, mutation(0.45), "nested")

        class LoudEvidence(EvidenceItem):
            def digest(self):
                return "0" * 64

        class LoudInterpretation(Interpretation):
            def digest(self):
                return "0" * 64

        first = p.evidence[0]
        loud = LoudEvidence(**{f.name: getattr(first, f.name) for f in fields(EvidenceItem)})
        self._refused(eng, (replace(p, evidence=(loud,) + p.evidence[1:]), t, a),
                      "proposal evidence item must be exactly the engine's EvidenceItem")
        self._refused(eng, (replace(p, evidence=list(p.evidence)), t, a), "proposal evidence must be a plain tuple")
        loud_reading = LoudInterpretation(**{f.name: getattr(p.interpretation, f.name) for f in fields(Interpretation)})
        self._refused(eng, (replace(p, interpretation=loud_reading), t, a),
                      "proposal interpretation must be exactly the engine's Interpretation")
        hidden = replace(first, value={"signal": PlainDict(count=1)})
        self._refused(eng, (replace(p, evidence=(hidden,) + p.evidence[1:]), t, a),
                      "proposal evidence item value must be plain data")
        self.assertTrue(type(Chameleon("x")) == str)   # the class compares equal to str, and is not str
        disguised = replace(first, value={"signal": Chameleon("verbosity_down")})
        self._refused(eng, (replace(p, evidence=(disguised,) + p.evidence[1:]), t, a),
                      "proposal evidence item value must be plain data")
        disguised_key = replace(first, value={Chameleon("signal"): "verbosity_down"})
        self._refused(eng, (replace(p, evidence=(disguised_key,) + p.evidence[1:]), t, a),
                      "proposal evidence item value must be plain data")
        deep = current = []
        for _ in range(80):
            current.append([])
            current = current[0]
        self._refused(eng, (replace(p, evidence=(replace(first, value=deep),) + p.evidence[1:]), t, a),
                      "proposal evidence item value is nested too deeply")
        eng.commit(p, t, a)
        self.assertEqual(len(eng.records), 1)

    def test_field_table_names_every_field_of_every_supplied_class(self):
        checked = {cls for cls, _ in core._SUPPLIED_CLASSES}
        self.assertEqual(checked, {EvidenceItem, Interpretation, MutationProposal, ConsolidationTrace, AuthorizationEnvelope})
        for cls, declared in core._SUPPLIED_CLASSES:
            self.assertEqual(tuple(declared), tuple(f.name for f in fields(cls)), cls.__name__)


if __name__ == "__main__":
    unittest.main()
