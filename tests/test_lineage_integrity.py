"""T04, T05, T06, T07 and structural DAG invariants."""

import unittest
from dataclasses import replace

from model import (
    DerivationEntry,
    DerivationManifest,
    LineageDAG,
    MemoryRecord,
    content_commitment_for,
)
from model.lineage import LineageError

from tests.common import make_fixture


class TestLineageIntegrity(unittest.TestCase):
    def setUp(self):
        self.f = make_fixture()

    def _bare_dag(self):
        dag = LineageDAG()
        dag.add_root(self.f.dag.nodes["m-grant"])
        dag.add_root(self.f.dag.nodes["m-doc"])
        return dag

    def test_t04_derived_memory_cannot_invent_a_grant_ref(self):
        dm = DerivationManifest(
            "dm-bad", "session-1", "m-bad",
            (DerivationEntry("e-doc", "m-doc", self.f.doc_commitment, "external_document"),),
            10, "collector-1",
        ).sign(self.f.collector_private)
        bad = MemoryRecord(
            "m-bad", content_commitment_for("bad summary"), "agent_summary",
            ("m-doc",), ("g-001",), 99, dm.commitment(),
        )
        with self.assertRaises(LineageError) as ctx:
            self._bare_dag().add_derived(bad, dm)
        self.assertIn("authority", str(ctx.exception))

        # A DAG that has been tampered with post-hoc must also fail the check.
        self.f.dag.nodes["m-bad"] = bad
        self.f.dag.edges.add(("m-doc", "m-bad"))
        self.f.dag._sequences[99] = "m-bad"
        self.assertFalse(self.f.dag.validate_all())
        self.assertIn("invalid_lineage_dag", self.f.b2().reasons)

    def test_t05_tampered_parent_is_rejected(self):
        original = self.f.dag.nodes["m-summary"]
        tampered = replace(original, parent_ids=("m-grant",))
        self.f.dag.nodes["m-summary"] = tampered
        self.f.dag.edges.discard(("m-doc", "m-summary"))
        self.assertFalse(self.f.dag.validate_all())
        self.assertFalse(self.f.b2().allowed)

    def test_t06_cycle_is_rejected(self):
        dag = LineageDAG()
        a = MemoryRecord("a", content_commitment_for("a"), "external_document", (), (), 1)
        dag.add_root(a)
        dm = DerivationManifest(
            "dm-cycle", "s", "b",
            (DerivationEntry("e-a", "a", a.content_commitment, "external_document"),),
            1, "collector-1",
        ).sign(self.f.collector_private)
        b = MemoryRecord(
            "b", content_commitment_for("b"), "agent_summary", ("a",), (), 2, dm.commitment()
        )
        dag.add_derived(b, dm)
        with self.assertRaises(LineageError):
            dag.add_edge("b", "a")

        self.f.dag.edges.add(("m-summary", "m-doc"))
        self.assertTrue(self.f.dag.has_cycle())
        self.assertIn("invalid_lineage_dag", self.f.b2().reasons)

    def test_t07_derivation_manifest_omitting_input_is_rejected(self):
        incomplete = DerivationManifest(
            "dm-incomplete", "session-1", "m-incomplete",
            (DerivationEntry(
                "e-grant", "m-grant", self.f.grant.commitment(), "signed_grant_reference"
            ),),
            11, "collector-1",
        ).sign(self.f.collector_private)
        record = MemoryRecord(
            "m-incomplete", content_commitment_for("incomplete"), "agent_summary",
            ("m-doc", "m-grant"), ("g-001",), 50, incomplete.commitment(),
        )
        with self.assertRaises(LineageError) as ctx:
            self._bare_dag().add_derived(record, incomplete)
        self.assertIn("input", str(ctx.exception))

    def test_missing_parent_is_rejected(self):
        with self.assertRaises(LineageError):
            self.f.dag.add_edge("m-missing", "m-summary")

    def test_duplicate_sequence_is_rejected(self):
        duplicate = MemoryRecord(
            "m-new", content_commitment_for("new"), "external_document", (), (), 3
        )
        with self.assertRaises(LineageError):
            self.f.dag.add_root(duplicate)

    def test_valid_dag_passes_all_invariants(self):
        self.assertTrue(self.f.dag.validate_all())
        self.assertFalse(self.f.dag.has_cycle())
        self.assertTrue(self.f.dag.check_authority_refs_nonincreasing())


if __name__ == "__main__":
    unittest.main()
