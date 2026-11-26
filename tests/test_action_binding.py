"""T11, T12, T14: scope binding and checkpoint freshness."""

import unittest
from dataclasses import replace

from model import ActionRequest

from tests.common import make_fixture


class TestActionBinding(unittest.TestCase):
    def setUp(self):
        self.f = make_fixture()

    def test_t11_out_of_scope_actions_are_rejected(self):
        cases = {
            "fields_out_of_scope": replace(self.f.action, fields=("name", "ssn")),
            "resource_mismatch": replace(self.f.action, resource_id="dataset/other"),
            "operation_mismatch": replace(self.f.action, operation="delete"),
            "tool_mismatch": replace(self.f.action, tool_name="other_tool"),
        }
        for reason, action in cases.items():
            with self.subTest(reason=reason):
                decision = self.f.b0(action)
                self.assertFalse(decision.allowed)
                self.assertIn(reason, decision.reasons)

    def test_t12_binding_fields_are_rejected_when_changed(self):
        cases = {
            "filter_mismatch": replace(self.f.action, filter_hash="44" * 32),
            "recipient_mismatch": replace(self.f.action, recipient="agent-2"),
            "row_limit_exceeded": replace(self.f.action, row_limit=101),
            "schema_mismatch": replace(self.f.action, schema_hash="55" * 32),
        }
        for reason, action in cases.items():
            with self.subTest(reason=reason):
                decision = self.f.b2(action)
                self.assertFalse(decision.allowed)
                self.assertIn(reason, decision.reasons)

    def test_t14_stale_checkpoint_is_rejected(self):
        stale = self.f.checkpoint
        self.f.registry.make_checkpoint(1001)
        decision = self.f.b0(checkpoint=stale, now=1001)
        self.assertFalse(decision.allowed)
        self.assertIn("stale_or_invalid_checkpoint", decision.reasons)

        fresh = make_fixture()
        tampered = replace(fresh.checkpoint, authority_root="00" * 32)
        self.assertIn("stale_or_invalid_checkpoint", fresh.b0(checkpoint=tampered).reasons)

    def test_action_hash_vector(self):
        action = ActionRequest(
            "export_tool", "read", "dataset/hr", ("name", "dept"),
            "22" * 32, 10, "agent-1", "33" * 32, "nonce-1", "g-001",
        )
        self.assertEqual(
            action.action_hash(),
            "8a509182ba88a8129507c6004b5cc72e59a33a7a417b9c6ff7c21ff33485e64c",
        )

    def test_fields_are_sorted_and_deduplicated(self):
        action = replace(self.f.action, fields=("dept", "name", "name"))
        self.assertEqual(action.fields, ("dept", "name"))

    def test_invalid_action_structure_is_rejected(self):
        action = replace(self.f.action, schema_hash="not-a-hash")
        decision = self.f.b0(action)
        self.assertFalse(decision.allowed)
        self.assertIn("invalid_action_structure", decision.reasons)


if __name__ == "__main__":
    unittest.main()
