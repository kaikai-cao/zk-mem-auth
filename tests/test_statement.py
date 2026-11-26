"""Future ZK interface: deterministic statement/witness vectors only.

No prove() exists in this stage. verify_reference_relation is an ordinary
deterministic consistency check, not a zero-knowledge verifier.
"""

import json
import unittest
from dataclasses import replace
from pathlib import Path

import model.statement as statement
from model import (
    build_private_witness,
    build_public_statement,
    canonical_json,
    verify_reference_relation,
)

from tests.common import POLICY_HASH, make_fixture


class TestStatement(unittest.TestCase):
    def setUp(self):
        self.f = make_fixture()
        self.public = build_public_statement(
            self.f.manifest, self.f.checkpoint, self.f.action, POLICY_HASH
        )
        self.private = build_private_witness(
            self.f.dag,
            self.f.manifest,
            [self.f.derivation_manifest],
            self.f.grant,
            [],
            self.f.action,
            self.f.merkle_paths,
        )

    def test_relation_holds_for_valid_fixture(self):
        self.assertTrue(
            verify_reference_relation(self.public, self.private, self.f.registry, self.f.collectors)
        )
        self.assertTrue(verify_reference_relation(self.public, self.private))

    def test_no_prove_function_is_exposed(self):
        self.assertFalse(hasattr(statement, "prove"))

    def test_public_statement_is_stably_serialisable(self):
        first = self.public.to_json()
        second = self.public.to_json()
        self.assertEqual(first, second)
        self.assertEqual(first, canonical_json(self.public.core_dict()))
        self.assertEqual(len(json.loads(first)["nullifier"]), 64)

    def test_private_witness_is_stably_serialisable(self):
        first = self.private.to_json()
        self.assertEqual(first, self.private.to_json())
        self.assertEqual(first, canonical_json(self.private.core_dict()))

    def test_tampered_public_hash_is_detected(self):
        tampered = replace(self.public, action_hash="11" * 32)
        self.assertFalse(verify_reference_relation(tampered, self.private))

    def test_tampered_context_order_is_detected(self):
        entries = list(self.private.context_entries)
        tampered = replace(self.private, context_entries=tuple(reversed(entries)))
        self.assertFalse(verify_reference_relation(self.public, tampered))

    def test_tampered_grant_is_detected(self):
        grant = dict(self.private.signed_grant)
        grant["max_rows"] = 999
        tampered = replace(self.private, signed_grant=grant)
        self.assertFalse(verify_reference_relation(self.public, tampered))

    def test_registry_argument_checks_signature(self):
        grant = dict(self.private.signed_grant)
        grant["signature"] = "00" * 64
        tampered = replace(self.private, signed_grant=grant)
        # Without a registry the relation is still structurally consistent.
        self.assertTrue(verify_reference_relation(self.public, tampered))
        # With a registry the forged signature is caught.
        self.assertFalse(
            verify_reference_relation(self.public, tampered, self.f.registry)
        )

    def test_saved_test_vector_file_matches(self):
        path = Path(__file__).resolve().parents[1] / "experiments" / "test_vectors.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["public_statement"], json.loads(self.public.to_json()))
        self.assertEqual(data["private_witness"], json.loads(self.private.to_json()))


if __name__ == "__main__":
    unittest.main()
