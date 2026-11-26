"""Hard-coded deterministic vectors for the primitive encodings."""

import unittest

from model import (
    ActionRequest,
    MerkleTree,
    canonical_bytes,
    canonical_set,
    content_commitment_for,
    domain_hash_hex,
)
from model.canonical import CanonicalizationError
from model.statement import compute_nullifier


class TestCryptoVectors(unittest.TestCase):
    def test_canonical_bytes(self):
        self.assertEqual(
            canonical_bytes({"b": {"y", "x"}, "a": 1}), b'{"a":1,"b":["x","y"]}'
        )
        self.assertEqual(canonical_set(["b", "a", "b"]), ["a", "b"])

    def test_float_is_rejected_by_canonical_encoder(self):
        with self.assertRaises(CanonicalizationError):
            canonical_bytes({"x": 1.0})

    def test_domain_separation_vector(self):
        self.assertEqual(
            domain_hash_hex("TEST/DOMAIN", b"abc"),
            "8339b250cc882a8dfbeb235c6daec1be28ab641668c2ba4911eb05e77248303c",
        )
        self.assertNotEqual(
            domain_hash_hex("TEST/OTHER", b"abc"),
            domain_hash_hex("TEST/DOMAIN", b"abc"),
        )

    def test_merkle_tree_vector(self):
        leaves = ["11" * 32, "22" * 32, "33" * 32]
        tree = MerkleTree.from_hex_strings(leaves)
        self.assertEqual(
            tree.root_hex,
            "f7c444458c829916b5decc2bc4d07d86e1c66d293719c20d47b9772af288bf8b",
        )
        self.assertTrue(MerkleTree.verify_hex(tree.root_hex, leaves[0], tree.proof(0)))
        self.assertTrue(MerkleTree.verify_hex(tree.root_hex, leaves[2], tree.proof(2)))
        self.assertFalse(MerkleTree.verify_hex(tree.root_hex, "44" * 32, tree.proof(0)))

    def test_merkle_leaf_vector(self):
        self.assertEqual(
            domain_hash_hex("ZKMA/MERKLE/LEAF/v1", bytes.fromhex("aa" * 32)),
            "5477ecb272526a03620557163ac6cf2a3c0c1b1b79883790832c0b6defac5b23",
        )

    def test_action_hash_vector(self):
        action = ActionRequest(
            "export_tool", "read", "dataset/hr", ("name", "dept"),
            "22" * 32, 10, "agent-1", "33" * 32, "nonce-1", "g-001",
        )
        self.assertEqual(
            action.action_hash(),
            "8a509182ba88a8129507c6004b5cc72e59a33a7a417b9c6ff7c21ff33485e64c",
        )

    def test_nullifier_vector(self):
        self.assertEqual(
            compute_nullifier("g-001", "nonce-1"),
            "2458387a433e17623d83a7b78fdffe73d98311060e2405de88a523d765e5d4c1",
        )

    def test_content_commitment_vector(self):
        self.assertEqual(
            content_commitment_for("hello"),
            "2551ff761e8da9a2ed8a8a6cccaef621270ff5eef8aedd43d2b09b4be23495b1",
        )


if __name__ == "__main__":
    unittest.main()
