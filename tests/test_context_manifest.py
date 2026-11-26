"""T08: signed context manifest integrity, ordering and collector trust."""

import unittest
from dataclasses import replace

from model import CollectorRegistry, ContextManifest, ManifestEntry, MerkleTree

from tests.common import make_fixture


class TestContextManifest(unittest.TestCase):
    def setUp(self):
        self.f = make_fixture()

    def test_signed_manifest_verifies(self):
        self.assertTrue(self.f.manifest.verify(self.f.collector_public))
        self.assertEqual(len(self.f.manifest.entries_root()), 64)

    def test_t08_tampered_entry_breaks_signature(self):
        entries = list(self.f.manifest.ordered_entries)
        entries[0] = replace(entries[0], content_commitment="33" * 32)
        tampered = replace(self.f.manifest, ordered_entries=tuple(entries))
        self.assertFalse(tampered.verify(self.f.collector_public))
        self.assertIn("invalid_context_manifest", self.f.b1(manifest=tampered).reasons)
        self.assertIn("invalid_context_manifest", self.f.b2(manifest=tampered).reasons)

    def test_reordering_entries_breaks_verification(self):
        entries = self.f.manifest.ordered_entries
        reordered = replace(self.f.manifest, ordered_entries=(entries[1], entries[0], entries[2]))
        self.assertFalse(reordered.verify(self.f.collector_public))

    def test_unsigned_manifest_fails(self):
        unsigned = replace(self.f.manifest, collector_signature=None)
        self.assertFalse(unsigned.verify(self.f.collector_public))
        self.assertFalse(self.f.b1(manifest=unsigned).allowed)

    def test_untrusted_collector_is_rejected(self):
        decision = self.f.b1(collectors=CollectorRegistry())
        self.assertFalse(decision.allowed)
        self.assertIn("untrusted_collector", decision.reasons)

    def test_entries_root_matches_merkle_tree(self):
        commitments = [e.content_commitment for e in self.f.manifest.ordered_entries]
        expected = MerkleTree.from_hex_strings(commitments).root_hex
        self.assertEqual(self.f.manifest.entries_root(), expected)
        self.assertEqual(
            self.f.manifest.core_dict()["entries_root"], expected
        )


if __name__ == "__main__":
    unittest.main()
