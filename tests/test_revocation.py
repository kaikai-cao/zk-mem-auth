"""T09, T10: revocation signature, monotonicity, replay and expiry."""

import unittest
from dataclasses import replace

from model import RevocationEvent, sign_revocation
from model.authority_registry import REVOKED, AuthorityError

from tests.common import NOW, make_fixture


class TestRevocation(unittest.TestCase):
    def setUp(self):
        self.f = make_fixture()

    def test_t09_revoked_grant_is_rejected(self):
        self.f.revoke()
        checkpoint = self.f.registry.make_checkpoint(NOW)
        decision = self.f.b0(checkpoint=checkpoint)
        self.assertFalse(decision.allowed)
        self.assertIn("grant_revoked", decision.reasons)
        self.assertFalse(self.f.b2(checkpoint=checkpoint).allowed)

    def test_revoked_grant_never_recovers(self):
        self.f.revoke()
        self.assertEqual(self.f.registry.status("g-001", NOW), REVOKED)
        self.assertEqual(self.f.registry.status("g-001", 99999), REVOKED)

    def test_t10_expired_grant_is_rejected(self):
        checkpoint = self.f.registry.make_checkpoint(1200)
        decision = self.f.b0(now=1200, checkpoint=checkpoint)
        self.assertFalse(decision.allowed)
        self.assertIn("grant_expired", decision.reasons)

    def test_revocation_with_forged_signature_is_rejected(self):
        forged = sign_revocation(
            RevocationEvent("rev-x", "g-001", "issuer-1", 1, NOW),
            self.f.collector_private,  # wrong signing key
        )
        with self.assertRaises(AuthorityError):
            self.f.registry.apply_revocation(forged)

    def test_duplicate_revocation_event_is_rejected(self):
        self.f.revoke()
        again = sign_revocation(
            RevocationEvent("rev-1", "g-001", "issuer-1", 2, NOW),
            self.f.issuer_private,
        )
        with self.assertRaises(AuthorityError):
            self.f.registry.apply_revocation(again)

    def test_non_monotonic_revocation_sequence_is_rejected(self):
        # Sequence 0 is a valid first event; a later lower sequence must fail.
        first = sign_revocation(
            RevocationEvent("rev-2", "g-001", "issuer-1", 2, NOW),
            self.f.issuer_private,
        )
        self.f.registry.apply_revocation(first)
        stale = sign_revocation(
            RevocationEvent("rev-stale", "g-001", "issuer-1", 1, NOW),
            self.f.issuer_private,
        )
        with self.assertRaises(AuthorityError):
            self.f.registry.apply_revocation(stale)

    def test_checkpoint_roots_change_after_revocation(self):
        before = self.f.checkpoint
        self.f.revoke()
        after = self.f.registry.make_checkpoint(NOW)
        self.assertNotEqual(before.revocation_root, after.revocation_root)
        self.assertFalse(self.f.registry.is_current_checkpoint(before, NOW))


if __name__ == "__main__":
    unittest.main()
