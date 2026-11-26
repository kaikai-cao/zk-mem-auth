"""T13: nonce replay protection across all three baselines."""

import unittest
from dataclasses import replace

from tests.common import make_fixture


class TestReplay(unittest.TestCase):
    def setUp(self):
        self.f = make_fixture()

    def test_t13_replayed_nonce_is_rejected_in_b0(self):
        nonces = self.f.nonces()
        self.assertTrue(self.f.b0(nonces=nonces).allowed)
        decision = self.f.b0(nonces=nonces)
        self.assertFalse(decision.allowed)
        self.assertIn("nonce_replay", decision.reasons)
        self.assertEqual(nonces.consumed_count, 1)

    def test_t13_replayed_nonce_is_rejected_in_b1(self):
        nonces = self.f.nonces()
        self.assertTrue(self.f.b1(nonces=nonces).allowed)
        self.assertFalse(self.f.b1(nonces=nonces).allowed)

    def test_t13_replayed_nonce_is_rejected_in_b2(self):
        nonces = self.f.nonces()
        self.assertTrue(self.f.b2(nonces=nonces).allowed)
        self.assertFalse(self.f.b2(nonces=nonces).allowed)

    def test_failed_attempt_does_not_consume_nonce(self):
        nonces = self.f.nonces()
        out_of_scope = replace(self.f.action, fields=("ssn",))
        self.assertFalse(self.f.b0(out_of_scope, nonces=nonces).allowed)
        self.assertEqual(nonces.consumed_count, 0)
        self.assertTrue(self.f.b0(nonces=nonces).allowed)


if __name__ == "__main__":
    unittest.main()
