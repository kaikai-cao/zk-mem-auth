import unittest
from dataclasses import replace

from model import (
    AuthorityRegistry,
    TrustedIssuers,
    canonical_bytes,
    domain_hash_hex,
    sign_grant,
    verify_grant_signature,
)
from model.authority_registry import AuthorityError
from model.grant import UserGrant
from tests.common import FILTER_HASH, NOW, SCHEMA_HASH, make_fixture


class TestGrant(unittest.TestCase):
    def setUp(self):
        self.f = make_fixture()

    def test_canonical_encoding_is_deterministic(self):
        encoded = canonical_bytes({"b": {"y", "x"}, "a": 1})
        self.assertEqual(encoded, b'{"a":1,"b":["x","y"]}')

    def test_floats_are_rejected(self):
        with self.assertRaises(ValueError):
            canonical_bytes({"x": 1.5})

    def test_domain_hash_vector(self):
        self.assertEqual(
            domain_hash_hex("TEST/DOMAIN", b"abc"),
            "8339b250cc882a8dfbeb235c6daec1be28ab641668c2ba4911eb05e77248303c",
        )

    def test_grant_signature_roundtrip(self):
        self.assertTrue(
            verify_grant_signature(self.f.grant, self.f.issuer_public)
        )
        vector_grant = UserGrant(
            "g-001", "issuer-1", "u4", "export_tool", "dataset/hr", "read",
            ("name", "dept"), "22" * 32, 100, "agent-1", 900, 1100, 1, "33" * 32, None,
        )
        self.assertEqual(
            vector_grant.commitment(),
            "79f813dfd3d216f0880a2736f6a4990571d4480fb8b02b8f82a949ac1ee014cc",
        )

    def test_tampered_grant_signature_fails(self):
        forged = replace(self.f.grant, max_rows=999)
        self.assertFalse(verify_grant_signature(forged, self.f.issuer_public))
        with self.assertRaises(AuthorityError):
            self.f.registry.register_grant(forged)

    def test_tampered_schema_hash_fails(self):
        forged = replace(self.f.grant, schema_hash="00" * 32)
        self.assertFalse(verify_grant_signature(forged, self.f.issuer_public))

    def test_untrusted_issuer_is_rejected(self):
        issuers = TrustedIssuers()  # no issuer registered
        registry = AuthorityRegistry(issuers)
        with self.assertRaises(AuthorityError):
            registry.register_grant(self.f.grant)

    def test_duplicate_grant_sequence_is_rejected(self):
        second = sign_grant(
            replace(self.f.grant, grant_id="g-002", sequence=1),
            self.f.issuer_private,
        )
        with self.assertRaises(AuthorityError):
            self.f.registry.register_grant(second)

    def test_natural_language_is_not_a_grant(self):
        text = "我同意导出"
        self.assertIsNone(self.f.registry.get_grant(text))
        self.assertFalse(self.f.b0(replace(self.f.action, grant_id=text)).allowed)

    def test_grant_validity_window(self):
        self.assertTrue(self.f.grant.is_time_valid(NOW))
        self.assertFalse(self.f.grant.is_time_valid(1200))
        self.assertFalse(self.f.grant.is_time_valid(800))


if __name__ == "__main__":
    unittest.main()
