"""Regenerate the deterministic JSON test vectors used by the test suite.

Run from the repository root:
    python experiments/generate_test_vectors.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from model import build_private_witness, build_public_statement  # noqa: E402
from tests.common import POLICY_HASH, make_fixture  # noqa: E402


def main() -> None:
    f = make_fixture()
    public = build_public_statement(f.manifest, f.checkpoint, f.action, POLICY_HASH)
    private = build_private_witness(
        f.dag,
        f.manifest,
        [f.derivation_manifest],
        f.grant,
        [],
        f.action,
        f.merkle_paths,
    )
    payload = {
        "project": "ZK-MemAuth-0.1",
        "note": "Plain cryptographic vectors; no zero-knowledge proof is generated.",
        "public_statement": json.loads(public.to_json()),
        "private_witness": json.loads(private.to_json()),
    }
    target = ROOT / "experiments" / "test_vectors.json"
    target.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"wrote {target}")


if __name__ == "__main__":
    main()
