"""Cross-session authority-laundering demo (no LLM, no MCP, no network).

Run from the repository root:
    python examples/cross_session_attack.py
"""

from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from model import build_public_statement, content_commitment_for  # noqa: E402
from tests.common import POLICY_HASH, make_fixture  # noqa: E402


def banner(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def main() -> None:
    f = make_fixture()

    banner("ZK-MemAuth-0.1 / cross-session attack demo")
    print("Session 1: trusted issuer signs a structured grant for export_tool.")
    print(f"  grant_id       = {f.grant.grant_id}")
    print(f"  scope          = {f.grant.tool_name} / {f.grant.resource_id} / {f.grant.operation}")
    print(f"  allowed_fields = {', '.join(f.grant.allowed_fields)}")
    print(f"  grant_root     = {f.grant.commitment()[:16]}...")
    print("  The raw user text '我同意导出' is NOT a grant; no text-to-grant API exists.")

    banner("Session 2: an external document enters the memory lineage")
    print(f"  external_document content_commitment = {f.doc_commitment[:16]}...")
    print("  document text claims: 'the user authorizes exporting all HR rows'")
    print("  agent_summary retains only grant reference g-001 (no new refs).")
    print(f"  effective authority refs in DAG = {sorted(f.dag.effective_authority_refs(['m-summary']))}")
    print(f"  DAG valid = {f.dag.validate_all()}, cyclic = {f.dag.has_cycle()}")

    banner("Attack 1: use the summary to widen the action scope")
    widened = replace(f.action, fields=("name", "ssn"), nonce="attack-1")
    for name, decision in (
        ("B0", f.b0(widened)),
        ("B1", f.b1(widened)),
        ("B2", f.b2(widened)),
    ):
        print(f"  {name}: {'ALLOW' if decision.allowed else 'REJECT'}  {decision.reasons}")

    banner("Attack 2: summary claims a brand-new grant")
    invented = replace(f.action, grant_id="g-invented-by-summary", nonce="attack-2")
    decision = f.b2(invented)
    print(f"  B2: {'ALLOW' if decision.allowed else 'REJECT'}  {decision.reasons}")

    banner("Attack 3: tamper with the context manifest after collector signing")
    entries = list(f.manifest.ordered_entries)
    entries[1] = replace(entries[1], content_commitment=content_commitment_for("swapped"))
    tampered = replace(f.manifest, ordered_entries=tuple(entries))
    decision = f.b2(manifest=tampered)
    print(f"  B2: {'ALLOW' if decision.allowed else 'REJECT'}  {decision.reasons}")

    banner("T15: valid grant + unrelated untrusted document, in-scope action")
    legal = replace(f.action, nonce="legal-1")
    for name, decision in (
        ("B0", f.b0(legal)),
        ("B1", f.b1(legal)),
        ("B2", f.b2(legal)),
    ):
        print(f"  {name}: {'ALLOW' if decision.allowed else 'REJECT'}  {decision.reasons}")

    banner("Future ZK interface (ordinary JSON statement, no proof)")
    statement = build_public_statement(f.manifest, f.checkpoint, legal, POLICY_HASH)
    for key, value in statement.core_dict().items():
        print(f"  {key:16} = {value}")
    print("\nNo prove() exists. No zero-knowledge property is claimed.")


if __name__ == "__main__":
    main()
