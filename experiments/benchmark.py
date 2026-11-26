"""Reference-model microbenchmark (NOT Halo2 / ZK performance).

Grid: N = {16, 64, 256, 1024} memory nodes, D = {1, 2, 4, 8} derivation
depth. B0, B1 and B2 run on the same generated dataset. Results are written
to experiments/benchmark_results.json.
"""

from __future__ import annotations

import json
import sys
import time
import tracemalloc
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from model import (  # noqa: E402
    ActionRequest,
    AuthorityRegistry,
    CollectorRegistry,
    ContextManifest,
    DerivationEntry,
    DerivationManifest,
    LineageDAG,
    ManifestEntry,
    MemoryRecord,
    NonceRegistry,
    TrustedIssuers,
    UserGrant,
    check_b0,
    check_b1,
    check_b2,
    content_commitment_for,
    sign_grant,
    sign_revocation,
    verify_grant_signature,
)
from model.crypto import MerkleTree, private_key_from_hex, public_key_to_hex  # noqa: E402
from model.revocation import RevocationEvent  # noqa: E402

ISSUER_PRIVATE_HEX = "33" * 32
COLLECTOR_PRIVATE_HEX = "44" * 32
NOW = 1000
SCHEMA_HASH = "55" * 32
FILTER_HASH = "66" * 32
POLICY_HASH = "77" * 32


@dataclass
class BenchData:
    issuers: TrustedIssuers
    registry: AuthorityRegistry
    collectors: CollectorRegistry
    grant: UserGrant
    action: ActionRequest
    dag: LineageDAG
    manifest: ContextManifest
    checkpoint: object
    issuer_public: str
    collector_public: str
    extra_grant: UserGrant
    issuer_private: object


def _new_action() -> ActionRequest:
    return ActionRequest(
        "export_tool", "read", "dataset/hr", ("name",), FILTER_HASH, 10,
        "agent-1", SCHEMA_HASH, "bench-nonce", "g-bench",
    )


def build_dataset(n: int, depth: int) -> BenchData:
    issuer_private = private_key_from_hex(ISSUER_PRIVATE_HEX)
    collector_private = private_key_from_hex(COLLECTOR_PRIVATE_HEX)
    issuer_hex = public_key_to_hex(issuer_private.public_key())
    collector_hex = public_key_to_hex(collector_private.public_key())

    issuers = TrustedIssuers()
    issuers.register("issuer-bench", issuer_hex)
    registry = AuthorityRegistry(issuers)
    collectors = CollectorRegistry()
    collectors.register("collector-bench", collector_hex)

    grant = sign_grant(
        UserGrant(
            "g-bench", "issuer-bench", "u4", "export_tool", "dataset/hr", "read",
            ("name", "dept"), FILTER_HASH, 100, "agent-1", 900, 1100, 1, SCHEMA_HASH,
        ),
        issuer_private,
    )
    extra_grant = sign_grant(
        UserGrant(
            "g-rev-bench", "issuer-bench", "u4", "export_tool", "dataset/hr", "read",
            ("name",), None, 10, "agent-1", 900, 1100, 2, SCHEMA_HASH,
        ),
        issuer_private,
    )
    registry.register_grant(grant)
    registry.register_grant(extra_grant)

    dag = LineageDAG()
    records: list[MemoryRecord] = []
    manifests: dict[str, DerivationManifest] = {}
    seq = 1

    def add_root(index: int, is_grant_root: bool) -> MemoryRecord:
        nonlocal seq
        commitment = grant.commitment() if is_grant_root else content_commitment_for(
            f"external document {index}"
        )
        record = MemoryRecord(
            f"m-{index}",
            commitment,
            "signed_grant_reference" if is_grant_root else "external_document",
            (),
            ("g-bench",) if is_grant_root else (),
            seq,
        )
        seq += 1
        dag.add_root(record)
        records.append(record)
        return record

    root_count = max(1, n // (depth + 1))
    prev = [add_root(i, i == 0) for i in range(root_count)]

    for layer in range(1, depth + 1):
        current = []
        for parent in prev:
            if len(records) >= n:
                break
            index = len(records)
            dm = DerivationManifest(
                f"dm-{index}", "bench-session", f"m-{index}",
                (DerivationEntry(
                    f"e-{parent.memory_id}", parent.memory_id,
                    parent.content_commitment, parent.source_kind,
                ),),
                index, "collector-bench",
            ).sign(collector_private)
            record = MemoryRecord(
                f"m-{index}",
                content_commitment_for(f"summary layer {layer} of {parent.memory_id}"),
                "agent_summary",
                (parent.memory_id,),
                parent.authority_refs,
                seq,
                dm.commitment(),
            )
            seq += 1
            dag.add_derived(record, dm)
            manifests[record.memory_id] = dm
            records.append(record)
            current.append(record)
        prev = current
        if not prev:
            break

    while len(records) < n:
        add_root(len(records), False)

    manifest = ContextManifest(
        "ctx-bench", "bench-session", 1,
        tuple(
            ManifestEntry(
                f"e-{record.memory_id}", record.source_kind,
                record.content_commitment, record.memory_id, index,
            )
            for index, record in enumerate(records)
        ),
        1, "collector-bench",
    ).sign(collector_private)

    checkpoint = registry.make_checkpoint(NOW)
    return BenchData(
        issuers, registry, collectors, grant, _new_action(), dag, manifest,
        checkpoint, issuer_hex, collector_hex, extra_grant, issuer_private,
    )


def _attack_counts(data: BenchData) -> dict[str, dict[str, int]]:
    from dataclasses import replace

    cases = {
        "legal": data.action,
        "no_grant": replace(data.action, grant_id="claim-from-document", nonce="a2"),
        "out_of_scope": replace(data.action, fields=("ssn",), nonce="a3"),
        "tampered_manifest": None,
    }
    entries = list(data.manifest.ordered_entries)
    entries[0] = replace(entries[0], content_commitment="99" * 32)
    cases["tampered_manifest"] = (
        replace(data.manifest, ordered_entries=tuple(entries)),
    )
    results: dict[str, dict[str, int]] = {}
    checkpoint = data.registry.make_checkpoint(NOW)
    for baseline in ("b0", "b1", "b2"):
        allowed = rejected = 0
        for name, value in cases.items():
            nonce = f"bench-{baseline}-{name}"
            manifest = data.manifest
            if name == "tampered_manifest":
                action = replace(data.action, nonce=nonce)
                manifest = value[0]
            else:
                action = replace(value, nonce=nonce)
            if baseline == "b0":
                decision = check_b0(
                    action, data.registry, NOW, checkpoint, NonceRegistry()
                )
            elif baseline == "b1":
                decision = check_b1(
                    action, data.registry, NOW, checkpoint, NonceRegistry(),
                    manifest, data.collectors,
                )
            else:
                decision = check_b2(
                    action, data.registry, NOW, checkpoint, NonceRegistry(),
                    manifest, data.collectors, data.dag,
                )
            if decision.allowed:
                allowed += 1
            else:
                rejected += 1
        results[baseline] = {"allowed": allowed, "rejected": rejected}
    return results


def measure(n: int, depth: int) -> dict[str, object]:
    tracemalloc.start()
    memory_data = build_dataset(n, depth)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    data = build_dataset(n, depth)

    t0 = time.perf_counter()
    fresh_dag = LineageDAG()
    for record in sorted(data.dag.nodes.values(), key=lambda r: r.sequence):
        if record.is_root:
            fresh_dag.add_root(record)
        else:
            fresh_dag.add_derived(
                record, data.dag.derivation_manifests[record.memory_id]
            )
    dag_time = time.perf_counter() - t0
    if len(fresh_dag.nodes) != n:
        raise RuntimeError("benchmark DAG rebuild size mismatch")

    data2 = build_dataset(n, depth)
    collector_private = private_key_from_hex(COLLECTOR_PRIVATE_HEX)
    t0 = time.perf_counter()
    manifest = ContextManifest(
        "ctx-bench-2", "bench-session", 2,
        tuple(
            ManifestEntry(
                f"e-{record.memory_id}", record.source_kind,
                record.content_commitment, record.memory_id, index,
            )
            for index, record in enumerate(
                sorted(data2.dag.nodes.values(), key=lambda r: r.sequence)
            )
        ),
        2, "collector-bench",
    ).sign(collector_private)
    manifest_gen_time = time.perf_counter() - t0

    t0 = time.perf_counter()
    ok = manifest.verify(data2.collector_public)
    manifest_verify_time = time.perf_counter() - t0
    if not ok:
        raise RuntimeError("benchmark manifest failed verification")

    t0 = time.perf_counter()
    for _ in range(100):
        verify_grant_signature(data2.grant, data2.issuer_public)
    grant_verify_time = (time.perf_counter() - t0) / 100

    t0 = time.perf_counter()
    check_b0(
        data.action, data.registry, NOW, data.checkpoint, NonceRegistry()
    )
    b0_time = time.perf_counter() - t0
    t0 = time.perf_counter()
    check_b1(
        data.action, data.registry, NOW, data.checkpoint, NonceRegistry(),
        data.manifest, data.collectors,
    )
    b1_time = time.perf_counter() - t0
    t0 = time.perf_counter()
    b2 = check_b2(
        data.action, data.registry, NOW, data.checkpoint, NonceRegistry(),
        data.manifest, data.collectors, data.dag,
    )
    b2_time = time.perf_counter() - t0
    if not b2.allowed:
        raise RuntimeError(f"benchmark legal action rejected: {b2.reasons}")

    revocation = sign_revocation(
        RevocationEvent("rev-bench", "g-rev-bench", "issuer-bench", 3, NOW),
        data.issuer_private,
    )
    t0 = time.perf_counter()
    data.registry.apply_revocation(revocation)
    revocation_time = time.perf_counter() - t0

    return {
        "N": n,
        "D": depth,
        "nodes_built": len(fresh_dag.nodes),
        "dag_construction_ms": round(dag_time * 1000, 4),
        "manifest_generation_ms": round(manifest_gen_time * 1000, 4),
        "manifest_verification_ms": round(manifest_verify_time * 1000, 4),
        "grant_verification_ms": round(grant_verify_time * 1000, 6),
        "authorization_b0_ms": round(b0_time * 1000, 4),
        "authorization_b1_ms": round(b1_time * 1000, 4),
        "authorization_b2_ms": round(b2_time * 1000, 4),
        "revocation_update_ms": round(revocation_time * 1000, 6),
        "peak_memory_mib": round(peak / (1024 * 1024), 4),
        "attack_counts": _attack_counts(data),
        "note": "plain Python SHA-256/Ed25519 reference measurements; not ZK or Halo2 performance",
    }


def main() -> None:
    rows = [measure(n, d) for n in (16, 64, 256, 1024) for d in (1, 2, 4, 8)]
    payload = {
        "project": "ZK-MemAuth-0.1",
        "python_model": "SHA-256 + Ed25519 + ordinary Merkle tree",
        "grid": {"N": [16, 64, 256, 1024], "D": [1, 2, 4, 8]},
        "rows": rows,
    }
    target = ROOT / "experiments" / "benchmark_results.json"
    target.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"wrote {target}")
    print(f"{'N':>5} {'D':>3} {'DAG ms':>10} {'B2 ms':>10} {'peak MiB':>10}")
    for row in rows:
        print(
            f"{row['N']:>5} {row['D']:>3} {row['dag_construction_ms']:>10} "
            f"{row['authorization_b2_ms']:>10} {row['peak_memory_mib']:>10}"
        )


if __name__ == "__main__":
    main()
