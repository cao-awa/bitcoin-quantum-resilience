"""Bounded candidate-key attacks on the P2MR SHA-256 public-key commitment."""

import csv
import json
from hashlib import sha256
from pathlib import Path

import dimod
import dwave_networkx as dnx
import numpy as np
from dilithium_py.ml_dsa import ML_DSA_65
from qiskit import QuantumCircuit, transpile
from qiskit_aer import AerSimulator

from annealing_attack import embed, sqa

OUT = Path(__file__).resolve().parent / "results_pqc"
SEED = 20261203


def candidates(count):
    target_pk, _ = ML_DSA_65.key_derive(sha256(b"P2MR fixed victim key").digest())
    target = sha256(target_pk).digest()
    keys = [ML_DSA_65.key_derive(sha256(b"attacker" + i.to_bytes(4, "little")).digest())[0] for i in range(count)]
    distances = [sum(bin(a ^ b).count("1") for a, b in zip(sha256(pk).digest(), target)) for pk in keys]
    return target, keys, distances


def write(name, rows):
    with (OUT / name).open("w") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main():
    OUT.mkdir(exist_ok=True)
    target, keys, distances = candidates(256)
    marked = [i for i, pk in enumerate(keys) if sha256(pk).digest() == target]
    rows = []
    for capacity, machine in ((8, "Microsoft Majorana 1"), (156, "IBM Heron r2")):
        for k in (0, 1, 4, 12):
            qc = QuantumCircuit(8)
            qc.h(range(8))
            for _ in range(k):
                for index in marked:
                    zeros = [j for j in range(8) if not (index >> j & 1)]
                    for j in zeros:
                        qc.x(j)
                    qc.h(7)
                    qc.mcx(list(range(7)), 7)
                    qc.h(7)
                    for j in zeros:
                        qc.x(j)
                qc.h(range(8))
                qc.x(range(8))
                qc.h(7)
                qc.mcx(list(range(7)), 7)
                qc.h(7)
                qc.x(range(8))
                qc.h(range(8))
            qc.measure_all()
            compiled = transpile(qc, basis_gates=["u", "cx"], seed_transpiler=SEED)
            counts = AerSimulator(method="statevector", max_parallel_threads=2).run(compiled, shots=4096, seed_simulator=SEED).result().get_counts()
            rows.append({"machine": machine, "capacity": capacity, "simulated_qubits": 8, "iterations": k, "shots": 4096, "marked_candidates": len(marked), "matches": sum(v for x,v in counts.items() if int(x,2) in marked), "min_distance": min(distances)})
    write("gate.csv", rows)
    graph = dnx.zephyr_graph(12)
    graph = graph.subgraph(sorted(graph.nodes)[:4400]).copy()
    rows = []
    for n in (8, 16, 32):
        penalty = 257
        bqm = dimod.BinaryQuadraticModel({i: distances[i] - penalty for i in range(n)}, {(i,j): 2 * penalty for i in range(n) for j in range(i+1,n)}, penalty, dimod.BINARY)
        physical, embedding, scale = embed(bqm, graph)
        for trial in range(3):
            samples = sqa(physical, sweeps=128, reads=32, slices=8, seed=SEED + trial)
            for sample in samples:
                logical = {i: int(sum(sample[q] for q in chain) > 0) for i,chain in embedding.items()}
                selected = [i for i,v in logical.items() if v]
                distance = distances[selected[0]] if len(selected)==1 else 256
                rows.append({"candidates": n, "trial": trial, "physical_spins": len(physical), "slices": 8, "sweeps": 128, "valid_one_hot": int(len(selected)==1), "distance": distance, "commitment_match": int(len(selected)==1 and distance==0)})
    write("sqa.csv", rows)
    result = {"target_commitment": target.hex(), "seed": SEED, "key_candidates": len(keys), "marked_candidates": len(marked), "gate_records": 8, "sqa_reads": len(rows), "sqa_matches": sum(r["commitment_match"] for r in rows), "qpu_jobs": 0, "gate_model": "ideal capacity-only eight-qubit candidate-index circuit; candidate oracle classically precomputed", "anneal_model": "Suzuki-Trotter Monte Carlo on embedded one-hot candidate QUBO; energy is SHA256 distance; hashes classically precomputed", "dwave_model": "Advantage2-inspired ideal Zephyr subgraph capped at 4400 sites, degree at most 20; no calibration or schedule emulation", "full_sha256_oracle": False, "full_mldsa_key_recovery": False}
    (OUT / "attack.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2), flush=True)


if __name__ == "__main__":
    main()
