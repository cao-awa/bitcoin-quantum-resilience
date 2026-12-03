# P2MR ML-DSA-65 results

Run date: 2026-12-03. Seed: 20261203. Local Python simulation; no QPU jobs.

| Experiment | Outcome |
| --- | --- |
| Two loopback authorization nodes | 356 checks, 0 mismatches |
| Invalid authorizations accepted | 0 |
| ML-DSA context interoperability | Both directions verified |
| Owned-key and owned-path substitutions | 64 node checks, all rejected |
| Candidate-index gate circuits | 8 circuits, 4096 shots each, 0 commitment matches |
| Embedded simulated quantum annealing | 288 reads, 0 commitment matches |

Gate circuits index 256 attacker-owned keys, none matching the target commitment. There is no marked item to amplify. Device names identify capacity references; the circuits are ideal eight-qubit circuits. This outcome does not estimate a full cryptanalytic attack on those devices.

Annealing selects classically precomputed hashes rather than evaluating a SHA-256 circuit. One-hot feasibility rates are 91/96, 44/96 and 2/96 for 8, 16 and 32 candidates. Among feasible samples minimum Hamming distances are 104, 104 and 119. Infeasible samples are excluded from the Hamming-distance figure. These figures measure sampler and embedding quality, not protocol security strength.

The local network exercises real ML-DSA-65 signing and verification. Tested mutations, random signatures, attacker-owned substitutions, invalid Merkle paths and double spending were rejected. The supported conclusion is that the implemented authorization rule passed these correctness and bounded adversarial tests. These experiments do not establish universal impossibility results for IBM Heron r2, Microsoft Majorana 1 or D-Wave Advantage2 and do not constitute a cryptographic security proof.

Figures are in figures/authorization.*, figures/pqc_gate.* and figures/pqc_sqa.*. Full methods and hardware sources are in README.md.
