# P2MR ML-DSA-65 experiments

The experiments test the new P2MR ML-DSA-65 authorization rule. They contain no ECC benchmark or legacy-output attack. Run with Python and the versions in `requirements.txt`:

```
python experiment/run.py
python experiment/pqc_attack.py
python experiment/plot.py
```

`run.py` starts two loopback HTTP validators with separate UTXO state, tests primary and recovery authorizations, adversarial mutations, and double-spend rejection, and cross-verifies ML-DSA signatures using two libraries. The deterministic signing seeds are public experiment fixtures.

`pqc_attack.py` creates 256 attacker-owned ML-DSA key pairs from public test seeds and attempts to match a separate fixed SHA-256 public-key commitment. The gate experiment uses an eight-qubit candidate index, an oracle compiled from the classically computed candidate hashes, and 4,096 shots per circuit. The selected hardware capacity references are IBM Heron r2 (156 programmable qubits) and Microsoft's announced Majorana 1 (eight qubits). Both run the same ideal circuit; these are capacity-only simulations, with no device noise or calibrated hardware execution. They are not full SHA-256 reversible circuits or simulations of all qubits in those devices.

The annealing experiment minimizes SHA-256 Hamming distance over candidate sets of 8, 16, and 32 owned public keys. A one-hot QUBO selects a candidate. It is embedded into an ideal Zephyr subgraph capped at 4,400 sites and maximum degree 20, inspired by D-Wave Advantage2's published capacity. Suzuki-Trotter Monte Carlo uses eight replicas, 128 sweeps, 32 reads, and three seeds per candidate count. Its schedule is a simulation choice, not D-Wave's calibrated A(s), B(s), temperature, noise or defect graph. The QUBO uses classically precomputed hashes; it does not encode SHA-256 gates or solve ML-DSA lattice problems. Optimizing hash Hamming distance has no established speedup for preimage search.

No matching candidate in a bounded set means that amplification or annealing within that set cannot produce a matching key. A zero-match result demonstrates the outcome of these searches, not a security proof for the protocol or a universal impossibility result for a machine. Neither physical qubit counts nor failed samples establish the security of ML-DSA. The proposal's cryptographic argument relies on FIPS 204 and its explicit commitment assumptions. No QPU jobs are submitted.

Figures use minimal labels and are exported as 600-dpi PNG plus vector PDF and SVG. The full methods belong here rather than inside the figures.

## Hardware sources

- [IBM processor types](https://quantum.cloud.ibm.com/docs/en/ibm-quantum-compute/processor-types): Heron r2, 156 programmable qubits.
- [Microsoft Majorana 1 announcement](https://news.microsoft.com/source/features/innovation/microsofts-majorana-1-chip-carves-new-path-for-quantum-computing/): eight announced topological qubits; future capacity is not used.
- [D-Wave Advantage2 specifications](https://docs.dwavequantum.com/en/latest/_downloads/17252e863c11eccaba303903f1416c0e/09-1313A-A_System_Specifications_for_D-Wave_Quantum_Computers.pdf): 4,400+ qubits, 20-way Zephyr connectivity.

## Result files

`results/protocol.csv` records each authorization check. `results/authorization_vector.json` contains a complete public test vector. `results_pqc/gate.csv`, `results_pqc/sqa.csv`, and `results_pqc/attack.json` contain attack samples and model details. All results are locally reproducible simulation outputs.
