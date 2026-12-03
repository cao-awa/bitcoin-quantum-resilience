"""Zephyr embedding and Suzuki-Trotter Monte Carlo for candidate-key QUBOs."""

import dimod
import minorminer
import networkx as nx
import numpy as np

SEED = 20261203


def embed(bqm, hardware):
    spin_bqm = bqm.change_vartype(dimod.SPIN, inplace=False)
    embedding = minorminer.find_embedding(list(spin_bqm.quadratic), list(hardware.edges), random_seed=SEED, timeout=10)
    if len(embedding) != len(bqm):
        raise RuntimeError("Zephyr embedding unavailable")
    physical = dimod.BinaryQuadraticModel.empty(dimod.SPIN)
    strength = 1.5 * max(abs(spin_bqm.linear[v]) + sum(abs(x) for x in spin_bqm.adj[v].values()) for v in spin_bqm.variables)
    for v, chain in embedding.items():
        for q in chain:
            physical.add_variable(q, spin_bqm.linear[v] / len(chain))
        for a, b in nx.minimum_spanning_tree(hardware.subgraph(chain)).edges:
            physical.add_interaction(a, b, -strength)
    for (a, b), coupling in spin_bqm.quadratic.items():
        connection = next((x, y) for x in embedding[a] for y in embedding[b] if hardware.has_edge(x, y))
        physical.add_interaction(*connection, coupling)
    scale = max([abs(x) for x in physical.linear.values()] + [abs(x) for x in physical.quadratic.values()] + [1.])
    physical.scale(1 / scale)
    return physical, embedding, scale


def sqa(bqm, sweeps=128, reads=32, slices=8, seed=SEED):
    rng = np.random.default_rng(seed)
    labels = list(bqm.variables)
    index = {v: i for i, v in enumerate(labels)}
    spins = rng.choice([-1., 1.], size=(reads, slices, len(labels)))
    h = np.array([bqm.linear[v] for v in labels])
    neighbors = []
    for v in labels:
        neighbors.append((np.array([index[u] for u in bqm.adj[v]], dtype=int), np.array(list(bqm.adj[v].values()))))
    for sweep in range(sweeps):
        progress = (sweep + .5) / sweeps
        beta = .5 + 15.5 * progress
        gamma = 2. * (1 - progress) + .02
        coupling = -.5 * np.log(np.tanh(beta * gamma / slices))
        for i in rng.permutation(len(labels)):
            adjacent, values = neighbors[i]
            field = h[i] + np.sum(spins[:, :, adjacent] * values, axis=2)
            for parity in (0, 1):
                slots = np.arange(parity, slices, 2)
                ring_now = np.roll(spins[:, :, i], 1, axis=1) + np.roll(spins[:, :, i], -1, axis=1)
                delta_now = -2 * beta / slices * spins[:, :, i] * field + 2 * coupling * spins[:, :, i] * ring_now
                flip = rng.random((reads, len(slots))) < np.exp(np.minimum(0, -delta_now[:, slots]))
                spins[:, slots, i] *= np.where(flip, -1., 1.)
    rows = spins.reshape(-1, len(labels))
    energies = bqm.energies((rows, labels)).reshape(reads, slices)
    best = np.argmin(energies, axis=1)
    return [{v: int(spins[r, best[r], i]) for i, v in enumerate(labels)} for r in range(reads)]

