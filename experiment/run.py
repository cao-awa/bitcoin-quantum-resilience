"""Reproduce local P2MR ML-DSA authorization experiments."""

import csv
import importlib.metadata
import json
import platform
import sys
import threading
import time
from dataclasses import replace
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen

import numpy as np
from dilithium_py.ml_dsa import ML_DSA_65
from pqcrypto.sign import ml_dsa_65

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from p2mr_mldsa65_reference import CONTEXT, PK_SIZE, Tx, TxIn, TxOut, leaf_hash, leaf_script, p2mr_output, signature_message
from p2mr_mldsa65_verify import validate_transaction


OUT = Path(__file__).resolve().parent / "results"
SEED = 20261203


def write_csv(name, rows):
    with (OUT / name).open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def encode_tx(tx):
    return {
        "version": tx.version,
        "lock_time": tx.lock_time,
        "inputs": [[x.prev_txid_wire.hex(), x.prev_index, x.sequence] for x in tx.inputs],
        "outputs": [[x.value, x.script_pubkey.hex()] for x in tx.outputs],
    }


def decode_tx(data):
    return Tx(data["version"], data["lock_time"], tuple(TxIn(bytes.fromhex(h), n, s) for h, n, s in data["inputs"]), tuple(TxOut(v, bytes.fromhex(s)) for v, s in data["outputs"]))


def node(utxos):
    class Handler(BaseHTTPRequestHandler):
        ledger = dict(utxos)

        def log_message(self, *args):
            pass

        def do_POST(self):
            start = time.perf_counter()
            try:
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                tx = decode_tx(data["tx"])
                witnesses = tuple(tuple(bytes.fromhex(x) for x in w) for w in data["witnesses"])
                spent = tuple(self.ledger[(x.prev_txid_wire, x.prev_index)] for x in tx.inputs)
                valid = validate_transaction(tx, spent, witnesses)
                if valid and self.path == "/submit":
                    for txin in tx.inputs:
                        del self.ledger[(txin.prev_txid_wire, txin.prev_index)]
                response = {"accepted": bool(valid), "elapsed_ms": (time.perf_counter() - start) * 1000}
            except (KeyError, ValueError, TypeError, IndexError, OverflowError):
                response = {"accepted": False, "elapsed_ms": (time.perf_counter() - start) * 1000}
            body = json.dumps(response).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def request(server, tx, witness, path="/verify"):
    data = {"tx": encode_tx(tx), "witnesses": [[x.hex() for x in witness]]}
    req = Request("http://127.0.0.1:%d%s" % (server.server_port, path), data=json.dumps(data).encode(), headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=30) as reply:
        return json.load(reply)


def protocol_experiment():
    rng = np.random.default_rng(SEED)
    pk, sk = ML_DSA_65.key_derive(sha256(b"P2MR experiment primary").digest())
    recovery_pk, recovery_sk = ML_DSA_65.key_derive(sha256(b"P2MR experiment recovery").digest())
    spent = (TxOut(100_000, p2mr_output(pk, recovery_pk)),)
    tx = Tx(2, 0, (TxIn(b"\x11" * 32, 0, 0xFFFFFFFD),), (TxOut(99_000, spent[0].script_pubkey),))
    msg = signature_message(tx, spent, 0, pk)
    sig = ML_DSA_65.sign(sk, msg, ctx=CONTEXT, deterministic=True)
    witness = (sig, pk, leaf_script(pk), b"\xc5" + leaf_hash(recovery_pk))
    recovery_sig = ML_DSA_65.sign(recovery_sk, signature_message(tx, spent, 0, recovery_pk), ctx=CONTEXT, deterministic=True)
    recovery_witness = (recovery_sig, recovery_pk, leaf_script(recovery_pk), b"\xc5" + leaf_hash(pk))
    context_sig = ML_DSA_65.sign(sk, msg, ctx=b"other", deterministic=True)
    prehash_sig = ML_DSA_65.sign(sk, sha256(msg).digest(), ctx=CONTEXT, deterministic=True)
    variants = [
        ("primary", tx, witness, True),
        ("recovery", tx, recovery_witness, True),
        ("output_amount", replace(tx, outputs=(replace(tx.outputs[0], value=98_000),)), witness, False),
        ("output_script", replace(tx, outputs=(TxOut(99_000, b"\x51"),)), witness, False),
        ("sequence", replace(tx, inputs=(replace(tx.inputs[0], sequence=1),)), witness, False),
        ("version", replace(tx, version=3), witness, False),
        ("lock_time", replace(tx, lock_time=1), witness, False),
        ("signature_truncated", tx, (sig[:-1], *witness[1:]), False),
        ("zero_signature", tx, (bytes(len(sig)), *witness[1:]), False),
        ("wrong_context", tx, (context_sig, *witness[1:]), False),
        ("prehash_signature", tx, (prehash_sig, *witness[1:]), False),
        ("wrong_merkle_path", tx, (*witness[:3], b"\xc5" + bytes(32)), False),
        ("zero_depth", tx, (*witness[:3], b"\xc5"), False),
        ("wrong_version", tx, (*witness[:3], b"\xc1" + witness[3][1:]), False),
        ("annex", tx, (*witness, b"\x50"), False),
        ("missing_signature", tx, witness[1:], False),
    ]
    for i in range(64):
        bad = bytearray(sig)
        bad[int(rng.integers(len(bad)))] ^= 1 << int(rng.integers(8))
        variants.append(("signature_mutation_%02d" % i, tx, (bytes(bad), *witness[1:]), False))
    for i in range(32):
        variants.append(("random_signature_%02d" % i, tx, (rng.bytes(len(sig)), *witness[1:]), False))
    for i in range(32):
        bad_pk = rng.bytes(PK_SIZE)
        variants.append(("public_key_substitution_%02d" % i, tx, (sig, bad_pk, *witness[2:]), False))
    for i in range(16):
        attacker_pk, attacker_sk = ML_DSA_65.key_derive(sha256(b"attacker" + i.to_bytes(4, "little")).digest())
        attacker_msg = signature_message(tx, spent, 0, attacker_pk)
        attacker_sig = ML_DSA_65.sign(attacker_sk, attacker_msg, ctx=CONTEXT, deterministic=True)
        if not ML_DSA_65.verify(attacker_pk, attacker_msg, attacker_sig, ctx=CONTEXT):
            raise RuntimeError("Attacker-owned signature is not valid")
        variants.append(("owned_key_substitution_%02d" % i, tx, (attacker_sig, attacker_pk, witness[2], witness[3]), False))
        variants.append(("owned_path_substitution_%02d" % i, tx, (attacker_sig, attacker_pk, leaf_script(attacker_pk), witness[3]), False))
    servers = [node({(tx.inputs[0].prev_txid_wire, 0): spent[0]}) for _ in range(2)]
    rows = []
    try:
        for name, candidate, candidate_witness, expected in variants:
            for i, (server, _) in enumerate(servers):
                response = request(server, candidate, candidate_witness)
                rows.append({"case": name, "node": i, "expected": int(expected), "accepted": int(response["accepted"]), "elapsed_ms": response["elapsed_ms"]})
                if response["accepted"] != expected:
                    raise RuntimeError("Protocol mismatch: " + name)
        for i, (server, _) in enumerate(servers):
            for name, expected in (("commit", True), ("double_spend", False)):
                response = request(server, tx, witness, "/submit")
                rows.append({"case": name, "node": i, "expected": int(expected), "accepted": int(response["accepted"]), "elapsed_ms": response["elapsed_ms"]})
                if response["accepted"] != expected:
                    raise RuntimeError("UTXO mismatch: " + name)
    finally:
        for server, thread in servers:
            server.shutdown()
            server.server_close()
            thread.join()
    ml_dsa_65.verify(pk, msg, sig, context=CONTEXT)
    independent_ok = True
    other_pk, other_sk = ml_dsa_65.keygen()
    other_sig = ml_dsa_65.sign(other_sk, msg, context=CONTEXT)
    reverse_ok = bool(ML_DSA_65.verify(other_pk, msg, other_sig, ctx=CONTEXT))
    independent_rejected = False
    try:
        ml_dsa_65.verify(pk, msg + b"\x00", sig, context=CONTEXT)
    except ValueError:
        independent_rejected = True
    if not independent_ok or not reverse_ok or not independent_rejected:
        raise RuntimeError("Primitive interoperability failed")
    vector = {"tx": encode_tx(tx), "spent": [[x.value, x.script_pubkey.hex()] for x in spent], "message": msg.hex(), "context": CONTEXT.hex(), "witness": [x.hex() for x in witness], "recovery_witness": [x.hex() for x in recovery_witness]}
    (OUT / "authorization_vector.json").write_text(json.dumps(vector, indent=2) + "\n")
    write_csv("protocol.csv", rows)
    return {"checks": len(rows), "mismatches": 0, "invalid_accepted": sum(x["accepted"] for x in rows if not x["expected"]), "protocol_context_interoperability": [independent_ok, reverse_ok], "independent_mutation_rejected": independent_rejected}





def main():
    OUT.mkdir(exist_ok=True)
    results = {"seed": SEED, "python": platform.python_version(), "protocol": protocol_experiment()}
    (OUT / "summary.json").write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results, indent=2), flush=True)


if __name__ == "__main__":
    main()
