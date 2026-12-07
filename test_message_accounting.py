"""Length accounting must not reuse any input's authorization message."""
import json
from pathlib import Path
import unittest
from dataclasses import replace
from unittest.mock import patch

import p2mr_mldsa65_verify as v
from p2mr_mldsa65_reference import (
    Tx, TxIn, TxOut, PK_SIZE, SIG_SIZE, CONTROL_BYTE, CONTEXT,
    leaf_hash, leaf_script, p2mr_output, signature_message,
)


def fixture(n=2, script_size=1):
    keys = [bytes([i % 250 + 1]) * PK_SIZE for i in range(n)]
    recovery = b'\xff' * PK_SIZE
    spent = tuple(TxOut(2000, p2mr_output(k, recovery)) for k in keys)
    tx = Tx(2, 0, tuple(TxIn(i.to_bytes(32, 'little'), i, 0xfffffffd) for i in range(n)),
            (TxOut(1000, b'\x51' * script_size),))
    witnesses = tuple((bytes(SIG_SIZE), k, leaf_script(k), bytes([CONTROL_BYTE]) + leaf_hash(recovery)) for k in keys)
    return tx, spent, witnesses


class MessageAccountingTests(unittest.TestCase):
    def test_one_preflight_and_distinct_authorization_messages(self):
        for n in (1, 8, 32):
            with self.subTest(n=n):
                tx, spent, ws = fixture(n)
                expected = [signature_message(tx, spent, i, w[1]) for i, w in enumerate(ws)]
                with patch.object(v, 'signature_message', wraps=signature_message) as serialize, patch.object(v.ML_DSA_65, 'verify', return_value=True) as verify:
                    self.assertTrue(v.validate_transaction(tx, spent, ws))
                    self.assertEqual(serialize.call_count, n + 1)
                    self.assertEqual([c.args[1] for c in verify.call_args_list], expected)
                    self.assertEqual(len(set(expected)), n)

    def test_total_boundary_and_compact_size_transitions(self):
        for n in (1, 2, 8, 32, 252, 253):
            for size in (252, 253, 65535, 65536) if n <= 2 else (1,):
                with self.subTest(n=n, size=size):
                    tx, spent, ws = fixture(n, size)
                    total = sum(len(signature_message(tx, spent, i, w[1])) for i, w in enumerate(ws))
                    with patch.object(v, 'MAX_BLOCK_MESSAGE_BYTES', total), patch.object(v.ML_DSA_65, 'verify', return_value=True):
                        self.assertTrue(v.validate_transaction(tx, spent, ws))
                    with patch.object(v, 'MAX_BLOCK_MESSAGE_BYTES', total - 1), patch.object(v.ML_DSA_65, 'verify') as verify:
                        self.assertFalse(v.validate_transaction(tx, spent, ws))
                        verify.assert_not_called()

    def test_malformed_later_witness_rejected_before_crypto(self):
        tx, spent, ws = fixture()
        for bad in ((), (b'',), ws[1][:3], ws[1] + (b'extra',),
                    (ws[1][0], b'short', *ws[1][2:])):
            with self.subTest(length=len(bad)), patch.object(v.ML_DSA_65, 'verify') as verify:
                self.assertFalse(v.validate_transaction(tx, spent, (ws[0], bad)))
                verify.assert_not_called()

    def test_invalid_transaction_fields_rejected(self):
        tx, spent, ws = fixture()
        cases = [replace(tx, version=2**31), replace(tx, lock_time=-1),
                 replace(tx, inputs=(replace(tx.inputs[0], prev_txid_wire=b'bad'), tx.inputs[1])),
                 replace(tx, inputs=(replace(tx.inputs[0], sequence=2**32), tx.inputs[1])),
                 replace(tx, inputs=(tx.inputs[0], tx.inputs[0])), replace(tx, outputs=())]
        for bad in cases:
            with patch.object(v.ML_DSA_65, 'verify') as verify:
                self.assertFalse(v.validate_transaction(bad, spent, ws))
                verify.assert_not_called()

    def test_authorization_shape_and_individual_limit(self):
        tx, spent, ws = fixture()
        w = ws[0]
        bads = [(b'short', *w[1:]), (w[0], w[1], b'bad', w[3]),
                (*w[:3], b'bad'), (*w[:3], b'\x00' + w[3][1:])]
        for bad in bads:
            with patch.object(v.ML_DSA_65, 'verify') as verify:
                self.assertFalse(v.validate_authorization(tx, spent, 0, bad))
                verify.assert_not_called()
        length = len(signature_message(tx, spent, 0, w[1]))
        with patch.object(v, 'MAX_BLOCK_MESSAGE_BYTES', length - 1), patch.object(v.ML_DSA_65, 'verify') as verify:
            self.assertFalse(v.validate_authorization(tx, spent, 0, w))
            verify.assert_not_called()

    def test_real_signed_transaction_and_input_binding(self):
        keys = [v.ML_DSA_65.key_derive(bytes([i]) * 32) for i in (1, 2)]
        recovery, _ = v.ML_DSA_65.key_derive(b'\x03' * 32)
        tx, _, _ = fixture()
        spent = tuple(TxOut(2000, p2mr_output(pk, recovery)) for pk, _ in keys)
        ws = tuple((v.ML_DSA_65.sign(sk, signature_message(tx, spent, i, pk), ctx=CONTEXT, deterministic=True),
                    pk, leaf_script(pk), bytes([CONTROL_BYTE]) + leaf_hash(recovery)) for i, (pk, sk) in enumerate(keys))
        self.assertTrue(v.validate_transaction(tx, spent, ws))
        self.assertFalse(v.validate_transaction(tx, spent, ws[::-1]))
        self.assertFalse(v.validate_transaction(replace(tx, lock_time=1), spent, ws))

    def test_shipped_signed_two_input_vector(self):
        data = json.loads((Path(__file__).parent / 'bitforge/tests/vectors/authorization_two_inputs.json').read_text())
        raw = data['tx']
        tx = Tx(raw['version'], raw['lock_time'], tuple(TxIn(bytes.fromhex(h), i, s) for h, i, s in raw['inputs']),
                tuple(TxOut(n, bytes.fromhex(s)) for n, s in raw['outputs']))
        spent = tuple(TxOut(n, bytes.fromhex(s)) for n, s in data['spent'])
        ws = tuple(bytes.fromhex(x) for x in data['witness'])
        self.assertTrue(v.validate_authorization(tx, spent, data['signing_input'], ws))
        self.assertFalse(v.validate_authorization(tx, spent, 1 - data['signing_input'], ws))


if __name__ == '__main__': unittest.main()
