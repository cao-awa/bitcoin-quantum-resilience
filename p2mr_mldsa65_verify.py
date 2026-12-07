"""P2MR authorization validation with the FIPS 204 external interface."""

from hashlib import sha256

from dilithium_py.ml_dsa import ML_DSA_65

from p2mr_mldsa65_reference import (
    CONTEXT, CONTROL_BYTE, LEAF_VERSION, PK_SIZE, SIG_SIZE,
    branch_hash, compact_size, signature_message, tagged_hash,
)


MAX_BLOCK_MESSAGE_BYTES = 16_777_216
MAX_MONEY = 21_000_000 * 100_000_000


def validate_authorization(tx, spent, input_index, witness):
    if not 0 <= input_index < len(tx.inputs) or len(tx.inputs) != len(spent):
        return False
    if len(witness) != 4:
        return False
    signature, pubkey, script, control = witness
    if len(signature) != SIG_SIZE or len(pubkey) != PK_SIZE or len(script) != 32:
        return False
    if len(control) < 33 or len(control) > 4097 or (len(control) - 1) % 32:
        return False
    if control[0] != CONTROL_BYTE or sha256(pubkey).digest() != script:
        return False
    root = tagged_hash("TapLeaf", bytes((LEAF_VERSION,)) + compact_size(len(script)) + script)
    for offset in range(1, len(control), 32):
        root = branch_hash(root, control[offset:offset + 32])
    if spent[input_index].script_pubkey != b"\x52\x20" + root:
        return False
    try:
        message = signature_message(tx, spent, input_index, pubkey)
        if len(message) > MAX_BLOCK_MESSAGE_BYTES:
            return False
        return ML_DSA_65.verify(pubkey, message, signature, ctx=CONTEXT)
    except (ValueError, OverflowError, IndexError):
        return False


def validate_transaction(tx, spent, witnesses):
    if not tx.inputs or not tx.outputs or len(spent) != len(tx.inputs):
        return False
    if len(witnesses) != len(tx.inputs):
        return False
    outpoints = [(x.prev_txid_wire, x.prev_index) for x in tx.inputs]
    if len(set(outpoints)) != len(outpoints):
        return False
    if any(not 0 <= x.value <= MAX_MONEY for x in (*spent, *tx.outputs)):
        return False
    if sum(x.value for x in tx.outputs) > sum(x.value for x in spent):
        return False
    if sum(x.value for x in spent) > MAX_MONEY:
        return False
    try:
        # Every message shares the transaction/spent-output prefix and ends in
        # a fixed-size input index and leaf hash. Validate every key's shape
        # before using one message length; authorization still binds each input.
        if any(len(w) != 4 or len(w[1]) != PK_SIZE for w in witnesses):
            return False
        total = len(tx.inputs) * len(signature_message(tx, spent, 0, witnesses[0][1]))
    except (ValueError, OverflowError, IndexError):
        return False
    if total > MAX_BLOCK_MESSAGE_BYTES:
        return False
    return all(validate_authorization(tx, spent, i, w) for i, w in enumerate(witnesses))
