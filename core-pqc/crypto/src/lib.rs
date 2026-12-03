use fips204::{
    ml_dsa_65,
    traits::{SerDes, Verifier},
};

/// # Safety
/// The caller supplies readable buffers of the stated lengths for this call.
#[no_mangle]
pub unsafe extern "C" fn p2mr_mldsa65_verify(
    pk: *const u8,
    pk_len: usize,
    sig: *const u8,
    sig_len: usize,
    msg: *const u8,
    msg_len: usize,
) -> i32 {
    if pk.is_null()
        || sig.is_null()
        || msg.is_null()
        || pk_len != 1952
        || sig_len != 3309
        || msg_len > 16_777_216
    {
        return 0;
    }
    let pk: [u8; 1952] = unsafe { std::slice::from_raw_parts(pk, pk_len) }
        .try_into()
        .unwrap();
    let sig: [u8; 3309] = unsafe { std::slice::from_raw_parts(sig, sig_len) }
        .try_into()
        .unwrap();
    let msg = unsafe { std::slice::from_raw_parts(msg, msg_len) };
    match ml_dsa_65::PublicKey::try_from_bytes(pk) {
        Ok(pk) => i32::from(pk.verify(msg, &sig, b"Bitcoin-P2MR-MLDSA65")),
        Err(_) => 0,
    }
}
