//! M-watt units as a covenant-ID token (KIP-20).
//!
//! Each token UTXO is a P2SH output whose redeem script is
//! `<owner x-only pubkey> <units as 8 bytes> BODY`, and whose output carries the M-watt covenant
//! id. Consensus guarantees the covenant id can only be inherited from an input that already has
//! it (or created fresh at genesis), so a fake "M-watt" output cannot be made out of thin air.
//!
//! BODY enforces a **transfer**, signed by the owner:
//! * exactly one input of this covenant in the transaction, and exactly `n` (1 or 2) outputs of it;
//! * output k (k < n) is a token UTXO for (owner_k, units_k): its script is rebuilt on chain from
//!   this same BODY, so the rules cannot be swapped out, it carries the same covenant id and is
//!   authorized by this input;
//! * every units_k > 0, and the units are conserved: sum(units_k) == units_in.
//!
//! The signature script pushes: `<sig> <ownerB> <unitsB> <ownerA> <unitsA> <n>` (ownerB/unitsB are
//! ignored when n = 1 but must still be present). Units are created only by a vault mint (genesis)
//! and destroyed only by settlement; those paths come with the multi-holder vault.

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::pay_to_script_hash_script;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderError};
use kaspa_txscript::serialize_i64;

/// Bytes of the per-UTXO header: push32 owner + push8 units.
pub const HEADER_LEN: usize = 1 + 32 + 1 + 8;

fn body_with_len(body_len: i64) -> Result<Vec<u8>, ScriptBuilderError> {
    let mut b = ScriptBuilder::new();
    // Stack: sig ownerB unitsB ownerA unitsA n owner_in units_in
    b.add_op(OpToAltStack)?.add_op(OpToAltStack)?; // alt: units_in owner_in
                                                   // ID of this covenant; exactly one of its inputs here.
    b.add_op(OpTxInputIndex)?.add_op(OpInputCovenantId)?;
    b.add_op(OpDup)?
        .add_op(OpCovInputCount)?
        .add_i64(1)?
        .add_op(OpNumEqualVerify)?;
    // Exactly n outputs of this covenant.
    b.add_op(OpDup)?
        .add_op(OpCovOutputCount)?
        .add_i64(2)?
        .add_op(OpPick)?
        .add_op(OpNumEqualVerify)?;
    // B = this BODY, read from the end of our own signature script (the redeem script is last).
    b.add_op(OpTxInputIndex)?
        .add_op(OpDup)?
        .add_op(OpTxInputScriptSigLen)?;
    b.add_op(OpDup)?
        .add_i64(body_len)?
        .add_op(OpSub)?
        .add_op(OpSwap)?
        .add_op(OpTxInputScriptSigSubstr)?;
    // Stack: sig ownerB unitsB ownerA unitsA n ID B
    check_output(&mut b, 0, 4, 3)?;
    b.add_i64(2)?
        .add_op(OpPick)?
        .add_i64(2)?
        .add_op(OpNumEqual)?;
    b.add_op(OpIf)?;
    check_output(&mut b, 1, 6, 5)?;
    b.add_i64(3)?
        .add_op(OpPick)?
        .add_i64(6)?
        .add_op(OpPick)?
        .add_op(OpAdd)?; // total = unitsA + unitsB
    b.add_op(OpElse)?;
    b.add_i64(2)?
        .add_op(OpPick)?
        .add_i64(1)?
        .add_op(OpNumEqualVerify)?; // n must be 1 or 2
    b.add_i64(3)?.add_op(OpPick)?; // total = unitsA
    b.add_op(OpEndIf)?;
    // Conservation: total == units_in.
    b.add_op(OpFromAltStack)?.add_op(OpFromAltStack)?; // ... total owner_in units_in
    b.add_op(OpRot)?.add_op(OpNumEqualVerify)?; // ... owner_in
                                                // Owner signs the transaction.
    b.add_i64(8)?
        .add_op(OpPick)?
        .add_op(OpSwap)?
        .add_op(OpCheckSigVerify)?;
    // Clean up: sig ownerB unitsB ownerA unitsA n ID B
    b.add_op(Op2Drop)?
        .add_op(Op2Drop)?
        .add_op(Op2Drop)?
        .add_op(Op2Drop)?
        .add_op(OpTrue)?;
    Ok(b.drain())
}

/// Check output `k` is a token UTXO for (owner at `owner_depth`, units at `units_depth`), where
/// depths are counted from the top with `B` on top and `ID` just below it.
fn check_output(
    b: &mut ScriptBuilder,
    k: i64,
    owner_depth: i64,
    units_depth: i64,
) -> Result<(), ScriptBuilderError> {
    // units > 0
    b.add_i64(units_depth)?
        .add_op(OpPick)?
        .add_i64(0)?
        .add_op(OpGreaterThan)?
        .add_op(OpVerify)?;
    // header = 0x20 || owner || 0x08 || units8
    b.add_data(&[0x20])?
        .add_i64(owner_depth + 1)?
        .add_op(OpPick)?
        .add_op(OpCat)?;
    b.add_data(&[0x08])?.add_op(OpCat)?;
    b.add_i64(units_depth + 1)?
        .add_op(OpPick)?
        .add_i64(8)?
        .add_op(OpNum2Bin)?
        .add_op(OpCat)?;
    // redeem = header || B ; spk = 00 00 | aa 20 <blake2b(redeem)> 87
    b.add_i64(1)?
        .add_op(OpPick)?
        .add_op(OpCat)?
        .add_op(OpBlake2b)?;
    b.add_data(&[0x00, 0x00, OpBlake2b, 0x20])?
        .add_op(OpSwap)?
        .add_op(OpCat)?
        .add_data(&[OpEqual])?
        .add_op(OpCat)?;
    b.add_i64(k)?.add_op(OpTxOutputSpk)?.add_op(OpEqualVerify)?;
    // Same covenant id, authorized by this input.
    b.add_i64(k)?
        .add_op(OpOutputCovenantId)?
        .add_i64(2)?
        .add_op(OpPick)?
        .add_op(OpEqualVerify)?;
    b.add_i64(k)?
        .add_op(OpOutputAuthorizingInput)?
        .add_op(OpTxInputIndex)?
        .add_op(OpNumEqualVerify)?;
    Ok(())
}

/// The token BODY (identical in every M-watt token UTXO).
pub fn body() -> Vec<u8> {
    // The body contains its own length; iterate until the encoding is stable.
    let mut len = 0i64;
    loop {
        let b = body_with_len(len).expect("token body builds");
        if b.len() as i64 == len {
            return b;
        }
        len = b.len() as i64;
    }
}

/// Redeem script of a token UTXO holding `units` for `owner`.
pub fn token_redeem(owner: &[u8; 32], units: i64) -> Vec<u8> {
    let mut r = vec![0x20];
    r.extend_from_slice(owner);
    r.push(0x08);
    r.extend_from_slice(&serialize_i64(units, Some(8)).unwrap());
    r.extend(body());
    r
}

pub fn token_spk(owner: &[u8; 32], units: i64) -> ScriptPublicKey {
    pay_to_script_hash_script(&token_redeem(owner, units))
}

/// Signature-script pushes for a transfer (before the redeem script is appended).
pub fn transfer_pushes(
    sig: &[u8],
    to_a: (&[u8; 32], i64),
    to_b: Option<(&[u8; 32], i64)>,
) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_data(sig).unwrap();
    let (ob, ub) = to_b.unwrap_or((to_a.0, 0));
    b.add_data(ob).unwrap();
    b.add_i64(ub).unwrap();
    b.add_data(to_a.0).unwrap();
    b.add_i64(to_a.1).unwrap();
    b.add_i64(if to_b.is_some() { 2 } else { 1 }).unwrap();
    b.drain()
}
