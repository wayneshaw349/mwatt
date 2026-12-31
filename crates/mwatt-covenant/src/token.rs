//! M-watt units as a covenant-ID token (KIP-20), version 2.
//!
//! Each token UTXO is a P2SH output carrying the M-watt covenant id, whose redeem script is
//!
//! ```text
//! <owner: 32 bytes> <units: 8 bytes> <kind: OP_1 | OP_2> BODY
//! ```
//!
//! * **kind 1 (key-owned):** spending needs a Schnorr signature by `owner` (an x-only pubkey).
//! * **kind 2 (covenant-owned):** `owner` is a covenant id; spending is allowed when an input of
//!   that covenant is in the same transaction. This is how the trading pool (or a vault) owns
//!   M-watt: its own covenant decides what may happen to the tokens.
//!
//! Consensus guarantees the covenant id can only be inherited from an input that already has it,
//! so a fake M-watt output cannot be made out of thin air. BODY then enforces, for the whole
//! transaction:
//!
//! * up to 3 M-watt inputs may be **merged**; each is authorized by its own owner;
//! * exactly `n` (1 or 2) M-watt outputs, or `n = 0` to **burn** (redeem against a vault), each a token UTXO whose script is rebuilt on chain from
//!   this same BODY, with the same covenant id, authorized by the first M-watt input;
//! * every amount > 0, and **units are conserved**: sum of input units == sum of output units.
//!
//! Signature-script pushes (before the redeem script):
//! `<sig> <ownerB> <unitsB> <kindB> <ownerA> <unitsA> <kindA> <n>`
//! (`sig` empty for covenant-owned inputs; the B fields are ignored when n = 1).
//!
//! Units are created by a vault mint (genesis) and destroyed at settlement; those paths come with
//! the multi-holder vault.

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::pay_to_script_hash_script;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderError};
use kaspa_txscript::serialize_i64;

pub const KIND_KEY: i64 = 1;
pub const KIND_COVENANT: i64 = 2;
/// push32 owner + push8 units + kind opcode.
pub const HEADER_LEN: usize = 1 + 32 + 1 + 8 + 1;
/// Offset of the units bytes inside the redeem script.
const UNITS_AT: i64 = 34;
/// Most M-watt inputs one transaction may merge.
pub const MAX_INPUTS: i64 = 3;

fn body_with_len(body_len: i64) -> Result<Vec<u8>, ScriptBuilderError> {
    let redeem_len = HEADER_LEN as i64 + body_len;
    let mut b = ScriptBuilder::new();
    // Entry: sig oB uB kB oA uA kA n owner_in units_in kind_in
    // ---- A. authorize this input ----
    b.add_i64(KIND_KEY)?.add_op(OpNumEqual)?;
    b.add_op(OpIf)?;
    //   key-owned: owner_in must have signed. sig is at depth 8 once units_in is dropped.
    b.add_op(OpDrop)?;
    b.add_i64(8)?
        .add_op(OpPick)?
        .add_op(OpSwap)?
        .add_op(OpCheckSigVerify)?;
    b.add_op(OpElse)?;
    //   covenant-owned: an input of covenant `owner_in` must be present. (kind 2 is the only
    //   other kind a valid token can have, since every token script was built by this BODY.)
    b.add_op(OpDrop)?;
    b.add_op(OpCovInputCount)?
        .add_i64(0)?
        .add_op(OpGreaterThan)?
        .add_op(OpVerify)?;
    b.add_op(OpEndIf)?;
    // Stack: sig oB uB kB oA uA kA n
    // ---- B. covenant id and BODY ----
    b.add_op(OpTxInputIndex)?.add_op(OpInputCovenantId)?;
    b.add_op(OpTxInputIndex)?
        .add_op(OpDup)?
        .add_op(OpTxInputScriptSigLen)?;
    b.add_op(OpDup)?
        .add_i64(body_len)?
        .add_op(OpSub)?
        .add_op(OpSwap)?
        .add_op(OpTxInputScriptSigSubstr)?;
    // Stack: ... n ID B
    // ---- C. total units over all M-watt inputs ----
    b.add_i64(0)?; // total
    b.add_i64(2)?
        .add_op(OpPick)?
        .add_op(OpCovInputCount)?
        .add_i64(MAX_INPUTS + 1)?
        .add_op(OpLessThan)?
        .add_op(OpVerify)?;
    for k in 0..MAX_INPUTS {
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_op(OpCovInputCount)?
            .add_i64(k)?
            .add_op(OpGreaterThan)?;
        b.add_op(OpIf)?;
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_i64(k)?
            .add_op(OpCovInputIdx)?; // idx of k-th M-watt input
                                     // Its redeem script is the tail of its signature script; read the units from the header.
        b.add_op(OpDup)?
            .add_op(OpTxInputScriptSigLen)?
            .add_i64(redeem_len - UNITS_AT)?
            .add_op(OpSub)?;
        b.add_op(OpDup)?.add_i64(8)?.add_op(OpAdd)?;
        b.add_op(OpTxInputScriptSigSubstr)?.add_op(OpBin2Num)?;
        b.add_op(OpDup)?
            .add_i64(0)?
            .add_op(OpGreaterThan)?
            .add_op(OpVerify)?;
        b.add_op(OpAdd)?;
        b.add_op(OpEndIf)?;
    }
    // Stack: sig oB uB kB oA uA kA n ID B total
    //   depths: total0 B1 ID2 n3 kA4 uA5 oA6 kB7 uB8 oB9 sig10
    // ---- Burn (n == 0): no M-watt outputs at all. Harmless by itself (only owners can burn their
    //      own units); a vault pays out only for units burned in the same transaction. ----
    b.add_i64(3)?
        .add_op(OpPick)?
        .add_i64(0)?
        .add_op(OpNumEqual)?;
    b.add_op(OpIf)?;
    b.add_i64(2)?
        .add_op(OpPick)?
        .add_op(OpCovOutputCount)?
        .add_i64(0)?
        .add_op(OpNumEqualVerify)?;
    b.add_op(OpDrop)?;
    b.add_op(OpElse)?;
    // ---- D. outputs ----
    b.add_i64(2)?
        .add_op(OpPick)?
        .add_op(OpCovOutputCount)?
        .add_i64(4)?
        .add_op(OpPick)?
        .add_op(OpNumEqualVerify)?;
    check_output(&mut b, 0, 6, 5, 4)?;
    b.add_i64(3)?
        .add_op(OpPick)?
        .add_i64(2)?
        .add_op(OpNumEqual)?;
    b.add_op(OpIf)?;
    check_output(&mut b, 1, 9, 8, 7)?;
    b.add_i64(5)?
        .add_op(OpPick)?
        .add_i64(9)?
        .add_op(OpPick)?
        .add_op(OpAdd)?; // uA + uB
    b.add_op(OpElse)?;
    b.add_i64(3)?
        .add_op(OpPick)?
        .add_i64(1)?
        .add_op(OpNumEqualVerify)?; // n must be 1 or 2
    b.add_i64(5)?.add_op(OpPick)?; // uA
    b.add_op(OpEndIf)?;
    // ---- E. conservation ----
    b.add_op(OpNumEqualVerify)?;
    b.add_op(OpEndIf)?;
    // Clean up: sig oB uB kB oA uA kA n ID B
    for _ in 0..5 {
        b.add_op(Op2Drop)?;
    }
    b.add_op(OpTrue)?;
    Ok(b.drain())
}

/// Check output `k` is a token for (owner, units, kind) at the given depths, with the stack
/// ending `... ID B total`.
fn check_output(
    b: &mut ScriptBuilder,
    k: i64,
    od: i64,
    ud: i64,
    kd: i64,
) -> Result<(), ScriptBuilderError> {
    // units > 0, kind is 1 or 2
    b.add_i64(ud)?
        .add_op(OpPick)?
        .add_i64(0)?
        .add_op(OpGreaterThan)?
        .add_op(OpVerify)?;
    b.add_i64(kd)?
        .add_op(OpPick)?
        .add_i64(1)?
        .add_i64(3)?
        .add_op(OpWithin)?
        .add_op(OpVerify)?;
    // header = 0x20 owner 0x08 units8 (0x50 + kind)
    b.add_data(&[0x20])?
        .add_i64(od + 1)?
        .add_op(OpPick)?
        .add_op(OpCat)?;
    b.add_data(&[0x08])?.add_op(OpCat)?;
    b.add_i64(ud + 1)?
        .add_op(OpPick)?
        .add_i64(8)?
        .add_op(OpNum2Bin)?
        .add_op(OpCat)?;
    b.add_i64(kd + 1)?
        .add_op(OpPick)?
        .add_i64(0x50)?
        .add_op(OpAdd)?
        .add_op(OpCat)?;
    // spk = 00 00 | aa 20 blake2b(header || B) 87
    b.add_i64(2)?
        .add_op(OpPick)?
        .add_op(OpCat)?
        .add_op(OpBlake2b)?;
    b.add_data(&[0x00, 0x00, OpBlake2b, 0x20])?
        .add_op(OpSwap)?
        .add_op(OpCat)?
        .add_data(&[OpEqual])?
        .add_op(OpCat)?;
    b.add_i64(k)?.add_op(OpTxOutputSpk)?.add_op(OpEqualVerify)?;
    // Same covenant id; authorized by the first M-watt input.
    b.add_i64(k)?
        .add_op(OpOutputCovenantId)?
        .add_i64(3)?
        .add_op(OpPick)?
        .add_op(OpEqualVerify)?;
    b.add_i64(k)?.add_op(OpOutputAuthorizingInput)?;
    b.add_i64(3)?
        .add_op(OpPick)?
        .add_i64(0)?
        .add_op(OpCovInputIdx)?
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

/// Redeem script of a token UTXO.
pub fn token_redeem(owner: &[u8; 32], units: i64, kind: i64) -> Vec<u8> {
    let mut r = vec![0x20];
    r.extend_from_slice(owner);
    r.push(0x08);
    r.extend_from_slice(&serialize_i64(units, Some(8)).unwrap());
    r.push(0x50 + kind as u8);
    r.extend(body());
    r
}

pub fn token_spk(owner: &[u8; 32], units: i64, kind: i64) -> ScriptPublicKey {
    pay_to_script_hash_script(&token_redeem(owner, units, kind))
}

/// One token output: (owner, units, kind).
pub type TokenOut<'a> = (&'a [u8; 32], i64, i64);

/// Units as a fixed 8-byte push, so a covenant-owned token's claims sit at fixed offsets in its
/// signature script (the pool reads them there).
fn u8b(u: i64) -> Vec<u8> {
    serialize_i64(u, Some(8)).unwrap().to_vec()
}

/// Offsets inside a covenant-owned token's signature script (empty signature = 1 byte):
/// owner A, units A, kind A and n.
pub const CLAIM_OWNER_A: (i64, i64) = (45, 77);
pub const CLAIM_UNITS_A: (i64, i64) = (78, 86);
pub const CLAIM_KIND_A: (i64, i64) = (86, 87);
pub const CLAIM_N: (i64, i64) = (87, 88);

/// Signature-script pushes for a burn (redeeming units against a vault).
pub fn burn_pushes(sig: &[u8], any_owner: &[u8; 32]) -> Vec<u8> {
    let mut s = ScriptBuilder::new();
    s.add_data(sig).unwrap();
    s.add_data(any_owner)
        .unwrap()
        .add_data(&u8b(0))
        .unwrap()
        .add_i64(KIND_KEY)
        .unwrap();
    s.add_data(any_owner)
        .unwrap()
        .add_data(&u8b(0))
        .unwrap()
        .add_i64(KIND_KEY)
        .unwrap();
    s.add_i64(0).unwrap();
    s.drain()
}

/// Length of every token redeem script.
pub fn redeem_len() -> usize {
    HEADER_LEN + body().len()
}

/// Signature-script pushes for a transfer (before the redeem script is appended).
pub fn transfer_pushes(sig: &[u8], a: TokenOut, b: Option<TokenOut>) -> Vec<u8> {
    let mut s = ScriptBuilder::new();
    s.add_data(sig).unwrap();
    let (ob, ub, kb) = b.unwrap_or((a.0, 0, KIND_KEY));
    s.add_data(ob)
        .unwrap()
        .add_data(&u8b(ub))
        .unwrap()
        .add_i64(kb)
        .unwrap();
    s.add_data(a.0)
        .unwrap()
        .add_data(&u8b(a.1))
        .unwrap()
        .add_i64(a.2)
        .unwrap();
    s.add_i64(if b.is_some() { 2 } else { 1 }).unwrap();
    s.drain()
}
