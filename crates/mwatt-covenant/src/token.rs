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
/// push32 owner + push8 units + kind opcode + push32 miner key + push8 fee rate.
pub const HEADER_LEN: usize = 1 + 32 + 1 + 8 + 1 + 1 + 32 + 1 + 8;
/// Offsets inside the redeem script of the vault-wide terms (miner key push + rate push).
const TERMS_AT: i64 = 43;
const MINER_KEY_AT: i64 = 44;
const RATE_AT: i64 = 77;

/// Terms shared by every token of one vault: the backing miner's x-only key (paid the usage fee)
/// and the full usage fee in sompi per transfer (smaller transfers pay their share), fixed at mint from the network's electricity
/// per on-chain transaction (see `mwatt_core::fee::transfer_fee_kwh`).
#[derive(Clone, Copy, Debug)]
pub struct TokenTerms {
    pub miner_key: [u8; 32],
    pub fee_per_transfer: i64,
}
impl TokenTerms {
    /// No usage fee (used in tests of other rules).
    pub const NONE: TokenTerms = TokenTerms {
        miner_key: [0u8; 32],
        fee_per_transfer: 0,
    };
}
/// Offset of the units bytes inside the redeem script.
#[allow(dead_code)]
const UNITS_AT: i64 = 34;
/// Most M-watt inputs one transaction may merge.
pub const MAX_INPUTS: i64 = 3;

fn body_with_len(body_len: i64) -> Result<Vec<u8>, ScriptBuilderError> {
    let redeem_len = HEADER_LEN as i64 + body_len;
    let mut b = ScriptBuilder::new();
    // Entry: sig oB uB kB oA uA kA n owner_in units_in kind_in miner_key rate
    // The terms are read later from our own script bytes; drop the pushed copies.
    b.add_op(Op2Drop)?;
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
    // inA / inB: units this transaction's M-watt inputs held for output A's / B's owner, so the
    // usage fee is charged only on what each owner GAINS (change back to yourself is free).
    b.add_i64(0)?.add_i64(0)?; // inA inB
    for k in 0..MAX_INPUTS {
        // depths: inB0 inA1 total2 B3 ID4 n5 kA6 uA7 oA8 kB9 uB10 oB11
        b.add_i64(4)?
            .add_op(OpPick)?
            .add_op(OpCovInputCount)?
            .add_i64(k)?
            .add_op(OpGreaterThan)?;
        b.add_op(OpIf)?;
        b.add_i64(4)?
            .add_op(OpPick)?
            .add_i64(k)?
            .add_op(OpCovInputIdx)?; // idx of k-th M-watt input
                                     // Its redeem script is the tail of its signature script: base = where it starts.
        b.add_op(OpDup)?
            .add_op(OpTxInputScriptSigLen)?
            .add_i64(redeem_len)?
            .add_op(OpSub)?;
        // owner = bytes [base+1, base+33)
        b.add_op(OpOver)?
            .add_op(OpOver)?
            .add_i64(1)?
            .add_op(OpAdd)?;
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_i64(33)?
            .add_op(OpAdd)?
            .add_op(OpTxInputScriptSigSubstr)?;
        // units = bytes [base+34, base+42)
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_i64(2)?
            .add_op(OpPick)?
            .add_i64(34)?
            .add_op(OpAdd)?;
        b.add_i64(3)?
            .add_op(OpPick)?
            .add_i64(42)?
            .add_op(OpAdd)?
            .add_op(OpTxInputScriptSigSubstr)?
            .add_op(OpBin2Num)?;
        b.add_op(OpDup)?
            .add_i64(0)?
            .add_op(OpGreaterThan)?
            .add_op(OpVerify)?;
        b.add_op(Op2Swap)?.add_op(Op2Drop)?; // owner u
                                             // total += u
        b.add_op(OpDup)?
            .add_i64(5)?
            .add_op(OpRoll)?
            .add_op(OpAdd)?
            .add_op(OpToAltStack)?;
        // depths: u0 owner1 inB2 inA3 B4 ID5 n6 kA7 uA8 oA9 kB10 uB11 oB12
        // inA += (owner == oA) * u
        b.add_i64(1)?
            .add_op(OpPick)?
            .add_i64(10)?
            .add_op(OpPick)?
            .add_op(OpEqual)?;
        b.add_i64(1)?
            .add_op(OpPick)?
            .add_op(OpMul)?
            .add_i64(4)?
            .add_op(OpRoll)?
            .add_op(OpAdd)?;
        // depths: inA0 u1 owner2 inB3 B4 ID5 n6 kA7 uA8 oA9 kB10 uB11 oB12
        // inB += (owner == oB) * u
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_i64(13)?
            .add_op(OpPick)?
            .add_op(OpEqual)?;
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_op(OpMul)?
            .add_i64(4)?
            .add_op(OpRoll)?
            .add_op(OpAdd)?;
        // stack: B owner u inA inB -> B inA inB -> B total inA inB
        b.add_op(Op2Swap)?.add_op(Op2Drop)?;
        b.add_op(OpFromAltStack)?.add_op(OpRot)?.add_op(OpRot)?;
        b.add_op(OpEndIf)?;
    }
    b.add_op(OpToAltStack)?.add_op(OpToAltStack)?; // alt: inB, inA (inA on top)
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
    b.add_op(OpFromAltStack)?
        .add_op(OpDrop)?
        .add_op(OpFromAltStack)?
        .add_op(OpDrop)?; // no usage fee on burns
    b.add_op(OpElse)?;
    // ---- D. outputs ----
    b.add_i64(2)?
        .add_op(OpPick)?
        .add_op(OpCovOutputCount)?
        .add_i64(4)?
        .add_op(OpPick)?
        .add_op(OpNumEqualVerify)?;
    check_output(&mut b, 0, 6, 5, 4, redeem_len)?;
    b.add_i64(3)?
        .add_op(OpPick)?
        .add_i64(2)?
        .add_op(OpNumEqual)?;
    b.add_op(OpIf)?;
    check_output(&mut b, 1, 9, 8, 7, redeem_len)?;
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
    // ---- Usage fee to the backing miner: base = units transferred (what output owners gained);
    //      fee = rate in tenths (one tenth per 100 M-watt moved, up to all of it), paid into the miner's fee box (last input -> last output,
    //      gaining at least the fee; see `crate::feebox`). ----
    //   depths: sumOut0 total1 B2 ID3 n4 kA5 uA6 oA7 kB8 uB9 oB10 sig11
    //   base = units transferred = what output owners gained:
    //     same = (n == 2 and oA == oB)   (two outputs to one owner count together)
    //     gA = max(0, uA + same x uB - inA) ; gB = (n == 2 and not same) x max(0, uB - inB)
    b.add_op(OpFromAltStack)?; // inA
    b.add_i64(8)?
        .add_op(OpPick)?
        .add_i64(12)?
        .add_op(OpPick)?
        .add_op(OpEqual)?;
    b.add_i64(6)?
        .add_op(OpPick)?
        .add_i64(2)?
        .add_op(OpNumEqual)?
        .add_op(OpBoolAnd)?; // same
    b.add_i64(8)?
        .add_op(OpPick)?
        .add_i64(1)?
        .add_op(OpPick)?
        .add_i64(13)?
        .add_op(OpPick)?
        .add_op(OpMul)?
        .add_op(OpAdd)?;
    b.add_i64(2)?
        .add_op(OpPick)?
        .add_op(OpSub)?
        .add_i64(0)?
        .add_op(OpMax)?; // gA
    b.add_op(OpRot)?.add_op(OpDrop)?.add_op(OpSwap)?; // sumOut gA same
    b.add_op(OpFromAltStack)?; // inB
    b.add_i64(12)?
        .add_op(OpPick)?
        .add_op(OpSwap)?
        .add_op(OpSub)?
        .add_i64(0)?
        .add_op(OpMax)?; // gB
    b.add_op(OpSwap)?.add_op(OpNot)?.add_op(OpMul)?;
    b.add_i64(6)?
        .add_op(OpPick)?
        .add_i64(2)?
        .add_op(OpNumEqual)?
        .add_op(OpMul)?;
    b.add_op(OpAdd)?; // base
    b.add_op(OpTxInputIndex)?
        .add_op(OpDup)?
        .add_op(OpTxInputScriptSigLen)?
        .add_i64(redeem_len - RATE_AT)?
        .add_op(OpSub)?;
    b.add_op(OpDup)?
        .add_i64(8)?
        .add_op(OpAdd)?
        .add_op(OpTxInputScriptSigSubstr)?
        .add_op(OpBin2Num)?;
    //   fee in tenths: tenths = min(10, ceil(base / FEE_STEP_UNITS)); fee = rate x tenths / 10
    b.add_op(OpSwap)?;
    b.add_i64(FEE_STEP_UNITS - 1)?
        .add_op(OpAdd)?
        .add_i64(FEE_STEP_UNITS)?
        .add_op(OpDiv)?;
    b.add_i64(10)?
        .add_op(OpMin)?
        .add_op(OpMul)?
        .add_i64(10)?
        .add_op(OpDiv)?;
    b.add_op(OpDup)?.add_i64(0)?.add_op(OpGreaterThan)?;
    b.add_op(OpIf)?;
    // Fee box spk = 00 00 | aa 20 blake2b(0x20 miner_key BOX_BODY) 87
    b.add_data(&[0x20])?;
    b.add_op(OpTxInputIndex)?
        .add_op(OpDup)?
        .add_op(OpTxInputScriptSigLen)?
        .add_i64(redeem_len - MINER_KEY_AT)?
        .add_op(OpSub)?;
    b.add_op(OpDup)?
        .add_i64(32)?
        .add_op(OpAdd)?
        .add_op(OpTxInputScriptSigSubstr)?
        .add_op(OpCat)?;
    b.add_data(&crate::feebox::feebox_body())?
        .add_op(OpCat)?
        .add_op(OpBlake2b)?;
    b.add_data(&[0x00, 0x00, OpBlake2b, 0x20])?
        .add_op(OpSwap)?
        .add_op(OpCat)?;
    b.add_data(&[OpEqual])?.add_op(OpCat)?;
    // ...is both the last input and the last output; the fee is what the box gained.
    b.add_op(OpDup)?;
    b.add_op(OpTxOutputCount)?
        .add_i64(1)?
        .add_op(OpSub)?
        .add_op(OpTxOutputSpk)?
        .add_op(OpEqualVerify)?;
    b.add_op(OpTxInputCount)?
        .add_i64(1)?
        .add_op(OpSub)?
        .add_op(OpTxInputSpk)?
        .add_op(OpEqualVerify)?;
    b.add_op(OpTxOutputCount)?
        .add_i64(1)?
        .add_op(OpSub)?
        .add_op(OpTxOutputAmount)?;
    b.add_op(OpTxInputCount)?
        .add_i64(1)?
        .add_op(OpSub)?
        .add_op(OpTxInputAmount)?;
    b.add_op(OpSub)?;
    b.add_op(OpLessThanOrEqual)?.add_op(OpVerify)?;
    b.add_op(OpElse)?;
    b.add_op(OpDrop)?;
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
    redeem_len: i64,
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
    // ...followed by the same vault terms as this token (miner key push + rate push).
    b.add_op(OpTxInputIndex)?
        .add_op(OpDup)?
        .add_op(OpTxInputScriptSigLen)?
        .add_i64(redeem_len - TERMS_AT)?
        .add_op(OpSub)?;
    b.add_op(OpDup)?
        .add_i64(42)?
        .add_op(OpAdd)?
        .add_op(OpTxInputScriptSigSubstr)?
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

/// Redeem script of a token UTXO with the given vault terms.
pub fn token_redeem_with(owner: &[u8; 32], units: i64, kind: i64, terms: &TokenTerms) -> Vec<u8> {
    let mut r = vec![0x20];
    r.extend_from_slice(owner);
    r.push(0x08);
    r.extend_from_slice(&serialize_i64(units, Some(8)).unwrap());
    r.push(0x50 + kind as u8);
    r.push(0x20);
    r.extend_from_slice(&terms.miner_key);
    r.push(0x08);
    r.extend_from_slice(&serialize_i64(terms.fee_per_transfer, Some(8)).unwrap());
    r.extend(body());
    r
}

pub fn token_spk_with(
    owner: &[u8; 32],
    units: i64,
    kind: i64,
    terms: &TokenTerms,
) -> ScriptPublicKey {
    pay_to_script_hash_script(&token_redeem_with(owner, units, kind, terms))
}

/// Redeem script with no usage fee.
pub fn token_redeem(owner: &[u8; 32], units: i64, kind: i64) -> Vec<u8> {
    token_redeem_with(owner, units, kind, &TokenTerms::NONE)
}

pub fn token_spk(owner: &[u8; 32], units: i64, kind: i64) -> ScriptPublicKey {
    token_spk_with(owner, units, kind, &TokenTerms::NONE)
}

/// The fee rises one tenth per this many units moved (100 M-watt); 1,000 M-watt and up pay it all.
pub const FEE_STEP_UNITS: i64 = 100_000;

/// Usage fee (sompi) for a transfer moving `units` key-owned units, as the script computes it:
/// `rate x min(10, ceil(units / 100 M-watt)) / 10` (none when only covenant-owned units move).
pub fn usage_fee(units: i64, terms: &TokenTerms) -> i64 {
    let tenths = ((units + FEE_STEP_UNITS - 1) / FEE_STEP_UNITS).min(10);
    terms.fee_per_transfer * tenths / 10
}

/// The miner's fee box address (usage fees collect there; see `crate::feebox`).
pub fn miner_fee_spk(terms: &TokenTerms) -> ScriptPublicKey {
    crate::feebox::feebox_spk(&terms.miner_key)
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
