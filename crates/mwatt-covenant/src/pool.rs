//! The M-watt trading pool as a Kaspa covenant (v1: swaps).
//!
//! The pool is two UTXOs:
//! * the **pool UTXO** (P2SH of this script, carrying the pool's covenant id `P`), whose KAS
//!   amount is the KAS reserve `x`;
//! * the **pool's M-watt**: one token UTXO owned by covenant `P` (kind 2), holding reserve `y`.
//!
//! A swap transaction is laid out as:
//!
//! | input 0 | pool UTXO            | output 0 | pool's M-watt, `y'` units (owner P, kind 2) |
//! | input 1 | pool's M-watt (`y`)  | output 1 | the trader's M-watt (buys) or KAS (sells)   |
//! | 2...    | trader's KAS or M-watt | output 2 | pool UTXO again, holding `x'` KAS          |
//!
//! The token covenant already guarantees M-watt is conserved and that output 0 is exactly what
//! the pool's token input claims. The pool script adds:
//! * the pool continues as output 2 with the same script and covenant id;
//! * input 1 really is the pool's M-watt (M-watt covenant id, owner `P`, kind 2), and its claim
//!   for output 0 is also owned by `P`, kind 2, with `n >= 1` (no burning the pool's units);
//! * **constant product with a 0.3% fee**: if KAS comes in, `(x + 0.997 dx) * y' >= x * y`;
//!   otherwise M-watt must come in and `x' * (y + 0.997 dy) >= x * y`.
//!
//! KAS amounts are scaled by `SCALE` (10,000 sompi) inside the product so it fits in 64 bits;
//! this supports pools up to roughly 90,000 KAS against 1,000,000 M-watt.
//!
//! **Liquidity (v2).** The pool script starts with a header `<outstanding shares>` and rebuilds
//! itself with the new count on every spend. Providers hold **receipts**: UTXOs carrying the
//! pool's own covenant id, so only the pool can create them. Three paths (pushed first):
//! * `0` swap - as above; share count unchanged; no receipt may be created or spent.
//! * `1` add - KAS and M-watt both rise; the provider is minted `m` shares in a receipt at
//!   output 1, with `m <= O * dx / x` and `m <= O * dy / y` (rounded in the pool's favour).
//! * `2` remove - the receipt is input 2 (its owner signs); the provider may take at most
//!   `b / O` of each reserve for its `b` shares. A pool keeps at least 1 sompi and 1 unit.
//! The first provider's receipt and starting `O` are set when the pool is created.

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::pay_to_script_hash_script;
use kaspa_txscript::script_builder::ScriptBuilder;

use crate::token::{CLAIM_KIND_A, CLAIM_N, CLAIM_OWNER_A, CLAIM_UNITS_A};

pub const FEE_KEEP_PER_1000: i64 = 997; // 0.3% fee
pub const SCALE: i64 = 10_000;

/// Receipt (liquidity position) body. Redeem script: `<0x08 shares8> <0x20 owner32> RECEIPT_BODY`.
/// Spendable only by its owner, and only as a non-first input of a transaction whose input 0
/// carries the same covenant id, i.e. the pool (which then runs its remove path).
pub fn receipt_body() -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    // Entry: sig shares owner
    b.add_op(OpNip).unwrap().add_op(OpCheckSigVerify).unwrap();
    b.add_op(OpTxInputIndex)
        .unwrap()
        .add_i64(0)
        .unwrap()
        .add_op(OpGreaterThan)
        .unwrap()
        .add_op(OpVerify)
        .unwrap();
    b.add_i64(0).unwrap().add_op(OpInputCovenantId).unwrap();
    b.add_op(OpTxInputIndex)
        .unwrap()
        .add_op(OpInputCovenantId)
        .unwrap()
        .add_op(OpEqual)
        .unwrap();
    b.drain()
}

pub fn receipt_redeem(shares: i64, owner: &[u8; 32]) -> Vec<u8> {
    let mut r = vec![0x08];
    r.extend(shares.to_le_bytes());
    r.push(0x20);
    r.extend(owner);
    r.extend(receipt_body());
    r
}

pub fn receipt_spk(shares: i64, owner: &[u8; 32]) -> ScriptPublicKey {
    pay_to_script_hash_script(&receipt_redeem(shares, owner))
}

pub fn receipt_len() -> usize {
    9 + 33 + receipt_body().len()
}

pub const PATH_SWAP: i64 = 0;
pub const PATH_ADD: i64 = 1;
pub const PATH_REMOVE: i64 = 2;

type R = Result<(), kaspa_txscript::script_builder::ScriptBuilderError>;

/// spk bytes of P2SH(top-of-stack script):  00 00 | aa 20 blake2b(script) 87
fn wrap_p2sh(b: &mut ScriptBuilder) -> R {
    b.add_op(OpBlake2b)?;
    b.add_data(&[0x00, 0x00, OpBlake2b, 0x20])?
        .add_op(OpSwap)?
        .add_op(OpCat)?;
    b.add_data(&[OpEqual])?.add_op(OpCat)?;
    Ok(())
}

fn pool_rest(t: &[u8; 32], token_len: usize, own_len: i64) -> Vec<u8> {
    let l = token_len as i64;
    let rl = receipt_len() as i64;
    let mut b = ScriptBuilder::new();
    (|| -> R {
        // Entry: [m owner] path O   (m owner only on the add path; O pushed by our own header)
        b.add_op(OpTxInputIndex)?
            .add_i64(0)?
            .add_op(OpNumEqualVerify)?;
        // The pool's M-watt UTXO keeps at least its KAS (dust), so no one can skim it.
        b.add_i64(1)?
            .add_op(OpTxInputAmount)?
            .add_i64(0)?
            .add_op(OpTxOutputAmount)?;
        b.add_op(OpLessThanOrEqual)?.add_op(OpVerify)?;
        let own = |b: &mut ScriptBuilder| -> R {
            b.add_i64(0)?.add_op(OpInputCovenantId)?;
            Ok(())
        };
        // Input 1 is M-watt...
        b.add_i64(1)?
            .add_op(OpInputCovenantId)?
            .add_data(t)?
            .add_op(OpEqualVerify)?;
        // ...owned by this pool (read from its redeem script, the tail of its signature script).
        b.add_i64(1)?
            .add_op(OpTxInputScriptSigLen)?
            .add_i64(l)?
            .add_op(OpSub)?; // base
        b.add_i64(1)?
            .add_op(OpOver)?
            .add_i64(1)?
            .add_op(OpAdd)?
            .add_i64(2)?
            .add_op(OpPick)?
            .add_i64(33)?
            .add_op(OpAdd)?;
        b.add_op(OpTxInputScriptSigSubstr)?
            .add_i64(0)?
            .add_op(OpInputCovenantId)?
            .add_op(OpEqualVerify)?;
        b.add_i64(1)?
            .add_op(OpOver)?
            .add_i64(42)?
            .add_op(OpAdd)?
            .add_i64(2)?
            .add_op(OpPick)?
            .add_i64(43)?
            .add_op(OpAdd)?;
        b.add_op(OpTxInputScriptSigSubstr)?
            .add_data(&[0x52])?
            .add_op(OpEqualVerify)?;
        // y = its units
        b.add_i64(1)?
            .add_op(OpOver)?
            .add_i64(34)?
            .add_op(OpAdd)?
            .add_i64(2)?
            .add_op(OpPick)?
            .add_i64(42)?
            .add_op(OpAdd)?;
        b.add_op(OpTxInputScriptSigSubstr)?
            .add_op(OpBin2Num)?
            .add_op(OpNip)?;
        // Its claim for output 0: owned by this pool, kind 2, n >= 1; y' = claimed units.
        b.add_i64(1)?
            .add_i64(CLAIM_OWNER_A.0)?
            .add_i64(CLAIM_OWNER_A.1)?
            .add_op(OpTxInputScriptSigSubstr)?;
        b.add_i64(0)?
            .add_op(OpInputCovenantId)?
            .add_op(OpEqualVerify)?;
        b.add_i64(1)?
            .add_i64(CLAIM_KIND_A.0)?
            .add_i64(CLAIM_KIND_A.1)?
            .add_op(OpTxInputScriptSigSubstr)?;
        b.add_data(&[0x52])?.add_op(OpEqualVerify)?;
        b.add_i64(1)?
            .add_i64(CLAIM_N.0)?
            .add_i64(CLAIM_N.1)?
            .add_op(OpTxInputScriptSigSubstr)?;
        b.add_op(OpBin2Num)?
            .add_i64(0)?
            .add_op(OpGreaterThan)?
            .add_op(OpVerify)?;
        b.add_i64(1)?
            .add_i64(CLAIM_UNITS_A.0)?
            .add_i64(CLAIM_UNITS_A.1)?
            .add_op(OpTxInputScriptSigSubstr)?
            .add_op(OpBin2Num)?;
        b.add_i64(0)?
            .add_op(OpTxInputAmount)?
            .add_i64(2)?
            .add_op(OpTxOutputAmount)?;
        // Stack: path O y y' x x'.  Nothing may be drained to zero.
        b.add_op(OpDup)?
            .add_i64(0)?
            .add_op(OpGreaterThan)?
            .add_op(OpVerify)?;
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_i64(0)?
            .add_op(OpGreaterThan)?
            .add_op(OpVerify)?;
        let counts = |b: &mut ScriptBuilder, ins: i64, outs: i64| -> R {
            own(b)?;
            b.add_op(OpCovInputCount)?
                .add_i64(ins)?
                .add_op(OpNumEqualVerify)?;
            own(b)?;
            b.add_op(OpCovOutputCount)?
                .add_i64(outs)?
                .add_op(OpNumEqualVerify)?;
            Ok(())
        };
        b.add_i64(5)?.add_op(OpPick)?;
        b.add_op(OpDup)?.add_i64(PATH_SWAP)?.add_op(OpNumEqual)?;
        b.add_op(OpIf)?;
        // ===== SWAP: constant product with 0.3% fee; shares unchanged =====
        b.add_op(OpDrop)?;
        // Right side R = (x / S) * y is the same in both branches; left side L depends on direction.
        b.add_op(Op2Dup)?.add_op(OpLessThan)?;
        b.add_op(OpIf)?;
        //   KAS in: xeff = x + (x' - x) * 997 / 1000 ;  L = (xeff / S) * y'
        b.add_op(Op2Dup)?
            .add_op(OpSwap)?
            .add_op(OpSub)?
            .add_i64(FEE_KEEP_PER_1000)?
            .add_op(OpMul)?
            .add_i64(1000)?
            .add_op(OpDiv)?;
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_op(OpAdd)?
            .add_i64(SCALE)?
            .add_op(OpDiv)?;
        b.add_i64(3)?.add_op(OpPick)?.add_op(OpMul)?;
        b.add_op(OpElse)?;
        //   M-watt in (y' > y): yeff = y + (y' - y) * 997 / 1000 ;  L = (x' / S) * yeff
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_i64(4)?
            .add_op(OpPick)?
            .add_op(OpGreaterThan)?
            .add_op(OpVerify)?;
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_i64(4)?
            .add_op(OpPick)?
            .add_op(OpSub)?;
        b.add_i64(FEE_KEEP_PER_1000)?
            .add_op(OpMul)?
            .add_i64(1000)?
            .add_op(OpDiv)?;
        b.add_i64(4)?.add_op(OpPick)?.add_op(OpAdd)?;
        b.add_i64(1)?
            .add_op(OpPick)?
            .add_i64(SCALE)?
            .add_op(OpDiv)?
            .add_op(OpMul)?;
        b.add_op(OpEndIf)?;
        //   R = (x / S) * y ; require L >= R
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_i64(SCALE)?
            .add_op(OpDiv)?
            .add_i64(5)?
            .add_op(OpPick)?
            .add_op(OpMul)?;
        b.add_op(OpGreaterThanOrEqual)?.add_op(OpVerify)?;
        counts(&mut b, 1, 1)?;
        b.add_i64(4)?.add_op(OpPick)?; // O' = O
        b.add_op(OpElse)?;
        b.add_op(OpDup)?.add_i64(PATH_ADD)?.add_op(OpNumEqual)?;
        b.add_op(OpIf)?;
        // ===== ADD: m owner path O y y' x x'   (x'0 x1 y'2 y3 O4 path5 owner6 m7) =====
        b.add_op(OpDrop)?;
        b.add_op(Op2Dup)?.add_op(OpLessThan)?.add_op(OpVerify)?; // x < x'
        b.add_i64(3)?
            .add_op(OpPick)?
            .add_i64(3)?
            .add_op(OpPick)?
            .add_op(OpLessThan)?
            .add_op(OpVerify)?; // y < y'
        b.add_i64(7)?
            .add_op(OpPick)?
            .add_i64(0)?
            .add_op(OpGreaterThan)?
            .add_op(OpVerify)?; // m > 0
        b.add_i64(6)?
            .add_op(OpPick)?
            .add_op(OpSize)?
            .add_i64(32)?
            .add_op(OpNumEqualVerify)?
            .add_op(OpDrop)?;
        //   m * (x/S) <= O * ((x'-x)/S)
        b.add_i64(7)?
            .add_op(OpPick)?
            .add_i64(2)?
            .add_op(OpPick)?
            .add_i64(SCALE)?
            .add_op(OpDiv)?
            .add_op(OpMul)?;
        b.add_i64(5)?
            .add_op(OpPick)?
            .add_i64(2)?
            .add_op(OpPick)?
            .add_i64(4)?
            .add_op(OpPick)?
            .add_op(OpSub)?;
        b.add_i64(SCALE)?
            .add_op(OpDiv)?
            .add_op(OpMul)?
            .add_op(OpLessThanOrEqual)?
            .add_op(OpVerify)?;
        //   m * y <= O * (y'-y)
        b.add_i64(7)?
            .add_op(OpPick)?
            .add_i64(4)?
            .add_op(OpPick)?
            .add_op(OpMul)?;
        b.add_i64(5)?
            .add_op(OpPick)?
            .add_i64(4)?
            .add_op(OpPick)?
            .add_i64(6)?
            .add_op(OpPick)?
            .add_op(OpSub)?;
        b.add_op(OpMul)?
            .add_op(OpLessThanOrEqual)?
            .add_op(OpVerify)?;
        counts(&mut b, 1, 2)?;
        //   output 1 is the provider's receipt for m shares
        b.add_data(&[0x08])?
            .add_i64(8)?
            .add_op(OpPick)?
            .add_i64(8)?
            .add_op(OpNum2Bin)?
            .add_op(OpCat)?;
        b.add_data(&[0x20])?
            .add_op(OpCat)?
            .add_i64(7)?
            .add_op(OpPick)?
            .add_op(OpCat)?;
        b.add_data(&receipt_body())?.add_op(OpCat)?;
        wrap_p2sh(&mut b)?;
        b.add_i64(1)?.add_op(OpTxOutputSpk)?.add_op(OpEqualVerify)?;
        b.add_i64(1)?.add_op(OpOutputCovenantId)?;
        own(&mut b)?;
        b.add_op(OpEqualVerify)?;
        b.add_i64(1)?
            .add_op(OpOutputAuthorizingInput)?
            .add_i64(0)?
            .add_op(OpNumEqualVerify)?;
        b.add_i64(4)?
            .add_op(OpPick)?
            .add_i64(8)?
            .add_op(OpPick)?
            .add_op(OpAdd)?; // O' = O + m
        b.add_op(OpElse)?;
        // ===== REMOVE: path O y y' x x'; the receipt is input 2 =====
        b.add_i64(PATH_REMOVE)?.add_op(OpNumEqualVerify)?;
        b.add_i64(2)?.add_op(OpInputCovenantId)?;
        own(&mut b)?;
        b.add_op(OpEqualVerify)?;
        counts(&mut b, 2, 1)?;
        //   b = the receipt's shares (its redeem script is the tail of its signature script)
        b.add_i64(2)?
            .add_op(OpTxInputScriptSigLen)?
            .add_i64(rl)?
            .add_op(OpSub)?;
        b.add_i64(2)?
            .add_op(OpOver)?
            .add_i64(1)?
            .add_op(OpAdd)?
            .add_i64(2)?
            .add_op(OpPick)?
            .add_i64(9)?
            .add_op(OpAdd)?;
        b.add_op(OpTxInputScriptSigSubstr)?
            .add_op(OpBin2Num)?
            .add_op(OpNip)?;
        //   Stack: ... O y y' x x' b   (b0 x'1 x2 y'3 y4 O5).  O >= b
        b.add_i64(5)?
            .add_op(OpPick)?
            .add_i64(1)?
            .add_op(OpPick)?
            .add_op(OpGreaterThanOrEqual)?
            .add_op(OpVerify)?;
        //   ceil((x - x')/S) * O <= b * (x/S)
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_i64(2)?
            .add_op(OpPick)?
            .add_op(OpSub)?;
        b.add_i64(SCALE - 1)?
            .add_op(OpAdd)?
            .add_i64(SCALE)?
            .add_op(OpDiv)?;
        b.add_i64(6)?.add_op(OpPick)?.add_op(OpMul)?;
        b.add_i64(1)?
            .add_op(OpPick)?
            .add_i64(4)?
            .add_op(OpPick)?
            .add_i64(SCALE)?
            .add_op(OpDiv)?
            .add_op(OpMul)?;
        b.add_op(OpLessThanOrEqual)?.add_op(OpVerify)?;
        //   (y - y') * O <= b * y
        b.add_i64(4)?
            .add_op(OpPick)?
            .add_i64(4)?
            .add_op(OpPick)?
            .add_op(OpSub)?;
        b.add_i64(6)?.add_op(OpPick)?.add_op(OpMul)?;
        b.add_i64(1)?
            .add_op(OpPick)?
            .add_i64(6)?
            .add_op(OpPick)?
            .add_op(OpMul)?;
        b.add_op(OpLessThanOrEqual)?.add_op(OpVerify)?;
        b.add_i64(5)?
            .add_op(OpPick)?
            .add_op(OpSwap)?
            .add_op(OpSub)?; // O' = O - b
        b.add_op(OpEndIf)?;
        b.add_op(OpEndIf)?;
        // ===== The pool continues as output 2: our script with header O' =====
        b.add_data(&[0x08])?
            .add_op(OpSwap)?
            .add_i64(8)?
            .add_op(OpNum2Bin)?
            .add_op(OpCat)?;
        b.add_i64(0)?
            .add_i64(0)?
            .add_op(OpTxInputScriptSigLen)?
            .add_op(OpDup)?;
        b.add_i64(own_len - 9)?
            .add_op(OpSub)?
            .add_op(OpSwap)?
            .add_op(OpTxInputScriptSigSubstr)?
            .add_op(OpCat)?;
        wrap_p2sh(&mut b)?;
        b.add_i64(2)?.add_op(OpTxOutputSpk)?.add_op(OpEqualVerify)?;
        b.add_i64(2)?.add_op(OpOutputCovenantId)?;
        own(&mut b)?;
        b.add_op(OpEqualVerify)?;
        b.add_i64(2)?
            .add_op(OpOutputAuthorizingInput)?
            .add_i64(0)?
            .add_op(OpNumEqualVerify)?;
        // Clean up: [m owner] path O y y' x x'
        b.add_op(Op2Drop)?.add_op(Op2Drop)?.add_op(OpDrop)?;
        b.add_i64(PATH_ADD)?
            .add_op(OpNumEqual)?
            .add_op(OpIf)?
            .add_op(Op2Drop)?
            .add_op(OpEndIf)?;
        b.add_op(OpTrue)?;
        Ok(())
    })()
    .expect("pool script builds");
    b.drain()
}

/// Pool redeem script for M-watt token covenant id `t` (token redeem scripts are `token_len`
/// bytes) with `outstanding` liquidity shares: `<0x08 outstanding8> REST`.
pub fn pool_script(t: &[u8; 32], token_len: usize, outstanding: i64) -> Vec<u8> {
    let mut len = 9 + pool_rest(t, token_len, 0).len() as i64;
    loop {
        let rest = pool_rest(t, token_len, len);
        let n = 9 + rest.len() as i64;
        if n == len {
            let mut r = vec![0x08];
            r.extend(outstanding.to_le_bytes());
            r.extend(rest);
            return r;
        }
        len = n;
    }
}

pub fn pool_spk(t: &[u8; 32], token_len: usize, outstanding: i64) -> ScriptPublicKey {
    pay_to_script_hash_script(&pool_script(t, token_len, outstanding))
}

/// Pool signature-script pushes for each path (the redeem script is appended after these).
pub fn swap_pushes() -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_i64(PATH_SWAP).unwrap();
    b.drain()
}
pub fn add_pushes(m: i64, owner: &[u8; 32]) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_i64(m)
        .unwrap()
        .add_data(owner)
        .unwrap()
        .add_i64(PATH_ADD)
        .unwrap();
    b.drain()
}
pub fn remove_pushes() -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_i64(PATH_REMOVE).unwrap();
    b.drain()
}

/// Most shares the script mints for adding `dx` sompi and `dy` M-watt to a pool (x, y, O).
pub fn shares_for_add(x: i64, y: i64, o: i64, dx: i64, dy: i64) -> i64 {
    let a = o * (dx / SCALE) / (x / SCALE);
    let b = o * dy / y;
    a.min(b)
}

/// Most (KAS, M-watt) the script releases for burning `b` of `o` shares.
pub fn withdraw_for(x: i64, y: i64, o: i64, b: i64) -> (i64, i64) {
    // ceil(dx/S) * o <= b * (x/S)  and  dy * o <= b * y
    let dxs = b * (x / SCALE) / o;
    (dxs * SCALE, b * y / o)
}

/// Largest M-watt out for `dx` sompi in, as the script will accept it.
pub fn max_mwatt_out(x: i64, y: i64, dx: i64) -> i64 {
    // Smallest y' with (xeff / S) * y' >= (x / S) * y.
    let xeff_s = (x + dx * FEE_KEEP_PER_1000 / 1000) / SCALE;
    let r = (x / SCALE) * y;
    let y_new = (r + xeff_s - 1) / xeff_s;
    y - y_new
}

/// Largest KAS out (sompi) for `dy` M-watt in, as the script will accept it.
pub fn max_kas_out(x: i64, y: i64, dy: i64) -> i64 {
    // Smallest x' with (x' / S) * yeff >= (x / S) * y.
    let yeff = y + dy * FEE_KEEP_PER_1000 / 1000;
    let r = (x / SCALE) * y;
    let xs_new = (r + yeff - 1) / yeff;
    x - xs_new * SCALE
}
