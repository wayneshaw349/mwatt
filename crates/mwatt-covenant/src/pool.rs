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
//! this supports pools up to roughly 90,000 KAS against 1,000,000 M-watt. Adding and removing
//! liquidity (pool shares) comes in v2.

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::pay_to_script_hash_script;
use kaspa_txscript::script_builder::ScriptBuilder;

use crate::token::{CLAIM_KIND_A, CLAIM_N, CLAIM_OWNER_A, CLAIM_UNITS_A};

pub const FEE_KEEP_PER_1000: i64 = 997; // 0.3% fee
pub const SCALE: i64 = 10_000;

/// Pool redeem script for M-watt token covenant id `t` (token redeem scripts are `token_len` bytes).
pub fn pool_script(t: &[u8; 32], token_len: usize) -> Vec<u8> {
    let l = token_len as i64;
    let mut b = ScriptBuilder::new();
    (|| -> Result<(), kaspa_txscript::script_builder::ScriptBuilderError> {
        b.add_op(OpTxInputIndex)?
            .add_i64(0)?
            .add_op(OpNumEqualVerify)?;
        // The pool continues as output 2: same script, same covenant id, authorized by input 0.
        b.add_i64(2)?
            .add_op(OpTxOutputSpk)?
            .add_i64(0)?
            .add_op(OpTxInputSpk)?
            .add_op(OpEqualVerify)?;
        b.add_i64(2)?
            .add_op(OpOutputCovenantId)?
            .add_i64(0)?
            .add_op(OpInputCovenantId)?
            .add_op(OpEqualVerify)?;
        b.add_i64(2)?
            .add_op(OpOutputAuthorizingInput)?
            .add_i64(0)?
            .add_op(OpNumEqualVerify)?;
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
        // x, x'
        b.add_i64(0)?
            .add_op(OpTxInputAmount)?
            .add_i64(2)?
            .add_op(OpTxOutputAmount)?;
        // Stack: y y' x x'.  Nothing may be drained to zero.
        b.add_op(OpDup)?
            .add_i64(0)?
            .add_op(OpGreaterThan)?
            .add_op(OpVerify)?;
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_i64(0)?
            .add_op(OpGreaterThan)?
            .add_op(OpVerify)?;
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
        b.add_op(Op2Drop)?.add_op(Op2Drop)?.add_op(OpTrue)?;
        Ok(())
    })()
    .expect("pool script builds");
    b.drain()
}

pub fn pool_spk(t: &[u8; 32], token_len: usize) -> ScriptPublicKey {
    pay_to_script_hash_script(&pool_script(t, token_len))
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
