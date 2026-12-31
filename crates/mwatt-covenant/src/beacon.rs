//! The **price beacon**: one UTXO on chain that always holds the oracles' latest price.
//!
//! Why: Kaspa's transaction lock time is only a lower bound, so a signed price on its own can be
//! saved and used later (a holder could replay an old dip after KAS recovered). An early close
//! therefore has to *spend the current beacon* and recreate it unchanged. When the oracles post
//! a newer price, the old beacon UTXO is gone, so an old price can no longer be used.
//!
//! Redeem script: `<0x08 P8> <0x08 D8> BODY`, carrying the beacon's covenant id. Two paths:
//! * **use** (`k 0`): anyone may spend it if output `k` recreates it exactly (same script, same
//!   covenant id, at least the same KAS, authorized by this input).
//! * **update** (`P' D' sigs.. 1`): `threshold` oracle keys sign `blake2b(P'8 || D'8)` (the same
//!   message as settlement prices) with `D' > D`; output 0 is the beacon with the new header.
//!
//! Both paths require exactly one beacon input and one beacon output, so it can never be split
//! into two "current" copies.
//!
//! If the oracles stop posting, the last price stays usable for early closes; settlement at term
//! end still needs a price signed for exactly the term end.

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::pay_to_script_hash_script;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderError};

use crate::{drop_n, oracle_threshold_check, push_oracle_sigs};

pub const BEACON_USE: i64 = 0;
pub const BEACON_UPDATE: i64 = 1;

fn body(keys: &[[u8; 32]], threshold: usize, own_len: i64) -> Vec<u8> {
    let n = keys.len() as i64;
    let mut b = ScriptBuilder::new();
    (|| -> Result<(), ScriptBuilderError> {
        // One beacon in, one beacon out.
        let me = |b: &mut ScriptBuilder| -> Result<(), ScriptBuilderError> {
            b.add_op(OpTxInputIndex)?.add_op(OpInputCovenantId)?;
            Ok(())
        };
        me(&mut b)?;
        b.add_op(OpCovInputCount)?
            .add_i64(1)?
            .add_op(OpNumEqualVerify)?;
        me(&mut b)?;
        b.add_op(OpCovOutputCount)?
            .add_i64(1)?
            .add_op(OpNumEqualVerify)?;
        // Entry: args path P D
        b.add_i64(2)?.add_op(OpPick)?;
        b.add_op(OpIf)?;
        // ---- update: P' D' sig_{n-1}..sig_0 path P D ----
        b.add_i64(n + 3)?
            .add_op(OpPick)?
            .add_i64(1)?
            .add_op(OpPick)?;
        b.add_op(OpGreaterThan)?.add_op(OpVerify)?; // D' > D
        b.add_op(Op2Drop)?.add_op(OpDrop)?;
        b.add_i64(n + 1)?
            .add_op(OpPick)?
            .add_i64(8)?
            .add_op(OpNum2Bin)?;
        b.add_i64(n + 1)?
            .add_op(OpPick)?
            .add_i64(8)?
            .add_op(OpNum2Bin)?;
        b.add_op(OpCat)?.add_op(OpBlake2b)?;
        oracle_threshold_check(&mut b, keys, threshold)?;
        drop_n(&mut b, n)?;
        // Stack: P' D'.  Output 0 = P2SH(0x08 P'8 0x08 D'8 BODY)
        b.add_data(&[0x08])?
            .add_i64(2)?
            .add_op(OpPick)?
            .add_i64(8)?
            .add_op(OpNum2Bin)?
            .add_op(OpCat)?;
        b.add_data(&[0x08])?
            .add_op(OpCat)?
            .add_i64(1)?
            .add_op(OpPick)?
            .add_i64(8)?
            .add_op(OpNum2Bin)?
            .add_op(OpCat)?;
        b.add_op(OpTxInputIndex)?
            .add_op(OpTxInputIndex)?
            .add_op(OpTxInputScriptSigLen)?
            .add_op(OpDup)?;
        b.add_i64(own_len - 18)?
            .add_op(OpSub)?
            .add_op(OpSwap)?
            .add_op(OpTxInputScriptSigSubstr)?
            .add_op(OpCat)?;
        b.add_op(OpBlake2b)?;
        b.add_data(&[0x00, 0x00, OpBlake2b, 0x20])?
            .add_op(OpSwap)?
            .add_op(OpCat)?;
        b.add_data(&[OpEqual])?.add_op(OpCat)?;
        b.add_i64(0)?.add_op(OpTxOutputSpk)?.add_op(OpEqualVerify)?;
        b.add_i64(0)?;
        b.add_op(OpElse)?;
        // ---- use: k path P D ----
        b.add_op(Op2Drop)?
            .add_i64(BEACON_USE)?
            .add_op(OpNumEqualVerify)?;
        b.add_op(OpDup)?
            .add_op(OpTxOutputSpk)?
            .add_op(OpTxInputIndex)?
            .add_op(OpTxInputSpk)?
            .add_op(OpEqualVerify)?;
        b.add_op(OpEndIf)?;
        // Stack: [P' D'] k.  Output k: same covenant id, authorized by us, at least our KAS.
        b.add_op(OpDup)?.add_op(OpOutputCovenantId)?;
        me(&mut b)?;
        b.add_op(OpEqualVerify)?;
        b.add_op(OpDup)?
            .add_op(OpOutputAuthorizingInput)?
            .add_op(OpTxInputIndex)?
            .add_op(OpNumEqualVerify)?;
        b.add_op(OpTxOutputAmount)?
            .add_op(OpTxInputIndex)?
            .add_op(OpTxInputAmount)?;
        b.add_op(OpGreaterThanOrEqual)?.add_op(OpVerify)?;
        // Update leaves P' D'; use leaves nothing.
        b.add_op(OpDepth)?
            .add_i64(0)?
            .add_op(OpGreaterThan)?
            .add_op(OpIf)?
            .add_op(Op2Drop)?
            .add_op(OpEndIf)?;
        b.add_op(OpTrue)?;
        Ok(())
    })()
    .expect("beacon script builds");
    b.drain()
}

/// Beacon redeem script holding price `p` (sompi per USD) for DAA score `d`.
pub fn beacon_redeem(keys: &[[u8; 32]], threshold: usize, p: i64, d: i64) -> Vec<u8> {
    let mut len = 18 + body(keys, threshold, 0).len() as i64;
    loop {
        let bd = body(keys, threshold, len);
        let n = 18 + bd.len() as i64;
        if n == len {
            let mut r = vec![0x08];
            r.extend(p.to_le_bytes());
            r.push(0x08);
            r.extend(d.to_le_bytes());
            r.extend(bd);
            return r;
        }
        len = n;
    }
}

pub fn beacon_spk(keys: &[[u8; 32]], threshold: usize, p: i64, d: i64) -> ScriptPublicKey {
    pay_to_script_hash_script(&beacon_redeem(keys, threshold, p, d))
}

pub fn beacon_len(keys: &[[u8; 32]], threshold: usize) -> usize {
    beacon_redeem(keys, threshold, 0, 0).len()
}

/// Pushes to use the beacon (recreated at output `k`).
pub fn use_pushes(k: i64) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_i64(k).unwrap().add_i64(BEACON_USE).unwrap();
    b.drain()
}

/// Pushes to update the beacon to (p, d) with oracle signatures (one slot per key).
pub fn update_pushes(p: i64, d: i64, sigs: &[Option<[u8; 64]>]) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_i64(p).unwrap().add_i64(d).unwrap();
    push_oracle_sigs(&mut b, sigs);
    b.add_i64(BEACON_UPDATE).unwrap();
    b.drain()
}
