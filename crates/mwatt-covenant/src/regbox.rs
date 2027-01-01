//! The **registry fee box**: where the nodes' 8% of term fees collects, paid out to every
//! registered node equally, with no operator keys.
//!
//! Redeem script: `<0x20 REGISTRY_HASH32> BODY`. Paths (pushed last):
//! * `0` deposit (anyone): this input is the last input, and the last output is this box again
//!   with at least as much KAS (as with the miner's fee box).
//! * `1` pay out (anyone): the spender pushes the registry's 64 keys (their blake2b must match);
//!   the box keeps `KEEP` in a new box at the last output, and outputs 0..63 pay each registry key
//!   (a plain P2PK output) at least `(box - KEEP - FEE_MAX) / 64`, which must be at least
//!   `MIN_SHARE` (10 KAS: Kaspa's storage-mass rule, KIP-9, makes many small outputs too heavy).
//!
//! No signature checks at all, so it is far inside the 15-check relay limit.

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::pay_to_script_hash_script;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderError};

use crate::p2p::COMMITTEE;

pub const PATH_DEPOSIT: i64 = 0;
pub const PATH_PAYOUT: i64 = 1;
/// What stays in the box after a payout (1 KAS), so it keeps existing.
pub const KEEP: i64 = 100_000_000;
/// Network fee the payout may take from the box.
pub const FEE_MAX: i64 = 10_000_000;
/// Smallest share per node (10 KAS).
pub const MIN_SHARE: i64 = 1_000_000_000;

fn body() -> Result<Vec<u8>, ScriptBuilderError> {
    let mut b = ScriptBuilder::new();
    // Entry: [keys] path hash   (the hash is the redeem script's header push)
    b.add_op(OpSwap)?; // keys hash path
    b.add_op(OpIf)?;
    {
        // pay out: keys hash
        b.add_i64(1)?
            .add_op(OpPick)?
            .add_op(OpBlake2b)?
            .add_op(OpEqualVerify)?; // keys
                                     // share = (amt - KEEP - FEE_MAX) / 64  >= MIN_SHARE
        b.add_op(OpTxInputIndex)?.add_op(OpTxInputAmount)?;
        b.add_i64(KEEP + FEE_MAX)?
            .add_op(OpSub)?
            .add_i64(COMMITTEE as i64)?
            .add_op(OpDiv)?; // keys share
        b.add_op(OpDup)?
            .add_i64(MIN_SHARE)?
            .add_op(OpGreaterThanOrEqual)?
            .add_op(OpVerify)?;
        for i in 0..COMMITTEE as i64 {
            // output i pays key i at least share
            b.add_i64(i)?
                .add_op(OpTxOutputAmount)?
                .add_i64(1)?
                .add_op(OpPick)?;
            b.add_op(OpGreaterThanOrEqual)?.add_op(OpVerify)?;
            // spk = 00 00 | 20 key AC
            b.add_data(&[0x00, 0x00, 0x20])?;
            b.add_i64(2)?.add_op(OpPick)?; // keys
            b.add_i64(i * 32)?
                .add_i64(i * 32 + 32)?
                .add_op(OpSubstr)?
                .add_op(OpCat)?;
            b.add_data(&[OpCheckSig])?.add_op(OpCat)?;
            b.add_i64(i)?.add_op(OpTxOutputSpk)?.add_op(OpEqualVerify)?;
        }
        b.add_op(OpDrop)?.add_op(OpDrop)?;
        // the last output is this box again with at least KEEP
        b.add_op(OpTxOutputCount)?
            .add_i64(1)?
            .add_op(OpSub)?
            .add_op(OpTxOutputSpk)?;
        b.add_op(OpTxInputIndex)?
            .add_op(OpTxInputSpk)?
            .add_op(OpEqualVerify)?;
        b.add_op(OpTxOutputCount)?
            .add_i64(1)?
            .add_op(OpSub)?
            .add_op(OpTxOutputAmount)?;
        b.add_i64(KEEP)?.add_op(OpGreaterThanOrEqual)?;
    }
    b.add_op(OpElse)?;
    {
        // deposit: hash on top; we are the last input; last output is us again with >= our KAS
        b.add_op(OpDrop)?;
        b.add_op(OpTxInputIndex)?
            .add_op(OpTxInputCount)?
            .add_i64(1)?
            .add_op(OpSub)?
            .add_op(OpNumEqualVerify)?;
        b.add_op(OpTxOutputCount)?
            .add_i64(1)?
            .add_op(OpSub)?
            .add_op(OpTxOutputSpk)?;
        b.add_op(OpTxInputIndex)?
            .add_op(OpTxInputSpk)?
            .add_op(OpEqualVerify)?;
        b.add_op(OpTxOutputCount)?
            .add_i64(1)?
            .add_op(OpSub)?
            .add_op(OpTxOutputAmount)?;
        b.add_op(OpTxInputIndex)?
            .add_op(OpTxInputAmount)?
            .add_op(OpGreaterThanOrEqual)?;
    }
    b.add_op(OpEndIf)?;
    Ok(b.drain())
}

pub fn regbox_redeem(registry_hash: &[u8; 32]) -> Vec<u8> {
    let mut r = vec![0x20];
    r.extend(registry_hash);
    r.extend(body().expect("registry box builds"));
    r
}

pub fn regbox_spk(registry_hash: &[u8; 32]) -> ScriptPublicKey {
    pay_to_script_hash_script(&regbox_redeem(registry_hash))
}

pub fn deposit_pushes() -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_i64(PATH_DEPOSIT).unwrap();
    b.drain()
}

pub fn payout_pushes(keys: &[[u8; 32]]) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    let blob: Vec<u8> = keys.iter().flatten().copied().collect();
    b.add_data(&blob).unwrap();
    b.add_i64(PATH_PAYOUT).unwrap();
    b.drain()
}

/// Each node's share when a box holding `amount` pays out (None if below `MIN_SHARE`).
pub fn share_of(amount: i64) -> Option<i64> {
    let s = (amount - KEEP - FEE_MAX) / COMMITTEE as i64;
    (s >= MIN_SHARE).then_some(s)
}
