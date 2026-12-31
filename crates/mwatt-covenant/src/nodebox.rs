//! The **node fee box**: where the oracle nodes' 8% of term fees collects.
//!
//! Like the miner's fee box (`crate::feebox`), small fees are added to one UTXO instead of being
//! separate outputs (Kaspa's storage-mass rule, KIP-9, makes tiny outputs too heavy). The
//! difference is who may withdraw: a threshold of the oracle operators (e.g. 3 of 5) must sign,
//! so no single operator can take the nodes' share.
//!
//! Redeem script: `BODY` (the operator keys are inside it). Paths (pushed last):
//! * `0` deposit (anyone): this input is the last input, and the last output is this box again
//!   with at least as much KAS.
//! * `1` withdraw: `threshold` operator signatures (one slot per key, empty if absent; each a
//!   normal transaction signature), and the last output is a box again holding at least 1 KAS.

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::pay_to_script_hash_script;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderError};

use crate::feebox::{FEEBOX_MIN, PATH_DEPOSIT, PATH_WITHDRAW};

/// Share of each term fee that goes to oracle nodes (8%).
pub const NODE_SHARE_PCT: i64 = 8;

pub fn nodebox_redeem(keys: &[[u8; 32]], threshold: usize) -> Vec<u8> {
    assert!(threshold >= 1 && threshold <= keys.len());
    let mut b = ScriptBuilder::new();
    (|| -> Result<(), ScriptBuilderError> {
        let last_out = |b: &mut ScriptBuilder| -> Result<(), ScriptBuilderError> {
            b.add_op(OpTxOutputCount)?.add_i64(1)?.add_op(OpSub)?;
            Ok(())
        };
        // Entry: [sig_{n-1} .. sig_0] path
        b.add_op(OpIf)?;
        // ---- withdraw: count valid operator signatures (slot i checked against key i) ----
        b.add_i64(0)?; // count, above sig_0
        for key in keys {
            b.add_op(OpSwap)?; // count sig_i
            b.add_op(OpSize)?.add_i64(0)?.add_op(OpGreaterThan)?;
            b.add_op(OpIf)?;
            b.add_data(key)?.add_op(OpCheckSig)?;
            b.add_op(OpElse)?;
            b.add_op(OpDrop)?.add_i64(0)?;
            b.add_op(OpEndIf)?;
            b.add_op(OpAdd)?;
        }
        b.add_i64(threshold as i64)?
            .add_op(OpGreaterThanOrEqual)?
            .add_op(OpVerify)?;
        last_out(&mut b)?;
        b.add_op(OpTxOutputSpk)?
            .add_op(OpTxInputIndex)?
            .add_op(OpTxInputSpk)?
            .add_op(OpEqualVerify)?;
        last_out(&mut b)?;
        b.add_op(OpTxOutputAmount)?
            .add_i64(FEEBOX_MIN)?
            .add_op(OpGreaterThanOrEqual)?;
        b.add_op(OpElse)?;
        // ---- deposit: we are the last input; the last output is us again with >= our KAS ----
        b.add_op(OpTxInputIndex)?
            .add_op(OpTxInputCount)?
            .add_i64(1)?
            .add_op(OpSub)?
            .add_op(OpNumEqualVerify)?;
        last_out(&mut b)?;
        b.add_op(OpTxOutputSpk)?
            .add_op(OpTxInputIndex)?
            .add_op(OpTxInputSpk)?
            .add_op(OpEqualVerify)?;
        last_out(&mut b)?;
        b.add_op(OpTxOutputAmount)?
            .add_op(OpTxInputIndex)?
            .add_op(OpTxInputAmount)?
            .add_op(OpGreaterThanOrEqual)?;
        b.add_op(OpEndIf)?;
        Ok(())
    })()
    .expect("node box builds");
    b.drain()
}

pub fn nodebox_spk(keys: &[[u8; 32]], threshold: usize) -> ScriptPublicKey {
    pay_to_script_hash_script(&nodebox_redeem(keys, threshold))
}

/// Signature-script pushes for a deposit.
pub fn deposit_pushes() -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_i64(PATH_DEPOSIT).unwrap();
    b.drain()
}

/// Signature-script pushes for a withdrawal: one slot per operator key (None = absent).
pub fn withdraw_pushes(sigs: &[Option<Vec<u8>>]) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    for s in sigs.iter().rev() {
        match s {
            Some(sig) => b.add_data(sig).unwrap(),
            None => b.add_data(&[]).unwrap(),
        };
    }
    b.add_i64(PATH_WITHDRAW).unwrap();
    b.drain()
}

/// The nodes' share of a term fee (sompi).
pub fn node_share(term_fee: i64) -> i64 {
    term_fee * NODE_SHARE_PCT / 100
}
