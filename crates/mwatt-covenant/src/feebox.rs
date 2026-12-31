//! The miner's **fee box**: where M-watt usage fees collect.
//!
//! Kaspa's storage-mass rule (KIP-9) makes tiny outputs far too heavy, so a usage fee of a few
//! hundredths of a KAS cannot be its own output. Instead every transfer tops up one of the
//! miner's fee boxes: the fee box is the transaction's LAST input and is recreated as its LAST
//! output holding at least `old amount + fee`.
//!
//! Redeem script: `<0x20 miner_key32> BODY`. Paths (pushed first):
//! * `0` deposit (anyone): this input is the last input, and the last output has the same script
//!   with at least as much KAS.
//! * `1` withdraw (the miner signs): the last output is a fee box again holding at least
//!   `FEEBOX_MIN`, so a box always stays for holders to pay into; the rest goes where the miner
//!   chooses.
//!
//! A miner may keep several boxes (any UTXO at this address works) so transfers do not queue on
//! one UTXO.

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::pay_to_script_hash_script;
use kaspa_txscript::script_builder::ScriptBuilder;

pub const PATH_DEPOSIT: i64 = 0;
pub const PATH_WITHDRAW: i64 = 1;
/// KAS a fee box always keeps (1 KAS; KIP-9 makes smaller outputs too heavy).
pub const FEEBOX_MIN: i64 = 100_000_000;

/// The fee box code (identical for every miner; the miner key is pushed before it).
pub fn feebox_body() -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    (|| -> Result<(), kaspa_txscript::script_builder::ScriptBuilderError> {
        // Entry: [sig] path key
        let last_out = |b: &mut ScriptBuilder| -> Result<(), kaspa_txscript::script_builder::ScriptBuilderError> {
            b.add_op(OpTxOutputCount)?.add_i64(1)?.add_op(OpSub)?;
            Ok(())
        };
        b.add_op(OpSwap)?;
        b.add_op(OpIf)?;
        // withdraw: miner signs; last output is a fee box (same script) with >= FEEBOX_MIN
        b.add_op(OpCheckSigVerify)?;
        last_out(&mut b)?;
        b.add_op(OpTxOutputSpk)?.add_op(OpTxInputIndex)?.add_op(OpTxInputSpk)?.add_op(OpEqualVerify)?;
        last_out(&mut b)?;
        b.add_op(OpTxOutputAmount)?.add_i64(FEEBOX_MIN)?.add_op(OpGreaterThanOrEqual)?;
        b.add_op(OpElse)?;
        // deposit: we are the last input; the last output is us again with at least our KAS
        b.add_op(OpDrop)?;
        b.add_op(OpTxInputIndex)?.add_op(OpTxInputCount)?.add_i64(1)?.add_op(OpSub)?.add_op(OpNumEqualVerify)?;
        last_out(&mut b)?;
        b.add_op(OpTxOutputSpk)?.add_op(OpTxInputIndex)?.add_op(OpTxInputSpk)?.add_op(OpEqualVerify)?;
        last_out(&mut b)?;
        b.add_op(OpTxOutputAmount)?.add_op(OpTxInputIndex)?.add_op(OpTxInputAmount)?.add_op(OpGreaterThanOrEqual)?;
        b.add_op(OpEndIf)?;
        Ok(())
    })()
    .expect("fee box builds");
    b.drain()
}

pub fn feebox_redeem(miner_key: &[u8; 32]) -> Vec<u8> {
    let mut r = vec![0x20];
    r.extend_from_slice(miner_key);
    r.extend(feebox_body());
    r
}

pub fn feebox_spk(miner_key: &[u8; 32]) -> ScriptPublicKey {
    pay_to_script_hash_script(&feebox_redeem(miner_key))
}

/// Signature-script pushes for a deposit (the redeem script is appended after these).
pub fn deposit_pushes() -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_i64(PATH_DEPOSIT).unwrap();
    b.drain()
}

/// Signature-script pushes for a withdrawal signed by the miner.
pub fn withdraw_pushes(sig: &[u8]) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_data(sig).unwrap().add_i64(PATH_WITHDRAW).unwrap();
    b.drain()
}
