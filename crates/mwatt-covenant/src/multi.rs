//! Multi-holder vault (v1): one vault backs every holder of its M-watt token.
//!
//! The vault is a P2SH output carrying its own covenant id `V`, with redeem script
//!
//! ```text
//! <T: token covenant id, 32 bytes> <outstanding units: 8 bytes> REST
//! ```
//!
//! where REST holds the vault's fixed terms and code. At the end of the term, holders redeem in
//! any order, alone or in batches. A redemption transaction:
//!
//! * spends the vault as input 0 and burns every M-watt (`T`) input in the transaction
//!   (no `T` outputs); `B` = the burned units, read from the tokens' own scripts;
//! * carries two oracle signatures over the price for exactly `ENDS_AT` (the 4-hour average),
//!   in a transaction whose lock time has reached it;
//! * pays output 0 at least `min(owed(B), vault x B / outstanding)` (full kWh value, or a pro-rata
//!   share if the vault is below 100%); the burner chooses output 0's address and signs it;
//! * if units remain, output 1 is the vault again, rebuilt on chain with `outstanding - B`, the
//!   same covenant id and at least `vault - paid - FEE_MAX`; when the last units are redeemed,
//!   output 1 pays the miner the remainder.
//!
//! `units` are thousandths of an M-watt; `kwh_micro_usd` is the term's kWh price in micro-dollars.
//! Early close and on-chain-enforced minting come in later versions; for now wallets check at
//! mint that the vault's `T` and `outstanding` match the tokens created with it.

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderError};
use kaspa_txscript::{
    pay_to_script_hash_script, pay_to_script_hash_signature_script, serialize_i64,
};

/// push32 T + push8 outstanding.
pub const HEADER_LEN: usize = 1 + 32 + 1 + 8;

#[derive(Clone, Debug)]
pub struct MultiVaultTerms {
    /// Term kWh price, micro-dollars per kWh (fixed at mint).
    pub kwh_micro_usd: i64,
    /// DAA score at which the term ends.
    pub ends_at: i64,
    /// Where the last redemption sends the miner's remainder.
    pub miner_spk: ScriptPublicKey,
    pub fee_max: i64,
    pub oracle_keys: [[u8; 32]; 2],
}

fn spk_bytes(spk: &ScriptPublicKey) -> Vec<u8> {
    spk.version()
        .to_be_bytes()
        .into_iter()
        .chain(spk.script().iter().copied())
        .collect()
}

/// KAS owed for `units` (thousandths of an M-watt), exactly as the script computes it.
pub fn owed_for(units: i64, kwh_micro_usd: i64, price_sompi_per_usd: i64) -> i64 {
    (price_sompi_per_usd / 1000) * (units * kwh_micro_usd / 1000) / 1000
}

fn rest_with_len(
    t: &MultiVaultTerms,
    rest_len: i64,
    token_redeem_len: i64,
) -> Result<Vec<u8>, ScriptBuilderError> {
    let mut b = ScriptBuilder::new();
    // Entry: P D sigB sigA T O
    b.add_op(OpTxInputIndex)?
        .add_i64(0)?
        .add_op(OpNumEqualVerify)?;
    // Price for exactly the term end, and the transaction may not predate it.
    b.add_i64(4)?
        .add_op(OpPick)?
        .add_i64(t.ends_at)?
        .add_op(OpNumEqualVerify)?;
    b.add_i64(4)?
        .add_op(OpPick)?
        .add_op(OpCheckLockTimeVerify)?;
    // H = blake2b(P8 || D8); two oracle signatures.
    b.add_i64(5)?
        .add_op(OpPick)?
        .add_i64(8)?
        .add_op(OpNum2Bin)?;
    b.add_i64(5)?
        .add_op(OpPick)?
        .add_i64(8)?
        .add_op(OpNum2Bin)?;
    b.add_op(OpCat)?.add_op(OpBlake2b)?;
    b.add_op(OpDup)?.add_op(OpToAltStack)?;
    b.add_i64(3)?
        .add_op(OpPick)?
        .add_op(OpSwap)?
        .add_data(&t.oracle_keys[0])?
        .add_op(OpCheckSigFromStack)?
        .add_op(OpVerify)?;
    b.add_op(OpFromAltStack)?;
    b.add_i64(4)?
        .add_op(OpPick)?
        .add_op(OpSwap)?
        .add_data(&t.oracle_keys[1])?
        .add_op(OpCheckSigFromStack)?
        .add_op(OpVerify)?;
    // Stack: P D sB sA T O.  Every T input is burned: no T outputs.
    b.add_i64(1)?
        .add_op(OpPick)?
        .add_op(OpCovOutputCount)?
        .add_i64(0)?
        .add_op(OpNumEqualVerify)?;
    b.add_i64(1)?
        .add_op(OpPick)?
        .add_op(OpCovInputCount)?
        .add_i64(4)?
        .add_op(OpLessThan)?
        .add_op(OpVerify)?;
    // B = units burned, read from each token's own redeem script (tail of its signature script).
    b.add_i64(0)?;
    for k in 0..3 {
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_op(OpCovInputCount)?
            .add_i64(k)?
            .add_op(OpGreaterThan)?;
        b.add_op(OpIf)?;
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_i64(k)?
            .add_op(OpCovInputIdx)?;
        b.add_op(OpDup)?
            .add_op(OpTxInputScriptSigLen)?
            .add_i64(token_redeem_len - 34)?
            .add_op(OpSub)?;
        b.add_op(OpDup)?.add_i64(8)?.add_op(OpAdd)?;
        b.add_op(OpTxInputScriptSigSubstr)?
            .add_op(OpBin2Num)?
            .add_op(OpAdd)?;
        b.add_op(OpEndIf)?;
    }
    // 0 < B <= O
    b.add_op(OpDup)?
        .add_i64(0)?
        .add_op(OpGreaterThan)?
        .add_op(OpVerify)?;
    b.add_op(OpDup)?
        .add_i64(2)?
        .add_op(OpPick)?
        .add_op(OpLessThanOrEqual)?
        .add_op(OpVerify)?;
    // Stack: P D sB sA T O B   (B0 O1 T2 sA3 sB4 D5 P6)
    // owed = (P/1000) * (B * kwh / 1000) / 1000
    b.add_i64(6)?.add_op(OpPick)?.add_i64(1000)?.add_op(OpDiv)?;
    b.add_i64(1)?
        .add_op(OpPick)?
        .add_i64(t.kwh_micro_usd)?
        .add_op(OpMul)?
        .add_i64(1000)?
        .add_op(OpDiv)?;
    b.add_op(OpMul)?.add_i64(1000)?.add_op(OpDiv)?;
    // share = vault * B / O ; pay = min(owed, share)
    b.add_op(OpTxInputIndex)?.add_op(OpTxInputAmount)?;
    b.add_op(OpDup)?
        .add_i64(3)?
        .add_op(OpPick)?
        .add_op(OpMul)?
        .add_i64(4)?
        .add_op(OpPick)?
        .add_op(OpDiv)?;
    b.add_op(OpRot)?.add_op(OpMin)?;
    // Stack: ... O B vault pay.  Output 0 carries at least pay.
    b.add_op(OpDup)?
        .add_i64(0)?
        .add_op(OpTxOutputAmount)?
        .add_op(OpLessThanOrEqual)?
        .add_op(OpVerify)?;
    // rem = vault - pay - FEE_MAX ; O' = O - B
    b.add_op(OpSub)?.add_i64(t.fee_max)?.add_op(OpSub)?;
    b.add_i64(2)?
        .add_op(OpPick)?
        .add_i64(2)?
        .add_op(OpPick)?
        .add_op(OpSub)?;
    // Stack: ... T O B rem O'
    b.add_op(OpDup)?.add_i64(0)?.add_op(OpGreaterThan)?;
    b.add_op(OpIf)?;
    //   Units remain: output 1 is this vault again with O'.
    b.add_data(&[0x20])?
        .add_i64(5)?
        .add_op(OpPick)?
        .add_op(OpCat)?;
    b.add_data(&[0x08])?
        .add_op(OpCat)?
        .add_i64(1)?
        .add_op(OpPick)?
        .add_i64(8)?
        .add_op(OpNum2Bin)?
        .add_op(OpCat)?;
    b.add_op(OpTxInputIndex)?
        .add_op(OpDup)?
        .add_op(OpTxInputScriptSigLen)?;
    b.add_op(OpDup)?
        .add_i64(rest_len)?
        .add_op(OpSub)?
        .add_op(OpSwap)?
        .add_op(OpTxInputScriptSigSubstr)?
        .add_op(OpCat)?;
    b.add_op(OpBlake2b)?;
    b.add_data(&[0x00, 0x00, OpBlake2b, 0x20])?
        .add_op(OpSwap)?
        .add_op(OpCat)?
        .add_data(&[OpEqual])?
        .add_op(OpCat)?;
    b.add_i64(1)?.add_op(OpTxOutputSpk)?.add_op(OpEqualVerify)?;
    b.add_i64(1)?
        .add_op(OpOutputCovenantId)?
        .add_op(OpTxInputIndex)?
        .add_op(OpInputCovenantId)?
        .add_op(OpEqualVerify)?;
    b.add_i64(1)?
        .add_op(OpOutputAuthorizingInput)?
        .add_i64(0)?
        .add_op(OpNumEqualVerify)?;
    b.add_op(OpDrop)?;
    b.add_i64(1)?
        .add_op(OpTxOutputAmount)?
        .add_op(OpLessThanOrEqual)?
        .add_op(OpVerify)?;
    b.add_op(OpElse)?;
    //   Last redemption: the remainder goes to the miner.
    b.add_op(OpDrop)?;
    b.add_op(OpDup)?.add_i64(0)?.add_op(OpGreaterThan)?;
    b.add_op(OpIf)?;
    b.add_i64(1)?
        .add_op(OpTxOutputSpk)?
        .add_data(&spk_bytes(&t.miner_spk))?
        .add_op(OpEqualVerify)?;
    b.add_i64(1)?
        .add_op(OpTxOutputAmount)?
        .add_op(OpLessThanOrEqual)?
        .add_op(OpVerify)?;
    b.add_op(OpElse)?;
    b.add_op(OpDrop)?;
    b.add_op(OpEndIf)?;
    b.add_op(OpEndIf)?;
    // Stack: P D sB sA T O B
    b.add_op(Op2Drop)?
        .add_op(Op2Drop)?
        .add_op(Op2Drop)?
        .add_op(OpDrop)?
        .add_op(OpTrue)?;
    Ok(b.drain())
}

/// The vault's code and terms (everything after the header).
pub fn rest(t: &MultiVaultTerms, token_redeem_len: usize) -> Vec<u8> {
    let mut len = 0i64;
    loop {
        let r = rest_with_len(t, len, token_redeem_len as i64).expect("vault script builds");
        if r.len() as i64 == len {
            return r;
        }
        len = r.len() as i64;
    }
}

pub fn vault_redeem(
    token_id: &[u8; 32],
    outstanding: i64,
    t: &MultiVaultTerms,
    token_redeem_len: usize,
) -> Vec<u8> {
    let mut r = vec![0x20];
    r.extend_from_slice(token_id);
    r.push(0x08);
    r.extend_from_slice(&serialize_i64(outstanding, Some(8)).unwrap());
    r.extend(rest(t, token_redeem_len));
    r
}

pub fn vault_spk(
    token_id: &[u8; 32],
    outstanding: i64,
    t: &MultiVaultTerms,
    token_redeem_len: usize,
) -> ScriptPublicKey {
    pay_to_script_hash_script(&vault_redeem(token_id, outstanding, t, token_redeem_len))
}

/// Signature script for a redemption: P, D, both oracle signatures, then the redeem script.
pub fn redeem_signature_script(
    redeem: Vec<u8>,
    price: i64,
    daa: i64,
    sig_a: &[u8; 64],
    sig_b: &[u8; 64],
) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_i64(price)
        .unwrap()
        .add_i64(daa)
        .unwrap()
        .add_data(sig_b)
        .unwrap()
        .add_data(sig_a)
        .unwrap();
    pay_to_script_hash_signature_script(redeem, b.drain()).unwrap()
}
