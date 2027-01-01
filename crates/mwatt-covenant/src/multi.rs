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
//! * carries signatures from `threshold` oracle keys (e.g. 3 of 5) over the price for exactly `ENDS_AT` (the 4-hour average),
//!   in a transaction whose lock time has reached it;
//! * pays output 0 at least `min(owed(B), vault x B / outstanding)` (full kWh value, or a pro-rata
//!   share if the vault is below 100%); the burner chooses output 0's address and signs it;
//! * if units remain, output 1 is the vault again, rebuilt on chain with `outstanding - B`, the
//!   same covenant id and at least `vault - paid - FEE_MAX`; when the last units are redeemed,
//!   output 1 pays the miner the remainder.
//!
//! `units` are thousandths of an M-watt; `kwh_micro_usd` is the term's kWh price in micro-dollars.
//! **Early close** (path 0, `crate::PATH_EARLY_CLOSE`): before the term ends, holders may redeem
//! the same way at the current price-beacon price (the beacon is the transaction's last input,
//! spent and recreated) whenever that price shows the whole vault backed at or below 110%. Each
//! early redeemer gets the same `min(owed, pro-rata share)`, so no one is paid ahead of others.
//! The miner's remainder still goes out with the last redemption.
//!
//! **Miner sweep** (path 2, after the term, term-end oracle price): the miner takes everything
//! above `owed(outstanding)`; the vault continues unchanged holding exactly that, so holders who
//! have not redeemed yet lose nothing. Early close is refused once the term has ended.
//!
//! Minting: see `crate::mint` (vault and tokens in one transaction; `verify_mint` proves the
//! vault's `outstanding` equals every unit ever minted under `T`).

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderError};
use kaspa_txscript::{
    pay_to_script_hash_script, pay_to_script_hash_signature_script, serialize_i64,
};

/// Path selector: miner sweep after the term (see module docs).
pub const PATH_SWEEP: i64 = 2;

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
    pub oracle_keys: Vec<[u8; 32]>,
    pub oracle_threshold: usize,
    /// DAA score at which the vault opened (oldest beacon price accepted for early close).
    pub opened_at: i64,
    /// Covenant id of the price beacon (see `beacon`).
    pub beacon_id: [u8; 32],
    /// Term fee the holders paid at mint (sompi). Recorded in the vault script so the mint check
    /// can confirm the oracle nodes received their share (`crate::nodebox`).
    pub term_fee: i64,
}

/// `p1 uk -> min(p1 * uk / 1000, vault)` without overflowing: if `p1 > vault * 1000 / uk` the
/// product is known to exceed the vault, so the vault amount is used directly. (A KAS collapse
/// makes `p1` huge; an unchecked multiply would fail the script and lock the vault.)
fn mul_owed_capped(
    b: &mut ScriptBuilder,
) -> Result<(), kaspa_txscript::script_builder::ScriptBuilderError> {
    b.add_op(OpDup)?.add_i64(0)?.add_op(OpGreaterThan)?;
    b.add_op(OpIf)?;
    b.add_op(OpTxInputIndex)?
        .add_op(OpTxInputAmount)?
        .add_i64(1000)?
        .add_op(OpMul)?;
    b.add_i64(1)?.add_op(OpPick)?.add_op(OpDiv)?;
    b.add_i64(2)?.add_op(OpPick)?.add_op(OpLessThan)?;
    b.add_op(OpElse)?.add_i64(0)?.add_op(OpEndIf)?;
    b.add_op(OpIf)?;
    b.add_op(OpDrop)?
        .add_op(OpDrop)?
        .add_op(OpTxInputIndex)?
        .add_op(OpTxInputAmount)?;
    b.add_op(OpElse)?;
    b.add_op(OpMul)?.add_i64(1000)?.add_op(OpDiv)?;
    b.add_op(OpTxInputIndex)?
        .add_op(OpTxInputAmount)?
        .add_op(OpMin)?;
    b.add_op(OpEndIf)?;
    Ok(())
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
    // The per-mint terms sit first, as fixed 8-byte pushes, so the code after them is the same
    // for every vault of one miner (an offer can rebuild and check it; see `crate::offer`).
    // They are read back from our own script where needed, so drop the pushed copies.
    for v in [t.kwh_micro_usd, t.ends_at, t.opened_at, t.term_fee] {
        b.add_data(&serialize_i64(v, Some(8)).unwrap())?;
    }
    b.add_op(Op2Drop)?.add_op(Op2Drop)?;
    // Entry: P D sig_{n-1} .. sig_0 path T O
    let n = t.oracle_keys.len() as i64;
    let redeem_len = HEADER_LEN as i64 + rest_len;
    let field = |b: &mut ScriptBuilder, i: i64| -> Result<(), ScriptBuilderError> {
        let off = HEADER_LEN as i64 + 9 * i + 1;
        b.add_op(OpTxInputIndex)?
            .add_op(OpDup)?
            .add_op(OpTxInputScriptSigLen)?
            .add_i64(redeem_len - off)?
            .add_op(OpSub)?
            .add_op(OpDup)?
            .add_i64(8)?
            .add_op(OpAdd)?
            .add_op(OpTxInputScriptSigSubstr)?
            .add_op(OpBin2Num)?;
        Ok(())
    };
    b.add_op(OpTxInputIndex)?
        .add_i64(0)?
        .add_op(OpNumEqualVerify)?;
    b.add_op(OpToAltStack)?.add_op(OpToAltStack)?; // alt: O T
    b.add_op(OpDup)?.add_i64(PATH_SWEEP)?.add_op(OpNumEqual)?;
    b.add_op(OpIf)?;
    // ===== Sweep (path 2): after the term, the miner takes everything above what the remaining
    //       holders are owed at the term-end price. The vault continues unchanged with exactly
    //       that amount, so holders who have not redeemed yet lose nothing. =====
    b.add_op(OpDrop)?;
    b.add_i64(n)?.add_op(OpPick)?;
    field(&mut b, 1)?;
    b.add_op(OpNumEqualVerify)?;
    b.add_i64(n)?
        .add_op(OpPick)?
        .add_op(OpCheckLockTimeVerify)?;
    b.add_i64(n + 1)?
        .add_op(OpPick)?
        .add_i64(8)?
        .add_op(OpNum2Bin)?;
    b.add_i64(n + 1)?
        .add_op(OpPick)?
        .add_i64(8)?
        .add_op(OpNum2Bin)?;
    b.add_op(OpCat)?.add_op(OpBlake2b)?;
    crate::oracle_threshold_check(&mut b, &t.oracle_keys, t.oracle_threshold)?;
    crate::drop_n(&mut b, n)?;
    b.add_op(OpFromAltStack)?.add_op(OpFromAltStack)?; // P D T O
                                                       //   No M-watt in this transaction; one vault output only.
    b.add_i64(1)?
        .add_op(OpPick)?
        .add_op(OpCovInputCount)?
        .add_i64(0)?
        .add_op(OpNumEqualVerify)?;
    b.add_op(OpTxInputIndex)?
        .add_op(OpInputCovenantId)?
        .add_op(OpCovOutputCount)?
        .add_i64(1)?
        .add_op(OpNumEqualVerify)?;
    //   keep = owed(O) = (P/1000) * (O * kwh / 1000) / 1000
    b.add_i64(3)?.add_op(OpPick)?.add_i64(1000)?.add_op(OpDiv)?;
    b.add_i64(1)?.add_op(OpPick)?;
    field(&mut b, 0)?;
    b.add_op(OpMul)?.add_i64(1000)?.add_op(OpDiv)?;
    mul_owed_capped(&mut b)?;
    //   x = vault - keep - FEE_MAX > 0
    b.add_op(OpTxInputIndex)?
        .add_op(OpTxInputAmount)?
        .add_i64(1)?
        .add_op(OpPick)?
        .add_op(OpSub)?;
    b.add_i64(t.fee_max)?.add_op(OpSub)?;
    b.add_op(OpDup)?
        .add_i64(0)?
        .add_op(OpGreaterThan)?
        .add_op(OpVerify)?;
    //   output 0: this vault again (same script, same units outstanding), holding >= keep
    b.add_i64(0)?
        .add_op(OpTxOutputSpk)?
        .add_op(OpTxInputIndex)?
        .add_op(OpTxInputSpk)?
        .add_op(OpEqualVerify)?;
    b.add_i64(0)?
        .add_op(OpOutputCovenantId)?
        .add_op(OpTxInputIndex)?
        .add_op(OpInputCovenantId)?
        .add_op(OpEqualVerify)?;
    b.add_i64(0)?
        .add_op(OpOutputAuthorizingInput)?
        .add_i64(0)?
        .add_op(OpNumEqualVerify)?;
    b.add_i64(1)?
        .add_op(OpPick)?
        .add_i64(0)?
        .add_op(OpTxOutputAmount)?
        .add_op(OpLessThanOrEqual)?
        .add_op(OpVerify)?;
    //   output 1: the miner, >= x
    b.add_i64(1)?
        .add_op(OpTxOutputSpk)?
        .add_data(&spk_bytes(&t.miner_spk))?
        .add_op(OpEqualVerify)?;
    b.add_i64(1)?
        .add_op(OpTxOutputAmount)?
        .add_op(OpLessThanOrEqual)?
        .add_op(OpVerify)?;
    b.add_op(Op2Drop)?
        .add_op(Op2Drop)?
        .add_op(OpDrop)?
        .add_op(OpTrue)?;
    b.add_op(OpElse)?;
    // The transaction may not predate the price.
    b.add_i64(n + 1)?
        .add_op(OpPick)?
        .add_op(OpCheckLockTimeVerify)?;
    b.add_op(OpIf)?;
    // ---- Expiry: oracle signatures over the price for exactly ENDS_AT. ----
    b.add_i64(n)?.add_op(OpPick)?;
    field(&mut b, 1)?;
    b.add_op(OpNumEqualVerify)?;
    b.add_i64(n + 1)?
        .add_op(OpPick)?
        .add_i64(8)?
        .add_op(OpNum2Bin)?;
    b.add_i64(n + 1)?
        .add_op(OpPick)?
        .add_i64(8)?
        .add_op(OpNum2Bin)?;
    b.add_op(OpCat)?.add_op(OpBlake2b)?;
    crate::oracle_threshold_check(&mut b, &t.oracle_keys, t.oracle_threshold)?;
    b.add_op(OpElse)?;
    // ---- Early close: P and D are the current beacon's (the LAST input, spent and recreated),
    //      from after opening, and the whole vault is backed at or below 110%. ----
    let bl = crate::beacon::beacon_len(&t.oracle_keys, t.oracle_threshold) as i64;
    b.add_op(OpTxInputCount)?.add_i64(1)?.add_op(OpSub)?;
    b.add_op(OpDup)?
        .add_op(OpInputCovenantId)?
        .add_data(&t.beacon_id)?
        .add_op(OpEqualVerify)?;
    b.add_op(OpDup)?
        .add_op(OpTxInputScriptSigLen)?
        .add_i64(bl)?
        .add_op(OpSub)?;
    b.add_i64(1)?
        .add_op(OpPick)?
        .add_i64(1)?
        .add_op(OpPick)?
        .add_i64(1)?
        .add_op(OpAdd)?;
    b.add_i64(2)?
        .add_op(OpPick)?
        .add_i64(9)?
        .add_op(OpAdd)?
        .add_op(OpTxInputScriptSigSubstr)?
        .add_op(OpBin2Num)?;
    b.add_i64(n + 4)?.add_op(OpPick)?.add_op(OpNumEqualVerify)?;
    b.add_i64(1)?
        .add_op(OpPick)?
        .add_i64(1)?
        .add_op(OpPick)?
        .add_i64(10)?
        .add_op(OpAdd)?;
    b.add_i64(2)?
        .add_op(OpPick)?
        .add_i64(18)?
        .add_op(OpAdd)?
        .add_op(OpTxInputScriptSigSubstr)?
        .add_op(OpBin2Num)?;
    b.add_i64(n + 3)?.add_op(OpPick)?.add_op(OpNumEqualVerify)?;
    b.add_op(Op2Drop)?;
    b.add_i64(n)?.add_op(OpPick)?;
    field(&mut b, 2)?;
    b.add_op(OpGreaterThanOrEqual)?.add_op(OpVerify)?;
    //   Only before the term ends (after it, the term-end price applies).
    b.add_i64(n)?.add_op(OpPick)?;
    field(&mut b, 1)?;
    b.add_op(OpLessThan)?.add_op(OpVerify)?;
    //   owed_all = (P/1000) * (O * kwh / 1000) / 1000, with O read from our own header.
    b.add_i64(n + 1)?
        .add_op(OpPick)?
        .add_i64(1000)?
        .add_op(OpDiv)?;
    b.add_op(OpTxInputIndex)?
        .add_op(OpDup)?
        .add_op(OpTxInputScriptSigLen)?
        .add_i64(redeem_len)?
        .add_op(OpSub)?;
    b.add_i64(34)?
        .add_op(OpAdd)?
        .add_op(OpDup)?
        .add_i64(8)?
        .add_op(OpAdd)?;
    b.add_op(OpTxInputScriptSigSubstr)?.add_op(OpBin2Num)?;
    field(&mut b, 0)?;
    b.add_op(OpMul)?.add_i64(1000)?.add_op(OpDiv)?;
    mul_owed_capped(&mut b)?;
    //   vault x 100 <= owed_all x 110
    b.add_i64(110)?.add_op(OpMul)?;
    b.add_op(OpTxInputIndex)?
        .add_op(OpTxInputAmount)?
        .add_i64(100)?
        .add_op(OpMul)?;
    b.add_op(OpGreaterThanOrEqual)?.add_op(OpVerify)?;
    b.add_op(OpEndIf)?;
    crate::drop_n(&mut b, n)?;
    b.add_op(OpFromAltStack)?.add_op(OpFromAltStack)?; // T O
                                                       // Stack: P D T O.  Every T input is burned: no T outputs.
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
    // Stack: P D T O B   (B0 O1 T2 D3 P4)
    // owed = (P/1000) * (B * kwh / 1000) / 1000
    b.add_i64(4)?.add_op(OpPick)?.add_i64(1000)?.add_op(OpDiv)?;
    b.add_i64(1)?.add_op(OpPick)?;
    field(&mut b, 0)?;
    b.add_op(OpMul)?.add_i64(1000)?.add_op(OpDiv)?;
    mul_owed_capped(&mut b)?;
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
    // Stack: P D T O B
    b.add_op(Op2Drop)?
        .add_op(Op2Drop)?
        .add_op(OpDrop)?
        .add_op(OpTrue)?;
    b.add_op(OpEndIf)?;
    Ok(b.drain())
}

/// Bytes of the per-mint terms block at the start of `rest` (four 8-byte pushes).
pub const TERMS_LEN: usize = 4 * 9;

/// The vault's code after the terms block: identical for every vault with the same miner,
/// oracles and beacon, whatever the price, term or fee.
pub fn vault_body(t: &MultiVaultTerms, token_redeem_len: usize) -> Vec<u8> {
    rest(t, token_redeem_len)[TERMS_LEN..].to_vec()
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

/// Signature script for a redemption: P, D, oracle signature slots (empty for early close), the
/// path, then the redeem script.
pub fn redeem_signature_script(
    redeem: Vec<u8>,
    price: i64,
    daa: i64,
    sigs: &[Option<[u8; 64]>],
    path: i64,
) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_i64(price).unwrap().add_i64(daa).unwrap();
    crate::push_oracle_sigs(&mut b, sigs);
    b.add_i64(path).unwrap();
    pay_to_script_hash_signature_script(redeem, b.drain()).unwrap()
}
