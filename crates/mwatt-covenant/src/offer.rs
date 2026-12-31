//! A miner's **offer**: his backing KAS waiting on chain, with his fee quote in it.
//!
//! Redeem script: `<0x08 quote_ppm8> <0x20 miner_key32> BODY`. The UTXO's KAS is the backing he
//! is willing to lock. Two paths:
//!
//! * **back** (`T O kwh ends opened fee P D k 0`): anyone may mint against the offer, with no
//!   signature from the miner, if
//!   - the offer is input 1 (one offer per mint) and the current price beacon is input 2,
//!     and `P D` are the beacon's price and DAA score;
//!   - the term starts no earlier than the beacon price and ends within 24 hours of it;
//!   - the miner locks exactly half of what the holders are owed at that price:
//!     `L = offer in - output k = owed(O) / 2`, and output `k` continues the offer (same script,
//!     at least 1 KAS);
//!   - the term fee is at least the miner's quote and at least the oracles' minimum `F` from the
//!     beacon: `fee >= owed x max(quote, F) / 1,000,000`;
//!   - output 0 is the vault `0x20 T 0x08 O 0x08 kwh 0x08 ends 0x08 opened 0x08 fee VAULT_BODY`
//!     (this miner's vault code, paying him) holding at least `owed + L + 92% of fee`.
//! * **miner** (`sig 1`): the miner spends it as he likes, to raise or lower his quote (spend
//!   and create a new offer) or to withdraw.
//!
//! Wallets pick the cheapest offer (a script can't see other UTXOs, so choosing is the wallet's
//! job); the quote can't be changed under a holder's mint, because changing it spends the offer
//! the mint refers to. The minimum is enforced here: oracles publish the formula fee
//! (`mwatt_core::fee`) as `F` in the beacon, and a quote below it is lifted to it.

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderError};
use kaspa_txscript::{pay_to_script_hash_script, serialize_i64};

use crate::multi::{vault_body, MultiVaultTerms};

pub const PATH_BACK: i64 = 0;
pub const PATH_MINER: i64 = 1;
/// Longest term an offer accepts, in DAA score (24 hours at 10 blocks a second).
pub const MAX_TERM_DAA: i64 = 24 * 3600 * 10;
/// The offer must keep at least this much after a mint (top up or withdraw to change it).
pub const OFFER_MIN: i64 = 100_000_000;
pub const OFFER_INPUT: i64 = 1;
pub const BEACON_INPUT: i64 = 2;

/// Stack model so picks are by name, not hand-counted depth.
struct S {
    b: ScriptBuilder,
    st: Vec<String>,
}
impl S {
    fn pick(&mut self, name: &str) -> Result<&mut Self, ScriptBuilderError> {
        let i = self.st.iter().rposition(|x| x == name).expect(name);
        let d = (self.st.len() - 1 - i) as i64;
        self.b.add_i64(d)?.add_op(OpPick)?;
        self.st.push(format!("{name}'"));
        Ok(self)
    }
    fn num(&mut self, v: i64) -> Result<&mut Self, ScriptBuilderError> {
        self.b.add_i64(v)?;
        self.st.push("#".into());
        Ok(self)
    }
    fn data(&mut self, v: &[u8]) -> Result<&mut Self, ScriptBuilderError> {
        self.b.add_data(v)?;
        self.st.push("#".into());
        Ok(self)
    }
    /// An opcode taking `pops` items and leaving `pushes` (named `out` if one).
    fn op(
        &mut self,
        code: u8,
        pops: usize,
        pushes: usize,
        out: &str,
    ) -> Result<&mut Self, ScriptBuilderError> {
        self.b.add_op(code)?;
        for _ in 0..pops {
            self.st.pop();
        }
        for _ in 0..pushes {
            self.st.push(out.into());
        }
        Ok(self)
    }
    fn verify(&mut self, code: u8) -> Result<&mut Self, ScriptBuilderError> {
        self.op(code, 2, 0, "")?.b.add_op(OpVerify)?;
        Ok(self)
    }
}

fn body(t: &MultiVaultTerms, token_redeem_len: usize) -> Result<Vec<u8>, ScriptBuilderError> {
    let vb = vault_body(t, token_redeem_len);
    let bl = crate::beacon::beacon_len(&t.oracle_keys, t.oracle_threshold) as i64;
    let mut s = S {
        b: ScriptBuilder::new(),
        st: vec![],
    };
    // Entry: [T O kwh ends opened fee P D k] path quote key   |   sig path quote key
    s.b.add_i64(2)?.add_op(OpRoll)?; // .. quote key path
    s.b.add_op(OpIf)?;
    // ---- miner: sig quote key ----
    s.b.add_op(OpNip)?.add_op(OpCheckSig)?;
    s.b.add_op(OpElse)?;
    // ---- back ----
    s.b.add_op(OpDrop)?; // key
    for n in [
        "T", "O", "kwh", "ends", "opened", "fee", "P", "D", "k", "quote",
    ] {
        s.st.push(n.into());
    }
    // One offer per mint: we are input 1.
    s.b.add_op(OpTxInputIndex)?;
    s.num(OFFER_INPUT)?;
    s.st.pop();
    s.b.add_op(OpNumEqualVerify)?;
    // The current beacon is input 2 and carries P D.
    s.num(BEACON_INPUT)?
        .op(OpInputCovenantId, 1, 1, "id")?
        .data(&t.beacon_id)?;
    s.op(OpEqualVerify, 2, 0, "")?;
    for (name, off) in [("P", 1i64), ("D", 10)] {
        s.num(BEACON_INPUT)?;
        s.num(BEACON_INPUT)?
            .op(OpTxInputScriptSigLen, 1, 1, "len")?
            .num(bl - off)?
            .op(OpSub, 2, 1, "st")?;
        s.op(OpDup, 1, 2, "st")?.num(8)?.op(OpAdd, 2, 1, "en")?;
        s.op(OpTxInputScriptSigSubstr, 3, 1, "v")?
            .op(OpBin2Num, 1, 1, "v")?;
        s.pick(name)?.verify(OpNumEqual)?;
    }
    // The oracles' minimum fee F, from the beacon header; the fee rate is max(quote, F).
    s.num(BEACON_INPUT)?;
    s.num(BEACON_INPUT)?
        .op(OpTxInputScriptSigLen, 1, 1, "len")?
        .num(bl - 19)?
        .op(OpSub, 2, 1, "st")?;
    s.op(OpDup, 1, 2, "st")?.num(8)?.op(OpAdd, 2, 1, "en")?;
    s.op(OpTxInputScriptSigSubstr, 3, 1, "F")?
        .op(OpBin2Num, 1, 1, "F")?;
    s.pick("quote")?.op(OpMax, 2, 1, "rate")?;
    // Term: D <= opened < ends <= D + 24h.
    s.pick("opened")?.pick("D")?.verify(OpGreaterThanOrEqual)?;
    s.pick("ends")?.pick("opened")?.verify(OpGreaterThan)?;
    s.pick("ends")?
        .pick("D")?
        .num(MAX_TERM_DAA)?
        .op(OpAdd, 2, 1, "max")?
        .verify(OpLessThanOrEqual)?;
    // owed = (P/1000) * (O*kwh/1000) / 1000
    s.pick("P")?.num(1000)?.op(OpDiv, 2, 1, "a")?;
    s.pick("O")?
        .pick("kwh")?
        .op(OpMul, 2, 1, "b")?
        .num(1000)?
        .op(OpDiv, 2, 1, "b")?;
    s.op(OpMul, 2, 1, "c")?.num(1000)?.op(OpDiv, 2, 1, "owed")?;
    // Output k continues the offer with at least OFFER_MIN.
    s.pick("k")?.op(OpTxOutputSpk, 1, 1, "spk")?;
    s.num(OFFER_INPUT)?
        .op(OpTxInputSpk, 1, 1, "me")?
        .op(OpEqualVerify, 2, 0, "")?;
    s.pick("k")?.op(OpTxOutputAmount, 1, 1, "cont")?;
    s.pick("cont")?
        .num(OFFER_MIN)?
        .verify(OpGreaterThanOrEqual)?;
    // L = in - cont = owed / 2
    s.num(OFFER_INPUT)?.op(OpTxInputAmount, 1, 1, "in")?;
    s.pick("cont")?.op(OpSub, 2, 1, "L")?;
    s.b.add_op(OpNip)?; // drop cont
    let n = s.st.len();
    s.st.remove(n - 2);
    s.pick("L")?
        .pick("owed")?
        .num(2)?
        .op(OpDiv, 2, 1, "h")?
        .verify(OpNumEqual)?;
    // fee >= (owed/1000) * quote / 1000
    s.pick("fee")?
        .pick("owed")?
        .num(1000)?
        .op(OpDiv, 2, 1, "x")?;
    s.pick("rate")?
        .op(OpMul, 2, 1, "x")?
        .num(1000)?
        .op(OpDiv, 2, 1, "min")?;
    s.verify(OpGreaterThanOrEqual)?;
    // Output 0 holds at least owed + L + fee x 92 / 100.
    s.num(0)?.op(OpTxOutputAmount, 1, 1, "v0")?;
    s.pick("owed")?.pick("L")?.op(OpAdd, 2, 1, "y")?;
    s.pick("fee")?
        .num(92)?
        .op(OpMul, 2, 1, "z")?
        .num(100)?
        .op(OpDiv, 2, 1, "z")?
        .op(OpAdd, 2, 1, "y")?;
    s.verify(OpGreaterThanOrEqual)?;
    // Output 0 is this miner's vault: P2SH(0x20 T 0x08 O8 0x08 kwh8 0x08 ends8 0x08 opened8 0x08 fee8 BODY)
    s.pick("T")?
        .op(OpSize, 0, 1, "sz")?
        .num(32)?
        .op(OpEqualVerify, 2, 0, "")?;
    s.data(&[0x20])?
        .op(OpSwap, 2, 2, "#")?
        .op(OpCat, 2, 1, "r")?;
    for f in ["O", "kwh", "ends", "opened", "fee"] {
        s.data(&[0x08])?.op(OpCat, 2, 1, "r")?;
        s.pick(f)?
            .num(8)?
            .op(OpNum2Bin, 2, 1, "x")?
            .op(OpCat, 2, 1, "r")?;
    }
    s.data(&vb)?
        .op(OpCat, 2, 1, "r")?
        .op(OpBlake2b, 1, 1, "h")?;
    s.data(&[0x00, 0x00, OpBlake2b, 0x20])?
        .op(OpSwap, 2, 2, "#")?
        .op(OpCat, 2, 1, "r")?;
    s.data(&[OpEqual])?.op(OpCat, 2, 1, "r")?;
    s.num(0)?
        .op(OpTxOutputSpk, 1, 1, "spk")?
        .op(OpEqualVerify, 2, 0, "")?;
    // Clean up: drop L owed and the ten entry items, leave true.
    let left = s.st.len() as i64;
    crate::drop_n(&mut s.b, left)?;
    s.b.add_i64(1)?;
    s.b.add_op(OpEndIf)?;
    Ok(s.b.drain())
}

pub fn offer_redeem(
    quote_ppm: i64,
    miner_key: &[u8; 32],
    t: &MultiVaultTerms,
    token_redeem_len: usize,
) -> Vec<u8> {
    let mut r = vec![0x08];
    r.extend_from_slice(&serialize_i64(quote_ppm, Some(8)).unwrap());
    r.push(0x20);
    r.extend_from_slice(miner_key);
    r.extend(body(t, token_redeem_len).expect("offer script builds"));
    r
}

pub fn offer_spk(
    quote_ppm: i64,
    miner_key: &[u8; 32],
    t: &MultiVaultTerms,
    token_redeem_len: usize,
) -> ScriptPublicKey {
    pay_to_script_hash_script(&offer_redeem(quote_ppm, miner_key, t, token_redeem_len))
}

/// Pushes (before the redeem) for a mint against the offer.
#[allow(clippy::too_many_arguments)]
pub fn back_pushes(
    token_id: &[u8; 32],
    outstanding: i64,
    t: &MultiVaultTerms,
    price: i64,
    daa: i64,
    k: i64,
) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_data(token_id).unwrap();
    for v in [
        outstanding,
        t.kwh_micro_usd,
        t.ends_at,
        t.opened_at,
        t.term_fee,
        price,
        daa,
        k,
        PATH_BACK,
    ] {
        b.add_i64(v).unwrap();
    }
    b.drain()
}

/// Pushes for the miner's own spend (requote or withdraw).
pub fn miner_pushes(sig: &[u8]) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_data(sig).unwrap();
    b.add_i64(PATH_MINER).unwrap();
    b.drain()
}
