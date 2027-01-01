//! **Peer-to-peer vault**: no shared price UTXO anywhere.
//!
//! * **Start:** the user proposes the price and the miner co-signs the mint (through the offer's
//!   miner path). Nothing here reads a price at mint; the holder's kWh value is fixed in the vault.
//! * **Prices** come only from the node committee fixed in the vault at mint (the hash of its 64
//!   keys). Each node signs `blake2b(R8 || p8)` for round `R`. A spender passes the committee's keys
//!   and at least `QUORUM` signed prices for one round, sorted low to high, each with its slot. The
//!   covenant checks every signature, that no slot is used twice and that the list is sorted, and
//!   takes the **median** (right while more than half the nodes are honest).
//! * **Only the holder or the miner** may spend (their signature). When they disagree, the node
//!   median decides.
//!
//! Paths (`path` pushed by the spender):
//!
//! * **0 settle** (open or closing), after CLTV(ENDS): median for round `ENDS`; pay out.
//! * **1 close** (open): median for a round `r` with `OPENED <= r < ENDS` (and CLTV(r), so never a
//!   future round) shows backing at or below 110%. Output 0 becomes this vault in the *closing*
//!   state holding `r` and that price. Nothing is paid yet.
//! * **2 challenge** (closing): median for a **newer** round `r' > r` (CLTV(r')) shows backing back
//!   above 110%. Output 0 becomes this vault *open* again. A saved old dip can't stick, because the
//!   nodes sign every round and the other side brings a newer one.
//! * **3 finalize** (closing), after CLTV(r + `CHALLENGE_WINDOW`) with no successful challenge: pay
//!   out at the stored price.
//! * **4 transfer** (open, holder only): move `k` of the vault's units to a new holder key. Output 0 is
//!   a vault for the new holder with those units and their pro-rata share of the KAS; if units remain,
//!   output 1 is the rest for the old holder. The **usage fee** (the fee fixed at mint, one tenth per
//!   100 M-watt moved, all of it from 1,000 M-watt) goes to the miner's fee box: the last input and the
//!   last output, gaining at least the fee. (For this path the `keys` push carries the new holder's key
//!   and `r` the units moved.)
//! * **5 late settle** (open or closing), after CLTV(ENDS + 24 h): like settle, but only
//!   `FALLBACK_QUORUM` (33 of 64) signatures are needed, so a handful of nodes refusing to sign can't
//!   freeze the vault.
//! * **6 mutual** (any state, any time): the holder **and** the miner both sign, and the outputs are
//!   whatever they agreed. No oracle at all. (The `keys` push carries the miner's signature.)
//!
//! Payout: output 0 pays the holder at least `min(owed, vault)`, `owed = price x units x kWh price`; output 1
//! pays the miner the rest minus at most `FEE_MAX` of network fee.
//!
//! Redeem script: `<UNITS8> <KWH8> <ENDS8> <OPENED8> <STATE8> <CR8> <CP8> <FEE8> <HOLDER_KEY32>
//! <MINER_KEY32> <COMMITTEE_HASH32> BODY` (units = thousandths of an M-watt; KWH = kWh price in
//! micro-dollars; FEE = the full usage fee in sompi) (STATE 0 = open, 1 = closing; CR/CP = the closing round and price).

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::pay_to_script_hash_script;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderError};

pub const PATH_SETTLE: i64 = 0;
pub const PATH_CLOSE: i64 = 1;
pub const PATH_CHALLENGE: i64 = 2;
pub const PATH_FINALIZE: i64 = 3;
pub const PATH_TRANSFER: i64 = 4;
pub const PATH_SETTLE_LATE: i64 = 5;
pub const PATH_MUTUAL: i64 = 6;
/// If a vault still hasn't settled this long after its end (24 hours), it can settle with only a
/// simple majority of the committee signing, so a few striking nodes can't freeze it.
pub const FALLBACK_DELAY: i64 = 24 * 3600 * 10;
pub const FALLBACK_QUORUM: i64 = 33;
/// The usage fee rises one tenth per this many units moved (100 M-watt).
pub const FEE_STEP_UNITS: i64 = 100_000;
pub const WHO_HOLDER: i64 = 0;
pub const WHO_MINER: i64 = 1;
pub const STATE_OPEN: i64 = 0;
pub const STATE_CLOSING: i64 = 1;
/// Committee size (slots) and how many signed prices a spend needs.
pub const COMMITTEE: usize = 64;
pub const QUORUM: i64 = 56;
/// Largest network fee the miner's remainder may cover, in sompi.
pub const FEE_MAX: i64 = 10_000_000;
/// How long a started early close can be challenged: 10 minutes of DAA score.
pub const CHALLENGE_WINDOW: i64 = 6_000;
/// Early close when the vault is at or below this percent of what holders are owed.
pub const CLOSE_AT_PCT: i64 = 110;
/// Header bytes: eight 8-byte fields (9 each) and three 32-byte keys (33 each).
const HDR: usize = 8 * 9 + 3 * 33;

#[derive(Clone, Debug, PartialEq)]
pub struct P2pVault {
    /// Units held (thousandths of an M-watt).
    pub units: i64,
    /// The term's kWh price in micro-dollars, fixed at mint.
    pub kwh_micro_usd: i64,
    /// DAA score at which the term ends (a round boundary; nodes sign this round).
    pub ends_at: i64,
    /// DAA score at which the vault opened (no earlier price can close it).
    pub opened_at: i64,
    pub state: i64,
    pub close_round: i64,
    pub close_price: i64,
    /// Full usage fee in sompi per transfer (smaller transfers pay their share), fixed at mint.
    pub fee_per_transfer: i64,
    pub holder_key: [u8; 32],
    pub miner_key: [u8; 32],
    /// blake2b of the 64 committee keys, concatenated in slot order.
    pub committee_hash: [u8; 32],
}

impl P2pVault {
    pub fn closing(&self, round: i64, price: i64) -> Self {
        P2pVault {
            state: STATE_CLOSING,
            close_round: round,
            close_price: price,
            ..self.clone()
        }
    }
    pub fn reopened(&self) -> Self {
        P2pVault {
            state: STATE_OPEN,
            close_round: 0,
            close_price: 0,
            ..self.clone()
        }
    }
}

pub fn committee_hash(keys: &[[u8; 32]]) -> [u8; 32] {
    assert_eq!(keys.len(), COMMITTEE);
    let blob: Vec<u8> = keys.iter().flatten().copied().collect();
    blake2b_simd::Params::new()
        .hash_length(32)
        .hash(&blob)
        .as_bytes()
        .try_into()
        .unwrap()
}

/// What a node signs: its price for round `round`.
pub fn node_message(round: i64, price: i64) -> [u8; 32] {
    crate::collector::report_message(round, price)
}

/// KAS owed the holder at `price` (sompi per USD), exactly as the script computes it.
pub fn owed_at(v: &P2pVault, price: i64) -> i64 {
    (price / 1000) * (v.units * v.kwh_micro_usd / 1000) / 1000
}

/// Usage fee (sompi) for moving `units`: one tenth of the full fee per 100 M-watt, all of it from
/// 1,000 M-watt.
pub fn usage_fee(v: &P2pVault, units: i64) -> i64 {
    let tenths = ((units + FEE_STEP_UNITS - 1) / FEE_STEP_UNITS).min(10);
    v.fee_per_transfer * tenths / 10
}

struct S {
    b: ScriptBuilder,
    st: Vec<String>,
}
impl S {
    fn depth(&self, name: &str) -> i64 {
        let i = self.st.iter().rposition(|x| x == name).expect(name);
        (self.st.len() - 1 - i) as i64
    }
    fn pick(&mut self, name: &str) -> Result<&mut Self, ScriptBuilderError> {
        let d = self.depth(name);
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
    fn name_top(&mut self, name: &str) {
        *self.st.last_mut().unwrap() = name.into();
    }
    /// The item called `new` takes the place of the item called `old` (which is dropped).
    fn replace_by(&mut self, new: &str, old: &str) -> Result<(), ScriptBuilderError> {
        let i = self.st.iter().position(|x| x == old).expect(old);
        let d = (self.st.len() - 1 - i) as i64;
        self.b.add_i64(d)?.add_op(OpRoll)?.add_op(OpDrop)?;
        self.st.remove(i);
        let j = self.st.iter().rposition(|x| x == new).expect(new);
        self.st[j] = old.into();
        Ok(())
    }
    /// The top item replaces the older item called `name`.
    fn replace(&mut self, name: &str) -> Result<(), ScriptBuilderError> {
        self.name_top("__new");
        self.replace_by("__new", name)
    }
    /// Drop the item called `name`, wherever it is.
    fn drop_named(&mut self, name: &str) -> Result<(), ScriptBuilderError> {
        let i = self.st.iter().rposition(|x| x == name).expect(name);
        let d = (self.st.len() - 1 - i) as i64;
        if d == 0 {
            self.b.add_op(OpDrop)?;
        } else {
            self.b.add_i64(d)?.add_op(OpRoll)?.add_op(OpDrop)?;
        }
        self.st.remove(i);
        Ok(())
    }
}

fn p2pk_spk_bytes(s: &mut S, key: &str) -> Result<(), ScriptBuilderError> {
    // OP_TXOUTPUTSPK form: version 0 (2 bytes, big-endian), then `0x20 <key> OP_CHECKSIG`.
    s.data(&[0x00, 0x00, 0x20])?;
    s.pick(key)?.op(OpCat, 2, 1, "spk")?;
    s.data(&[OpCheckSig])?.op(OpCat, 2, 1, "spk")?;
    Ok(())
}

/// Verify the signed reports for round `r_name` and push their median as "med" (no other residue).
fn median_of_reports(s: &mut S, r_name: &str) -> Result<(), ScriptBuilderError> {
    s.pick(r_name)?.num(8)?.op(OpNum2Bin, 2, 1, "R8")?;
    s.pick("m")?.pick("q")?.verify(OpGreaterThanOrEqual)?;
    s.pick("m")?
        .num(COMMITTEE as i64)?
        .verify(OpLessThanOrEqual)?;
    // t = (m-1)/2 dropped each side leaves the median
    s.pick("m")?
        .num(1)?
        .op(OpSub, 2, 1, "t")?
        .num(2)?
        .op(OpDiv, 2, 1, "t")?;
    s.pick("m")?.pick("t")?.op(OpSub, 2, 1, "hi")?;
    s.data(&vec![0u8; COMMITTEE])?;
    s.name_top("flags");
    s.num(0)?;
    s.name_top("prev");
    s.num(0)?;
    s.name_top("sum");
    for i in 0..COMMITTEE {
        let (sig, slot, price) = (
            format!("e{i}sig"),
            format!("e{i}slot"),
            format!("e{i}price"),
        );
        s.num(i as i64)?
            .pick("m")?
            .op(OpLessThan, 2, 1, "present")?;
        s.op(OpIf, 1, 0, "")?;
        let before = s.st.clone();
        s.pick(&slot)?.num(0)?.verify(OpGreaterThanOrEqual)?;
        s.pick(&slot)?.num(COMMITTEE as i64)?.verify(OpLessThan)?;
        s.pick("flags")?
            .pick(&slot)?
            .pick(&slot)?
            .num(1)?
            .op(OpAdd, 2, 1, "e")?;
        s.op(OpSubstr, 3, 1, "f")?
            .op(OpBin2Num, 1, 1, "f")?
            .num(0)?
            .verify(OpNumEqual)?;
        s.pick(&price)?.pick("prev")?.verify(OpGreaterThanOrEqual)?;
        s.pick(&sig)?;
        s.pick("R8")?;
        s.pick(&price)?
            .num(8)?
            .op(OpNum2Bin, 2, 1, "p8")?
            .op(OpCat, 2, 1, "msg")?
            .op(OpBlake2b, 1, 1, "msg")?;
        s.pick("keys")?.pick(&slot)?.num(32)?.op(OpMul, 2, 1, "a")?;
        s.op(OpDup, 1, 2, "a")?.num(32)?.op(OpAdd, 2, 1, "b")?;
        s.op(OpSubstr, 3, 1, "key")?;
        s.op(OpCheckSigFromStack, 3, 1, "ok")?
            .op(OpVerify, 1, 0, "")?;
        s.pick("flags")?
            .num(0)?
            .pick(&slot)?
            .op(OpSubstr, 3, 1, "nf")?;
        s.data(&[0x01])?.op(OpCat, 2, 1, "nf")?;
        s.pick("flags")?
            .pick(&slot)?
            .num(1)?
            .op(OpAdd, 2, 1, "st")?
            .num(COMMITTEE as i64)?;
        s.op(OpSubstr, 3, 1, "x")?.op(OpCat, 2, 1, "nf")?;
        s.pick(&price)?;
        s.name_top("np");
        s.num(i as i64)?
            .pick("t")?
            .op(OpGreaterThanOrEqual, 2, 1, "a")?;
        s.num(i as i64)?
            .pick("hi")?
            .op(OpLessThan, 2, 1, "b")?
            .op(OpBoolAnd, 2, 1, "mid")?;
        s.op(OpIf, 1, 0, "")?;
        s.pick("sum")?.pick(&price)?.op(OpAdd, 2, 1, "ns")?;
        s.b.add_op(OpElse)?;
        s.st.pop();
        s.pick("sum")?;
        s.b.add_op(OpEndIf)?;
        s.name_top("ns");
        assert_eq!(s.st.len(), before.len() + 3);
        s.b.add_op(OpElse)?;
        s.st = before.clone();
        s.pick("flags")?;
        s.name_top("nf");
        s.pick("prev")?;
        s.name_top("np");
        s.pick("sum")?;
        s.name_top("ns");
        s.b.add_op(OpEndIf)?;
        s.replace_by("ns", "sum")?;
        s.replace_by("np", "prev")?;
        s.replace_by("nf", "flags")?;
    }
    s.pick("sum")?
        .pick("hi")?
        .pick("t")?
        .op(OpSub, 2, 1, "cnt")?
        .op(OpDiv, 2, 1, "med")?;
    for n in ["sum", "prev", "flags", "hi", "t", "R8"] {
        s.drop_named(n)?;
    }
    Ok(())
}

/// owed = (price / 1000) * (units * kwh / 1000) / 1000, capped at the vault's KAS, pushed as
/// `out`. Computed so it can't overflow 64 bits: if the price is so high that owed would exceed the
/// vault, the answer is simply the vault (a collapse can never make a vault impossible to spend).
fn push_owed(s: &mut S, price_name: &str, out: &str) -> Result<(), ScriptBuilderError> {
    s.num(0)?.op(OpTxInputAmount, 1, 1, "cap")?;
    s.pick("units")?
        .pick("kwh")?
        .op(OpMul, 2, 1, "uk")?
        .num(1000)?
        .op(OpDiv, 2, 1, "uk")?;
    s.pick(price_name)?.num(1000)?.op(OpDiv, 2, 1, "p1")?;
    // big = uk > 0 and p1 > cap * 1000 / uk
    s.pick("uk")?.num(0)?.op(OpGreaterThan, 2, 1, "ukpos")?;
    s.op(OpIf, 1, 0, "")?;
    s.pick("p1")?
        .pick("cap")?
        .num(1000)?
        .op(OpMul, 2, 1, "c")?
        .pick("uk")?
        .op(OpDiv, 2, 1, "c")?;
    s.op(OpGreaterThan, 2, 1, "big")?;
    s.b.add_op(OpElse)?;
    s.st.pop();
    s.num(0)?;
    s.name_top("big");
    s.b.add_op(OpEndIf)?;
    s.op(OpIf, 1, 0, "")?;
    s.pick("cap")?;
    s.name_top(out);
    s.b.add_op(OpElse)?;
    s.st.pop();
    s.pick("p1")?
        .pick("uk")?
        .op(OpMul, 2, 1, "o")?
        .num(1000)?
        .op(OpDiv, 2, 1, "o")?;
    s.pick("cap")?.op(OpMin, 2, 1, out)?;
    s.b.add_op(OpEndIf)?;
    for n in ["p1", "uk", "cap"] {
        s.drop_named(n)?;
    }
    Ok(())
}

/// Pay out at price `price_name`: holder first, miner the rest.
fn payout(s: &mut S, price_name: &str) -> Result<(), ScriptBuilderError> {
    push_owed(s, price_name, "owed")?;
    s.num(0)?.op(OpTxInputAmount, 1, 1, "amt")?;
    s.pick("owed")?.pick("amt")?.op(OpMin, 2, 1, "paid")?;
    s.num(0)?
        .op(OpTxOutputAmount, 1, 1, "o0")?
        .pick("paid")?
        .verify(OpGreaterThanOrEqual)?;
    p2pk_spk_bytes(s, "hk")?;
    s.num(0)?
        .op(OpTxOutputSpk, 1, 1, "s0")?
        .op(OpEqualVerify, 2, 0, "")?;
    s.pick("amt")?
        .pick("paid")?
        .op(OpSub, 2, 1, "r")?
        .num(FEE_MAX)?
        .op(OpSub, 2, 1, "rest")?;
    s.pick("rest")?.num(0)?.op(OpGreaterThan, 2, 1, "has")?;
    s.op(OpIf, 1, 0, "")?;
    s.num(1)?
        .op(OpTxOutputAmount, 1, 1, "o1")?
        .pick("rest")?
        .verify(OpGreaterThanOrEqual)?;
    p2pk_spk_bytes(s, "mk")?;
    s.num(1)?
        .op(OpTxOutputSpk, 1, 1, "s1")?
        .op(OpEqualVerify, 2, 0, "")?;
    s.b.add_op(OpEndIf)?;
    Ok(())
}

/// Backing test at "med": pushes 1 if the vault is at or below CLOSE_AT_PCT of what holders are owed.
fn at_or_below_close_line(s: &mut S) -> Result<(), ScriptBuilderError> {
    push_owed(s, "med", "ow")?;
    s.num(CLOSE_AT_PCT)?.op(OpMul, 2, 1, "line")?;
    s.num(0)?
        .op(OpTxInputAmount, 1, 1, "amt")?
        .num(100)?
        .op(OpMul, 2, 1, "amt100")?;
    s.op(OpGreaterThanOrEqual, 2, 1, "low")?; // line >= amt*100
    Ok(())
}

/// Output `out` must be this vault with UNITS/STATE/CR/CP/HOLDER = the named items (the rest
/// unchanged), holding at least the amount named `min_amt`.
#[allow(clippy::too_many_arguments)]
fn expect_vault(
    s: &mut S,
    out: i64,
    units: &str,
    state: &str,
    cr: &str,
    cp: &str,
    holder: &str,
    min_amt: &str,
    own_len: usize,
) -> Result<(), ScriptBuilderError> {
    s.data(&[0x08])?;
    s.pick(units)?
        .num(8)?
        .op(OpNum2Bin, 2, 1, "x")?
        .op(OpCat, 2, 1, "new")?;
    for f in ["kwh", "endsn", "openedn", state, cr, cp, "fee"] {
        s.data(&[0x08])?.op(OpCat, 2, 1, "new")?;
        s.pick(f)?
            .num(8)?
            .op(OpNum2Bin, 2, 1, "x")?
            .op(OpCat, 2, 1, "new")?;
    }
    for k in [holder, "mk", "ch"] {
        s.data(&[0x20])?.op(OpCat, 2, 1, "new")?;
        s.pick(k)?.op(OpCat, 2, 1, "new")?;
    }
    // + BODY, the last own_len - HDR bytes of our signature script
    s.op(OpTxInputIndex, 0, 1, "#")?;
    s.op(OpTxInputIndex, 0, 1, "#")?
        .op(OpTxInputScriptSigLen, 1, 1, "len")?;
    s.op(OpDup, 1, 2, "len")?
        .num(own_len as i64 - HDR as i64)?
        .op(OpSub, 2, 1, "st")?
        .op(OpSwap, 2, 2, "#")?;
    s.op(OpTxInputScriptSigSubstr, 3, 1, "body")?
        .op(OpCat, 2, 1, "new")?;
    s.op(OpBlake2b, 1, 1, "h")?;
    s.data(&[0x00, 0x00, OpBlake2b, 0x20])?
        .op(OpSwap, 2, 2, "#")?
        .op(OpCat, 2, 1, "r")?;
    s.data(&[OpEqual])?.op(OpCat, 2, 1, "r")?;
    s.num(out)?
        .op(OpTxOutputSpk, 1, 1, "spk")?
        .op(OpEqualVerify, 2, 0, "")?;
    s.num(out)?.op(OpTxOutputAmount, 1, 1, "o")?.pick(min_amt)?;
    s.verify(OpGreaterThanOrEqual)?;
    Ok(())
}

/// Output 0 must be this vault with STATE/CR/CP = the three named items, at least our KAS.
fn expect_same_vault(
    s: &mut S,
    state: &str,
    cr: &str,
    cp: &str,
    own_len: usize,
) -> Result<(), ScriptBuilderError> {
    s.num(0)?.op(OpTxInputAmount, 1, 1, "myamt")?;
    expect_vault(s, 0, "units", state, cr, cp, "hk", "myamt", own_len)?;
    s.drop_named("myamt")
}

/// Transfer (path 4): holder only, vault open. `keys` = new holder key, `r` = units moved.
fn transfer(s: &mut S, own_len: usize) -> Result<(), ScriptBuilderError> {
    s.pick("who")?.num(WHO_HOLDER)?.verify(OpNumEqual)?;
    s.pick("staten")?.num(STATE_OPEN)?.verify(OpNumEqual)?;
    s.pick("keys")?
        .op(OpSize, 0, 1, "sz")?
        .num(32)?
        .op(OpEqualVerify, 2, 0, "")?;
    s.drop_named("keys'")?;
    s.pick("r")?.num(0)?.verify(OpGreaterThan)?;
    s.pick("r")?.pick("units")?.verify(OpLessThanOrEqual)?;
    // share = vault x moved / units
    s.num(0)?.op(OpTxInputAmount, 1, 1, "amt")?;
    s.pick("amt")?
        .pick("r")?
        .op(OpMul, 2, 1, "share")?
        .pick("units")?
        .op(OpDiv, 2, 1, "share")?;
    s.num(STATE_OPEN)?;
    s.name_top("zero");
    expect_vault(s, 0, "r", "zero", "zero", "zero", "keys", "share", own_len)?;
    // the rest stays with the old holder
    s.pick("units")?.pick("r")?.op(OpSub, 2, 1, "left")?;
    s.pick("left")?.num(0)?.op(OpGreaterThan, 2, 1, "has")?;
    s.op(OpIf, 1, 0, "")?;
    s.pick("amt")?.pick("share")?.op(OpSub, 2, 1, "rest")?;
    expect_vault(s, 1, "left", "zero", "zero", "zero", "hk", "rest", own_len)?;
    s.drop_named("rest")?;
    s.b.add_op(OpEndIf)?;
    // usage fee = FEE x min(10, ceil(moved / FEE_STEP_UNITS)) / 10
    s.pick("r")?
        .num(FEE_STEP_UNITS - 1)?
        .op(OpAdd, 2, 1, "x")?
        .num(FEE_STEP_UNITS)?
        .op(OpDiv, 2, 1, "tenths")?;
    s.num(10)?
        .op(OpMin, 2, 1, "tenths")?
        .pick("fee")?
        .op(OpMul, 2, 1, "uf")?
        .num(10)?
        .op(OpDiv, 2, 1, "uf")?;
    s.pick("uf")?.num(0)?.op(OpGreaterThan, 2, 1, "pay")?;
    s.op(OpIf, 1, 0, "")?;
    // fee box spk = 00 00 | aa 20 blake2b(0x20 miner_key BOX_BODY) 87: last input and last output
    s.data(&[0x20])?.pick("mk")?.op(OpCat, 2, 1, "fb")?;
    s.data(&crate::feebox::feebox_body())?
        .op(OpCat, 2, 1, "fb")?
        .op(OpBlake2b, 1, 1, "fb")?;
    s.data(&[0x00, 0x00, OpBlake2b, 0x20])?
        .op(OpSwap, 2, 2, "#")?
        .op(OpCat, 2, 1, "fb")?;
    s.data(&[OpEqual])?.op(OpCat, 2, 1, "fb")?;
    s.op(OpTxOutputCount, 0, 1, "n")?
        .num(1)?
        .op(OpSub, 2, 1, "lo")?
        .op(OpTxOutputSpk, 1, 1, "x")?;
    s.pick("fb")?.op(OpEqualVerify, 2, 0, "")?;
    s.op(OpTxInputCount, 0, 1, "n")?
        .num(1)?
        .op(OpSub, 2, 1, "li")?
        .op(OpTxInputSpk, 1, 1, "x")?;
    s.pick("fb")?.op(OpEqualVerify, 2, 0, "")?;
    s.op(OpTxOutputCount, 0, 1, "n")?
        .num(1)?
        .op(OpSub, 2, 1, "lo")?
        .op(OpTxOutputAmount, 1, 1, "ba")?;
    s.op(OpTxInputCount, 0, 1, "n")?
        .num(1)?
        .op(OpSub, 2, 1, "li")?
        .op(OpTxInputAmount, 1, 1, "bb")?;
    s.op(OpSub, 2, 1, "gain")?
        .pick("uf")?
        .verify(OpGreaterThanOrEqual)?;
    s.drop_named("fb")?;
    s.b.add_op(OpEndIf)?;
    Ok(())
}

fn body(own_len: usize) -> Result<Vec<u8>, ScriptBuilderError> {
    let mut s = S {
        b: ScriptBuilder::new(),
        st: vec![],
    };
    // Entry: e63 .. e0 (sig slot price), m, keys, r, asig, who, path, then the header pushes.
    for i in (0..COMMITTEE).rev() {
        for f in ["sig", "slot", "price"] {
            s.st.push(format!("e{i}{f}"));
        }
    }
    for n in [
        "m", "keys", "r", "asig", "who", "path", "units", "kwh", "ends", "opened", "state", "cr",
        "cp", "fee", "hk", "mk", "ch",
    ] {
        s.st.push(n.into());
    }
    s.op(OpTxInputIndex, 0, 1, "#")?
        .num(0)?
        .verify(OpNumEqual)?;
    for (raw, n) in [
        ("units", "units"),
        ("kwh", "kwh"),
        ("ends", "endsn"),
        ("opened", "openedn"),
        ("state", "staten"),
        ("cr", "crn"),
        ("cp", "cpn"),
        ("fee", "fee"),
    ] {
        s.pick(raw)?.op(OpBin2Num, 1, 1, "v")?;
        if raw == n {
            s.replace(n)?;
        } else {
            s.name_top(n);
        }
    }
    // Only the holder or the miner.
    s.pick("asig")?;
    s.pick("who")?
        .num(WHO_HOLDER)?
        .op(OpNumEqual, 2, 1, "isH")?;
    s.op(OpIf, 1, 0, "")?;
    s.pick("hk")?;
    s.b.add_op(OpElse)?;
    s.st.pop();
    s.pick("mk")?;
    s.b.add_op(OpEndIf)?;
    s.op(OpCheckSig, 2, 1, "ok")?.op(OpVerify, 1, 0, "")?;

    // Mutual: the other party signs too (its signature rides in the `keys` push); no oracle.
    s.pick("path")?
        .num(PATH_MUTUAL)?
        .op(OpNumEqual, 2, 1, "mu")?;
    s.op(OpIf, 1, 0, "")?;
    let before_mutual = s.st.clone();
    s.pick("keys")?;
    s.pick("who")?
        .num(WHO_HOLDER)?
        .op(OpNumEqual, 2, 1, "isH")?;
    s.op(OpIf, 1, 0, "")?;
    s.pick("mk")?;
    s.b.add_op(OpElse)?;
    s.st.pop();
    s.pick("hk")?;
    s.b.add_op(OpEndIf)?;
    s.op(OpCheckSig, 2, 1, "ok")?.op(OpVerify, 1, 0, "")?;
    finish(&mut s)?;
    s.b.add_op(OpElse)?;
    s.st = before_mutual;

    // Transfer is its own branch; everything else prices with the committee.
    s.pick("path")?
        .num(PATH_TRANSFER)?
        .op(OpNumEqual, 2, 1, "tr")?;
    s.op(OpIf, 1, 0, "")?;
    let before_transfer = s.st.clone();
    transfer(&mut s, own_len)?;
    finish(&mut s)?;
    s.b.add_op(OpElse)?;
    s.st = before_transfer;

    // Which round the reports are for, and the timing rules, per path.
    // settle: R = ENDS, CLTV(ENDS). close: open, OPENED <= r < ENDS, CLTV(r). challenge: closing,
    // r > CR, CLTV(r). finalize: closing, CLTV(CR + window), no reports.
    s.pick("path")?
        .num(PATH_SETTLE)?
        .op(OpNumEqual, 2, 1, "c")?;
    s.pick("path")?
        .num(PATH_SETTLE_LATE)?
        .op(OpNumEqual, 2, 1, "c2")?;
    s.op(OpBoolOr, 2, 1, "c")?;
    s.op(OpIf, 1, 0, "")?;
    let base = s.st.clone();
    // not before ENDS, or ENDS + 24 h for the late settle
    s.pick("endsn")?;
    s.pick("path")?
        .num(PATH_SETTLE_LATE)?
        .op(OpNumEqual, 2, 1, "late")?;
    s.num(FALLBACK_DELAY)?
        .op(OpMul, 2, 1, "d")?
        .op(OpAdd, 2, 1, "t")?;
    s.op(OpCheckLockTimeVerify, 1, 0, "")?;
    s.pick("endsn")?;
    s.name_top("R");
    s.b.add_op(OpElse)?;
    s.st = base.clone();
    s.pick("path")?.num(PATH_CLOSE)?.op(OpNumEqual, 2, 1, "c")?;
    s.op(OpIf, 1, 0, "")?;
    s.pick("staten")?.num(STATE_OPEN)?.verify(OpNumEqual)?;
    s.pick("r")?.pick("openedn")?.verify(OpGreaterThanOrEqual)?;
    s.pick("r")?.pick("endsn")?.verify(OpLessThan)?;
    s.pick("r")?.op(OpCheckLockTimeVerify, 1, 0, "")?;
    s.pick("r")?;
    s.name_top("R");
    s.b.add_op(OpElse)?;
    s.st = base.clone();
    s.pick("path")?
        .num(PATH_CHALLENGE)?
        .op(OpNumEqual, 2, 1, "c")?;
    s.op(OpIf, 1, 0, "")?;
    s.pick("staten")?.num(STATE_CLOSING)?.verify(OpNumEqual)?;
    s.pick("r")?.pick("crn")?.verify(OpGreaterThan)?;
    s.pick("r")?.op(OpCheckLockTimeVerify, 1, 0, "")?;
    s.pick("r")?;
    s.name_top("R");
    s.b.add_op(OpElse)?;
    s.st = base.clone();
    s.pick("path")?.num(PATH_FINALIZE)?.verify(OpNumEqual)?;
    s.pick("staten")?.num(STATE_CLOSING)?.verify(OpNumEqual)?;
    s.pick("crn")?
        .num(CHALLENGE_WINDOW)?
        .op(OpAdd, 2, 1, "w")?
        .op(OpCheckLockTimeVerify, 1, 0, "")?;
    s.num(0)?;
    s.name_top("R");
    s.b.add_op(OpEndIf)?;
    s.b.add_op(OpEndIf)?;
    s.b.add_op(OpEndIf)?;

    // How many signed prices are needed: the committee quorum, or a simple majority when late.
    s.pick("path")?
        .num(PATH_SETTLE_LATE)?
        .op(OpNumEqual, 2, 1, "late")?;
    s.op(OpIf, 1, 0, "")?;
    s.num(FALLBACK_QUORUM)?;
    s.name_top("q");
    s.b.add_op(OpElse)?;
    s.st.pop();
    s.num(QUORUM)?;
    s.name_top("q");
    s.b.add_op(OpEndIf)?;

    // The price: the committee median for round R, or the stored closing price on finalize.
    // The committee is the one fixed at mint (checked whenever reports are used).
    s.pick("path")?
        .num(PATH_FINALIZE)?
        .op(OpNumEqual, 2, 1, "fin")?;
    s.op(OpIf, 1, 0, "")?;
    let base = s.st.clone();
    s.pick("cpn")?;
    s.name_top("med");
    s.b.add_op(OpElse)?;
    s.st = base.clone();
    s.pick("keys")?
        .op(OpBlake2b, 1, 1, "h")?
        .pick("ch")?
        .op(OpEqualVerify, 2, 0, "")?;
    median_of_reports(&mut s, "R")?;
    s.b.add_op(OpEndIf)?;

    // What happens with the price, per path.
    let base = s.st.clone();
    s.pick("path")?.num(PATH_CLOSE)?.op(OpNumEqual, 2, 1, "c")?;
    s.op(OpIf, 1, 0, "")?;
    {
        at_or_below_close_line(&mut s)?;
        s.op(OpVerify, 1, 0, "")?;
        s.num(STATE_CLOSING)?;
        s.name_top("ns");
        expect_same_vault(&mut s, "ns", "r", "med", own_len)?;
        finish(&mut s)?;
    }
    s.b.add_op(OpElse)?;
    s.st = base.clone();
    s.pick("path")?
        .num(PATH_CHALLENGE)?
        .op(OpNumEqual, 2, 1, "c")?;
    s.op(OpIf, 1, 0, "")?;
    {
        at_or_below_close_line(&mut s)?;
        s.op(OpNot, 1, 1, "high")?.op(OpVerify, 1, 0, "")?;
        s.num(STATE_OPEN)?;
        s.name_top("ns");
        s.num(0)?;
        s.name_top("z");
        expect_same_vault(&mut s, "ns", "z", "z", own_len)?;
    }
    finish(&mut s)?;
    s.b.add_op(OpElse)?;
    s.st = base.clone();
    payout(&mut s, "med")?; // settle or finalize
    finish(&mut s)?;
    s.b.add_op(OpEndIf)?;
    s.b.add_op(OpEndIf)?;
    s.b.add_op(OpEndIf)?; // transfer / priced paths
    s.b.add_op(OpEndIf)?; // mutual / the rest
    Ok(s.b.drain())
}

/// Clear everything this branch's model holds and leave `1`.
fn finish(s: &mut S) -> Result<(), ScriptBuilderError> {
    let n = s.st.len() as i64;
    crate::drop_n(&mut s.b, n)?;
    s.b.add_i64(1)?;
    s.st.clear();
    Ok(())
}

// ---- builders ----

pub fn p2p_redeem(v: &P2pVault) -> Vec<u8> {
    let mut h = vec![];
    for x in [
        v.units,
        v.kwh_micro_usd,
        v.ends_at,
        v.opened_at,
        v.state,
        v.close_round,
        v.close_price,
        v.fee_per_transfer,
    ] {
        h.push(0x08);
        h.extend(x.to_le_bytes());
    }
    for k in [&v.holder_key, &v.miner_key, &v.committee_hash] {
        h.push(0x20);
        h.extend(k);
    }
    assert_eq!(h.len(), HDR);
    let mut len = HDR + body(0).expect("p2p vault builds").len();
    loop {
        let bd = body(len).expect("p2p vault builds");
        if HDR + bd.len() == len {
            h.extend(bd);
            return h;
        }
        len = HDR + bd.len();
    }
}

pub fn p2p_spk(v: &P2pVault) -> ScriptPublicKey {
    pay_to_script_hash_script(&p2p_redeem(v))
}

pub fn p2pk_spk(key: &[u8; 32]) -> ScriptPublicKey {
    let mut s = vec![0x20];
    s.extend(key);
    s.push(OpCheckSig);
    ScriptPublicKey::from_vec(0, s)
}

/// Compute budget a spend declares: its signatures (see `exec::budget`) plus about 250,000 units
/// for checking 64 slots, the sort order, the median and rebuilding the vault (measured).
pub fn settle_budget(signature_script: &[u8]) -> u16 {
    crate::exec::budget(signature_script) + 25
}

/// The price the covenant computes from signed prices `sorted` (lowest first): the median.
pub fn settle_price(sorted: &[i64]) -> i64 {
    crate::collector::median(sorted)
}

/// Pushes for any path. `reports` = (slot, price, sig) sorted by price, for round `r` (settle
/// uses ENDS and ignores `r`; finalize needs no reports); `actor_sig` is the holder's or miner's
/// transaction signature.
pub fn spend_pushes(
    reports: &[(usize, i64, [u8; 64])],
    keys: &[[u8; 32]],
    r: i64,
    actor_sig: &[u8],
    who: i64,
    path: i64,
) -> Vec<u8> {
    assert!(reports.len() <= COMMITTEE);
    let mut b = ScriptBuilder::new();
    for i in (0..COMMITTEE).rev() {
        match reports.get(i) {
            Some((slot, price, sig)) => {
                b.add_data(sig).unwrap();
                b.add_i64(*slot as i64).unwrap();
                b.add_i64(*price).unwrap();
            }
            None => {
                b.add_data(&[]).unwrap();
                b.add_i64(0).unwrap();
                b.add_i64(0).unwrap();
            }
        }
    }
    b.add_i64(reports.len() as i64).unwrap();
    let blob: Vec<u8> = keys.iter().flatten().copied().collect();
    b.add_data(&blob).unwrap();
    b.add_i64(r).unwrap();
    b.add_data(actor_sig).unwrap();
    b.add_i64(who).unwrap();
    b.add_i64(path).unwrap();
    b.drain()
}

pub fn settle_pushes(
    reports: &[(usize, i64, [u8; 64])],
    keys: &[[u8; 32]],
    actor_sig: &[u8],
    who: i64,
) -> Vec<u8> {
    spend_pushes(reports, keys, 0, actor_sig, who, PATH_SETTLE)
}

/// Pushes for a transfer of `units` to `new_holder`, signed by the current holder.
pub fn transfer_pushes(new_holder: &[u8; 32], units: i64, holder_sig: &[u8]) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    for _ in 0..COMMITTEE {
        b.add_data(&[]).unwrap();
        b.add_i64(0).unwrap();
        b.add_i64(0).unwrap();
    }
    b.add_i64(0).unwrap();
    b.add_data(new_holder).unwrap();
    b.add_i64(units).unwrap();
    b.add_data(holder_sig).unwrap();
    b.add_i64(WHO_HOLDER).unwrap();
    b.add_i64(PATH_TRANSFER).unwrap();
    b.drain()
}

impl P2pVault {
    /// The vault after moving `units` to `holder` (the new holder's part).
    pub fn part(&self, units: i64, holder: [u8; 32]) -> Self {
        P2pVault {
            units,
            holder_key: holder,
            state: STATE_OPEN,
            close_round: 0,
            close_price: 0,
            ..self.clone()
        }
    }
}

/// Pushes for the mutual path: `first_sig` by `who`, `other_sig` by the other party.
pub fn mutual_pushes(first_sig: &[u8], other_sig: &[u8], who: i64) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    for _ in 0..COMMITTEE {
        b.add_data(&[]).unwrap();
        b.add_i64(0).unwrap();
        b.add_i64(0).unwrap();
    }
    b.add_i64(0).unwrap();
    b.add_data(other_sig).unwrap();
    b.add_i64(0).unwrap();
    b.add_data(first_sig).unwrap();
    b.add_i64(who).unwrap();
    b.add_i64(PATH_MUTUAL).unwrap();
    b.drain()
}
