//! **Peer-to-peer vault**: no shared price UTXO anywhere, and every registered node counts.
//!
//! * **Start:** the user proposes the price and the miner co-signs the mint (through the offer's
//!   miner path). Nothing here reads a price at mint; the holder's kWh value is fixed in the vault.
//! * **Prices** come from the node **registry** fixed in the vault at mint (the hash of its 64
//!   keys). Each node signs `blake2b(R8 || p8)` for round `R`.
//! * **Collecting in batches.** Kaspa nodes relay no input whose script holds more than 15
//!   signature checks, so the vault gathers prices over several transactions: path **7 collect**
//!   adds up to `BATCH` (13) signed prices to a sorted **tally stored in the vault itself**, with a
//!   flag per node so no node counts twice. Anyone may add a batch (the reports are signed by the
//!   nodes; the adder pays the fee), so both sides add every report they can get and the settler
//!   can't pick a friendly subset. A newer round resets the tally; an older one is refused.
//! * **Only the holder or the miner** may spend on the priced paths, at the **median of the tally**.
//!
//! Paths (`path` pushed by the spender):
//!
//! * **0 settle**, after CLTV(ENDS + `COLLECT_WINDOW`): tally for round `ENDS` with at least
//!   `QUORUM` prices; pay out at its median. The window lets everyone add their batches first.
//! * **1 close** (open): tally for a round `r`, `OPENED <= r < ENDS`, shows backing at or below
//!   110%. Output 0 becomes this vault *closing* at `r` and that price, tally cleared.
//! * **2 challenge** (closing): tally for a newer round `r' > r` shows backing back above 110%.
//!   Output 0 becomes this vault *open* again, tally cleared.
//! * **3 finalize** (closing), after CLTV(r + `CHALLENGE_WINDOW` + `COLLECT_WINDOW`): tally for
//!   exactly round `r + CHALLENGE_WINDOW`; pay out at its median (fresh, not the stale close price).
//! * **4 transfer** (open, no tally, holder only): move `k` units to a new holder key; the usage fee
//!   goes to the miner's fee box (last input and output). (`keys` = new holder key, `r` = units.)
//! * **5 late settle**, after CLTV(ENDS + 24 h): like settle with only `FALLBACK_QUORUM` prices, so
//!   nodes refusing to sign can't freeze the vault.
//! * **6 mutual** (any time): holder **and** miner both sign; outputs are whatever they agreed.
//! * **7 collect** (anyone): add up to 13 signed prices for round `r` (CLTV(r), so never a future
//!   round; `r` must be a round the vault can use in its state). Output 0 is this vault with them in.
//!
//! Signature checks in the script: 13 (collect) + holder/miner + the mutual second = 15, the relay
//! limit (a test guards it).
//!
//! Payout: output 0 pays the holder at least `min(owed, vault)`; output 1 the miner the rest minus at
//! most `FEE_MAX` of network fee.
//!
//! Redeem script: `<UNITS8> <KWH8> <ENDS8> <OPENED8> <STATE8> <CR8> <CP8> <FEE8> <TR8> <TN8>
//! <LIST512> <FLAGS64> <HOLDER32> <MINER32> <REGISTRY_HASH32> BODY`. TR/TN = the tally's round and
//! count; LIST = 64 sorted 8-byte prices (unused slots hold `EMPTY`, so they sort last); FLAGS = one
//! byte per registry node (1 = counted).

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
pub const PATH_COLLECT: i64 = 7;
pub const PATH_LIST: i64 = 8;
pub const PATH_TAKE: i64 = 9;
/// How long after the term ends the late settle (fewer prices) opens: 24 hours of DAA score.
pub const FALLBACK_DELAY: i64 = 24 * 3600 * 10;
/// Prices the late settle needs.
pub const FALLBACK_QUORUM: i64 = 22;
/// One tenth of the usage fee per this many units (100 M-watt).
pub const FEE_STEP_UNITS: i64 = 100_000;
pub const WHO_HOLDER: i64 = 0;
pub const WHO_MINER: i64 = 1;
pub const STATE_OPEN: i64 = 0;
pub const STATE_CLOSING: i64 = 1;
/// Registry size: every one of these nodes may add its price.
pub const COMMITTEE: usize = 64;
/// Prices one collect transaction can add (15 signature checks per input, less 2).
pub const BATCH: usize = 13;
/// Prices a settle, close, challenge or finalize needs (a majority of the registry).
pub const QUORUM: i64 = 33;
/// Time everyone has to add batches before a settle or finalize: 10 minutes of DAA score.
pub const COLLECT_WINDOW: i64 = 6_000;
/// Largest network fee the miner's remainder may cover, in sompi.
pub const FEE_MAX: i64 = 10_000_000;
/// How long a started early close can be challenged: 10 minutes of DAA score.
pub const CHALLENGE_WINDOW: i64 = 6_000;
/// Early close when the vault is at or below this percent of what holders are owed.
pub const CLOSE_AT_PCT: i64 = 110;
/// Marks an unused tally slot; larger than any price, so it sorts last.
pub const EMPTY: i64 = i64::MAX;
const LIST_BYTES: usize = COMMITTEE * 8;
/// Header bytes: eleven 8-byte fields, the list (PUSHDATA2), the flags and three 32-byte keys.
const HDR: usize = 11 * 9 + 3 + LIST_BYTES + 1 + COMMITTEE + 3 * 33;

#[derive(Clone, Debug, PartialEq, Default)]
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
    /// Asking price while listed for sale, in sompi per whole M-watt (0 = not listed).
    pub ask: i64,
    pub holder_key: [u8; 32],
    pub miner_key: [u8; 32],
    /// blake2b of the 64 registry keys, concatenated in order.
    pub committee_hash: [u8; 32],
    /// The round being collected (0 = none).
    pub tally_round: i64,
    /// Prices collected for it: (registry index, price), in the order they were added.
    pub tally: Vec<(usize, i64)>,
}

impl P2pVault {
    fn cleared(&self) -> Self {
        P2pVault {
            tally_round: 0,
            tally: vec![],
            ..self.clone()
        }
    }
    pub fn closing(&self, round: i64, price: i64) -> Self {
        P2pVault {
            state: STATE_CLOSING,
            close_round: round,
            close_price: price,
            ..self.cleared()
        }
    }
    pub fn reopened(&self) -> Self {
        P2pVault {
            state: STATE_OPEN,
            close_round: 0,
            close_price: 0,
            ..self.cleared()
        }
    }
    /// The tally's prices, sorted.
    pub fn tally_prices(&self) -> Vec<i64> {
        let mut p: Vec<i64> = self.tally.iter().map(|x| x.1).collect();
        p.sort();
        p
    }
    /// The median of the tally, as the covenant computes it.
    pub fn tally_price(&self) -> i64 {
        settle_price(&self.tally_prices())
    }
    /// After a collect for `round` adding `reports` (registry index, price): the new vault and
    /// the insert position for each report, in order (what `collect_pushes` needs).
    pub fn with_batch(&self, round: i64, reports: &[(usize, i64)]) -> (Self, Vec<usize>) {
        let mut v = if round > self.tally_round {
            P2pVault {
                tally_round: round,
                tally: vec![],
                ..self.clone()
            }
        } else {
            self.clone()
        };
        let mut pos = vec![];
        for &(i, p) in reports {
            pos.push(v.tally.iter().filter(|x| x.1 <= p).count());
            v.tally.push((i, p));
        }
        (v, pos)
    }
    fn list_bytes(&self) -> Vec<u8> {
        let mut p = self.tally_prices();
        p.resize(COMMITTEE, EMPTY);
        p.iter().flat_map(|x| x.to_le_bytes()).collect()
    }
    fn flag_bytes(&self) -> Vec<u8> {
        let mut f = vec![0u8; COMMITTEE];
        for &(i, _) in &self.tally {
            f[i] = 1;
        }
        f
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

/// 64 unused slots (`EMPTY` x 64), built by doubling so the script stays small.
fn push_empty_list(s: &mut S, name: &str) -> Result<(), ScriptBuilderError> {
    s.data(&EMPTY.to_le_bytes())?;
    for _ in 0..6 {
        s.op(OpDup, 1, 2, "#")?.op(OpCat, 2, 1, "#")?;
    }
    s.name_top(name);
    Ok(())
}
fn push_zero_flags(s: &mut S, name: &str) -> Result<(), ScriptBuilderError> {
    s.data(&[0u8])?;
    for _ in 0..6 {
        s.op(OpDup, 1, 2, "#")?.op(OpCat, 2, 1, "#")?;
    }
    s.name_top(name);
    Ok(())
}

/// Price at tally slot `slot_name` (an 8-byte little-endian number) pushed as `out`.
fn list_at(s: &mut S, list: &str, slot_name: &str, out: &str) -> Result<(), ScriptBuilderError> {
    s.pick(list)?;
    s.pick(slot_name)?.num(8)?.op(OpMul, 2, 1, "a")?;
    s.op(OpDup, 1, 2, "a")?.num(8)?.op(OpAdd, 2, 1, "b")?;
    s.op(OpSubstr, 3, 1, out)?.op(OpBin2Num, 1, 1, out)?;
    Ok(())
}

/// The tally's median (middle price, or the average of the two middle ones) pushed as "med".
fn median_of_tally(s: &mut S) -> Result<(), ScriptBuilderError> {
    s.pick("tnn")?
        .num(1)?
        .op(OpSub, 2, 1, "t")?
        .num(2)?
        .op(OpDiv, 2, 1, "t")?;
    s.pick("tnn")?.num(2)?.op(OpDiv, 2, 1, "u")?;
    list_at(s, "list", "t", "pa")?;
    list_at(s, "list", "u", "pb")?;
    s.op(OpAdd, 2, 1, "med")?.num(2)?.op(OpDiv, 2, 1, "med")?;
    s.drop_named("u")?;
    s.drop_named("t")?;
    Ok(())
}

/// Path 7: add up to BATCH signed prices for round `r` to the tally; output 0 is this vault with
/// them in. Anyone may do it.
fn collect(s: &mut S, own_len: usize) -> Result<(), ScriptBuilderError> {
    // the registry's keys
    s.pick("keys")?
        .op(OpBlake2b, 1, 1, "h")?
        .pick("ch")?
        .op(OpEqualVerify, 2, 0, "")?;
    // never a future round, never an older one than the tally's
    s.pick("r")?.op(OpCheckLockTimeVerify, 1, 0, "")?;
    s.pick("r")?.pick("trn")?.verify(OpGreaterThanOrEqual)?;
    // a round this vault can use: open -> a close round (OPENED <= r < ENDS) or ENDS;
    // closing -> newer than the close round
    s.pick("r")?
        .pick("openedn")?
        .op(OpGreaterThanOrEqual, 2, 1, "a")?;
    s.pick("r")?
        .pick("endsn")?
        .op(OpLessThanOrEqual, 2, 1, "b")?
        .op(OpBoolAnd, 2, 1, "ab")?;
    s.pick("staten")?
        .num(STATE_OPEN)?
        .op(OpNumEqual, 2, 1, "o")?
        .op(OpBoolAnd, 2, 1, "ok1")?;
    s.pick("r")?.pick("crn")?.op(OpGreaterThan, 2, 1, "c")?;
    s.pick("staten")?
        .num(STATE_CLOSING)?
        .op(OpNumEqual, 2, 1, "cl")?
        .op(OpBoolAnd, 2, 1, "ok2")?;
    s.op(OpBoolOr, 2, 1, "ok")?.op(OpVerify, 1, 0, "")?;
    // a newer round starts an empty tally
    s.pick("r")?.pick("trn")?.op(OpGreaterThan, 2, 1, "new")?;
    s.op(OpIf, 1, 0, "")?;
    let base = s.st.clone();
    push_empty_list(s, "L")?;
    push_zero_flags(s, "F")?;
    s.num(0)?;
    s.name_top("N");
    s.b.add_op(OpElse)?;
    s.st = base;
    s.pick("list")?;
    s.name_top("L");
    s.pick("flags")?;
    s.name_top("F");
    s.pick("tnn")?;
    s.name_top("N");
    s.b.add_op(OpEndIf)?;
    s.pick("m")?.num(1)?.verify(OpGreaterThanOrEqual)?;
    s.pick("m")?.num(BATCH as i64)?.verify(OpLessThanOrEqual)?;
    s.pick("N")?
        .pick("m")?
        .op(OpAdd, 2, 1, "x")?
        .num(COMMITTEE as i64)?
        .verify(OpLessThanOrEqual)?;
    s.pick("r")?.num(8)?.op(OpNum2Bin, 2, 1, "R8")?;
    for i in 0..BATCH {
        let (sig, idx, price, pos) = (
            format!("e{i}sig"),
            format!("e{i}idx"),
            format!("e{i}price"),
            format!("e{i}pos"),
        );
        s.num(i as i64)?
            .pick("m")?
            .op(OpLessThan, 2, 1, "present")?;
        s.op(OpIf, 1, 0, "")?;
        let before = s.st.clone();
        s.pick(&idx)?.num(0)?.verify(OpGreaterThanOrEqual)?;
        s.pick(&idx)?.num(COMMITTEE as i64)?.verify(OpLessThan)?;
        s.pick(&price)?.num(0)?.verify(OpGreaterThan)?;
        s.pick(&price)?.num(EMPTY)?.verify(OpLessThan)?;
        // not counted yet
        s.pick("F")?
            .pick(&idx)?
            .pick(&idx)?
            .num(1)?
            .op(OpAdd, 2, 1, "e")?;
        s.op(OpSubstr, 3, 1, "f")?
            .op(OpBin2Num, 1, 1, "f")?
            .num(0)?
            .verify(OpNumEqual)?;
        // insert position keeps the list sorted: list[pos-1] <= price <= list[pos]
        s.pick(&pos)?.num(0)?.verify(OpGreaterThanOrEqual)?;
        s.pick(&pos)?.pick("N")?.verify(OpLessThanOrEqual)?;
        list_at(s, "L", &pos, "nx")?;
        s.pick(&price)?.verify(OpGreaterThanOrEqual)?;
        s.pick(&pos)?.num(0)?.op(OpGreaterThan, 2, 1, "hp")?;
        s.op(OpIf, 1, 0, "")?;
        s.pick(&pos)?.num(1)?.op(OpSub, 2, 1, "pp")?;
        list_at(s, "L", "pp", "pv")?;
        s.pick(&price)?.verify(OpLessThanOrEqual)?;
        s.drop_named("pp")?;
        s.b.add_op(OpEndIf)?;
        // the node's signature over (round, price)
        s.pick(&sig)?;
        s.pick("R8")?;
        s.pick(&price)?
            .num(8)?
            .op(OpNum2Bin, 2, 1, "p8")?
            .op(OpCat, 2, 1, "msg")?;
        s.op(OpBlake2b, 1, 1, "msg")?;
        s.pick("keys")?.pick(&idx)?.num(32)?.op(OpMul, 2, 1, "a")?;
        s.op(OpDup, 1, 2, "a")?.num(32)?.op(OpAdd, 2, 1, "b")?;
        s.op(OpSubstr, 3, 1, "key")?;
        s.op(OpCheckSigFromStack, 3, 1, "ok")?
            .op(OpVerify, 1, 0, "")?;
        // L' = L[..8pos] ++ p8 ++ L[8pos .. 8*63]   (the last slot, unused, drops off)
        s.pick("L")?
            .num(0)?
            .pick(&pos)?
            .num(8)?
            .op(OpMul, 2, 1, "a")?;
        s.op(OpSubstr, 3, 1, "nL")?;
        s.pick(&price)?
            .num(8)?
            .op(OpNum2Bin, 2, 1, "p8")?
            .op(OpCat, 2, 1, "nL")?;
        s.pick("L")?
            .pick(&pos)?
            .num(8)?
            .op(OpMul, 2, 1, "a")?
            .num(LIST_BYTES as i64 - 8)?;
        s.op(OpSubstr, 3, 1, "x")?.op(OpCat, 2, 1, "nL")?;
        // F' = F[..idx] ++ 01 ++ F[idx+1..]
        s.pick("F")?.num(0)?.pick(&idx)?.op(OpSubstr, 3, 1, "nF")?;
        s.data(&[0x01])?.op(OpCat, 2, 1, "nF")?;
        s.pick("F")?
            .pick(&idx)?
            .num(1)?
            .op(OpAdd, 2, 1, "st")?
            .num(COMMITTEE as i64)?;
        s.op(OpSubstr, 3, 1, "x")?.op(OpCat, 2, 1, "nF")?;
        s.pick("N")?.num(1)?.op(OpAdd, 2, 1, "nN")?;
        assert_eq!(s.st.len(), before.len() + 3);
        s.b.add_op(OpElse)?;
        s.st = before.clone();
        s.pick("L")?;
        s.name_top("nL");
        s.pick("F")?;
        s.name_top("nF");
        s.pick("N")?;
        s.name_top("nN");
        s.b.add_op(OpEndIf)?;
        s.replace_by("nN", "N")?;
        s.replace_by("nF", "F")?;
        s.replace_by("nL", "L")?;
    }
    s.drop_named("R8")?;
    s.num(0)?.op(OpTxInputAmount, 1, 1, "myamt")?;
    expect_vault(
        s, 0, "units", "staten", "crn", "cpn", "askn", "r", "N", "L", "F", "hk", "myamt", own_len,
    )?;
    Ok(())
}

/// Output `out` must be this vault with the named fields (the rest unchanged), holding at least
/// the amount named `min_amt`.
#[allow(clippy::too_many_arguments)]
fn expect_vault(
    s: &mut S,
    out: i64,
    units: &str,
    state: &str,
    cr: &str,
    cp: &str,
    ask: &str,
    tr: &str,
    tn: &str,
    list: &str,
    flags: &str,
    holder: &str,
    min_amt: &str,
    own_len: usize,
) -> Result<(), ScriptBuilderError> {
    s.data(&[0x08])?;
    s.pick(units)?
        .num(8)?
        .op(OpNum2Bin, 2, 1, "x")?
        .op(OpCat, 2, 1, "new")?;
    for f in ["kwh", "endsn", "openedn", state, cr, cp, "fee", ask, tr, tn] {
        s.data(&[0x08])?.op(OpCat, 2, 1, "new")?;
        s.pick(f)?
            .num(8)?
            .op(OpNum2Bin, 2, 1, "x")?
            .op(OpCat, 2, 1, "new")?;
    }
    s.data(&[
        OpPushData2,
        (LIST_BYTES & 0xff) as u8,
        (LIST_BYTES >> 8) as u8,
    ])?
    .op(OpCat, 2, 1, "new")?;
    s.pick(list)?.op(OpCat, 2, 1, "new")?;
    s.data(&[COMMITTEE as u8])?.op(OpCat, 2, 1, "new")?;
    s.pick(flags)?.op(OpCat, 2, 1, "new")?;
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

/// Tally must be for round `R` with at least `q` prices; push its median as "med".
fn tally_for(s: &mut S) -> Result<(), ScriptBuilderError> {
    s.pick("trn")?.pick("R")?.verify(OpNumEqual)?;
    s.pick("tnn")?.pick("q")?.verify(OpGreaterThanOrEqual)?;
    median_of_tally(s)
}

fn body(own_len: usize) -> Result<Vec<u8>, ScriptBuilderError> {
    let mut s = S {
        b: ScriptBuilder::new(),
        st: vec![],
    };
    // Entry: e12 .. e0 (sig idx price pos), m, keys, r, asig, who, path, then the header pushes.
    for i in (0..BATCH).rev() {
        for f in ["sig", "idx", "price", "pos"] {
            s.st.push(format!("e{i}{f}"));
        }
    }
    for n in [
        "m", "keys", "r", "asig", "who", "path", "units", "kwh", "ends", "opened", "state", "cr",
        "cp", "fee", "ask", "tr", "tn", "list", "flags", "hk", "mk", "ch",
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
        ("ask", "askn"),
        ("tr", "trn"),
        ("tn", "tnn"),
    ] {
        s.pick(raw)?.op(OpBin2Num, 1, 1, "v")?;
        if raw == n {
            s.replace(n)?;
        } else {
            s.name_top(n);
        }
    }

    // Collect: anyone, no holder/miner signature.
    s.pick("path")?
        .num(PATH_COLLECT)?
        .op(OpNumEqual, 2, 1, "co")?;
    s.op(OpIf, 1, 0, "")?;
    let top = s.st.clone();
    collect(&mut s, own_len)?;
    finish(&mut s)?;
    s.b.add_op(OpElse)?;
    s.st = top;

    // Take a listed vault: anyone, no signature (the seller is paid by the covenant's rules).
    s.pick("path")?.num(PATH_TAKE)?.op(OpNumEqual, 2, 1, "tk")?;
    s.op(OpIf, 1, 0, "")?;
    let top2 = s.st.clone();
    transfer(&mut s, own_len, true)?;
    finish(&mut s)?;
    s.b.add_op(OpElse)?;
    s.st = top2;

    // Everything else: only the holder or the miner.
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
    let before = s.st.clone();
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
    s.st = before;

    // List (or re-price, or unlist with 0): holder only, open, no collection under way.
    s.pick("path")?.num(PATH_LIST)?.op(OpNumEqual, 2, 1, "li")?;
    s.op(OpIf, 1, 0, "")?;
    let before = s.st.clone();
    s.pick("who")?.num(WHO_HOLDER)?.verify(OpNumEqual)?;
    s.pick("staten")?.num(STATE_OPEN)?.verify(OpNumEqual)?;
    s.pick("trn")?.num(0)?.verify(OpNumEqual)?;
    s.pick("r")?.num(0)?.verify(OpGreaterThanOrEqual)?;
    s.num(0)?.op(OpTxInputAmount, 1, 1, "myamt")?;
    expect_vault(
        &mut s, 0, "units", "staten", "crn", "cpn", "r", "trn", "tnn", "list", "flags", "hk",
        "myamt", own_len,
    )?;
    finish(&mut s)?;
    s.b.add_op(OpElse)?;
    s.st = before;

    s.pick("path")?
        .num(PATH_TRANSFER)?
        .op(OpNumEqual, 2, 1, "tr?")?;
    s.op(OpIf, 1, 0, "")?;
    let before = s.st.clone();
    transfer(&mut s, own_len, false)?;
    finish(&mut s)?;
    s.b.add_op(OpElse)?;
    s.st = before;

    // Priced paths, each its own branch.
    let base = s.st.clone();
    let mut depth = 0;
    for path in [
        PATH_SETTLE,
        PATH_SETTLE_LATE,
        PATH_CLOSE,
        PATH_CHALLENGE,
        PATH_FINALIZE,
    ] {
        s.pick("path")?.num(path)?.op(OpNumEqual, 2, 1, "is")?;
        s.op(OpIf, 1, 0, "")?;
        depth += 1;
        match path {
            PATH_SETTLE | PATH_SETTLE_LATE => {
                let (wait, q) = if path == PATH_SETTLE {
                    (COLLECT_WINDOW, QUORUM)
                } else {
                    (FALLBACK_DELAY, FALLBACK_QUORUM)
                };
                s.pick("endsn")?.num(wait)?.op(OpAdd, 2, 1, "t")?;
                s.op(OpCheckLockTimeVerify, 1, 0, "")?;
                s.pick("endsn")?;
                s.name_top("R");
                s.num(q)?;
                s.name_top("q");
                tally_for(&mut s)?;
                payout(&mut s, "med")?;
            }
            PATH_CLOSE => {
                s.pick("staten")?.num(STATE_OPEN)?.verify(OpNumEqual)?;
                s.pick("trn")?;
                s.name_top("R");
                s.pick("R")?.pick("openedn")?.verify(OpGreaterThanOrEqual)?;
                s.pick("R")?.pick("endsn")?.verify(OpLessThan)?;
                s.num(QUORUM)?;
                s.name_top("q");
                tally_for(&mut s)?;
                at_or_below_close_line(&mut s)?;
                s.op(OpVerify, 1, 0, "")?;
                s.num(STATE_CLOSING)?;
                s.name_top("ns");
                s.num(0)?;
                s.name_top("z");
                push_empty_list(&mut s, "el")?;
                push_zero_flags(&mut s, "ef")?;
                s.num(0)?.op(OpTxInputAmount, 1, 1, "myamt")?;
                expect_vault(
                    &mut s, 0, "units", "ns", "R", "med", "z", "z", "z", "el", "ef", "hk", "myamt",
                    own_len,
                )?;
            }
            PATH_CHALLENGE => {
                s.pick("staten")?.num(STATE_CLOSING)?.verify(OpNumEqual)?;
                s.pick("trn")?;
                s.name_top("R");
                s.pick("R")?.pick("crn")?.verify(OpGreaterThan)?;
                s.num(QUORUM)?;
                s.name_top("q");
                tally_for(&mut s)?;
                at_or_below_close_line(&mut s)?;
                s.op(OpNot, 1, 1, "high")?.op(OpVerify, 1, 0, "")?;
                s.num(STATE_OPEN)?;
                s.name_top("z");
                push_empty_list(&mut s, "el")?;
                push_zero_flags(&mut s, "ef")?;
                s.num(0)?.op(OpTxInputAmount, 1, 1, "myamt")?;
                expect_vault(
                    &mut s, 0, "units", "z", "z", "z", "z", "z", "z", "el", "ef", "hk", "myamt",
                    own_len,
                )?;
            }
            _ => {
                // finalize: fresh tally for exactly CR + window, after everyone had time to add
                s.pick("staten")?.num(STATE_CLOSING)?.verify(OpNumEqual)?;
                s.pick("crn")?.num(CHALLENGE_WINDOW)?.op(OpAdd, 2, 1, "R")?;
                s.pick("R")?.num(COLLECT_WINDOW)?.op(OpAdd, 2, 1, "t")?;
                s.op(OpCheckLockTimeVerify, 1, 0, "")?;
                s.num(QUORUM)?;
                s.name_top("q");
                tally_for(&mut s)?;
                payout(&mut s, "med")?;
            }
        }
        finish(&mut s)?;
        s.b.add_op(OpElse)?;
        s.st = base.clone();
    }
    // no such path
    s.num(0)?.op(OpVerify, 1, 0, "")?;
    for _ in 0..depth {
        s.b.add_op(OpEndIf)?;
    }
    s.b.add_op(OpEndIf)?; // transfer / priced
    s.b.add_op(OpEndIf)?; // list / rest
    s.b.add_op(OpEndIf)?; // mutual / rest
    s.b.add_op(OpEndIf)?; // take / rest
    s.b.add_op(OpEndIf)?; // collect / rest
    Ok(s.b.drain())
}

/// Transfer (path 4): holder only, vault open. `keys` = new holder key, `r` = units moved.
/// Transfer (path 4, holder signs) or take (path 9, anyone, vault listed): `keys` = the new
/// holder's key, `r` = units moved. On a take the seller must be paid the asking price, at the
/// output after the vault parts, and the units left stay listed at the same price.
fn transfer(s: &mut S, own_len: usize, take: bool) -> Result<(), ScriptBuilderError> {
    if take {
        s.pick("askn")?.num(0)?.verify(OpGreaterThan)?;
    } else {
        s.pick("who")?.num(WHO_HOLDER)?.verify(OpNumEqual)?;
    }
    s.pick("staten")?.num(STATE_OPEN)?.verify(OpNumEqual)?;
    // no price collection under way (a tally only exists after the term or while closing)
    s.pick("trn")?.num(0)?.verify(OpNumEqual)?;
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
    expect_vault(
        s, 0, "r", "zero", "zero", "zero", "zero", "zero", "zero", "list", "flags", "keys",
        "share", own_len,
    )?;
    // the rest stays with the old holder
    s.pick("units")?.pick("r")?.op(OpSub, 2, 1, "left")?;
    s.pick("left")?.num(0)?.op(OpGreaterThan, 2, 1, "has")?;
    s.op(OpIf, 1, 0, "")?;
    s.pick("amt")?.pick("share")?.op(OpSub, 2, 1, "rest")?;
    expect_vault(
        s,
        1,
        "left",
        "zero",
        "zero",
        "zero",
        if take { "askn" } else { "zero" },
        "zero",
        "zero",
        "list",
        "flags",
        "hk",
        "rest",
        own_len,
    )?;
    s.drop_named("rest")?;
    s.b.add_op(OpEndIf)?;
    if take {
        // pay the seller ceil(ask x units / 1000) at output 1 + (units left ? 1 : 0)
        s.pick("askn")?
            .pick("r")?
            .op(OpMul, 2, 1, "px")?
            .num(999)?
            .op(OpAdd, 2, 1, "px")?;
        s.num(1000)?.op(OpDiv, 2, 1, "px")?;
        s.pick("units")?
            .pick("r")?
            .op(OpGreaterThan, 2, 1, "part")?
            .num(1)?
            .op(OpAdd, 2, 1, "pi")?;
        s.pick("pi")?
            .op(OpTxOutputAmount, 1, 1, "paid")?
            .pick("px")?
            .verify(OpGreaterThanOrEqual)?;
        p2pk_spk_bytes(s, "hk")?;
        s.pick("pi")?
            .op(OpTxOutputSpk, 1, 1, "ps")?
            .op(OpEqualVerify, 2, 0, "")?;
        s.drop_named("pi")?;
        s.drop_named("px")?;
    }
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
        v.ask,
        v.tally_round,
        v.tally.len() as i64,
    ] {
        h.push(0x08);
        h.extend(x.to_le_bytes());
    }
    h.extend([
        OpPushData2,
        (LIST_BYTES & 0xff) as u8,
        (LIST_BYTES >> 8) as u8,
    ]);
    h.extend(v.list_bytes());
    h.push(COMMITTEE as u8);
    h.extend(v.flag_bytes());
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

/// Compute budget a spend declares: its signatures (see `exec::budget`) plus room for the rest
/// of the script (the collect path's inserts and the vault rebuild).
pub fn settle_budget(signature_script: &[u8]) -> u16 {
    crate::exec::budget(signature_script) + 15
}

/// The price the covenant computes from sorted prices (lowest first): the median.
pub fn settle_price(sorted: &[i64]) -> i64 {
    if sorted.is_empty() {
        return 0; // no prices yet (callers check the count before paying out)
    }
    crate::collector::median(sorted)
}

fn empty_entries(b: &mut ScriptBuilder) {
    for _ in 0..BATCH {
        b.add_data(&[]).unwrap();
        b.add_i64(0).unwrap();
        b.add_i64(0).unwrap();
        b.add_i64(0).unwrap();
    }
}

/// Pushes for a collect: `batch` = (registry index, price, signature, insert position) in order
/// (positions from `P2pVault::with_batch`), all for `round`; `keys` = the 64 registry keys.
pub fn collect_pushes(
    batch: &[(usize, i64, [u8; 64], usize)],
    keys: &[[u8; 32]],
    round: i64,
) -> Vec<u8> {
    assert!(batch.len() <= BATCH);
    let mut b = ScriptBuilder::new();
    for i in (0..BATCH).rev() {
        match batch.get(i) {
            Some((idx, price, sig, pos)) => {
                b.add_data(sig).unwrap();
                b.add_i64(*idx as i64).unwrap();
                b.add_i64(*price).unwrap();
                b.add_i64(*pos as i64).unwrap();
            }
            None => {
                b.add_data(&[]).unwrap();
                b.add_i64(0).unwrap();
                b.add_i64(0).unwrap();
                b.add_i64(0).unwrap();
            }
        }
    }
    b.add_i64(batch.len() as i64).unwrap();
    let blob: Vec<u8> = keys.iter().flatten().copied().collect();
    b.add_data(&blob).unwrap();
    b.add_i64(round).unwrap();
    b.add_data(&[]).unwrap();
    b.add_i64(0).unwrap();
    b.add_i64(PATH_COLLECT).unwrap();
    b.drain()
}

/// Pushes for a priced path (settle, late settle, close, challenge, finalize): the price comes
/// from the tally already in the vault, so only the holder's or miner's signature is needed.
pub fn spend_pushes(actor_sig: &[u8], who: i64, path: i64) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    empty_entries(&mut b);
    b.add_i64(0).unwrap();
    b.add_data(&[]).unwrap();
    b.add_i64(0).unwrap();
    b.add_data(actor_sig).unwrap();
    b.add_i64(who).unwrap();
    b.add_i64(path).unwrap();
    b.drain()
}

/// Pushes for a transfer of `units` to `new_holder`, signed by the current holder.
pub fn transfer_pushes(new_holder: &[u8; 32], units: i64, holder_sig: &[u8]) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    empty_entries(&mut b);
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
            ask: 0,
            ..self.cleared()
        }
    }
    /// The same vault listed at `ask` (0 = unlisted).
    pub fn listed(&self, ask: i64) -> Self {
        P2pVault {
            ask,
            ..self.clone()
        }
    }
    /// After a take of `units`: the units left, still the seller's and still listed.
    pub fn left_after_take(&self, units: i64) -> Self {
        P2pVault {
            ask: self.ask,
            ..self.part(self.units - units, self.holder_key)
        }
    }
}

/// Pushes to list the vault at `ask` sompi per whole M-watt (0 unlists), signed by the holder.
pub fn list_pushes(ask: i64, holder_sig: &[u8]) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    empty_entries(&mut b);
    b.add_i64(0).unwrap();
    b.add_data(&[]).unwrap();
    b.add_i64(ask).unwrap();
    b.add_data(holder_sig).unwrap();
    b.add_i64(WHO_HOLDER).unwrap();
    b.add_i64(PATH_LIST).unwrap();
    b.drain()
}

/// Pushes to take `units` of a listed vault for `taker` (no signature on the vault).
pub fn take_pushes(taker: &[u8; 32], units: i64) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    empty_entries(&mut b);
    b.add_i64(0).unwrap();
    b.add_data(taker).unwrap();
    b.add_i64(units).unwrap();
    b.add_data(&[]).unwrap();
    b.add_i64(0).unwrap();
    b.add_i64(PATH_TAKE).unwrap();
    b.drain()
}

/// Seller's price for `units` of a vault listed at `ask` (what the covenant demands).
pub fn take_price(ask: i64, units: i64) -> i64 {
    (ask * units + 999) / 1000
}

/// Pushes for the mutual path: `first_sig` by `who`, `other_sig` by the other party.
pub fn mutual_pushes(first_sig: &[u8], other_sig: &[u8], who: i64) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    empty_entries(&mut b);
    b.add_i64(0).unwrap();
    b.add_data(other_sig).unwrap();
    b.add_i64(0).unwrap();
    b.add_data(first_sig).unwrap();
    b.add_i64(who).unwrap();
    b.add_i64(PATH_MUTUAL).unwrap();
    b.drain()
}
