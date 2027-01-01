//! **Peer-to-peer vault**: no shared price UTXO anywhere.
//!
//! * **Start:** the user proposes the price and the miner co-signs the mint (through the offer's
//!   miner path). Nothing here reads a price at mint; the holder's kWh value is fixed in the vault.
//! * **Settlement** (path 0), after the term ends (CLTV), by the **holder or the miner only** (their
//!   signature): the node committee fixed in the vault at mint (the hash of its 64 keys) supplies
//!   the price. Each node signs `blake2b(R8 || p8)` for the round `R = ENDS`. The settler passes the
//!   committee's keys and at least `QUORUM` signed prices, sorted from lowest to highest, each with
//!   its committee slot. The covenant checks every signature against the key in its slot, that no
//!   slot is used twice and that the list is sorted, takes the **median** (the middle price, or the
//!   average of the two middle ones): right as long as more than half the nodes are honest. A price signed for the exact end round is harmless to replay.
//! * **Payout:** output 0 pays the holder at least `min(owed, vault)`, `owed = price x value`;
//!   output 1 pays the miner the rest minus at most `fee_max` of network fee.
//!
//! Redeem script: `<VALUE8> <ENDS8> <HOLDER_KEY32> <MINER_KEY32> <COMMITTEE_HASH32> BODY`.

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::pay_to_script_hash_script;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderError};

pub const PATH_SETTLE: i64 = 0;
pub const WHO_HOLDER: i64 = 0;
pub const WHO_MINER: i64 = 1;
/// Committee size (slots) and how many signed prices a settlement needs.
pub const COMMITTEE: usize = 64;
pub const QUORUM: i64 = 48;
/// Largest network fee the miner's remainder may cover, in sompi.
pub const FEE_MAX: i64 = 20_000_000;

#[derive(Clone, Debug)]
pub struct P2pVault {
    /// Holder's kWh value in micro-dollars, fixed at mint.
    pub value_micro_usd: i64,
    /// DAA score at which the term ends (a round boundary; nodes sign this round).
    pub ends_at: i64,
    pub holder_key: [u8; 32],
    pub miner_key: [u8; 32],
    /// blake2b of the 64 committee keys, concatenated in slot order.
    pub committee_hash: [u8; 32],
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
}

fn p2pk_spk_bytes(s: &mut S, key: &str) -> Result<(), ScriptBuilderError> {
    // OP_TXOUTPUTSPK form: version 0 (2 bytes, big-endian), then `0x20 <key> OP_CHECKSIG`.
    s.data(&[0x00, 0x00, 0x20])?;
    s.pick(key)?.op(OpCat, 2, 1, "spk")?;
    s.data(&[OpCheckSig])?.op(OpCat, 2, 1, "spk")?;
    Ok(())
}

fn body() -> Result<Vec<u8>, ScriptBuilderError> {
    let mut s = S {
        b: ScriptBuilder::new(),
        st: vec![],
    };
    // Entry: e63 .. e0 (each: sig slot price), m, keys, actor_sig, who, path, then the header.
    for i in (0..COMMITTEE).rev() {
        for f in ["sig", "slot", "price"] {
            s.st.push(format!("e{i}{f}"));
        }
    }
    for n in [
        "m", "keys", "asig", "who", "path", "value", "ends", "hk", "mk", "ch",
    ] {
        s.st.push(n.into());
    }
    // Only input 0 may be a vault; only the settle path exists in this version.
    s.op(OpTxInputIndex, 0, 1, "#")?
        .num(0)?
        .verify(OpNumEqual)?;
    s.pick("path")?.num(PATH_SETTLE)?.verify(OpNumEqual)?;
    s.pick("value")?.op(OpBin2Num, 1, 1, "v")?;
    s.replace("value")?;
    s.pick("ends")?.op(OpBin2Num, 1, 1, "e")?;
    s.name_top("endsn");
    // Only the holder or the miner may settle.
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
    // The committee is the one fixed at mint.
    s.pick("keys")?
        .op(OpBlake2b, 1, 1, "h")?
        .pick("ch")?
        .op(OpEqualVerify, 2, 0, "")?;
    // Not before the term ends.
    s.pick("endsn")?.op(OpCheckLockTimeVerify, 1, 0, "")?;
    // QUORUM <= m <= COMMITTEE; t prices dropped each side leaves the median.
    s.pick("m")?.num(QUORUM)?.verify(OpGreaterThanOrEqual)?;
    s.pick("m")?
        .num(COMMITTEE as i64)?
        .verify(OpLessThanOrEqual)?;
    s.pick("m")?
        .num(1)?
        .op(OpSub, 2, 1, "t")?
        .num(2)?
        .op(OpDiv, 2, 1, "t")?; // t = (m-1)/2: the median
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
        // slot in range and unused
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
        // sorted
        s.pick(&price)?.pick("prev")?.verify(OpGreaterThanOrEqual)?;
        // signature by the key in this slot over blake2b(R8 || p8)
        s.pick(&sig)?;
        s.pick("ends")?; // 8 raw bytes of R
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
        // new flags = flags[..slot] 01 flags[slot+1..]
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
        // new prev = price; new sum = sum + (t <= i < hi ? price : 0)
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
    // price = sum / (hi - t)
    s.pick("sum")?
        .pick("hi")?
        .pick("t")?
        .op(OpSub, 2, 1, "cnt")?
        .op(OpDiv, 2, 1, "price")?;
    // owed = (price / 1000) * value / 1000 ; paid = min(owed, vault)
    s.pick("price")?
        .num(1000)?
        .op(OpDiv, 2, 1, "o")?
        .pick("value")?
        .op(OpMul, 2, 1, "o")?;
    s.num(1000)?.op(OpDiv, 2, 1, "owed")?;
    s.num(0)?.op(OpTxInputAmount, 1, 1, "amt")?;
    s.pick("owed")?.pick("amt")?.op(OpMin, 2, 1, "paid")?;
    // output 0: holder, at least paid
    s.num(0)?
        .op(OpTxOutputAmount, 1, 1, "o0")?
        .pick("paid")?
        .verify(OpGreaterThanOrEqual)?;
    p2pk_spk_bytes(&mut s, "hk")?;
    s.num(0)?
        .op(OpTxOutputSpk, 1, 1, "s0")?
        .op(OpEqualVerify, 2, 0, "")?;
    // output 1: miner, at least amt - paid - FEE_MAX (when positive)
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
    p2pk_spk_bytes(&mut s, "mk")?;
    s.num(1)?
        .op(OpTxOutputSpk, 1, 1, "s1")?
        .op(OpEqualVerify, 2, 0, "")?;
    s.b.add_op(OpEndIf)?;
    let left = s.st.len() as i64;
    crate::drop_n(&mut s.b, left)?;
    s.b.add_i64(1)?;
    Ok(s.b.drain())
}

pub fn p2p_redeem(v: &P2pVault) -> Vec<u8> {
    let mut r = vec![0x08];
    r.extend(v.value_micro_usd.to_le_bytes());
    r.push(0x08);
    r.extend(v.ends_at.to_le_bytes());
    for k in [&v.holder_key, &v.miner_key, &v.committee_hash] {
        r.push(0x20);
        r.extend(k);
    }
    r.extend(body().expect("p2p vault builds"));
    r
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

/// Compute budget a settlement input declares: the signatures (see `exec::budget`) plus about
/// 200,000 units for checking 64 slots, the sort order and the median (measured).
pub fn settle_budget(signature_script: &[u8]) -> u16 {
    crate::exec::budget(signature_script) + 20
}

/// The price the covenant computes from signed prices `sorted` (lowest first).
pub fn settle_price(sorted: &[i64]) -> i64 {
    crate::collector::median(sorted)
}

/// Settlement pushes. `reports` = (slot, price, sig), sorted by price; `actor_sig` is the
/// holder's or miner's transaction signature (65 bytes with the sighash type).
pub fn settle_pushes(
    reports: &[(usize, i64, [u8; 64])],
    keys: &[[u8; 32]],
    actor_sig: &[u8],
    who: i64,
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
    b.add_data(actor_sig).unwrap();
    b.add_i64(who).unwrap();
    b.add_i64(PATH_SETTLE).unwrap();
    b.drain()
}
