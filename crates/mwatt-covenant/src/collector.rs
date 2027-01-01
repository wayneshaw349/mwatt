//! The **round collector**: the oracle price as pure math over what the nodes submit.
//!
//! One UTXO per round. It holds the registered node keys and, for the current round, a sorted
//! list of the prices submitted so far and a flag per node. No node has to agree with any other
//! and no one picks which prices count:
//!
//! * **submit** (`sig i j p 0`): node `i` adds price `p` (sompi per USD) for this round. Its
//!   signature over `blake2b(R8 || p8)` is checked against key `i`; node `i` must not have
//!   submitted yet this round; `p` is inserted at position `j`, which must keep the list sorted
//!   (`list[j-1] <= p <= list[j]`). Output 0 is the collector with the price added.
//! * **close** (`1`): once the transaction's lock time has reached the round's close DAA score
//!   (CLTV, so never early) and at least `MIN_REPORTS` prices are in, the covenant takes the
//!   **median** (the middle price, or the average of the two middle ones), which stays right while
//!   more than half the nodes are honest. Output 0 is the
//!   next round's collector, empty, carrying that average as the latest price `PLAST` for DAA
//!   `DLAST` = this round's close.
//!
//! Both paths require exactly one collector in and one out, so the collector can't be split
//! once it exists. (Its genesis must still be checked once: see `launcher` in the SPEC.)
//!
//! Redeem script: `<R8> <CLOSE8> <N8> <PLAST8> <DLAST8> <LIST> <FLAGS> <KEYS> BODY`, where LIST is
//! `max` 8-byte prices (unused slots hold `i64::MAX`, so they sort last), FLAGS one byte per node
//! (0 = not yet, 1 = submitted) and KEYS the nodes' x-only public keys, 32 bytes each.

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::pay_to_script_hash_script;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderError};

pub const PATH_SUBMIT: i64 = 0;
pub const PATH_CLOSE: i64 = 1;
/// A round can't close with fewer prices than this.
pub const MIN_REPORTS: i64 = 3;
/// Most nodes one collector (one round transaction) takes. Measured: 64 keeps accuracy within
/// about 0.02% and each submission near 0.025 KAS; more nodes are run as several collectors or
/// a rotating committee, never a bigger one.
pub const MAX_PER_ROUND: usize = 64;
/// Marks an unused list slot; larger than any real price, so it always sorts last.
pub const EMPTY: i64 = i64::MAX;

/// Everything fixed for the life of a collector.
#[derive(Clone, Debug)]
pub struct CollectorParams {
    /// Registered nodes' x-only keys (node `i` signs with key `i`).
    pub keys: Vec<[u8; 32]>,
    /// DAA score between one round's close and the next.
    pub interval: i64,
}

/// The state that changes round to round.
#[derive(Clone, Debug, PartialEq)]
pub struct Round {
    pub round: i64,
    pub close: i64,
    /// Prices submitted this round, sorted.
    pub prices: Vec<i64>,
    /// Which nodes have submitted this round.
    pub submitted: Vec<bool>,
    pub last_price: i64,
    pub last_daa: i64,
}

impl Round {
    pub fn first(nodes: usize, round: i64, close: i64) -> Self {
        Round {
            round,
            close,
            prices: vec![],
            submitted: vec![false; nodes],
            last_price: 0,
            last_daa: 0,
        }
    }
}

fn push_prefix(len: usize) -> Vec<u8> {
    match len {
        0..=75 => vec![len as u8],
        76..=255 => vec![0x4c, len as u8],
        _ => vec![0x4d, (len & 0xff) as u8, (len >> 8) as u8],
    }
}

/// Byte offsets inside the redeem script.
#[derive(Clone, Copy)]
struct Layout {
    max: usize,
    list_pfx: usize,
    flags_pfx: usize,
    keys_pfx: usize,
}
impl Layout {
    fn new(max: usize) -> Self {
        Layout {
            max,
            list_pfx: push_prefix(8 * max).len(),
            flags_pfx: push_prefix(max).len(),
            keys_pfx: push_prefix(32 * max).len(),
        }
    }
    const R: usize = 1;
    const CLOSE: usize = 10;
    const N: usize = 19;
    const PLAST: usize = 28;
    /// Where the LIST push (its prefix) starts.
    const LIST_AT: usize = 45;
    fn list(&self) -> usize {
        Self::LIST_AT + self.list_pfx
    }
    fn flags_at(&self) -> usize {
        self.list() + 8 * self.max
    }
    fn flags(&self) -> usize {
        self.flags_at() + self.flags_pfx
    }
    /// Where the KEYS push (its prefix) starts; everything from here on never changes.
    fn keys_at(&self) -> usize {
        self.flags() + self.max
    }
    fn keys(&self) -> usize {
        self.keys_at() + self.keys_pfx
    }
}

/// Stack model so picks are by name.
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
    fn rename(&mut self, name: &str) {
        *self.st.last_mut().unwrap() = name.into();
    }
    /// Push own-redeem bytes [off + var, off + var + len) where `var` is a named stack item (or 0).
    fn own(
        &mut self,
        off: usize,
        var: Option<&str>,
        len: usize,
        out: &str,
    ) -> Result<&mut Self, ScriptBuilderError> {
        self.op(OpTxInputIndex, 0, 1, "#")?;
        self.pick("base")?.num(off as i64)?.op(OpAdd, 2, 1, "st")?;
        if let Some(v) = var {
            self.pick(v)?.op(OpAdd, 2, 1, "st")?;
        }
        self.op(OpDup, 1, 2, "st")?
            .num(len as i64)?
            .op(OpAdd, 2, 1, "en")?;
        self.op(OpTxInputScriptSigSubstr, 3, 1, out)
    }
    /// Push own-redeem bytes [a + var_a, b + var_b) (either var may be None).
    fn own_range(
        &mut self,
        a: usize,
        va: Option<&str>,
        b: usize,
        vb: Option<&str>,
        out: &str,
    ) -> Result<&mut Self, ScriptBuilderError> {
        self.op(OpTxInputIndex, 0, 1, "#")?;
        self.pick("base")?.num(a as i64)?.op(OpAdd, 2, 1, "st")?;
        if let Some(v) = va {
            self.pick(v)?.op(OpAdd, 2, 1, "st")?;
        }
        self.pick("base")?.num(b as i64)?.op(OpAdd, 2, 1, "en")?;
        if let Some(v) = vb {
            self.pick(v)?.op(OpAdd, 2, 1, "en")?;
        }
        self.op(OpTxInputScriptSigSubstr, 3, 1, out)
    }
    fn drop_all(&mut self) -> Result<(), ScriptBuilderError> {
        let n = self.st.len() as i64;
        crate::drop_n(&mut self.b, n)?;
        self.st.clear();
        Ok(())
    }
}

/// Check output 0 is `P2SH(redeem)` where `redeem` is on top of the stack (consumed).
fn expect_output0(s: &mut S) -> Result<(), ScriptBuilderError> {
    s.op(OpBlake2b, 1, 1, "h")?;
    s.data(&[0x00, 0x00, OpBlake2b, 0x20])?
        .op(OpSwap, 2, 2, "#")?
        .op(OpCat, 2, 1, "r")?;
    s.data(&[OpEqual])?.op(OpCat, 2, 1, "r")?;
    s.num(0)?
        .op(OpTxOutputSpk, 1, 1, "spk")?
        .op(OpEqualVerify, 2, 0, "")?;
    Ok(())
}

fn body(p: &CollectorParams, own_len: usize) -> Result<Vec<u8>, ScriptBuilderError> {
    let max = p.keys.len();
    let l = Layout::new(max);
    let mut s = S {
        b: ScriptBuilder::new(),
        st: vec![],
    };
    // The eight header pushes are read back from our own signature script instead; drop them.
    s.b.add_op(Op2Drop)?
        .add_op(Op2Drop)?
        .add_op(Op2Drop)?
        .add_op(Op2Drop)?;
    // One collector in, one out, and output 0 is it (same id, authorized by us, at least our KAS).
    s.b.add_op(OpTxInputIndex)?.add_op(OpInputCovenantId)?;
    s.b.add_op(OpCovInputCount)?
        .add_i64(1)?
        .add_op(OpNumEqualVerify)?;
    s.b.add_op(OpTxInputIndex)?.add_op(OpInputCovenantId)?;
    s.b.add_op(OpCovOutputCount)?
        .add_i64(1)?
        .add_op(OpNumEqualVerify)?;
    s.b.add_i64(0)?.add_op(OpOutputCovenantId)?;
    s.b.add_op(OpTxInputIndex)?
        .add_op(OpInputCovenantId)?
        .add_op(OpEqualVerify)?;
    s.b.add_i64(0)?
        .add_op(OpOutputAuthorizingInput)?
        .add_op(OpTxInputIndex)?
        .add_op(OpNumEqualVerify)?;
    s.b.add_i64(0)?
        .add_op(OpTxOutputAmount)?
        .add_op(OpTxInputIndex)?
        .add_op(OpTxInputAmount)?;
    s.b.add_op(OpGreaterThanOrEqual)?.add_op(OpVerify)?;

    // base = where our redeem script starts inside our signature script.
    s.b.add_op(OpIf)?;
    // ================= close: (nothing else) =================
    s.op(OpTxInputIndex, 0, 1, "#")?
        .op(OpTxInputScriptSigLen, 1, 1, "len")?;
    s.num(own_len as i64)?.op(OpSub, 2, 1, "base")?;
    s.own(Layout::CLOSE, None, 8, "close")?
        .op(OpBin2Num, 1, 1, "close")?;
    s.pick("close")?.op(OpCheckLockTimeVerify, 1, 0, "")?; // lock time >= close (pops)
    s.own(Layout::N, None, 8, "n")?.op(OpBin2Num, 1, 1, "n")?;
    s.pick("n")?
        .num(MIN_REPORTS)?
        .verify(OpGreaterThanOrEqual)?;
    // t = n / 8 dropped each side; hi = n - t; count = hi - t.
    s.pick("n")?
        .num(1)?
        .op(OpSub, 2, 1, "t")?
        .num(2)?
        .op(OpDiv, 2, 1, "t")?; // t = (n-1)/2: the median
    s.pick("n")?.pick("t")?.op(OpSub, 2, 1, "hi")?;
    s.pick("hi")?.pick("t")?.op(OpSub, 2, 1, "count")?;
    s.num(0)?;
    s.rename("sum");
    for k in 0..max {
        // if t <= k < hi: sum += list[k]
        s.num(k as i64)?
            .pick("t")?
            .op(OpGreaterThanOrEqual, 2, 1, "a")?;
        s.num(k as i64)?.pick("hi")?.op(OpLessThan, 2, 1, "b")?;
        s.op(OpBoolAnd, 2, 1, "c")?;
        s.op(OpIf, 1, 0, "")?;
        s.own(l.list() + 8 * k, None, 8, "v")?
            .op(OpBin2Num, 1, 1, "v")?;
        s.op(OpAdd, 2, 1, "sum")?;
        s.b.add_op(OpEndIf)?;
    }
    s.pick("sum")?.pick("count")?.op(OpDiv, 2, 1, "price")?;
    // Next round: R+1, close+interval, n = 0, PLAST = price, DLAST = close, empty list and flags.
    s.data(&[0x08])?;
    s.own(Layout::R, None, 8, "r")?
        .op(OpBin2Num, 1, 1, "r")?
        .num(1)?
        .op(OpAdd, 2, 1, "r")?;
    s.num(8)?.op(OpNum2Bin, 2, 1, "r")?.op(OpCat, 2, 1, "new")?;
    s.data(&[0x08])?.op(OpCat, 2, 1, "new")?;
    s.pick("close")?
        .num(p.interval)?
        .op(OpAdd, 2, 1, "c")?
        .num(8)?
        .op(OpNum2Bin, 2, 1, "c")?;
    s.op(OpCat, 2, 1, "new")?;
    let mut fixed = vec![0x08];
    fixed.extend(0i64.to_le_bytes());
    fixed.push(0x08);
    s.data(&fixed)?.op(OpCat, 2, 1, "new")?;
    s.pick("price")?
        .num(8)?
        .op(OpNum2Bin, 2, 1, "x")?
        .op(OpCat, 2, 1, "new")?;
    s.data(&[0x08])?.op(OpCat, 2, 1, "new")?;
    s.pick("close")?
        .num(8)?
        .op(OpNum2Bin, 2, 1, "x")?
        .op(OpCat, 2, 1, "new")?;
    let mut empty = push_prefix(8 * max);
    for _ in 0..max {
        empty.extend(EMPTY.to_le_bytes());
    }
    empty.extend(push_prefix(max));
    empty.extend(vec![0u8; max]);
    s.data(&empty)?.op(OpCat, 2, 1, "new")?;
    s.own_range(l.keys_at(), None, own_len, None, "tail")?
        .op(OpCat, 2, 1, "new")?;
    expect_output0(&mut s)?;
    s.drop_all()?;
    s.b.add_i64(1)?;

    s.b.add_op(OpElse)?;
    // ================= submit: sig i j p =================
    s.st = vec!["sig".into(), "i".into(), "j".into(), "p".into()];
    s.op(OpTxInputIndex, 0, 1, "#")?
        .op(OpTxInputScriptSigLen, 1, 1, "len")?;
    s.num(own_len as i64)?.op(OpSub, 2, 1, "base")?;
    // 0 <= i < max, and node i hasn't submitted this round.
    s.pick("i")?.num(0)?.verify(OpGreaterThanOrEqual)?;
    s.pick("i")?.num(max as i64)?.verify(OpLessThan)?;
    s.own(l.flags(), Some("i"), 1, "f")?
        .op(OpBin2Num, 1, 1, "f")?
        .num(0)?
        .verify(OpNumEqual)?;
    // Signature by key i over blake2b(R8 || p8).
    s.pick("i")?.num(32)?.op(OpMul, 2, 1, "ko")?;
    s.pick("sig")?;
    s.own(Layout::R, None, 8, "r8")?;
    s.pick("p")?
        .num(8)?
        .op(OpNum2Bin, 2, 1, "p8")?
        .op(OpCat, 2, 1, "m")?
        .op(OpBlake2b, 1, 1, "m")?;
    s.own(l.keys(), Some("ko"), 32, "key")?;
    s.op(OpCheckSigFromStack, 3, 1, "ok")?
        .op(OpVerify, 1, 0, "")?;
    s.op(OpDrop, 1, 0, "")?; // ko
                             // 0 < p < EMPTY; n < max; 0 <= j <= n; list[j-1] <= p <= list[j].
    s.pick("p")?.num(0)?.verify(OpGreaterThan)?;
    s.pick("p")?.num(EMPTY)?.verify(OpLessThan)?;
    s.own(Layout::N, None, 8, "n")?.op(OpBin2Num, 1, 1, "n")?;
    s.pick("n")?.num(max as i64)?.verify(OpLessThan)?;
    s.pick("j")?.num(0)?.verify(OpGreaterThanOrEqual)?;
    s.pick("j")?.pick("n")?.verify(OpLessThanOrEqual)?;
    s.pick("j")?.num(8)?.op(OpMul, 2, 1, "j8")?;
    s.own(l.list(), Some("j8"), 8, "hi")?
        .op(OpBin2Num, 1, 1, "hi")?;
    s.pick("p")?.pick("hi")?.verify(OpLessThanOrEqual)?;
    s.pick("j")?.num(0)?.op(OpGreaterThan, 2, 1, "hasLo")?;
    s.op(OpIf, 1, 0, "")?;
    s.pick("j8")?.num(8)?.op(OpSub, 2, 1, "lo8")?;
    s.own(l.list(), Some("lo8"), 8, "lo")?
        .op(OpBin2Num, 1, 1, "lo")?;
    s.pick("p")?.verify(OpLessThanOrEqual)?; // lo <= p
    s.b.add_op(OpDrop)?; // lo8
    s.st.pop();
    s.b.add_op(OpEndIf)?;
    s.pick("i")?.num(1)?.op(OpAdd, 2, 1, "i1")?;
    // New redeem: R CLOSE unchanged, N+1, PLAST DLAST unchanged, list with p at j, flag i set.
    s.own_range(0, None, Layout::N - 1, None, "new")?; // "0x08 R8 0x08 CLOSE8"
    s.data(&[0x08])?.op(OpCat, 2, 1, "new")?;
    s.pick("n")?
        .num(1)?
        .op(OpAdd, 2, 1, "x")?
        .num(8)?
        .op(OpNum2Bin, 2, 1, "x")?
        .op(OpCat, 2, 1, "new")?;
    s.own_range(Layout::PLAST - 1, None, l.list(), None, "x")?
        .op(OpCat, 2, 1, "new")?; // PLAST DLAST + list prefix
    s.own_range(l.list(), None, l.list(), Some("j8"), "x")?
        .op(OpCat, 2, 1, "new")?;
    s.pick("p")?
        .num(8)?
        .op(OpNum2Bin, 2, 1, "x")?
        .op(OpCat, 2, 1, "new")?;
    s.own_range(l.list(), Some("j8"), l.list() + 8 * (max - 1), None, "x")?
        .op(OpCat, 2, 1, "new")?;
    s.own_range(l.flags_at(), None, l.flags(), Some("i"), "x")?
        .op(OpCat, 2, 1, "new")?; // flags prefix + flags[..i]
    s.data(&[0x01])?.op(OpCat, 2, 1, "new")?;
    s.own_range(l.flags(), Some("i1"), l.keys_at(), None, "x")?
        .op(OpCat, 2, 1, "new")?;
    s.own_range(l.keys_at(), None, own_len, None, "tail")?
        .op(OpCat, 2, 1, "new")?;
    expect_output0(&mut s)?;
    s.drop_all()?;
    s.b.add_i64(1)?;
    s.b.add_op(OpEndIf)?;
    Ok(s.b.drain())
}

fn header(p: &CollectorParams, r: &Round) -> Vec<u8> {
    let max = p.keys.len();
    assert_eq!(r.submitted.len(), max);
    assert!(r.prices.len() <= max);
    let mut h = vec![];
    for v in [
        r.round,
        r.close,
        r.prices.len() as i64,
        r.last_price,
        r.last_daa,
    ] {
        h.push(0x08);
        h.extend(v.to_le_bytes());
    }
    h.extend(push_prefix(8 * max));
    for k in 0..max {
        h.extend(r.prices.get(k).copied().unwrap_or(EMPTY).to_le_bytes());
    }
    h.extend(push_prefix(max));
    h.extend(r.submitted.iter().map(|&b| b as u8));
    h.extend(push_prefix(32 * max));
    for k in &p.keys {
        h.extend(k);
    }
    h
}

pub fn collector_redeem(p: &CollectorParams, r: &Round) -> Vec<u8> {
    assert!(
        (MIN_REPORTS as usize..=MAX_PER_ROUND).contains(&p.keys.len()),
        "a collector takes {MIN_REPORTS} to {MAX_PER_ROUND} nodes"
    );
    let h = header(p, r);
    let mut len = h.len() + body(p, 0).expect("collector builds").len();
    loop {
        let bd = body(p, len).expect("collector builds");
        let n = h.len() + bd.len();
        if n == len {
            let mut out = h;
            out.extend(bd);
            return out;
        }
        len = n;
    }
}

pub fn collector_spk(p: &CollectorParams, r: &Round) -> ScriptPublicKey {
    pay_to_script_hash_script(&collector_redeem(p, r))
}

/// What node signs to submit `price` in round `round`.
pub fn report_message(round: i64, price: i64) -> [u8; 32] {
    let mut d = round.to_le_bytes().to_vec();
    d.extend(price.to_le_bytes());
    blake2b_simd::Params::new()
        .hash_length(32)
        .hash(&d)
        .as_bytes()
        .try_into()
        .unwrap()
}

/// The median the covenant computes: the middle price, or the average of the two middle prices.
/// It stays right as long as more than half the reports are honest.
pub fn median(sorted: &[i64]) -> i64 {
    let n = sorted.len();
    let t = (n - 1) / 2;
    let mid = &sorted[t..n - t];
    mid.iter().sum::<i64>() / mid.len() as i64
}

/// The round after `r` is closed, as the covenant builds it.
pub fn after_close(p: &CollectorParams, r: &Round) -> Round {
    Round {
        round: r.round + 1,
        close: r.close + p.interval,
        prices: vec![],
        submitted: vec![false; p.keys.len()],
        last_price: median(&r.prices),
        last_daa: r.close,
    }
}

/// The round after node `i` submits `price` (inserted in sorted position); also returns `j`.
pub fn after_submit(r: &Round, i: usize, price: i64) -> (Round, usize) {
    let mut n = r.clone();
    let j = n.prices.partition_point(|&x| x <= price);
    n.prices.insert(j, price);
    n.submitted[i] = true;
    (n, j)
}

pub fn submit_pushes(sig: &[u8; 64], i: usize, j: usize, price: i64) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_data(sig).unwrap();
    b.add_i64(i as i64)
        .unwrap()
        .add_i64(j as i64)
        .unwrap()
        .add_i64(price)
        .unwrap();
    b.add_i64(PATH_SUBMIT).unwrap();
    b.drain()
}

pub fn close_pushes() -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_i64(PATH_CLOSE).unwrap();
    b.drain()
}
