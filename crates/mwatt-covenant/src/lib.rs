//! The M-watt vault covenant in Kaspa script (KIP-17, active since the Toccata hard fork).
//!
//! One vault = one term for one holder, backed by one miner. The vault is a P2SH output whose
//! redeem script enforces, with no keys held by anyone:
//!
//! * **Settlement at term end** (path 1): allowed only with an oracle price signed for exactly the
//!   term's end (`D == ENDS_AT`), and only in a transaction whose lock time has reached `D`.
//! * **Early close** (path 0): allowed with the current price from the on-chain price beacon
//!   (input 1, spent and recreated in the same transaction; see `beacon`), from after the vault
//!   opened, that shows backing at or below 110%. An old dip cannot be replayed after the market
//!   recovers, because the beacon holding it has been replaced. (The signature script pushes P,
//!   D and empty signature slots; P and D must equal the beacon's.)
//! * **Holders first:** output 0 must pay the holder at least `min(owed, vault)`, where
//!   `owed = units x kWh price / KAS price` in KAS.
//! * **Miner remainder:** output 1 must pay the miner at least `vault - paid - FEE_MAX`
//!   (skipped when nothing is left, e.g. a vault below 100%).
//! * **One vault per transaction:** the vault must be input 0, so two vaults cannot share one payout.
//!
//! Anyone (holder, miner, or a keeper bot) may submit the settlement; the script fixes where the
//! KAS goes, so no one can redirect it. The units disappear because the vault UTXO is spent.
//!
//! **Oracle:** `threshold` of the oracle keys (e.g. 3 of 5) sign `blake2b256(P || D)`, where `P` is the KAS price as sompi
//! per US dollar (already averaged over 4 hours) and `D` the DAA score it applies to, each as an
//! 8-byte little-endian script number. `OP_CHECKSIGFROMSTACK` verifies them. A later version
//! replaces the signatures with a Groth16 proof checked by `OP_ZKPRECOMPILE` (KIP-16).
//!
//! **Network fee:** taken from the miner remainder (up to `FEE_MAX`). When the vault is below 100%
//! the submitter adds another input to pay the fee.

pub mod beacon;
pub mod collector;
pub mod exec;
pub mod feebox;
pub mod mint;
pub mod multi;
pub mod nodebox;
pub mod offer;
pub mod p2p;
pub mod pool;
pub mod regbox;
pub mod stake;
pub mod token;

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::script_builder::ScriptBuilder;
use kaspa_txscript::{
    pay_to_script_hash_script, pay_to_script_hash_signature_script, serialize_i64,
};

/// Spending path selector pushed by the submitter.
pub const PATH_EXPIRY: i64 = 1;
pub const PATH_EARLY_CLOSE: i64 = 0;

/// Everything fixed when a vault is opened.
#[derive(Clone, Debug)]
pub struct VaultParams {
    /// Holder's kWh value in micro-dollars: units x day-ahead kWh price (fixed at mint).
    pub value_micro_usd: i64,
    /// DAA score at which the vault opened (oldest acceptable early-close price).
    pub opened_at: i64,
    /// DAA score at which the term ends.
    pub ends_at: i64,
    /// Where the holder is paid.
    pub holder_spk: ScriptPublicKey,
    /// Where the miner's remainder goes.
    pub miner_spk: ScriptPublicKey,
    /// Covenant id of the price beacon (see `beacon`). An early close must spend the current
    /// beacon and use its price, so an old dip cannot be replayed after the market recovers.
    pub beacon_id: [u8; 32],
    /// Largest network fee the miner remainder may cover, in sompi.
    pub fee_max: i64,
    /// Oracle keys (x-only Schnorr public keys) and how many must sign (e.g. 3 of 5).
    pub oracle_keys: Vec<[u8; 32]>,
    pub oracle_threshold: usize,
}

fn spk_bytes(spk: &ScriptPublicKey) -> Vec<u8> {
    // Same encoding OP_TXOUTPUTSPK pushes: 2-byte big-endian version, then the script.
    spk.version()
        .to_be_bytes()
        .into_iter()
        .chain(spk.script().iter().copied())
        .collect()
}

/// Message the oracle signs: blake2b-256 of P and D as 8-byte script numbers.
pub fn oracle_message(price_sompi_per_usd: i64, daa: i64) -> [u8; 32] {
    let mut data = serialize_i64(price_sompi_per_usd, Some(8))
        .unwrap()
        .to_vec();
    data.extend_from_slice(&serialize_i64(daa, Some(8)).unwrap());
    let h = blake2b_simd::Params::new().hash_length(32).hash(&data);
    h.as_bytes().try_into().unwrap()
}

/// KAS owed for `value_micro_usd` at `price_sompi_per_usd`, exactly as the script computes it.
pub fn owed_sompi(value_micro_usd: i64, price_sompi_per_usd: i64) -> i64 {
    (price_sompi_per_usd / 1000) * value_micro_usd / 1000
}

/// With the stack ending `sig_{n-1} .. sig_0 H`, require that at least `threshold` of `keys`
/// produced a valid Schnorr signature over H (slot i is checked against key i; an empty push
/// means that signer is absent). Leaves the signatures in place and removes H.
pub fn oracle_threshold_check(
    b: &mut ScriptBuilder,
    keys: &[[u8; 32]],
    threshold: usize,
) -> Result<(), kaspa_txscript::script_builder::ScriptBuilderError> {
    assert!(threshold >= 1 && threshold <= keys.len());
    b.add_i64(0)?; // count. Stack: ... sigs H cnt
    for (i, key) in keys.iter().enumerate() {
        b.add_i64(i as i64 + 2)?.add_op(OpPick)?; // sig_i
        b.add_op(OpSize)?.add_i64(0)?.add_op(OpGreaterThan)?;
        b.add_op(OpIf)?;
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_data(key)?
            .add_op(OpCheckSigFromStack)?
            .add_op(OpAdd)?;
        b.add_op(OpElse)?;
        b.add_op(OpDrop)?;
        b.add_op(OpEndIf)?;
    }
    b.add_i64(threshold as i64)?
        .add_op(OpGreaterThanOrEqual)?
        .add_op(OpVerify)?;
    b.add_op(OpDrop)?; // H
    Ok(())
}

/// Drop the top `n` stack items.
pub fn drop_n(
    b: &mut ScriptBuilder,
    n: i64,
) -> Result<(), kaspa_txscript::script_builder::ScriptBuilderError> {
    for _ in 0..n / 2 {
        b.add_op(Op2Drop)?;
    }
    if n % 2 == 1 {
        b.add_op(OpDrop)?;
    }
    Ok(())
}

/// Signature-script pushes for the oracle signatures, in the order the scripts expect
/// (slot n-1 first, slot 0 last). `None` = that signer is absent.
pub fn push_oracle_sigs(b: &mut ScriptBuilder, sigs: &[Option<[u8; 64]>]) {
    for s in sigs.iter().rev() {
        match s {
            Some(sig) => b.add_data(sig).unwrap(),
            None => b.add_data(&[]).unwrap(),
        };
    }
}

/// Build the vault redeem script.
pub fn vault_script(p: &VaultParams) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    let r = (|| -> Result<(), kaspa_txscript::script_builder::ScriptBuilderError> {
        // Stack at entry: P D sig_{n-1} .. sig_0 path   (path on top; empty pushes for absent signers)
        let n = p.oracle_keys.len() as i64;
        // Only input 0 may be a vault in a settlement transaction.
        b.add_op(OpTxInputIndex)?
            .add_i64(0)?
            .add_op(OpNumEqualVerify)?;
        // Save the path selector (keep a copy for the price source).
        b.add_op(OpDup)?.add_op(OpToAltStack)?;
        // Transaction lock time must have reached D (no prices from the future).
        b.add_i64(n + 1)?
            .add_op(OpPick)?
            .add_op(OpCheckLockTimeVerify)?;
        b.add_op(OpIf)?;
        // Expiry: oracle signatures (a price for exactly ENDS_AT is harmless to replay).
        // H = blake2b(P8 || D8)
        b.add_i64(n + 1)?
            .add_op(OpPick)?
            .add_i64(8)?
            .add_op(OpNum2Bin)?;
        b.add_i64(n + 1)?
            .add_op(OpPick)?
            .add_i64(8)?
            .add_op(OpNum2Bin)?;
        b.add_op(OpCat)?.add_op(OpBlake2b)?;
        // At least `threshold` of the oracle keys signed H; then drop H and the signatures.
        oracle_threshold_check(&mut b, &p.oracle_keys, p.oracle_threshold)?;
        b.add_op(OpElse)?;
        // Early close: P and D must be the current beacon's (input 1), which this transaction
        // spends, so the price is the latest one the oracles posted.
        let bl = crate::beacon::beacon_len(&p.oracle_keys, p.oracle_threshold) as i64;
        b.add_i64(1)?
            .add_op(OpInputCovenantId)?
            .add_data(&p.beacon_id)?
            .add_op(OpEqualVerify)?;
        b.add_i64(1)?
            .add_op(OpTxInputScriptSigLen)?
            .add_i64(bl)?
            .add_op(OpSub)?;
        b.add_i64(1)?
            .add_op(OpOver)?
            .add_i64(1)?
            .add_op(OpAdd)?
            .add_i64(2)?
            .add_op(OpPick)?
            .add_i64(9)?
            .add_op(OpAdd)?;
        b.add_op(OpTxInputScriptSigSubstr)?.add_op(OpBin2Num)?;
        b.add_i64(n + 3)?.add_op(OpPick)?.add_op(OpNumEqualVerify)?;
        b.add_i64(1)?
            .add_op(OpOver)?
            .add_i64(10)?
            .add_op(OpAdd)?
            .add_i64(2)?
            .add_op(OpPick)?
            .add_i64(18)?
            .add_op(OpAdd)?;
        b.add_op(OpTxInputScriptSigSubstr)?.add_op(OpBin2Num)?;
        b.add_i64(n + 2)?.add_op(OpPick)?.add_op(OpNumEqualVerify)?;
        b.add_op(OpDrop)?;
        b.add_op(OpEndIf)?;
        drop_n(&mut b, n)?;
        // Stack: P D  ->  D owed
        b.add_op(OpSwap)?;
        b.add_i64(1000)?
            .add_op(OpDiv)?
            .add_i64(p.value_micro_usd)?
            .add_op(OpMul)?
            .add_i64(1000)?
            .add_op(OpDiv)?;
        // Stack: D owed vault
        b.add_op(OpTxInputIndex)?.add_op(OpTxInputAmount)?;
        b.add_op(OpFromAltStack)?;
        b.add_op(OpIf)?;
        //   Expiry: the price must be for exactly the term end.
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_i64(p.ends_at)?
            .add_op(OpNumEqualVerify)?;
        b.add_op(OpElse)?;
        //   Early close: price from after opening, and vault x 100 <= owed x 110.
        b.add_i64(2)?
            .add_op(OpPick)?
            .add_i64(p.opened_at)?
            .add_op(OpGreaterThanOrEqual)?
            .add_op(OpVerify)?;
        b.add_op(Op2Dup)?
            .add_i64(100)?
            .add_op(OpMul)?
            .add_op(OpSwap)?
            .add_i64(110)?
            .add_op(OpMul)?;
        b.add_op(OpLessThanOrEqual)?.add_op(OpVerify)?;
        b.add_op(OpEndIf)?;
        // pay = min(owed, vault). Stack: D owed vault pay
        b.add_op(Op2Dup)?.add_op(OpMin)?;
        // Output 0 goes to the holder and carries at least `pay`.
        b.add_i64(0)?
            .add_op(OpTxOutputSpk)?
            .add_data(&spk_bytes(&p.holder_spk))?
            .add_op(OpEqualVerify)?;
        b.add_op(OpDup)?
            .add_i64(0)?
            .add_op(OpTxOutputAmount)?
            .add_op(OpLessThanOrEqual)?
            .add_op(OpVerify)?;
        // x = vault - pay - FEE_MAX. Stack: D owed x
        b.add_op(OpSub)?.add_i64(p.fee_max)?.add_op(OpSub)?;
        b.add_op(OpDup)?.add_i64(0)?.add_op(OpGreaterThan)?;
        b.add_op(OpIf)?;
        //   Output 1 goes to the miner and carries at least x.
        b.add_i64(1)?
            .add_op(OpTxOutputSpk)?
            .add_data(&spk_bytes(&p.miner_spk))?
            .add_op(OpEqualVerify)?;
        b.add_i64(1)?
            .add_op(OpTxOutputAmount)?
            .add_op(OpLessThanOrEqual)?
            .add_op(OpVerify)?;
        b.add_op(OpElse)?;
        b.add_op(OpDrop)?;
        b.add_op(OpEndIf)?;
        b.add_op(Op2Drop)?.add_op(OpTrue)?;
        Ok(())
    })();
    r.expect("vault script builds");
    b.drain()
}

/// The vault's script public key (P2SH of the redeem script).
pub fn vault_spk(p: &VaultParams) -> ScriptPublicKey {
    pay_to_script_hash_script(&vault_script(p))
}

/// Signature script for a settlement: pushes P, D, both oracle signatures and the path, then the
/// redeem script.
pub fn settle_signature_script(
    p: &VaultParams,
    price_sompi_per_usd: i64,
    daa: i64,
    sigs: &[Option<[u8; 64]>],
    path: i64,
) -> Vec<u8> {
    assert_eq!(sigs.len(), p.oracle_keys.len());
    let mut b = ScriptBuilder::new();
    b.add_i64(price_sompi_per_usd).unwrap();
    b.add_i64(daa).unwrap();
    push_oracle_sigs(&mut b, sigs);
    b.add_i64(path).unwrap();
    pay_to_script_hash_signature_script(vault_script(p), b.drain()).unwrap()
}
