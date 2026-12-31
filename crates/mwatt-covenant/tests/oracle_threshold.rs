//! 3-of-5 oracle signatures on the vault covenant.

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::tx::{
    PopulatedTransaction, ScriptPublicKey, Transaction, TransactionInput, TransactionOutpoint,
    TransactionOutput, UtxoEntry,
};
use kaspa_txscript::caches::Cache;
use kaspa_txscript::{EngineCtx, TxScriptEngine};
use mwatt_covenant::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

fn key(b: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
}
fn spk(tag: u8) -> ScriptPublicKey {
    let mut s = vec![0x20];
    s.extend([tag; 32]);
    s.push(0xac);
    ScriptPublicKey::from_vec(0, s)
}

fn oracles() -> Vec<Keypair> {
    (1..=5).map(|i| key(30 + i)).collect()
}

fn params() -> VaultParams {
    VaultParams {
        value_micro_usd: 4_500_000,
        opened_at: 1_000,
        ends_at: 87_400,
        holder_spk: spk(0xAA),
        miner_spk: spk(0xBB),
        beacon_id: [9u8; 32],
        fee_max: 10_000,
        oracle_keys: oracles()
            .iter()
            .map(|k| k.x_only_public_key().0.serialize())
            .collect(),
        oracle_threshold: 3,
    }
}

/// Settle at term end with the given signature slots (one per oracle, None = absent).
fn settle(sigs: Vec<Option<[u8; 64]>>) -> Result<(), String> {
    let p = params();
    let price = (1e8 / 0.0221f64).round() as i64;
    let d = p.ends_at;
    let owed = owed_sompi(p.value_micro_usd, price);
    let user = owed_sompi(p.value_micro_usd, (1e8 / 0.0228f64).round() as i64);
    let vault = (user + user / 2) as u64;
    let rest = vault - owed as u64 - 10_000;
    let input = TransactionInput::new(
        TransactionOutpoint::new(Default::default(), 0),
        settle_signature_script(&p, price, d, &sigs, PATH_EXPIRY),
        0,
        8,
    );
    let outs = vec![
        TransactionOutput::new(owed as u64, p.holder_spk.clone()),
        TransactionOutput::new(rest, p.miner_spk.clone()),
    ];
    let tx = Transaction::new(
        1,
        vec![input.clone()],
        outs,
        d as u64,
        Default::default(),
        0,
        vec![],
    );
    let utxo = UtxoEntry::new(vault, vault_spk(&p), 0, false, None);
    let ptx = PopulatedTransaction::new(&tx, vec![utxo.clone()]);
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    {
        let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
            &ptx,
            &input,
            0,
            &utxo,
            EngineCtx::new(&cache).with_reused(&reused),
            Default::default(),
            mwatt_covenant::exec::limit(&input),
        );
        let r = vm.execute();
        mwatt_covenant::exec::record(0, vm.used_script_units().0);
        r
    }
    .map_err(|e| e.to_string())
}

fn sig(k: &Keypair) -> [u8; 64] {
    let p = params();
    let price = (1e8 / 0.0221f64).round() as i64;
    Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(oracle_message(price, p.ends_at)), k)
        .serialize()
}

#[test]
fn three_of_five_settles() {
    let o = oracles();
    assert_eq!(
        settle(vec![
            Some(sig(&o[0])),
            None,
            Some(sig(&o[2])),
            None,
            Some(sig(&o[4]))
        ]),
        Ok(())
    );
}

#[test]
fn all_five_settles() {
    let o = oracles();
    assert_eq!(settle(o.iter().map(|k| Some(sig(k))).collect()), Ok(()));
}

#[test]
fn two_of_five_is_refused() {
    let o = oracles();
    assert!(settle(vec![Some(sig(&o[0])), Some(sig(&o[1])), None, None, None]).is_err());
}

#[test]
fn one_oracle_cannot_fill_several_slots() {
    let o = oracles();
    // Oracle 0's signature placed in three slots only counts once.
    let s = sig(&o[0]);
    assert!(settle(vec![Some(s), Some(s), Some(s), None, None]).is_err());
}

#[test]
fn an_offline_or_bad_oracle_cannot_block_settlement() {
    let o = oracles();
    // Oracles 1 and 3 are offline; the other three are enough.
    assert_eq!(
        settle(vec![
            Some(sig(&o[0])),
            None,
            Some(sig(&o[2])),
            None,
            Some(sig(&o[4]))
        ]),
        Ok(())
    );
    // A signature from an outsider in an empty slot does not count toward the threshold.
    let outsider = key(99);
    assert!(settle(vec![
        Some(sig(&o[0])),
        Some(sig(&outsider)),
        Some(sig(&o[2])),
        None,
        None
    ])
    .is_err());
}
