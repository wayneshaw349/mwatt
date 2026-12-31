//! The price beacon: updated only by a threshold of oracles, never backwards, never split.

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::tx::{
    CovenantBinding, PopulatedTransaction, ScriptPublicKey, Transaction, TransactionInput,
    TransactionOutpoint, TransactionOutput, UtxoEntry,
};
use kaspa_hashes::Hash;
use kaspa_txscript::caches::Cache;
use kaspa_txscript::covenants::CovenantsContext;
use kaspa_txscript::{pay_to_script_hash_signature_script, EngineCtx, TxScriptEngine};
use mwatt_covenant::beacon::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const B_ID: [u8; 32] = [9u8; 32];

fn oracles() -> Vec<Keypair> {
    (1..=5)
        .map(|i| {
            Keypair::from_secret_key(
                &Secp256k1::new(),
                &SecretKey::from_slice(&[40 + i; 32]).unwrap(),
            )
        })
        .collect()
}
fn keys() -> Vec<[u8; 32]> {
    oracles()
        .iter()
        .map(|k| k.x_only_public_key().0.serialize())
        .collect()
}
fn sig(k: &Keypair, p: i64, d: i64) -> [u8; 64] {
    Secp256k1::new()
        .sign_schnorr_no_aux_rand(
            &Message::from_digest(mwatt_covenant::beacon::beacon_message(p, d, 0)),
            k,
        )
        .serialize()
}
fn bound(amount: u64, spk: ScriptPublicKey) -> TransactionOutput {
    let mut o = TransactionOutput::new(amount, spk);
    o.covenant = Some(CovenantBinding::new(0, Hash::from_bytes(B_ID)));
    o
}

/// Spend the beacon at (P0, D0) with `pushes`; `outputs` given.
fn spend(pushes: Vec<u8>, outputs: Vec<TransactionOutput>) -> Result<(), String> {
    let (p0, d0) = (4_000_000_000, 10_000);
    let k = keys();
    let input = TransactionInput::new(
        TransactionOutpoint::new(Default::default(), 0),
        pay_to_script_hash_signature_script(beacon_redeem(&k, 3, p0, d0), pushes).unwrap(),
        0,
        4,
    );
    let utxo = UtxoEntry::new(
        1_000,
        beacon_spk(&k, 3, p0, d0),
        0,
        false,
        Some(Hash::from_bytes(B_ID)),
    );
    let tx = Transaction::new(
        1,
        vec![input.clone()],
        outputs,
        0,
        Default::default(),
        0,
        vec![],
    );
    let ptx = PopulatedTransaction::new(&tx, vec![utxo.clone()]);
    let cov = CovenantsContext::from_tx(&ptx).map_err(|e| e.to_string())?;
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    {
        let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
            &ptx,
            &input,
            0,
            &utxo,
            EngineCtx::new(&cache)
                .with_reused(&reused)
                .with_covenants_ctx(&cov),
            Default::default(),
            mwatt_covenant::exec::limit(&input),
        );
        let r = vm.execute();
        mwatt_covenant::exec::record(0, vm.used_script_units().0);
        r
    }
    .map_err(|e| e.to_string())
}

fn update(
    p: i64,
    d: i64,
    signers: &[usize],
    out_spk: Option<ScriptPublicKey>,
    extra_copy: bool,
) -> Result<(), String> {
    let o = oracles();
    let slots: Vec<Option<[u8; 64]>> = (0..5)
        .map(|i| signers.contains(&i).then(|| sig(&o[i], p, d)))
        .collect();
    let spk = out_spk.unwrap_or(beacon_spk(&keys(), 3, p, d));
    let mut outs = vec![bound(1_000, spk.clone())];
    if extra_copy {
        outs.push(bound(1_000, spk));
    }
    spend(update_pushes(p, d, &slots), outs)
}

#[test]
fn three_oracles_post_a_newer_price() {
    assert_eq!(
        update(4_100_000_000, 10_600, &[0, 2, 4], None, false),
        Ok(())
    );
}

#[test]
fn two_oracles_cannot_post() {
    assert!(update(4_100_000_000, 10_600, &[0, 1], None, false).is_err());
}

#[test]
fn price_cannot_go_back_in_time() {
    assert!(update(4_100_000_000, 10_000, &[0, 1, 2], None, false).is_err());
    assert!(update(4_100_000_000, 9_000, &[0, 1, 2], None, false).is_err());
}

#[test]
fn update_must_store_the_signed_price() {
    // Signed (P, D) but the new beacon claims a different price.
    let wrong = beacon_spk(&keys(), 3, 1, 10_600);
    assert!(update(4_100_000_000, 10_600, &[0, 1, 2], Some(wrong), false).is_err());
}

#[test]
fn beacon_cannot_be_split() {
    assert!(update(4_100_000_000, 10_600, &[0, 1, 2], None, true).is_err());
}

#[test]
fn anyone_can_use_it_if_it_is_recreated() {
    let same = beacon_spk(&keys(), 3, 4_000_000_000, 10_000);
    let fee_out = TransactionOutput::new(5, ScriptPublicKey::from_vec(0, vec![0x51]));
    assert_eq!(
        spend(
            use_pushes(1),
            vec![fee_out.clone(), bound(1_000, same.clone())]
        ),
        Ok(())
    );
    // Not recreated at output k, or with less KAS, or with a changed price: refused.
    assert!(spend(
        use_pushes(0),
        vec![fee_out.clone(), bound(1_000, same.clone())]
    )
    .is_err());
    assert!(spend(use_pushes(1), vec![fee_out.clone(), bound(999, same)]).is_err());
    let changed = beacon_spk(&keys(), 3, 5_000_000_000, 10_000);
    assert!(spend(use_pushes(1), vec![fee_out, bound(1_000, changed)]).is_err());
}
