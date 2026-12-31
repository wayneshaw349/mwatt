//! Covenant transactions for testnet: price beacon create and update.
//!
//! Every builder here is pure (no network): it takes UTXOs and keys and returns a signed
//! Toccata (version 1) transaction whose inputs declare compute budgets. The tests run each one
//! through rusty-kaspa's script engine under the real script-unit limits.

use kaspa_consensus_core::{
    constants::TX_VERSION_TOCCATA,
    hashing::{
        sighash::{calc_schnorr_signature_hash, SigHashReusedValuesUnsync},
        sighash_type::SIG_HASH_ALL,
    },
    subnets::SUBNETWORK_ID_NATIVE,
    tx::{
        CovenantBinding, GenesisCovenantGroup, MutableTransaction, Transaction, TransactionInput,
        TransactionOutpoint, TransactionOutput, UtxoEntry,
    },
};
use kaspa_hashes::Hash;
use kaspa_txscript::{
    pay_to_address_script, pay_to_script_hash_signature_script, script_builder::ScriptBuilder,
};
use mwatt_covenant::{beacon, exec, oracle_message};
use secp256k1::{Keypair, Message, Secp256k1};

use crate::{address_of, required_fee};

/// Oracles must agree (3 of 5) on every beacon price.
pub const ORACLE_THRESHOLD: usize = 3;
/// KAS kept in the beacon UTXO (KIP-9 makes small outputs too heavy).
pub const BEACON_KAS: u64 = 200_000_000;

pub type Utxo = (TransactionOutpoint, UtxoEntry);

pub fn xonly(k: &Keypair) -> [u8; 32] {
    k.x_only_public_key().0.serialize()
}

/// Plain coins only (never spend a covenant UTXO as fee money).
fn plain(utxos: &[Utxo]) -> Vec<Utxo> {
    utxos
        .iter()
        .filter(|u| u.1.covenant_id.is_none())
        .cloned()
        .collect()
}

/// A P2PK input's signature script placeholder (one 65-byte signature), for budgeting.
fn p2pk_placeholder() -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_data(&[0u8; 65]).unwrap();
    b.drain()
}

/// Sign every input whose index is in `idx` as `k`'s P2PK coins.
fn sign_p2pk(mtx: &mut MutableTransaction<Transaction>, k: &Keypair, idx: &[usize]) {
    let reused = SigHashReusedValuesUnsync::new();
    let secp = Secp256k1::new();
    let mut scripts = vec![];
    for &i in idx {
        let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), i, SIG_HASH_ALL, &reused);
        let mut s = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), k)
            .serialize()
            .to_vec();
        s.push(SIG_HASH_ALL.to_u8());
        let mut b = ScriptBuilder::new();
        b.add_data(&s).unwrap();
        scripts.push((i, b.drain()));
    }
    for (i, s) in scripts {
        mtx.tx.inputs[i].signature_script = s;
    }
}

/// Pick plain coins covering `need` sompi.
fn pick(utxos: &[Utxo], need: u64) -> Result<(Vec<Utxo>, u64), String> {
    let mut picked = vec![];
    let mut total = 0;
    for u in plain(utxos) {
        total += u.1.amount;
        picked.push(u);
        if total >= need {
            return Ok((picked, total));
        }
    }
    Err(format!(
        "not enough plain KAS: need {:.8}",
        need as f64 / 1e8
    ))
}

/// Run `build(fee)` once to weigh it, then again with the mass-based fee.
fn with_fee(
    build: impl Fn(u64) -> Result<(Transaction, Vec<UtxoEntry>), String>,
) -> Result<(Transaction, Vec<UtxoEntry>), String> {
    let (probe, entries) = build(50_000)?;
    let fee = required_fee(&probe, &entries)?.max(10_000);
    build(fee)
}

/// Create the beacon at price `p` (sompi per USD) for DAA `d`, paid from `k`'s coins.
/// Output 0 is the beacon (its own covenant genesis); output 1 is change.
/// Returns (signed tx, UTXO entries, beacon covenant id).
pub fn build_beacon_create(
    k: &Keypair,
    utxos: &[Utxo],
    oracle_keys: &[[u8; 32]],
    p: i64,
    d: i64,
) -> Result<(Transaction, Vec<UtxoEntry>, Hash), String> {
    let me = pay_to_address_script(&address_of(k));
    let (tx, entries) = with_fee(|fee| {
        let (picked, total) = pick(utxos, BEACON_KAS + fee)?;
        let inputs: Vec<TransactionInput> = picked
            .iter()
            .map(|(op, _)| {
                TransactionInput::new_with_compute_budget(
                    *op,
                    vec![],
                    0,
                    exec::budget(&p2pk_placeholder()),
                )
            })
            .collect();
        let mut outputs = vec![TransactionOutput::new(
            BEACON_KAS,
            beacon::beacon_spk(oracle_keys, ORACLE_THRESHOLD, p, d),
        )];
        if total > BEACON_KAS + fee {
            outputs.push(TransactionOutput::new(total - BEACON_KAS - fee, me.clone()));
        }
        let mut tx = Transaction::new(
            TX_VERSION_TOCCATA,
            inputs,
            outputs,
            0,
            SUBNETWORK_ID_NATIVE,
            0,
            vec![],
        );
        tx.populate_genesis_covenants(&[GenesisCovenantGroup::new(0, vec![0])])
            .map_err(|e| format!("{e:?}"))?;
        let entries: Vec<UtxoEntry> = picked.iter().map(|u| u.1.clone()).collect();
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        let idx: Vec<usize> = (0..picked.len()).collect();
        sign_p2pk(&mut mtx, k, &idx);
        mtx.tx.finalize();
        Ok((mtx.tx, entries))
    })?;
    let id = tx.outputs[0].covenant.unwrap().covenant_id;
    Ok((tx, entries, id))
}

/// Move the beacon from (old_p, old_d) to (p, d), signed by the oracles in `signers` (at least
/// three of the five). Input 0 = beacon, input 1.. = `k`'s coins for the fee.
/// Output 0 = the new beacon, output 1 = change.
#[allow(clippy::too_many_arguments)]
pub fn build_beacon_update(
    k: &Keypair,
    utxos: &[Utxo],
    oracles: &[Keypair],
    signers: &[usize],
    beacon_utxo: &Utxo,
    old: (i64, i64),
    p: i64,
    d: i64,
) -> Result<(Transaction, Vec<UtxoEntry>), String> {
    let keys: Vec<[u8; 32]> = oracles.iter().map(xonly).collect();
    let id = beacon_utxo
        .1
        .covenant_id
        .ok_or("that UTXO is not a covenant")?;
    let secp = Secp256k1::new();
    let msg = Message::from_digest(oracle_message(p, d));
    let slots: Vec<Option<[u8; 64]>> = (0..oracles.len())
        .map(|i| {
            signers
                .contains(&i)
                .then(|| secp.sign_schnorr_no_aux_rand(&msg, &oracles[i]).serialize())
        })
        .collect();
    let beacon_sig = pay_to_script_hash_signature_script(
        beacon::beacon_redeem(&keys, ORACLE_THRESHOLD, old.0, old.1),
        beacon::update_pushes(p, d, &slots),
    )
    .map_err(|e| e.to_string())?;
    let me = pay_to_address_script(&address_of(k));
    with_fee(|fee| {
        let (picked, total) = pick(utxos, fee)?;
        let mut inputs = vec![TransactionInput::new_with_compute_budget(
            beacon_utxo.0,
            beacon_sig.clone(),
            0,
            exec::budget(&beacon_sig),
        )];
        inputs.extend(picked.iter().map(|(op, _)| {
            TransactionInput::new_with_compute_budget(
                *op,
                vec![],
                0,
                exec::budget(&p2pk_placeholder()),
            )
        }));
        let mut new_beacon = TransactionOutput::new(
            beacon_utxo.1.amount,
            beacon::beacon_spk(&keys, ORACLE_THRESHOLD, p, d),
        );
        new_beacon.covenant = Some(CovenantBinding::new(0, id));
        let mut outputs = vec![new_beacon];
        if total > fee {
            outputs.push(TransactionOutput::new(total - fee, me.clone()));
        }
        let tx = Transaction::new(
            TX_VERSION_TOCCATA,
            inputs,
            outputs,
            0,
            SUBNETWORK_ID_NATIVE,
            0,
            vec![],
        );
        let mut entries = vec![beacon_utxo.1.clone()];
        entries.extend(picked.iter().map(|u| u.1.clone()));
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        let idx: Vec<usize> = (1..=picked.len()).collect();
        sign_p2pk(&mut mtx, k, &idx);
        mtx.tx.finalize();
        Ok((mtx.tx, entries))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaspa_consensus_core::tx::PopulatedTransaction;
    use kaspa_txscript::{caches::Cache, covenants::CovenantsContext, EngineCtx, TxScriptEngine};
    use secp256k1::SecretKey;

    const KAS: u64 = 100_000_000;

    fn key(b: u8) -> Keypair {
        Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
    }

    /// Run every input through the script engine under the real compute-budget limits.
    fn verify(tx: &Transaction, entries: &[UtxoEntry]) -> Result<(), String> {
        let ptx = PopulatedTransaction::new(tx, entries.to_vec());
        let cov = CovenantsContext::from_tx(&ptx).map_err(|e| e.to_string())?;
        for i in 0..tx.inputs.len() {
            let cache = Cache::new(10);
            let reused = SigHashReusedValuesUnsync::new();
            let ctx = EngineCtx::new(&cache)
                .with_reused(&reused)
                .with_covenants_ctx(&cov);
            let limit = tx.inputs[i].compute_commit.allowed_script_units();
            TxScriptEngine::from_transaction_input_with_script_units_limit(
                &ptx,
                &tx.inputs[i],
                i,
                &entries[i],
                ctx,
                Default::default(),
                limit,
            )
            .execute()
            .map_err(|e| format!("input {i}: {e}"))?;
        }
        required_fee(tx, entries)?;
        Ok(())
    }

    #[test]
    fn create_then_update_the_beacon() {
        let me = key(7);
        let oracles: Vec<Keypair> = (1..=5).map(|i| key(40 + i)).collect();
        let keys: Vec<[u8; 32]> = oracles.iter().map(xonly).collect();
        let spk = pay_to_address_script(&address_of(&me));
        let coins = vec![(
            TransactionOutpoint::new(Hash::from_bytes([1; 32]), 0),
            UtxoEntry::new(10 * KAS, spk.clone(), 5, false, None),
        )];
        let (p0, d0) = (4_000_000_000, 1_000);
        let (tx1, e1, id) = build_beacon_create(&me, &coins, &keys, p0, d0).unwrap();
        assert_eq!(verify(&tx1, &e1), Ok(()));
        // The new beacon and the change, as they would appear after confirmation.
        let beacon_utxo = (
            TransactionOutpoint::new(tx1.id(), 0),
            UtxoEntry::new(
                BEACON_KAS,
                tx1.outputs[0].script_public_key.clone(),
                6,
                false,
                Some(id),
            ),
        );
        let change = (
            TransactionOutpoint::new(tx1.id(), 1),
            UtxoEntry::new(tx1.outputs[1].value, spk.clone(), 6, false, None),
        );
        // Three oracles post a newer price.
        let (tx2, e2) = build_beacon_update(
            &me,
            &[change.clone()],
            &oracles,
            &[0, 2, 4],
            &beacon_utxo,
            (p0, d0),
            4_100_000_000,
            1_600,
        )
        .unwrap();
        assert_eq!(verify(&tx2, &e2), Ok(()));
        // Two oracles are not enough, and the price cannot go back in time.
        let (tx3, e3) = build_beacon_update(
            &me,
            &[change.clone()],
            &oracles,
            &[0, 1],
            &beacon_utxo,
            (p0, d0),
            4_100_000_000,
            1_600,
        )
        .unwrap();
        assert!(verify(&tx3, &e3).is_err());
        let (tx4, e4) = build_beacon_update(
            &me,
            &[change],
            &oracles,
            &[0, 1, 2],
            &beacon_utxo,
            (p0, d0),
            4_100_000_000,
            900,
        )
        .unwrap();
        assert!(verify(&tx4, &e4).is_err());
    }
}
