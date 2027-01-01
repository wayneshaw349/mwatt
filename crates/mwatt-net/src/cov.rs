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
    mut build: impl FnMut(u64) -> Result<(Transaction, Vec<UtxoEntry>), String>,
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
    f: i64,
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
            beacon::beacon_spk_f(oracle_keys, ORACLE_THRESHOLD, p, d, f),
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
    old: (i64, i64, i64),
    p: i64,
    d: i64,
    f: i64,
) -> Result<(Transaction, Vec<UtxoEntry>), String> {
    let keys: Vec<[u8; 32]> = oracles.iter().map(xonly).collect();
    let id = beacon_utxo
        .1
        .covenant_id
        .ok_or("that UTXO is not a covenant")?;
    let secp = Secp256k1::new();
    let msg = Message::from_digest(beacon::beacon_message(p, d, f));
    let slots: Vec<Option<[u8; 64]>> = (0..oracles.len())
        .map(|i| {
            signers
                .contains(&i)
                .then(|| secp.sign_schnorr_no_aux_rand(&msg, &oracles[i]).serialize())
        })
        .collect();
    let beacon_sig = pay_to_script_hash_signature_script(
        beacon::beacon_redeem_f(&keys, ORACLE_THRESHOLD, old.0, old.1, old.2),
        beacon::update_pushes_f(p, d, f, &slots),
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
            beacon::beacon_spk_f(&keys, ORACLE_THRESHOLD, p, d, f),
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
        let (tx1, e1, id) = build_beacon_create(&me, &coins, &keys, p0, d0, 0).unwrap();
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
            (p0, d0, 0),
            4_100_000_000,
            1_600,
            0,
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
            (p0, d0, 0),
            4_100_000_000,
            1_600,
            0,
        )
        .unwrap();
        assert!(verify(&tx3, &e3).is_err());
        let (tx4, e4) = build_beacon_update(
            &me,
            &[change],
            &oracles,
            &[0, 1, 2],
            &beacon_utxo,
            (p0, d0, 0),
            4_100_000_000,
            900,
            0,
        )
        .unwrap();
        assert!(verify(&tx4, &e4).is_err());
    }
}

// ======================= fee box, mint, transfer =======================

use mwatt_covenant::feebox;
use mwatt_covenant::mint::{build_mint, verify_mint, Allocation, TOKEN_DUST};
use mwatt_covenant::multi::MultiVaultTerms;
use mwatt_covenant::token::{
    token_redeem_with, token_spk_with, transfer_pushes, usage_fee, TokenTerms, KIND_KEY,
};

/// KAS a new fee box starts with (it must always keep at least 1 KAS).
pub const FEEBOX_START: u64 = 200_000_000;
/// A term is 24 hours of DAA score at 10 blocks per second.
#[allow(dead_code)]
pub const TERM_DAA: i64 = 864_000;

/// Everything a testnet vault needs, as saved after minting.
#[derive(Clone, Debug)]
pub struct VaultPlan {
    pub terms: MultiVaultTerms,
    pub token_terms: TokenTerms,
    pub units: i64,
    pub vault_kas: u64,
}

/// Build the vault terms for a testnet mint by `k` (who is both miner and first holder).
#[allow(clippy::too_many_arguments)]
pub fn plan_vault(
    k: &Keypair,
    oracle_keys: &[[u8; 32]],
    beacon_id: [u8; 32],
    d: i64,
    kwh_usd: f64,
    kas_usd: f64,
    mwatt: f64,
    full_fee_kwh: f64,
    term_daa: i64,
    term_fee_pct: f64,
) -> VaultPlan {
    let units = (mwatt * 1000.0).round() as i64; // thousandths of an M-watt
    let user_kas = mwatt * kwh_usd / kas_usd; // KAS value of the kWh
                                              // Term fee paid by the holder: 92% stays in the vault (the miner gets it with the
                                              // remainder), 8% goes to the oracle nodes' fee box.
    let term_fee = (user_kas * term_fee_pct / 100.0 * 1e8).round() as i64;
    let miner_part = (term_fee - mwatt_covenant::nodebox::node_share(term_fee)) as u64;
    let vault_kas = (user_kas * 1.5 * 1e8).round() as u64 + miner_part; // holder 1.0x + miner 0.5x
    let terms = MultiVaultTerms {
        kwh_micro_usd: (kwh_usd * 1e6).round() as i64,
        ends_at: d + term_daa,
        miner_spk: pay_to_address_script(&address_of(k)),
        fee_max: 100_000,
        oracle_keys: oracle_keys.to_vec(),
        oracle_threshold: ORACLE_THRESHOLD,
        opened_at: d,
        beacon_id,
        term_fee,
    };
    let fee = mwatt_core::fee::transfer_fee_sompi(full_fee_kwh, kwh_usd, kas_usd);
    VaultPlan {
        terms,
        token_terms: TokenTerms {
            miner_key: xonly(k),
            fee_per_transfer: fee,
        },
        units,
        vault_kas,
    }
}

/// Create the oracle nodes' fee box (any UTXO at its address works): `FEEBOX_START` KAS.
pub fn build_nodebox_create(
    k: &Keypair,
    utxos: &[Utxo],
    oracle_keys: &[[u8; 32]],
) -> Result<(Transaction, Vec<UtxoEntry>), String> {
    build_box_create(
        k,
        utxos,
        mwatt_covenant::nodebox::nodebox_spk(oracle_keys, ORACLE_THRESHOLD),
    )
}

/// Open the registry fee box (nodes' 8%, paid out equally to every registered node).
pub fn build_regbox_create(
    k: &Keypair,
    utxos: &[Utxo],
    registry_hash: &[u8; 32],
) -> Result<(Transaction, Vec<UtxoEntry>), String> {
    build_box_create(k, utxos, mwatt_covenant::regbox::regbox_spk(registry_hash))
}

/// Pay the registry fee box out: each of the 64 registry keys gets an equal share (at least
/// 10 KAS), the box keeps 1 KAS, the network fee comes from the box. Anyone can send it.
pub fn build_regbox_payout(
    box_utxo: &Utxo,
    keys: &[[u8; 32]],
    registry_hash: &[u8; 32],
) -> Result<(Transaction, Vec<UtxoEntry>), String> {
    use mwatt_covenant::regbox as rb;
    let amt = box_utxo.1.amount as i64;
    let share = rb::share_of(amt).ok_or("the box can't pay every node 10 KAS yet")?;
    let sig = pay_to_script_hash_signature_script(
        rb::regbox_redeem(registry_hash),
        rb::payout_pushes(keys),
    )
    .unwrap();
    let mut outputs: Vec<TransactionOutput> = keys
        .iter()
        .map(|k| TransactionOutput::new(share as u64, p2pv::p2pk_spk(k)))
        .collect();
    let keep = amt - share * keys.len() as i64 - rb::FEE_MAX;
    outputs.push(TransactionOutput::new(
        keep as u64,
        box_utxo.1.script_public_key.clone(),
    ));
    let input = TransactionInput::new_with_compute_budget(
        box_utxo.0,
        sig.clone(),
        0,
        exec::budget(&sig) + 15,
    );
    let mut tx = Transaction::new(
        TX_VERSION_TOCCATA,
        vec![input],
        outputs,
        0,
        SUBNETWORK_ID_NATIVE,
        0,
        vec![],
    );
    tx.finalize();
    Ok((tx, vec![box_utxo.1.clone()]))
}

fn build_box_create(
    k: &Keypair,
    utxos: &[Utxo],
    spk: kaspa_consensus_core::tx::ScriptPublicKey,
) -> Result<(Transaction, Vec<UtxoEntry>), String> {
    let me = pay_to_address_script(&address_of(k));
    with_fee(|fee| {
        let (picked, total) = pick(utxos, FEEBOX_START + fee)?;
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
        let mut outputs = vec![TransactionOutput::new(FEEBOX_START, spk.clone())];
        if total > FEEBOX_START + fee {
            outputs.push(TransactionOutput::new(
                total - FEEBOX_START - fee,
                me.clone(),
            ));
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
        let entries: Vec<UtxoEntry> = picked.iter().map(|u| u.1.clone()).collect();
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        let idx: Vec<usize> = (0..picked.len()).collect();
        sign_p2pk(&mut mtx, k, &idx);
        mtx.tx.finalize();
        Ok((mtx.tx, entries))
    })
}

/// Create a fee box for `k` (the miner): a plain P2SH output at the fee box address.
pub fn build_feebox_create(
    k: &Keypair,
    utxos: &[Utxo],
) -> Result<(Transaction, Vec<UtxoEntry>), String> {
    let me = pay_to_address_script(&address_of(k));
    with_fee(|fee| {
        let (picked, total) = pick(utxos, FEEBOX_START + fee)?;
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
            FEEBOX_START,
            feebox::feebox_spk(&xonly(k)),
        )];
        if total > FEEBOX_START + fee {
            outputs.push(TransactionOutput::new(
                total - FEEBOX_START - fee,
                me.clone(),
            ));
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
        let entries: Vec<UtxoEntry> = picked.iter().map(|u| u.1.clone()).collect();
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        let idx: Vec<usize> = (0..picked.len()).collect();
        sign_p2pk(&mut mtx, k, &idx);
        mtx.tx.finalize();
        Ok((mtx.tx, entries))
    })
}

/// Mint a vault and one token output (all units to `k`) in one transaction, and prove it with
/// `verify_mint` before returning. Output 0 = vault, 1 = token, 2 = change.
pub fn build_vault_mint(
    k: &Keypair,
    utxos: &[Utxo],
    plan: &VaultPlan,
    node_box: &Utxo,
) -> Result<(Transaction, Vec<UtxoEntry>, [u8; 32]), String> {
    let nb_sig = pay_to_script_hash_signature_script(
        mwatt_covenant::nodebox::nodebox_redeem(
            &plan.terms.oracle_keys,
            plan.terms.oracle_threshold,
        ),
        mwatt_covenant::nodebox::deposit_pushes(),
    )
    .unwrap();
    let node_part = mwatt_covenant::nodebox::node_share(plan.terms.term_fee) as u64;
    let me = pay_to_address_script(&address_of(k));
    let alloc = [Allocation {
        owner: xonly(k),
        units: plan.units,
        kind: KIND_KEY,
    }];
    let mut token_id = [0u8; 32];
    let (tx, entries) = with_fee(|fee| {
        let need = plan.vault_kas + TOKEN_DUST + node_part + fee;
        let (picked, total) = pick(utxos, need)?;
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
        let change = if total > need {
            vec![TransactionOutput::new(total - need, me.clone())]
        } else {
            vec![]
        };
        let (tx, t) = build_mint(
            inputs,
            plan.vault_kas,
            &plan.terms,
            &alloc,
            &plan.token_terms,
            change,
            Some(mwatt_covenant::mint::NodeBoxDeposit {
                input: TransactionInput::new_with_compute_budget(
                    node_box.0,
                    nb_sig.clone(),
                    0,
                    exec::budget(&nb_sig),
                ),
                amount: node_box.1.amount,
            }),
        );
        token_id = t;
        let mut entries: Vec<UtxoEntry> = picked.iter().map(|u| u.1.clone()).collect();
        entries.push(node_box.1.clone());
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        let idx: Vec<usize> = (0..picked.len()).collect();
        sign_p2pk(&mut mtx, k, &idx);
        mtx.tx.finalize();
        Ok((mtx.tx, entries))
    })?;
    let redeem = token_redeem_with(&xonly(k), plan.units, KIND_KEY, &plan.token_terms);
    let proof = verify_mint(&tx, &plan.terms, &[redeem], Some(node_box.1.amount))?;
    if proof.total_units != plan.units {
        return Err("supply proof does not match the plan".into());
    }
    Ok((tx, entries, token_id))
}

/// The vault template an offer commits to: `k` is paid the remainder; oracles and beacon fixed;
/// per-mint fields zero (`multi::vault_body` ignores them).
pub fn offer_template(
    k: &Keypair,
    oracle_keys: &[[u8; 32]],
    beacon_id: [u8; 32],
) -> MultiVaultTerms {
    MultiVaultTerms {
        kwh_micro_usd: 0,
        ends_at: 0,
        miner_spk: pay_to_address_script(&address_of(k)),
        fee_max: 100_000,
        oracle_keys: oracle_keys.to_vec(),
        oracle_threshold: ORACLE_THRESHOLD,
        opened_at: 0,
        beacon_id,
        term_fee: 0,
    }
}

pub fn offer_spk_of(
    k: &Keypair,
    quote_ppm: i64,
    t: &MultiVaultTerms,
) -> kaspa_consensus_core::tx::ScriptPublicKey {
    mwatt_covenant::offer::offer_spk(quote_ppm, &xonly(k), t, redeem_len())
}

/// Put `kas` sompi of backing on offer at `quote_ppm` per term. Output 0 = the offer.
pub fn build_offer_create(
    k: &Keypair,
    utxos: &[Utxo],
    t: &MultiVaultTerms,
    quote_ppm: i64,
    kas: u64,
) -> Result<(Transaction, Vec<UtxoEntry>), String> {
    let me = pay_to_address_script(&address_of(k));
    let spk = offer_spk_of(k, quote_ppm, t);
    with_fee(|fee| {
        let (picked, total) = pick(utxos, kas + fee)?;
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
        let mut outputs = vec![TransactionOutput::new(kas, spk.clone())];
        if total > kas + fee {
            outputs.push(TransactionOutput::new(total - kas - fee, me.clone()));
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
        let entries: Vec<UtxoEntry> = picked.iter().map(|u| u.1.clone()).collect();
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        let idx: Vec<usize> = (0..picked.len()).collect();
        sign_p2pk(&mut mtx, k, &idx);
        mtx.tx.finalize();
        Ok((mtx.tx, entries))
    })
}

/// The miner moves his offer: `Some(new_quote)` re-offers the same KAS at a new quote (raise or
/// lower), `None` withdraws it to his address. The network fee comes out of the offer.
pub fn build_offer_move(
    k: &Keypair,
    offer: &Utxo,
    t: &MultiVaultTerms,
    quote_ppm: i64,
    new_quote: Option<i64>,
) -> Result<(Transaction, Vec<UtxoEntry>), String> {
    let redeem = mwatt_covenant::offer::offer_redeem(quote_ppm, &xonly(k), t, redeem_len());
    let to = match new_quote {
        Some(q) => offer_spk_of(k, q, t),
        None => pay_to_address_script(&address_of(k)),
    };
    with_fee(|fee| {
        let placeholder = pay_to_script_hash_signature_script(
            redeem.clone(),
            mwatt_covenant::offer::miner_pushes(&[0u8; 65]),
        )
        .unwrap();
        let inputs = vec![TransactionInput::new_with_compute_budget(
            offer.0,
            vec![],
            0,
            exec::budget(&placeholder),
        )];
        let outputs = vec![TransactionOutput::new(offer.1.amount - fee, to.clone())];
        let tx = Transaction::new(
            TX_VERSION_TOCCATA,
            inputs,
            outputs,
            0,
            SUBNETWORK_ID_NATIVE,
            0,
            vec![],
        );
        let entries = vec![offer.1.clone()];
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        let reused = SigHashReusedValuesUnsync::new();
        let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), 0, SIG_HASH_ALL, &reused);
        let mut sig = Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), k)
            .serialize()
            .to_vec();
        sig.push(SIG_HASH_ALL.to_u8());
        mtx.tx.inputs[0].signature_script = pay_to_script_hash_signature_script(
            redeem.clone(),
            mwatt_covenant::offer::miner_pushes(&sig),
        )
        .unwrap();
        mtx.tx.finalize();
        Ok((mtx.tx, entries))
    })
}

/// What a peer-to-peer mint locks and pays, at the price both sides agreed.
/// Network fees to settle one vault with all 64 nodes counted: 5 collect batches and the settle
/// (measured: 0.233 KAS).
pub const SETTLE_COST: i64 = 23_300_000;
/// The user's half, paid into the vault at mint; it reaches the miner at payout, and the miner's
/// bot pays the settlement fees. So each side pays half.
pub const SETTLE_SHARE: i64 = SETTLE_COST / 2;
/// Smallest vault a mint accepts: $10 of kWh value (micro-dollars), so each side's half of the
/// settlement fees stays a small part of what it pays or earns.
pub const MIN_VAULT_MICRO_USD: i64 = 10_000_000;

#[derive(Clone, Debug)]
pub struct P2pMintPlan {
    pub owed: i64,
    pub miner_lock: i64,
    pub node_part: i64,
    pub vault_kas: i64,
}

pub fn plan_p2p_mint(v: &mwatt_covenant::p2p::P2pVault, price: i64, term_fee: i64) -> P2pMintPlan {
    let owed = mwatt_covenant::p2p::owed_at(v, price);
    let miner_lock = owed / 2;
    let node_part = mwatt_covenant::nodebox::node_share(term_fee);
    P2pMintPlan {
        owed,
        miner_lock,
        node_part,
        vault_kas: owed + miner_lock + term_fee - node_part + SETTLE_SHARE,
    }
}

/// **Peer-to-peer mint**: the user and the miner both sign one transaction at the price they
/// agreed. Inputs: the user's coins (user signs), then the miner's offer (miner signs through the
/// offer's miner path), then the node fee box (deposit path, last). Outputs: 0 the P2P vault (owed
/// + half again + the miner's 92% of the term fee), 1 the offer's continuation, 2 the user's change
/// (if any), last the node fee box with the nodes' 8% added. Each side checks the outputs before
/// signing; nothing here reads a shared price.
#[allow(clippy::too_many_arguments)]
pub fn build_p2p_mint(
    user: &Keypair,
    user_coins: &[Utxo],
    miner: &Keypair,
    offer: &Utxo,
    offer_terms: &MultiVaultTerms,
    quote_ppm: i64,
    vault: &mwatt_covenant::p2p::P2pVault,
    price: i64,
    term_fee: i64,
    node_box: &Utxo,
) -> Result<(Transaction, Vec<UtxoEntry>, P2pMintPlan), String> {
    let plan = plan_p2p_mint(vault, price, term_fee);
    if vault.units as i128 * vault.kwh_micro_usd as i128 / 1000 < MIN_VAULT_MICRO_USD as i128 {
        return Err("the smallest mint is $10 of kWh value".into());
    }
    if offer.1.amount < plan.miner_lock as u64 + 1 {
        return Err("the offer can't cover half the owed value".into());
    }
    let user_pays = (plan.owed + term_fee + SETTLE_SHARE) as u64;
    let redeem =
        mwatt_covenant::offer::offer_redeem(quote_ppm, &xonly(miner), offer_terms, redeem_len());
    // the nodes' 8% goes to the registry fee box (paid out equally to every registered node)
    let nb_sig = pay_to_script_hash_signature_script(
        mwatt_covenant::regbox::regbox_redeem(&vault.committee_hash),
        mwatt_covenant::regbox::deposit_pushes(),
    )
    .unwrap();
    let (tx, entries) = with_fee(|fee| {
        let (coins, total) = pick(user_coins, user_pays + fee)?;
        let mut inputs: Vec<TransactionInput> = coins
            .iter()
            .map(|c| {
                TransactionInput::new_with_compute_budget(
                    c.0,
                    vec![],
                    0,
                    exec::budget(&p2pk_placeholder()),
                )
            })
            .collect();
        let placeholder = pay_to_script_hash_signature_script(
            redeem.clone(),
            mwatt_covenant::offer::miner_pushes(&[0u8; 65]),
        )
        .unwrap();
        inputs.push(TransactionInput::new_with_compute_budget(
            offer.0,
            vec![],
            0,
            exec::budget(&placeholder),
        ));
        inputs.push(TransactionInput::new_with_compute_budget(
            node_box.0,
            nb_sig.clone(),
            0,
            exec::budget(&nb_sig),
        ));
        let mut outputs = vec![
            TransactionOutput::new(plan.vault_kas as u64, mwatt_covenant::p2p::p2p_spk(vault)),
            TransactionOutput::new(
                offer.1.amount - plan.miner_lock as u64,
                offer.1.script_public_key.clone(),
            ),
        ];
        let change = total - user_pays - fee;
        if change > 0 {
            outputs.push(TransactionOutput::new(
                change,
                pay_to_address_script(&address_of(user)),
            ));
        }
        outputs.push(TransactionOutput::new(
            node_box.1.amount + plan.node_part as u64,
            node_box.1.script_public_key.clone(),
        ));
        let tx = Transaction::new(
            TX_VERSION_TOCCATA,
            inputs,
            outputs,
            0,
            SUBNETWORK_ID_NATIVE,
            0,
            vec![],
        );
        let mut entries: Vec<UtxoEntry> = coins.iter().map(|c| c.1.clone()).collect();
        entries.push(offer.1.clone());
        entries.push(node_box.1.clone());
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        let n = coins.len();
        sign_p2pk(&mut mtx, user, &(0..n).collect::<Vec<_>>());
        let reused = SigHashReusedValuesUnsync::new();
        let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), n, SIG_HASH_ALL, &reused);
        let mut sig = Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), miner)
            .serialize()
            .to_vec();
        sig.push(SIG_HASH_ALL.to_u8());
        mtx.tx.inputs[n].signature_script = pay_to_script_hash_signature_script(
            redeem.clone(),
            mwatt_covenant::offer::miner_pushes(&sig),
        )
        .unwrap();
        mtx.tx.finalize();
        Ok((mtx.tx, entries))
    })?;
    Ok((tx, entries, plan))
}

/// Plan a mint against an offer at the beacon price `p` (sompi per USD) and DAA `d`. The fee is
/// the miner's quote, lifted to `floor_ppm` (the formula minimum) if below it.
#[allow(clippy::too_many_arguments)]
pub fn plan_offer_mint(
    k: &Keypair,
    t: &MultiVaultTerms,
    p: i64,
    d: i64,
    kwh_usd: f64,
    mwatt: f64,
    full_fee_kwh: f64,
    term_daa: i64,
    quote_ppm: i64,
    floor_ppm: i64,
) -> (VaultPlan, i64) {
    let units = (mwatt * 1000.0).round() as i64;
    let mut terms = t.clone();
    terms.kwh_micro_usd = (kwh_usd * 1e6).round() as i64;
    terms.opened_at = d;
    terms.ends_at = d + term_daa.min(mwatt_covenant::offer::MAX_TERM_DAA);
    let owed = mwatt_covenant::multi::owed_for(units, terms.kwh_micro_usd, p);
    let fee_ppm = quote_ppm.max(floor_ppm);
    terms.term_fee = owed / 1000 * fee_ppm / 1000;
    let miner_lock = owed / 2;
    let miner_part = terms.term_fee - mwatt_covenant::nodebox::node_share(terms.term_fee);
    let vault_kas = (owed + miner_lock + miner_part) as u64;
    let kas_usd = 1e8 / p as f64;
    let fee = mwatt_core::fee::transfer_fee_sompi(full_fee_kwh, kwh_usd, kas_usd);
    (
        VaultPlan {
            terms,
            token_terms: TokenTerms {
                miner_key: xonly(k),
                fee_per_transfer: fee,
            },
            units,
            vault_kas,
        },
        miner_lock,
    )
}

/// Mint against a miner's offer: input 0 = holder coins (more after the beacon), input 1 = the
/// offer, input 2 = the beacon, last input = the nodes' box. Outputs: vault, tokens, the
/// continuing offer, the beacon, change, the nodes' box.
#[allow(clippy::too_many_arguments)]
pub fn build_offer_mint(
    holder: &Keypair,
    utxos: &[Utxo],
    plan: &VaultPlan,
    miner_lock: i64,
    miner_key: &[u8; 32],
    quote_ppm: i64,
    template: &MultiVaultTerms,
    offer: &Utxo,
    beacon: &Utxo,
    p: i64,
    d: i64,
    f: i64,
    node_box: &Utxo,
) -> Result<(Transaction, Vec<UtxoEntry>, [u8; 32]), String> {
    let nb_sig = pay_to_script_hash_signature_script(
        mwatt_covenant::nodebox::nodebox_redeem(
            &plan.terms.oracle_keys,
            plan.terms.oracle_threshold,
        ),
        mwatt_covenant::nodebox::deposit_pushes(),
    )
    .unwrap();
    let node_part = mwatt_covenant::nodebox::node_share(plan.terms.term_fee) as u64;
    let me = pay_to_address_script(&address_of(holder));
    let alloc = [Allocation {
        owner: xonly(holder),
        units: plan.units,
        kind: KIND_KEY,
    }];
    let n_alloc = alloc.len();
    let k_offer = 1 + n_alloc;
    let k_beacon = k_offer + 1;
    let cont = offer.1.amount - miner_lock as u64;
    let beacon_id = beacon.1.covenant_id.ok_or("that UTXO is not the beacon")?;
    let mut token_id = [0u8; 32];
    let (tx, entries) = with_fee(|fee| {
        let need = plan.vault_kas - miner_lock as u64 + TOKEN_DUST + node_part + fee;
        let (picked, total) = pick(utxos, need)?;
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
        let mut extra = vec![
            TransactionOutput::new(cont, offer.1.script_public_key.clone()),
            TransactionOutput::new(beacon.1.amount, beacon.1.script_public_key.clone()),
        ];
        if total > need {
            extra.push(TransactionOutput::new(total - need, me.clone()));
        }
        let (mut tx, t) = build_mint(
            inputs,
            plan.vault_kas,
            &plan.terms,
            &alloc,
            &plan.token_terms,
            extra,
            Some(mwatt_covenant::mint::NodeBoxDeposit {
                input: TransactionInput::new_with_compute_budget(
                    node_box.0,
                    nb_sig.clone(),
                    0,
                    exec::budget(&nb_sig),
                ),
                amount: node_box.1.amount,
            }),
        );
        token_id = t;
        let offer_sig = pay_to_script_hash_signature_script(
            mwatt_covenant::offer::offer_redeem(quote_ppm, miner_key, template, redeem_len()),
            mwatt_covenant::offer::back_pushes(&t, plan.units, &plan.terms, p, d, k_offer as i64),
        )
        .unwrap();
        let beacon_sig = pay_to_script_hash_signature_script(
            beacon::beacon_redeem_f(&plan.terms.oracle_keys, ORACLE_THRESHOLD, p, d, f),
            beacon::use_pushes(k_beacon as i64),
        )
        .unwrap();
        tx.inputs.insert(
            1,
            TransactionInput::new_with_compute_budget(offer.0, offer_sig, 0, OFFER_BUDGET),
        );
        tx.inputs.insert(
            2,
            TransactionInput::new_with_compute_budget(
                beacon.0,
                beacon_sig.clone(),
                0,
                exec::budget(&beacon_sig),
            ),
        );
        tx.outputs[k_beacon].covenant = Some(CovenantBinding::new(2, beacon_id));
        let mut entries = vec![picked[0].1.clone(), offer.1.clone(), beacon.1.clone()];
        entries.extend(picked[1..].iter().map(|u| u.1.clone()));
        entries.push(node_box.1.clone());
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        let mut idx = vec![0usize];
        idx.extend(3..3 + picked.len() - 1);
        sign_p2pk(&mut mtx, holder, &idx);
        mtx.tx.finalize();
        Ok((mtx.tx, entries))
    })?;
    let redeem = token_redeem_with(&xonly(holder), plan.units, KIND_KEY, &plan.token_terms);
    let proof = verify_mint(&tx, &plan.terms, &[redeem], Some(node_box.1.amount))?;
    if proof.total_units != plan.units {
        return Err("supply proof does not match the plan".into());
    }
    Ok((tx, entries, token_id))
}

/// Compute budget for an offer input (no signatures, but it rebuilds and hashes the vault script).
pub const OFFER_BUDGET: u16 = 20;

/// Send `units` of `k`'s M-watt token (UTXO `token`, holding `held`) to `to`, change back to `k`,
/// paying the usage fee into the miner's fee box (`feebox_utxo`, last input -> last output) and
/// the network fee from `k`'s plain coins.
/// Outputs: 0 recipient token, [1 change token], KAS change, fee box (last).
#[allow(clippy::too_many_arguments)]
pub fn build_transfer(
    k: &Keypair,
    utxos: &[Utxo],
    token: &Utxo,
    held: i64,
    token_terms: &TokenTerms,
    to: [u8; 32],
    units: i64,
    feebox_utxo: &Utxo,
) -> Result<(Transaction, Vec<UtxoEntry>), String> {
    if units <= 0 || units > held {
        return Err("bad amount".into());
    }
    let tid = token.1.covenant_id.ok_or("that UTXO is not M-watt")?;
    let me_key = xonly(k);
    let me = pay_to_address_script(&address_of(k));
    let usage = usage_fee(units, token_terms) as u64;
    let change_units = held - units;
    let redeem = token_redeem_with(&me_key, held, KIND_KEY, token_terms);
    let a = (&to, units, KIND_KEY);
    let b = (change_units > 0).then_some((&me_key, change_units, KIND_KEY));
    let placeholder = transfer_pushes(&[0u8; 65], a, b);
    let token_budget =
        exec::budget(&pay_to_script_hash_signature_script(redeem.clone(), placeholder).unwrap());
    let box_sig = pay_to_script_hash_signature_script(
        feebox::feebox_redeem(&token_terms.miner_key),
        feebox::deposit_pushes(),
    )
    .unwrap();
    with_fee(|fee| {
        // The token's own dust covers the recipient's dust; a change token needs another.
        let extra = if change_units > 0 { TOKEN_DUST } else { 0 };
        let need = usage + fee + extra;
        let (picked, total) = pick(utxos, need)?;
        let mut inputs = vec![TransactionInput::new_with_compute_budget(
            token.0,
            vec![],
            0,
            token_budget,
        )];
        inputs.extend(picked.iter().map(|(op, _)| {
            TransactionInput::new_with_compute_budget(
                *op,
                vec![],
                0,
                exec::budget(&p2pk_placeholder()),
            )
        }));
        inputs.push(TransactionInput::new_with_compute_budget(
            feebox_utxo.0,
            box_sig.clone(),
            0,
            exec::budget(&box_sig),
        ));
        let bind = |mut o: TransactionOutput| {
            o.covenant = Some(CovenantBinding::new(0, tid));
            o
        };
        let mut outputs = vec![bind(TransactionOutput::new(
            token.1.amount,
            token_spk_with(&to, units, KIND_KEY, token_terms),
        ))];
        if change_units > 0 {
            outputs.push(bind(TransactionOutput::new(
                TOKEN_DUST,
                token_spk_with(&me_key, change_units, KIND_KEY, token_terms),
            )));
        }
        if total > need {
            outputs.push(TransactionOutput::new(total - need, me.clone()));
        }
        outputs.push(TransactionOutput::new(
            feebox_utxo.1.amount + usage,
            feebox_utxo.1.script_public_key.clone(),
        ));
        let tx = Transaction::new(
            TX_VERSION_TOCCATA,
            inputs,
            outputs,
            0,
            SUBNETWORK_ID_NATIVE,
            0,
            vec![],
        );
        let mut entries = vec![token.1.clone()];
        entries.extend(picked.iter().map(|u| u.1.clone()));
        entries.push(feebox_utxo.1.clone());
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        // Sign the plain coins, then the token (its signature covers the whole transaction).
        let idx: Vec<usize> = (1..=picked.len()).collect();
        sign_p2pk(&mut mtx, k, &idx);
        let reused = SigHashReusedValuesUnsync::new();
        let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), 0, SIG_HASH_ALL, &reused);
        let mut s = Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), k)
            .serialize()
            .to_vec();
        s.push(SIG_HASH_ALL.to_u8());
        mtx.tx.inputs[0].signature_script =
            pay_to_script_hash_signature_script(redeem.clone(), transfer_pushes(&s, a, b)).unwrap();
        mtx.tx.finalize();
        Ok((mtx.tx, entries))
    })
}

// ======================= redeem at term end =======================

use mwatt_covenant::multi::{owed_for, redeem_signature_script, vault_redeem, vault_spk};
use mwatt_covenant::token::{burn_pushes, redeem_len};

/// The vault as it stands: its UTXO, its token id and units outstanding, and its terms.
pub struct VaultState {
    pub utxo: Utxo,
    pub token_id: [u8; 32],
    pub outstanding: i64,
    pub terms: MultiVaultTerms,
}

/// Redeem all of `k`'s M-watt (`token`, holding `units`) at term end, at price `p` (sompi per USD)
/// signed by the oracles in `signers` for exactly the term end.
/// Inputs: 0 vault, 1 token (burned). Outputs: 0 payout to `k` (the kWh value, plus the token's
/// dust, minus the network fee), 1 the vault again for the remaining holders (or the miner's
/// remainder if these were the last units).
#[allow(clippy::too_many_arguments)]
pub fn build_redeem(
    k: &Keypair,
    vault: &VaultState,
    token: &Utxo,
    units: i64,
    token_terms: &TokenTerms,
    oracles: &[Keypair],
    signers: &[usize],
    p: i64,
) -> Result<(Transaction, Vec<UtxoEntry>, u64), String> {
    let t = &vault.terms;
    let d = t.ends_at;
    let vid = vault
        .utxo
        .1
        .covenant_id
        .ok_or("vault UTXO has no covenant id")?;
    let secp = Secp256k1::new();
    let msg = Message::from_digest(oracle_message(p, d));
    let slots: Vec<Option<[u8; 64]>> = (0..oracles.len())
        .map(|i| {
            signers
                .contains(&i)
                .then(|| secp.sign_schnorr_no_aux_rand(&msg, &oracles[i]).serialize())
        })
        .collect();
    let v_redeem = vault_redeem(&vault.token_id, vault.outstanding, t, redeem_len());
    let v_sig = redeem_signature_script(v_redeem, p, d, &slots, mwatt_covenant::PATH_EXPIRY);
    let me_key = xonly(k);
    let t_redeem = token_redeem_with(&me_key, units, KIND_KEY, token_terms);
    let t_budget = exec::budget(
        &pay_to_script_hash_signature_script(t_redeem.clone(), burn_pushes(&[0u8; 65], &me_key))
            .unwrap(),
    );
    let amount = vault.utxo.1.amount;
    let owed = owed_for(units, t.kwh_micro_usd, p) as u64;
    let share = (amount as u128 * units as u128 / vault.outstanding as u128) as u64;
    let pay = owed.min(share);
    let left = vault.outstanding - units;
    let me = pay_to_address_script(&address_of(k));
    let (tx, entries) = with_fee(|fee| {
        if token.1.amount <= fee {
            return Err("the token's dust does not cover the network fee".into());
        }
        let inputs = vec![
            TransactionInput::new_with_compute_budget(
                vault.utxo.0,
                v_sig.clone(),
                0,
                exec::budget(&v_sig),
            ),
            TransactionInput::new_with_compute_budget(token.0, vec![], 0, t_budget),
        ];
        let mut outputs = vec![TransactionOutput::new(
            pay + token.1.amount - fee,
            me.clone(),
        )];
        if left > 0 {
            let mut o = TransactionOutput::new(
                amount - pay,
                vault_spk(&vault.token_id, left, t, redeem_len()),
            );
            o.covenant = Some(CovenantBinding::new(0, vid));
            outputs.push(o);
        } else {
            outputs.push(TransactionOutput::new(amount - pay, t.miner_spk.clone()));
        }
        // Lock time = the term end: the transaction is valid only once the term is over.
        let tx = Transaction::new(
            TX_VERSION_TOCCATA,
            inputs,
            outputs,
            d as u64,
            SUBNETWORK_ID_NATIVE,
            0,
            vec![],
        );
        let entries = vec![vault.utxo.1.clone(), token.1.clone()];
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        let reused = SigHashReusedValuesUnsync::new();
        let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), 1, SIG_HASH_ALL, &reused);
        let mut sg = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), k)
            .serialize()
            .to_vec();
        sg.push(SIG_HASH_ALL.to_u8());
        mtx.tx.inputs[1].signature_script =
            pay_to_script_hash_signature_script(t_redeem.clone(), burn_pushes(&sg, &me_key))
                .unwrap();
        mtx.tx.finalize();
        Ok((mtx.tx, entries))
    })?;
    Ok((tx, entries, pay))
}

// ======================= trading pool: create, buy, sell =======================

use kaspa_consensus_core::hashing::covenant_id::covenant_id;
use mwatt_covenant::pool;
use mwatt_covenant::token::KIND_COVENANT;

/// Liquidity shares the pool starts with (all given to the creator's receipt).
pub const POOL_SHARES: i64 = 1_000_000;

/// The pool as it stands.
#[derive(Clone)]
pub struct PoolState {
    pub pool_utxo: Utxo,  // KAS reserve x, covenant id P
    pub token_utxo: Utxo, // the pool's M-watt, y units, owner P (kind 2)
    pub x: i64,
    pub y: i64,
    pub shares: i64,
    pub token_id: [u8; 32],
    pub pool_id: [u8; 32],
}

fn bind(mut o: TransactionOutput, auth: u16, id: Hash) -> TransactionOutput {
    o.covenant = Some(CovenantBinding::new(auth, id));
    o
}

fn sign_input(mtx: &MutableTransaction<Transaction>, i: usize, k: &Keypair) -> Vec<u8> {
    let reused = SigHashReusedValuesUnsync::new();
    let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), i, SIG_HASH_ALL, &reused);
    let mut s = Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), k)
        .serialize()
        .to_vec();
    s.push(SIG_HASH_ALL.to_u8());
    s
}

/// Create a pool holding `y` of `k`'s M-watt units and `x` sompi, with a receipt for all
/// `POOL_SHARES` to `k`. Inputs: 0 a plain coin (authorizes the pool's covenant genesis),
/// 1 `k`'s token, 2.. plain coins, last the fee box.
/// Outputs: 0 pool's M-watt, [1 `k`'s change token], pool, receipt, KAS change, fee box.
#[allow(clippy::too_many_arguments)]
pub fn build_pool_create(
    k: &Keypair,
    utxos: &[Utxo],
    token: &Utxo,
    held: i64,
    token_terms: &TokenTerms,
    y: i64,
    x: u64,
    feebox_utxo: &Utxo,
) -> Result<(Transaction, Vec<UtxoEntry>, PoolState), String> {
    if y <= 0 || y > held {
        return Err("bad M-watt amount".into());
    }
    let tid = token.1.covenant_id.ok_or("not M-watt")?;
    let t_bytes = tid.as_bytes();
    let me_key = xonly(k);
    let me = pay_to_address_script(&address_of(k));
    let change_units = held - y;
    let usage = usage_fee(y, token_terms) as u64; // the pool gains y
    let pool_spk = pool::pool_spk(&t_bytes, redeem_len(), POOL_SHARES);
    let rcpt_spk = pool::receipt_spk(POOL_SHARES, &me_key);
    let t_redeem = token_redeem_with(&me_key, held, KIND_KEY, token_terms);
    let box_sig = pay_to_script_hash_signature_script(
        feebox::feebox_redeem(&token_terms.miner_key),
        feebox::deposit_pushes(),
    )
    .unwrap();
    let mut state: Option<PoolState> = None;
    let (tx, entries) = with_fee(|fee| {
        let extra = if change_units > 0 { TOKEN_DUST } else { 0 };
        let need = x + TOKEN_DUST + extra + usage + fee;
        let (picked, total) = pick(utxos, need)?;
        let first = picked[0].0;
        // Output layout, then the pool's id P from its genesis outputs.
        let tok_n = if change_units > 0 { 2 } else { 1 };
        let pool_i = tok_n as u32;
        let pool_out = TransactionOutput::new(x, pool_spk.clone());
        let rcpt_out = TransactionOutput::new(TOKEN_DUST, rcpt_spk.clone());
        let p_id = covenant_id(
            first,
            [(pool_i, &pool_out), (pool_i + 1, &rcpt_out)].into_iter(),
        );
        let p_bytes = p_id.as_bytes();
        let a = (&p_bytes, y, KIND_COVENANT);
        let b = (change_units > 0).then_some((&me_key, change_units, KIND_KEY));
        let mut outputs = vec![bind(
            TransactionOutput::new(
                token.1.amount,
                token_spk_with(&p_bytes, y, KIND_COVENANT, token_terms),
            ),
            1,
            tid,
        )];
        if change_units > 0 {
            outputs.push(bind(
                TransactionOutput::new(
                    TOKEN_DUST,
                    token_spk_with(&me_key, change_units, KIND_KEY, token_terms),
                ),
                1,
                tid,
            ));
        }
        outputs.push(pool_out.clone());
        outputs.push(rcpt_out.clone());
        if total > need {
            outputs.push(TransactionOutput::new(total - need, me.clone()));
        }
        outputs.push(TransactionOutput::new(
            feebox_utxo.1.amount + usage,
            feebox_utxo.1.script_public_key.clone(),
        ));
        let t_budget = exec::budget(
            &pay_to_script_hash_signature_script(
                t_redeem.clone(),
                transfer_pushes(&[0u8; 65], a, b),
            )
            .unwrap(),
        );
        let mut inputs = vec![TransactionInput::new_with_compute_budget(
            first,
            vec![],
            0,
            exec::budget(&p2pk_placeholder()),
        )];
        inputs.push(TransactionInput::new_with_compute_budget(
            token.0,
            vec![],
            0,
            t_budget,
        ));
        for (op, _) in &picked[1..] {
            inputs.push(TransactionInput::new_with_compute_budget(
                *op,
                vec![],
                0,
                exec::budget(&p2pk_placeholder()),
            ));
        }
        inputs.push(TransactionInput::new_with_compute_budget(
            feebox_utxo.0,
            box_sig.clone(),
            0,
            exec::budget(&box_sig),
        ));
        let mut tx = Transaction::new(
            TX_VERSION_TOCCATA,
            inputs,
            outputs,
            0,
            SUBNETWORK_ID_NATIVE,
            0,
            vec![],
        );
        tx.populate_genesis_covenants(&[GenesisCovenantGroup::new(0, vec![pool_i, pool_i + 1])])
            .map_err(|e| format!("{e:?}"))?;
        let mut entries = vec![picked[0].1.clone(), token.1.clone()];
        entries.extend(picked[1..].iter().map(|u| u.1.clone()));
        entries.push(feebox_utxo.1.clone());
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        let mut plain_idx = vec![0];
        plain_idx.extend(2..(2 + picked.len() - 1));
        sign_p2pk(&mut mtx, k, &plain_idx);
        let sg = sign_input(&mtx, 1, k);
        mtx.tx.inputs[1].signature_script =
            pay_to_script_hash_signature_script(t_redeem.clone(), transfer_pushes(&sg, a, b))
                .unwrap();
        mtx.tx.finalize();
        let id = mtx.tx.id();
        state = Some(PoolState {
            pool_utxo: (
                TransactionOutpoint::new(id, pool_i),
                UtxoEntry::new(x, pool_spk.clone(), 0, false, Some(p_id)),
            ),
            token_utxo: (
                TransactionOutpoint::new(id, 0),
                UtxoEntry::new(
                    token.1.amount,
                    mtx.tx.outputs[0].script_public_key.clone(),
                    0,
                    false,
                    Some(tid),
                ),
            ),
            x: x as i64,
            y,
            shares: POOL_SHARES,
            token_id: t_bytes,
            pool_id: p_bytes,
        });
        Ok((mtx.tx, entries))
    })?;
    Ok((tx, entries, state.unwrap()))
}

/// Swap against the pool. `buy` = Some(dx sompi) buys M-watt with KAS; otherwise sells `dy`
/// units of `k`'s token (`my_token`, holding `held`). Returns the transaction and the new pool.
/// Outputs: 0 pool's M-watt, 1 trader's M-watt (buy) or KAS (sell), 2 pool again,
/// [3 trader's change token on a partial sell], KAS change, fee box (last).
#[allow(clippy::too_many_arguments)]
pub fn build_swap(
    k: &Keypair,
    utxos: &[Utxo],
    pl: &PoolState,
    token_terms: &TokenTerms,
    buy: Option<i64>,
    sell: Option<(&Utxo, i64, i64)>,
    feebox_utxo: &Utxo,
) -> Result<(Transaction, Vec<UtxoEntry>, PoolState), String> {
    let me_key = xonly(k);
    let me = pay_to_address_script(&address_of(k));
    let tid = Hash::from_bytes(pl.token_id);
    let pid = Hash::from_bytes(pl.pool_id);
    let (x2, y2, trader_units, kas_out) = match (buy, sell) {
        (Some(dx), None) => {
            let dy = pool::max_mwatt_out(pl.x, pl.y, dx);
            if dy <= 0 {
                return Err("too small to buy anything".into());
            }
            (pl.x + dx, pl.y - dy, dy, 0i64)
        }
        (None, Some((_, held, dy))) => {
            if dy <= 0 || dy > held {
                return Err("bad amount".into());
            }
            let dx = pool::max_kas_out(pl.x, pl.y, dy);
            (pl.x - dx, pl.y + dy, dy, dx)
        }
        _ => return Err("buy or sell".into()),
    };
    let usage = usage_fee(trader_units, token_terms) as u64; // buyer gains dy, or the pool gains dy
    let pool_redeem = pool::pool_script(&pl.token_id, redeem_len(), pl.shares);
    let pool_sig = pay_to_script_hash_signature_script(pool_redeem, pool::swap_pushes()).unwrap();
    let ptok_redeem = token_redeem_with(&pl.pool_id, pl.y, KIND_COVENANT, token_terms);
    let a = (&pl.pool_id, y2, KIND_COVENANT);
    let b_buy = buy.map(|_| (&me_key, trader_units, KIND_KEY));
    let ptok_sig =
        pay_to_script_hash_signature_script(ptok_redeem, transfer_pushes(&[], a, b_buy)).unwrap();
    let box_sig = pay_to_script_hash_signature_script(
        feebox::feebox_redeem(&token_terms.miner_key),
        feebox::deposit_pushes(),
    )
    .unwrap();
    let mut new_pool: Option<PoolState> = None;
    let (tx, entries) = with_fee(|fee| {
        let sell_change = sell.map(|(_, held, dy)| held - dy).unwrap_or(0);
        let mut need = usage + fee;
        if let Some(dx) = buy {
            need += dx as u64 + TOKEN_DUST;
        }
        if sell_change > 0 {
            need += TOKEN_DUST;
        }
        let (picked, total) = pick(utxos, need)?;
        let mut inputs = vec![
            TransactionInput::new_with_compute_budget(
                pl.pool_utxo.0,
                pool_sig.clone(),
                0,
                exec::budget(&pool_sig),
            ),
            TransactionInput::new_with_compute_budget(
                pl.token_utxo.0,
                ptok_sig.clone(),
                0,
                exec::budget(&ptok_sig),
            ),
        ];
        let mut entries = vec![pl.pool_utxo.1.clone(), pl.token_utxo.1.clone()];
        let my_tok_redeem =
            sell.map(|(_, held, _)| token_redeem_with(&me_key, held, KIND_KEY, token_terms));
        if let (Some((t, _, _)), Some(r)) = (sell, &my_tok_redeem) {
            let budget = exec::budget(
                &pay_to_script_hash_signature_script(
                    r.clone(),
                    transfer_pushes(&[0u8; 65], a, None),
                )
                .unwrap(),
            );
            inputs.push(TransactionInput::new_with_compute_budget(
                t.0,
                vec![],
                0,
                budget,
            ));
            entries.push(t.1.clone());
        }
        let first_plain = inputs.len();
        for (op, e) in &picked {
            inputs.push(TransactionInput::new_with_compute_budget(
                *op,
                vec![],
                0,
                exec::budget(&p2pk_placeholder()),
            ));
            entries.push(e.clone());
        }
        inputs.push(TransactionInput::new_with_compute_budget(
            feebox_utxo.0,
            box_sig.clone(),
            0,
            exec::budget(&box_sig),
        ));
        entries.push(feebox_utxo.1.clone());
        let mut outputs = vec![bind(
            TransactionOutput::new(
                pl.token_utxo.1.amount,
                token_spk_with(&pl.pool_id, y2, KIND_COVENANT, token_terms),
            ),
            1,
            tid,
        )];
        match buy {
            Some(_) => outputs.push(bind(
                TransactionOutput::new(
                    TOKEN_DUST,
                    token_spk_with(&me_key, trader_units, KIND_KEY, token_terms),
                ),
                1,
                tid,
            )),
            None => outputs.push(TransactionOutput::new(
                kas_out as u64 + sell.unwrap().0 .1.amount,
                me.clone(),
            )),
        }
        outputs.push(bind(
            TransactionOutput::new(x2 as u64, pl.pool_utxo.1.script_public_key.clone()),
            0,
            pid,
        ));
        if total > need {
            outputs.push(TransactionOutput::new(total - need, me.clone()));
        }
        outputs.push(TransactionOutput::new(
            feebox_utxo.1.amount + usage,
            feebox_utxo.1.script_public_key.clone(),
        ));
        if sell_change > 0 {
            return Err(
                "sell your whole M-watt UTXO for now (partial sells come with the next version)"
                    .into(),
            );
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
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        let idx: Vec<usize> = (first_plain..first_plain + picked.len()).collect();
        sign_p2pk(&mut mtx, k, &idx);
        if let Some(r) = &my_tok_redeem {
            let sg = sign_input(&mtx, 2, k);
            mtx.tx.inputs[2].signature_script =
                pay_to_script_hash_signature_script(r.clone(), transfer_pushes(&sg, a, None))
                    .unwrap();
        }
        mtx.tx.finalize();
        let id = mtx.tx.id();
        new_pool = Some(PoolState {
            pool_utxo: (
                TransactionOutpoint::new(id, 2),
                UtxoEntry::new(
                    x2 as u64,
                    pl.pool_utxo.1.script_public_key.clone(),
                    0,
                    false,
                    Some(pid),
                ),
            ),
            token_utxo: (
                TransactionOutpoint::new(id, 0),
                UtxoEntry::new(
                    pl.token_utxo.1.amount,
                    mtx.tx.outputs[0].script_public_key.clone(),
                    0,
                    false,
                    Some(tid),
                ),
            ),
            x: x2,
            y: y2,
            shares: pl.shares,
            token_id: pl.token_id,
            pool_id: pl.pool_id,
        });
        Ok((mtx.tx, entries))
    })?;
    Ok((tx, entries, new_pool.unwrap()))
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use kaspa_consensus_core::tx::PopulatedTransaction;
    use kaspa_txscript::{caches::Cache, covenants::CovenantsContext, EngineCtx, TxScriptEngine};
    use secp256k1::SecretKey;

    const KAS: u64 = 100_000_000;

    fn key(b: u8) -> Keypair {
        Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
    }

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
        let ins: u64 = entries.iter().map(|e| e.amount).sum();
        let outs: u64 = tx.outputs.iter().map(|o| o.value).sum();
        if outs > ins {
            return Err("spends more than it has".into());
        }
        required_fee(tx, entries)?;
        Ok(())
    }

    fn node_box_for(oracles: &[[u8; 32]]) -> Utxo {
        (
            TransactionOutpoint::new(Hash::from_bytes([6; 32]), 0),
            UtxoEntry::new(
                FEEBOX_START,
                mwatt_covenant::nodebox::nodebox_spk(oracles, ORACLE_THRESHOLD),
                5,
                false,
                None,
            ),
        )
    }

    #[test]
    fn user_and_miner_mint_peer_to_peer_at_their_agreed_price() {
        use mwatt_covenant::p2p::{committee_hash, P2pVault, STATE_OPEN};
        let miner = key(7);
        let user = key(8);
        let coin = |k: &Keypair, n: u8, kas: u64| {
            (
                TransactionOutpoint::new(Hash::from_bytes([n; 32]), 0),
                UtxoEntry::new(
                    kas * KAS,
                    pay_to_address_script(&address_of(k)),
                    5,
                    false,
                    None,
                ),
            )
        };
        let oracles: Vec<[u8; 32]> = (1..=5).map(|i| xonly(&key(40 + i))).collect();
        let t = offer_template(&miner, &oracles, [9u8; 32]);
        let offer = (
            TransactionOutpoint::new(Hash::from_bytes([3; 32]), 0),
            UtxoEntry::new(500 * KAS, offer_spk_of(&miner, 2_133, &t), 5, false, None),
        );
        let committee: Vec<[u8; 32]> = (0..mwatt_covenant::p2p::COMMITTEE)
            .map(|i| xonly(&key(100 + i as u8)))
            .collect();
        let vault = P2pVault {
            units: 250_000, // 250 M-watt at $0.045 = $11.25, above the $10 minimum
            kwh_micro_usd: 45_000,
            ends_at: 900_000,
            opened_at: 36_000,
            state: STATE_OPEN,
            close_round: 0,
            close_price: 0,
            fee_per_transfer: 5_500_000,
            holder_key: xonly(&user),
            miner_key: xonly(&miner),
            committee_hash: committee_hash(&committee),
            ..Default::default()
        };
        let price = 4_385_964_912; // agreed: KAS at $0.0228
        let owed = mwatt_covenant::p2p::owed_at(&vault, price);
        let term_fee = owed / 1000 * 2_133 / 1000;
        let node_box = (
            TransactionOutpoint::new(Hash::from_bytes([4; 32]), 0),
            UtxoEntry::new(
                2 * KAS,
                mwatt_covenant::regbox::regbox_spk(&committee_hash(&committee)),
                5,
                false,
                None,
            ),
        );
        let (tx, entries, plan) = build_p2p_mint(
            &user,
            &[coin(&user, 1, 1_000)],
            &miner,
            &offer,
            &t,
            2_133,
            &vault,
            price,
            term_fee,
            &node_box,
        )
        .unwrap();
        assert_eq!(verify(&tx, &entries), Ok(()));
        assert_eq!(
            tx.outputs[0].value as i64,
            owed + owed / 2 + term_fee - plan.node_part + SETTLE_SHARE
        );
        assert_eq!(tx.outputs[1].value, 500 * KAS - plan.miner_lock as u64);
        assert_eq!(
            tx.outputs.last().unwrap().value,
            2 * KAS + plan.node_part as u64
        );
        // Without the miner's own signature the offer can't be used.
        let (tx2, entries2, _) = build_p2p_mint(
            &user,
            &[coin(&user, 1, 1_000)],
            &user,
            &offer,
            &t,
            2_133,
            &vault,
            price,
            term_fee,
            &node_box,
        )
        .unwrap();
        assert!(verify(&tx2, &entries2).is_err());
    }

    #[test]
    fn miner_offers_then_a_holder_mints_against_it() {
        let miner = key(7);
        let holder = key(8);
        let oracles: Vec<[u8; 32]> = (1..=5).map(|i| xonly(&key(40 + i))).collect();
        let coin = |k: &Keypair, n: u8, kas: u64| {
            (
                TransactionOutpoint::new(Hash::from_bytes([n; 32]), 0),
                UtxoEntry::new(
                    kas * KAS,
                    pay_to_address_script(&address_of(k)),
                    5,
                    false,
                    None,
                ),
            )
        };
        // Beacon at KAS $0.025, DAA 1,000.
        let p = 4_000_000_000i64;
        let d = 1_000i64;
        let (tb, _, bid) =
            build_beacon_create(&miner, &[coin(&miner, 1, 10)], &oracles, p, d, 750).unwrap();
        let beacon = (
            TransactionOutpoint::new(tb.id(), 0),
            UtxoEntry::new(
                BEACON_KAS,
                tb.outputs[0].script_public_key.clone(),
                6,
                false,
                Some(bid),
            ),
        );
        let t = offer_template(&miner, &oracles, bid.as_bytes());
        // The miner offers 500 KAS of backing at 0.2% a term.
        let (to, eo) =
            build_offer_create(&miner, &[coin(&miner, 2, 600)], &t, 2_000, 500 * KAS).unwrap();
        assert_eq!(verify(&to, &eo), Ok(()));
        let offer = (
            TransactionOutpoint::new(to.id(), 0),
            UtxoEntry::new(
                500 * KAS,
                to.outputs[0].script_public_key.clone(),
                6,
                false,
                None,
            ),
        );
        // He lowers it to 0.1%, then back up to 0.2% (any quote, any time).
        let (tm, em) = build_offer_move(&miner, &offer, &t, 2_000, Some(1_000)).unwrap();
        assert_eq!(verify(&tm, &em), Ok(()));
        let (tm2, em2) = build_offer_move(
            &miner,
            &(
                TransactionOutpoint::new(tm.id(), 0),
                UtxoEntry::new(
                    tm.outputs[0].value,
                    tm.outputs[0].script_public_key.clone(),
                    7,
                    false,
                    None,
                ),
            ),
            &t,
            1_000,
            Some(2_000),
        )
        .unwrap();
        assert_eq!(verify(&tm2, &em2), Ok(()));
        let offer = (
            TransactionOutpoint::new(tm2.id(), 0),
            UtxoEntry::new(
                tm2.outputs[0].value,
                tm2.outputs[0].script_public_key.clone(),
                8,
                false,
                None,
            ),
        );
        // A holder mints 100 M-watt against it; the formula floor (0.075%) is below the quote.
        let (plan, lock) =
            plan_offer_mint(&holder, &t, p, d, 0.045, 100.0, 1.232, TERM_DAA, 2_000, 750);
        assert_eq!(
            plan.terms.term_fee,
            180 * KAS as i64 / 1000 * 2_000 / 1000 / 1000 * 1000
        );
        let nb = node_box_for(&oracles);
        let (tx, entries, _) = build_offer_mint(
            &holder,
            &[coin(&holder, 3, 400)],
            &plan,
            lock,
            &xonly(&miner),
            2_000,
            &t,
            &offer,
            &beacon,
            p,
            d,
            750,
            &nb,
        )
        .unwrap();
        assert_eq!(verify(&tx, &entries), Ok(()));
        // The miner locked exactly half the holder's 180 KAS; his offer continues with the rest.
        assert_eq!(lock, 90 * KAS as i64);
        assert_eq!(tx.outputs[2].value, offer.1.amount - 90 * KAS);
        // Withdraw what is left.
        let rest = (
            TransactionOutpoint::new(tx.id(), 2),
            UtxoEntry::new(
                tx.outputs[2].value,
                tx.outputs[2].script_public_key.clone(),
                9,
                false,
                None,
            ),
        );
        let (tw, ew) = build_offer_move(&miner, &rest, &t, 2_000, None).unwrap();
        assert_eq!(verify(&tw, &ew), Ok(()));
    }

    #[test]
    fn fee_box_then_mint_then_transfer() {
        let me = key(7);
        let bob = xonly(&key(8));
        let oracles: Vec<[u8; 32]> = (1..=5).map(|i| xonly(&key(40 + i))).collect();
        let spk = pay_to_address_script(&address_of(&me));
        let coin = |n: u8, kas: u64| {
            (
                TransactionOutpoint::new(Hash::from_bytes([n; 32]), 0),
                UtxoEntry::new(kas * KAS, spk.clone(), 5, false, None),
            )
        };

        // 1. Fee box.
        let (t1, e1) = build_feebox_create(&me, &[coin(1, 10)]).unwrap();
        assert_eq!(verify(&t1, &e1), Ok(()));
        let fee_box = (
            TransactionOutpoint::new(t1.id(), 0),
            UtxoEntry::new(
                FEEBOX_START,
                t1.outputs[0].script_public_key.clone(),
                6,
                false,
                None,
            ),
        );

        // 2. Mint 100 M-watt at $0.045/kWh, KAS $0.025: vault 270 KAS (1.5x of 180), token to me.
        let plan = plan_vault(
            &me, &oracles, [9; 32], 1_000, 0.045, 0.025, 100.0, 1.232, TERM_DAA, 0.3,
        );
        // 270 KAS of backing + 92% of the 0.54 KAS term fee; the nodes' 8% goes to their box.
        assert_eq!(plan.terms.term_fee, 54_000_000);
        assert_eq!(plan.vault_kas, 270 * KAS + 49_680_000);
        let node_box = node_box_for(&oracles);
        let (t2, e2, tid) = build_vault_mint(&me, &[coin(2, 400)], &plan, &node_box).unwrap();
        assert_eq!(verify(&t2, &e2), Ok(()));
        assert_eq!(t2.outputs.last().unwrap().value, FEEBOX_START + 4_320_000);
        let token = (
            TransactionOutpoint::new(t2.id(), 1),
            UtxoEntry::new(
                TOKEN_DUST,
                t2.outputs[1].script_public_key.clone(),
                7,
                false,
                Some(Hash::from_bytes(tid)),
            ),
        );

        // 3. Send 30 M-watt to Bob: 30 transferred -> one tenth of the full fee into the fee box.
        let (t3, e3) = build_transfer(
            &me,
            &[coin(3, 10)],
            &token,
            plan.units,
            &plan.token_terms,
            bob,
            30_000,
            &fee_box,
        )
        .unwrap();
        assert_eq!(verify(&t3, &e3), Ok(()));
        let gained = t3.outputs.last().unwrap().value - FEEBOX_START;
        assert_eq!(gained as i64, plan.token_terms.fee_per_transfer / 10);

        // 4. Term ends, KAS fell to $0.0221. I redeem my 70 M-watt; the vault stays for Bob's 30.
        let oracle_keys: Vec<Keypair> = (1..=5).map(|i| key(40 + i)).collect();
        let vid = t2.outputs[0].covenant.unwrap().covenant_id;
        let vault = VaultState {
            utxo: (
                TransactionOutpoint::new(t2.id(), 0),
                UtxoEntry::new(
                    plan.vault_kas,
                    t2.outputs[0].script_public_key.clone(),
                    7,
                    false,
                    Some(vid),
                ),
            ),
            token_id: tid,
            outstanding: plan.units,
            terms: plan.terms.clone(),
        };
        let my_change = (
            TransactionOutpoint::new(t3.id(), 1),
            UtxoEntry::new(
                t3.outputs[1].value,
                t3.outputs[1].script_public_key.clone(),
                8,
                false,
                Some(Hash::from_bytes(tid)),
            ),
        );
        let p = (1e8 / 0.0221f64).round() as i64;
        let (t4, e4, pay) = build_redeem(
            &me,
            &vault,
            &my_change,
            70_000,
            &plan.token_terms,
            &oracle_keys,
            &[0, 2, 4],
            p,
        )
        .unwrap();
        assert_eq!(verify(&t4, &e4), Ok(()));
        // 70 M-watt of $0.045 kWh = $3.15 = about 142.5 KAS at $0.0221.
        assert!(
            pay > 142 * KAS && pay < 143 * KAS,
            "pay {}",
            pay as f64 / 1e8
        );
        // Two oracles are not enough.
        let (t5, e5, _) = build_redeem(
            &me,
            &vault,
            &my_change,
            70_000,
            &plan.token_terms,
            &oracle_keys,
            &[0, 1],
            p,
        )
        .unwrap();
        assert!(verify(&t5, &e5).is_err());
    }

    #[test]
    fn create_a_pool_then_buy_and_sell() {
        let me = key(7);
        let oracles: Vec<[u8; 32]> = (1..=5).map(|i| xonly(&key(40 + i))).collect();
        let spk = pay_to_address_script(&address_of(&me));
        let coin = |n: u8, kas: u64| {
            (
                TransactionOutpoint::new(Hash::from_bytes([n; 32]), 0),
                UtxoEntry::new(kas * KAS, spk.clone(), 5, false, None),
            )
        };
        let (t1, _) = build_feebox_create(&me, &[coin(1, 10)]).unwrap();
        let mut fee_box = (
            TransactionOutpoint::new(t1.id(), 0),
            UtxoEntry::new(
                FEEBOX_START,
                t1.outputs[0].script_public_key.clone(),
                6,
                false,
                None,
            ),
        );
        let plan = plan_vault(
            &me, &oracles, [9; 32], 1_000, 0.045, 0.025, 100.0, 1.232, TERM_DAA, 0.3,
        );
        let (t2, _, tid) =
            build_vault_mint(&me, &[coin(2, 400)], &plan, &node_box_for(&oracles)).unwrap();
        let token = (
            TransactionOutpoint::new(t2.id(), 1),
            UtxoEntry::new(
                TOKEN_DUST,
                t2.outputs[1].script_public_key.clone(),
                7,
                false,
                Some(Hash::from_bytes(tid)),
            ),
        );

        // Create the pool with 50 M-watt and 90 KAS (about the fair price of 1.8 KAS per M-watt).
        let (t3, e3, pl) = build_pool_create(
            &me,
            &[coin(3, 200)],
            &token,
            plan.units,
            &plan.token_terms,
            50_000,
            90 * KAS,
            &fee_box,
        )
        .unwrap();
        assert_eq!(verify(&t3, &e3), Ok(()));
        let last = t3.outputs.len() - 1;
        fee_box = (
            TransactionOutpoint::new(t3.id(), last as u32),
            UtxoEntry::new(
                t3.outputs[last].value,
                t3.outputs[last].script_public_key.clone(),
                8,
                false,
                None,
            ),
        );

        // Buy M-watt with 9 KAS.
        let (t4, e4, pl2) = build_swap(
            &me,
            &[coin(4, 50)],
            &pl,
            &plan.token_terms,
            Some(9 * KAS as i64),
            None,
            &fee_box,
        )
        .unwrap();
        assert_eq!(verify(&t4, &e4), Ok(()));
        assert!(pl2.y < pl.y && pl2.x > pl.x);
        let last = t4.outputs.len() - 1;
        fee_box = (
            TransactionOutpoint::new(t4.id(), last as u32),
            UtxoEntry::new(
                t4.outputs[last].value,
                t4.outputs[last].script_public_key.clone(),
                9,
                false,
                None,
            ),
        );

        // Sell the M-watt just bought back to the pool.
        let bought = pl.y - pl2.y;
        let my_tok = (
            TransactionOutpoint::new(t4.id(), 1),
            UtxoEntry::new(
                TOKEN_DUST,
                t4.outputs[1].script_public_key.clone(),
                9,
                false,
                Some(Hash::from_bytes(tid)),
            ),
        );
        let (t5, e5, pl3) = build_swap(
            &me,
            &[coin(5, 50)],
            &pl2,
            &plan.token_terms,
            None,
            Some((&my_tok, bought, bought)),
            &fee_box,
        )
        .unwrap();
        assert_eq!(verify(&t5, &e5), Ok(()));
        assert_eq!(pl3.y, pl.y);
        // The round trip leaves the 0.3% fees in the pool.
        assert!(pl3.x > pl.x);
    }
}

// ======================= peer-to-peer vault: spend builders =======================

use mwatt_covenant::p2p::{self as p2pv, P2pVault};

/// One node's signed price: (committee slot, price in sompi per USD, signature).
pub type Report = (usize, i64, [u8; 64]);

/// Each committee node signs its own price for `round`. On testnet every node is yours, so the
/// prices are `base` with a small spread (+-0.2%) the way independent exchanges would differ.
/// Sorted low to high, as the covenant wants them.
pub fn committee_reports(
    committee: &[Keypair],
    round: i64,
    base: i64,
    count: usize,
) -> Vec<Report> {
    let secp = Secp256k1::new();
    let mut r: Vec<(usize, i64)> = (0..count.min(committee.len()))
        .map(|i| {
            let wiggle = ((i as i64 * 37) % 9) - 4; // -4..4 -> up to +-0.2%
            (i, base + base / 2_000 * wiggle)
        })
        .collect();
    r.sort_by_key(|&(_, p)| p);
    r.into_iter()
        .map(|(i, p)| {
            let m = Message::from_digest(p2pv::node_message(round, p));
            (
                i,
                p,
                secp.sign_schnorr_no_aux_rand(&m, &committee[i]).serialize(),
            )
        })
        .collect()
}

/// The miner bot's rule: accept a user's proposed price only within `tol_ppm` of its own.
pub fn miner_accepts(user_price: i64, miner_price: i64, tol_ppm: i64) -> bool {
    (user_price - miner_price).abs() * 1_000_000 <= miner_price * tol_ppm
}

/// Spend the P2P vault (input 0) on `path`, signed by `actor` (holder or miner), with `extra`
/// coins of the actor's paying the network fee when the vault can't (close, challenge, transfer).
/// `make_outputs(fee)` returns the outputs; `feebox` (transfer only) is appended as the last input.
#[allow(clippy::too_many_arguments)]
fn build_p2p_spend(
    actor: &Keypair,
    vault: &P2pVault,
    vault_utxo: &Utxo,
    pushes: impl Fn(&[u8]) -> Vec<u8>,
    extra: &[Utxo],
    feebox: Option<&Utxo>,
    lock_time: u64,
    make_outputs: impl Fn(u64, u64) -> Vec<TransactionOutput>,
) -> Result<(Transaction, Vec<UtxoEntry>), String> {
    let redeem = p2pv::p2p_redeem(vault);
    let placeholder =
        pay_to_script_hash_signature_script(redeem.clone(), pushes(&[0u8; 65])).unwrap();
    let budget = p2pv::settle_budget(&placeholder);
    let fb_sig = feebox.map(|_| {
        pay_to_script_hash_signature_script(
            feebox::feebox_redeem(&vault.miner_key),
            feebox::deposit_pushes(),
        )
        .unwrap()
    });
    with_fee(|fee| {
        let extra_total: u64 = extra.iter().map(|u| u.1.amount).sum();
        let mut inputs = vec![TransactionInput::new_with_compute_budget(
            vault_utxo.0,
            vec![],
            u64::MAX - 1,
            budget,
        )];
        let mut entries = vec![vault_utxo.1.clone()];
        for u in extra {
            inputs.push(TransactionInput::new_with_compute_budget(
                u.0,
                vec![],
                u64::MAX - 1,
                exec::budget(&p2pk_placeholder()),
            ));
            entries.push(u.1.clone());
        }
        if let (Some(fb), Some(sig)) = (feebox, fb_sig.as_ref()) {
            inputs.push(TransactionInput::new_with_compute_budget(
                fb.0,
                sig.clone(),
                u64::MAX - 1,
                exec::budget(sig),
            ));
            entries.push(fb.1.clone());
        }
        let outputs = make_outputs(fee, extra_total);
        let tx = Transaction::new(
            TX_VERSION_TOCCATA,
            inputs,
            outputs,
            lock_time,
            SUBNETWORK_ID_NATIVE,
            0,
            vec![],
        );
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        let extra_idx: Vec<usize> = (1..=extra.len()).collect();
        sign_p2pk(&mut mtx, actor, &extra_idx);
        let sig = sign_input(&mtx, 0, actor);
        mtx.tx.inputs[0].signature_script =
            pay_to_script_hash_signature_script(redeem.clone(), pushes(&sig)).unwrap();
        mtx.tx.finalize();
        Ok((mtx.tx, entries))
    })
}

fn who_of(actor: &Keypair, v: &P2pVault) -> Result<i64, String> {
    if xonly(actor) == v.holder_key {
        Ok(p2pv::WHO_HOLDER)
    } else if xonly(actor) == v.miner_key {
        Ok(p2pv::WHO_MINER)
    } else {
        Err("only the vault's holder or miner can do this".into())
    }
}

fn p2pk_out(key: &[u8; 32], v: u64) -> TransactionOutput {
    TransactionOutput::new(v, p2pv::p2pk_spk(key))
}

fn change_out(actor: &Keypair, total: u64, spent: u64) -> Option<TransactionOutput> {
    (total > spent)
        .then(|| TransactionOutput::new(total - spent, pay_to_address_script(&address_of(actor))))
}

/// Settle (term over) or finalize (closing, window over): the holder gets `min(owed, vault)`, the
/// miner the rest minus the network fee.
pub fn build_p2p_payout(
    actor: &Keypair,
    vault: &P2pVault,
    vault_utxo: &Utxo,
    finalize: bool,
) -> Result<(Transaction, Vec<UtxoEntry>), String> {
    let who = who_of(actor, vault)?;
    let n = vault.tally.len() as i64;
    let (path, lock) = if finalize {
        let r = vault.close_round + p2pv::CHALLENGE_WINDOW;
        if vault.tally_round != r || n < p2pv::QUORUM {
            return Err(format!(
                "finalize needs {} prices collected for round {r}; the vault has {n}",
                p2pv::QUORUM
            ));
        }
        (p2pv::PATH_FINALIZE, (r + p2pv::COLLECT_WINDOW) as u64)
    } else {
        if vault.tally_round != vault.ends_at || n < p2pv::FALLBACK_QUORUM {
            return Err(format!(
                "settle needs {} prices collected for the term end (or {} after 24 h); the vault has {n}",
                p2pv::QUORUM,
                p2pv::FALLBACK_QUORUM
            ));
        }
        if n < p2pv::QUORUM {
            (
                p2pv::PATH_SETTLE_LATE,
                (vault.ends_at + p2pv::FALLBACK_DELAY) as u64,
            )
        } else {
            (
                p2pv::PATH_SETTLE,
                (vault.ends_at + p2pv::COLLECT_WINDOW) as u64,
            )
        }
    };
    let price = vault.tally_price();
    let amt = vault_utxo.1.amount;
    let owed = (p2pv::owed_at(vault, price).max(0) as u64).min(amt);
    build_p2p_spend(
        actor,
        vault,
        vault_utxo,
        |sig| p2pv::spend_pushes(sig, who, path),
        &[],
        None,
        lock,
        |fee, _| {
            let mut o = vec![p2pk_out(&vault.holder_key, owed)];
            let rest = amt.saturating_sub(owed).saturating_sub(fee);
            if rest > 0 {
                o.push(p2pk_out(&vault.miner_key, rest));
            }
            o
        },
    )
}

/// Start an early close at round `round` (the committee median shows backing at or below 110%).
pub fn build_p2p_close(
    actor: &Keypair,
    vault: &P2pVault,
    vault_utxo: &Utxo,
    coins: &[Utxo],
) -> Result<(Transaction, Vec<UtxoEntry>, P2pVault), String> {
    let who = who_of(actor, vault)?;
    let round = vault.tally_round;
    let next = vault.closing(round, vault.tally_price());
    let (pay, _) = pick(coins, 200_000_000)?;
    let (tx, e) = build_p2p_spend(
        actor,
        vault,
        vault_utxo,
        |sig| p2pv::spend_pushes(sig, who, p2pv::PATH_CLOSE),
        &pay,
        None,
        round as u64,
        |fee, extra| {
            let mut o = vec![TransactionOutput::new(
                vault_utxo.1.amount,
                p2pv::p2p_spk(&next),
            )];
            o.extend(change_out(actor, extra, fee));
            o
        },
    )?;
    Ok((tx, e, next))
}

/// Cancel a started close with a newer round that shows backing back above 110%.
pub fn build_p2p_challenge(
    actor: &Keypair,
    vault: &P2pVault,
    vault_utxo: &Utxo,
    coins: &[Utxo],
) -> Result<(Transaction, Vec<UtxoEntry>, P2pVault), String> {
    let who = who_of(actor, vault)?;
    let next = vault.reopened();
    let (pay, _) = pick(coins, 200_000_000)?;
    let (tx, e) = build_p2p_spend(
        actor,
        vault,
        vault_utxo,
        |sig| p2pv::spend_pushes(sig, who, p2pv::PATH_CHALLENGE),
        &pay,
        None,
        vault.tally_round as u64,
        |fee, extra| {
            let mut o = vec![TransactionOutput::new(
                vault_utxo.1.amount,
                p2pv::p2p_spk(&next),
            )];
            o.extend(change_out(actor, extra, fee));
            o
        },
    )?;
    Ok((tx, e, next))
}

/// One collect transaction: add up to 13 of `reports` (registry index, price, signature) for
/// `round` to the vault's tally, skipping nodes already counted. Anyone can pay for it; `payer`'s
/// coins cover the fee. Returns the transaction, its entries and the vault after it.
pub fn build_p2p_collect(
    payer: &Keypair,
    vault: &P2pVault,
    vault_utxo: &Utxo,
    reports: &[Report],
    keys: &[[u8; 32]],
    round: i64,
    coins: &[Utxo],
) -> Result<(Transaction, Vec<UtxoEntry>, P2pVault), String> {
    let base = if round > vault.tally_round {
        P2pVault {
            tally_round: round,
            tally: vec![],
            ..vault.clone()
        }
    } else {
        vault.clone()
    };
    let fresh: Vec<&Report> = reports
        .iter()
        .filter(|r| !base.tally.iter().any(|t| t.0 == r.0))
        .take(p2pv::BATCH)
        .collect();
    if fresh.is_empty() {
        return Err("no new prices to add".into());
    }
    let batch: Vec<(usize, i64)> = fresh.iter().map(|r| (r.0, r.1)).collect();
    let (next, pos) = vault.with_batch(round, &batch);
    let entries: Vec<(usize, i64, [u8; 64], usize)> = fresh
        .iter()
        .zip(pos)
        .map(|(r, j)| (r.0, r.1, r.2, j))
        .collect();
    let (pay, _) = pick(coins, 200_000_000)?;
    let (tx, e) = build_p2p_spend(
        payer,
        vault,
        vault_utxo,
        |_| p2pv::collect_pushes(&entries, keys, round),
        &pay,
        None,
        round as u64,
        |fee, extra| {
            let mut o = vec![TransactionOutput::new(
                vault_utxo.1.amount,
                p2pv::p2p_spk(&next),
            )];
            o.extend(change_out(payer, extra, fee));
            o
        },
    )?;
    Ok((tx, e, next))
}

/// Send `units` to `to` (holder only). Returns the new holder's vault and, if units remain, the
/// sender's. The usage fee goes into the miner's fee box (`feebox`, spent and recreated).
#[allow(clippy::type_complexity)]
pub fn build_p2p_transfer(
    holder: &Keypair,
    vault: &P2pVault,
    vault_utxo: &Utxo,
    to: [u8; 32],
    units: i64,
    coins: &[Utxo],
    feebox_utxo: &Utxo,
) -> Result<(Transaction, Vec<UtxoEntry>, P2pVault, Option<P2pVault>), String> {
    if xonly(holder) != vault.holder_key {
        return Err("only the holder can send".into());
    }
    if units <= 0 || units > vault.units {
        return Err("send between 0 and all of the vault's units".into());
    }
    let amt = vault_utxo.1.amount;
    let share = amt * units as u64 / vault.units as u64;
    let theirs = vault.part(units, to);
    let mine = (units < vault.units).then(|| vault.part(vault.units - units, vault.holder_key));
    let fee_u = p2pv::usage_fee(vault, units) as u64;
    let (pay, _) = pick(coins, fee_u + 200_000_000)?;
    let (tx, e) = build_p2p_spend(
        holder,
        vault,
        vault_utxo,
        |sig| p2pv::transfer_pushes(&to, units, sig),
        &pay,
        Some(feebox_utxo),
        0,
        |fee, extra| {
            let mut o = vec![TransactionOutput::new(share, p2pv::p2p_spk(&theirs))];
            if let Some(m) = &mine {
                o.push(TransactionOutput::new(amt - share, p2pv::p2p_spk(m)));
            }
            o.extend(change_out(holder, extra, fee + fee_u));
            o.push(TransactionOutput::new(
                feebox_utxo.1.amount + fee_u,
                feebox_utxo.1.script_public_key.clone(),
            ));
            o
        },
    )?;
    Ok((tx, e, theirs, mine))
}

/// Peer-to-peer trade, the replacement for the pool with P2P vaults: the buyer pays `price`
/// sompi to the seller and receives `units` of the seller's vault, in ONE transaction, so neither
/// side can take without giving. No pool, no server. The buyer pays the usage fee and network fee.
///
/// Two steps on two devices: [`trade_propose`] (buyer builds it and signs their coins) then
/// [`trade_accept`] (seller checks the payment and signs the vault). Both sign the whole
/// transaction, so changing anything after either signs breaks it.
pub fn trade_propose(
    buyer: &Keypair,
    vault: &P2pVault,
    vault_utxo: &Utxo,
    units: i64,
    price: u64,
    buyer_coins: &[Utxo],
    feebox_utxo: &Utxo,
) -> Result<(Transaction, Vec<UtxoEntry>), String> {
    if units <= 0 || units > vault.units {
        return Err("buy between 0 and all of the vault's units".into());
    }
    let to = xonly(buyer);
    let amt = vault_utxo.1.amount;
    let share = amt * units as u64 / vault.units as u64;
    let theirs = vault.part(units, to);
    let rest = (units < vault.units).then(|| vault.part(vault.units - units, vault.holder_key));
    let fee_u = p2pv::usage_fee(vault, units) as u64;
    let (pay, _) = pick(buyer_coins, price + fee_u + 200_000_000)?;
    let redeem = p2pv::p2p_redeem(vault);
    let placeholder =
        pay_to_script_hash_signature_script(redeem, p2pv::transfer_pushes(&to, units, &[0u8; 65]))
            .unwrap();
    let budget = p2pv::settle_budget(&placeholder);
    let fb_sig = pay_to_script_hash_signature_script(
        feebox::feebox_redeem(&vault.miner_key),
        feebox::deposit_pushes(),
    )
    .unwrap();
    with_fee(|fee| {
        let mut inputs = vec![TransactionInput::new_with_compute_budget(
            vault_utxo.0,
            placeholder.clone(),
            u64::MAX - 1,
            budget,
        )];
        let mut entries = vec![vault_utxo.1.clone()];
        for u in &pay {
            inputs.push(TransactionInput::new_with_compute_budget(
                u.0,
                vec![],
                u64::MAX - 1,
                exec::budget(&p2pk_placeholder()),
            ));
            entries.push(u.1.clone());
        }
        inputs.push(TransactionInput::new_with_compute_budget(
            feebox_utxo.0,
            fb_sig.clone(),
            u64::MAX - 1,
            exec::budget(&fb_sig),
        ));
        entries.push(feebox_utxo.1.clone());
        let paid: u64 = pay.iter().map(|u| u.1.amount).sum();
        let mut outputs = vec![TransactionOutput::new(share, p2pv::p2p_spk(&theirs))];
        if let Some(r) = &rest {
            outputs.push(TransactionOutput::new(amt - share, p2pv::p2p_spk(r)));
        }
        outputs.push(p2pk_out(&vault.holder_key, price));
        outputs.extend(change_out(buyer, paid, price + fee_u + fee));
        outputs.push(TransactionOutput::new(
            feebox_utxo.1.amount + fee_u,
            feebox_utxo.1.script_public_key.clone(),
        ));
        let tx = Transaction::new(
            TX_VERSION_TOCCATA,
            inputs,
            outputs,
            0,
            SUBNETWORK_ID_NATIVE,
            0,
            vec![],
        );
        let mut mtx = MutableTransaction::with_entries(tx, entries.clone());
        let idx: Vec<usize> = (1..=pay.len()).collect();
        sign_p2pk(&mut mtx, buyer, &idx);
        Ok((mtx.tx, entries))
    })
}

/// The seller's side: refuse unless the transaction gives `to` exactly `units` of the vault (no
/// more than `max_units`), keeps the rest of the vault with the seller, and pays the seller at
/// least `min_price`; then sign the vault input.
#[allow(clippy::too_many_arguments)]
pub fn trade_accept(
    seller: &Keypair,
    vault: &P2pVault,
    tx: Transaction,
    entries: Vec<UtxoEntry>,
    to: [u8; 32],
    units: i64,
    min_price: u64,
    max_units: i64,
) -> Result<Transaction, String> {
    if xonly(seller) != vault.holder_key {
        return Err("only the vault's holder can sell".into());
    }
    if units <= 0 || units > max_units || units > vault.units {
        return Err(format!("asks for {units} units; you offered {max_units}"));
    }
    let amt = entries[0].amount;
    let share = amt * units as u64 / vault.units as u64;
    let o = &tx.outputs;
    if o.first()
        != Some(&TransactionOutput::new(
            share,
            p2pv::p2p_spk(&vault.part(units, to)),
        ))
    {
        return Err("output 0 is not the buyer's part of your vault".into());
    }
    if units < vault.units
        && o.get(1)
            != Some(&TransactionOutput::new(
                amt - share,
                p2pv::p2p_spk(&vault.part(vault.units - units, vault.holder_key)),
            ))
    {
        return Err("the rest of the vault does not come back to you".into());
    }
    let me = p2pv::p2pk_spk(&vault.holder_key);
    let paid: u64 = o
        .iter()
        .filter(|x| x.script_public_key == me)
        .map(|x| x.value)
        .sum();
    if paid < min_price {
        return Err(format!("pays {paid} sompi; you asked {min_price}"));
    }
    let mut mtx = MutableTransaction::with_entries(tx, entries);
    let sig = sign_input(&mtx, 0, seller);
    mtx.tx.inputs[0].signature_script = pay_to_script_hash_signature_script(
        p2pv::p2p_redeem(vault),
        p2pv::transfer_pushes(&to, units, &sig),
    )
    .unwrap();
    mtx.tx.finalize();
    Ok(mtx.tx)
}

/// Mutual exit: holder and miner both sign a split at `price` (the holder gets what they are owed
/// at that price, the miner the rest). No committee, so it always fits the 15 signature-operation
/// standard limit. On testnet you are both, so one key signs twice.
pub fn build_p2p_mutual(
    holder: &Keypair,
    miner: &Keypair,
    vault: &P2pVault,
    vault_utxo: &Utxo,
    price: i64,
) -> Result<Transaction, String> {
    if xonly(holder) != vault.holder_key || xonly(miner) != vault.miner_key {
        return Err("the holder and the miner of this vault must both sign".into());
    }
    let amt = vault_utxo.1.amount;
    let owed = (p2pv::owed_at(vault, price).max(0) as u64).min(amt);
    let (tx, entries) = build_p2p_spend(
        holder,
        vault,
        vault_utxo,
        |sig| p2pv::mutual_pushes(sig, sig, p2pv::WHO_HOLDER),
        &[],
        None,
        0,
        |fee, _| {
            let mut o = vec![p2pk_out(&vault.holder_key, owed)];
            let rest = amt.saturating_sub(owed).saturating_sub(fee);
            if rest > 0 {
                o.push(p2pk_out(&vault.miner_key, rest));
            }
            o
        },
    )?;
    let mut mtx = MutableTransaction::with_entries(tx, entries);
    let h = sign_input(&mtx, 0, holder);
    let m = sign_input(&mtx, 0, miner);
    mtx.tx.inputs[0].signature_script = pay_to_script_hash_signature_script(
        p2pv::p2p_redeem(vault),
        p2pv::mutual_pushes(&h, &m, p2pv::WHO_HOLDER),
    )
    .unwrap();
    mtx.tx.finalize();
    Ok(mtx.tx)
}

/// List this vault for sale at `ask` sompi per whole M-watt (0 unlists). Holder only.
pub fn build_p2p_list(
    holder: &Keypair,
    vault: &P2pVault,
    vault_utxo: &Utxo,
    ask: i64,
    coins: &[Utxo],
) -> Result<(Transaction, Vec<UtxoEntry>, P2pVault), String> {
    if xonly(holder) != vault.holder_key {
        return Err("only the holder can list this vault".into());
    }
    let next = vault.listed(ask);
    let (pay, _) = pick(coins, 200_000_000)?;
    let (tx, e) = build_p2p_spend(
        holder,
        vault,
        vault_utxo,
        |sig| p2pv::list_pushes(ask, sig),
        &pay,
        None,
        0,
        |fee, extra| {
            let mut o = vec![TransactionOutput::new(
                vault_utxo.1.amount,
                p2pv::p2p_spk(&next),
            )];
            o.extend(change_out(holder, extra, fee));
            o
        },
    )?;
    Ok((tx, e, next))
}

/// Take `units` of a listed vault: the seller is paid the asking price and the taker gets the
/// units, in one transaction, with no signature from the seller. The taker pays the price, the
/// usage fee (to the miner's fee box, last) and the network fee. Returns (tx, entries, the
/// taker's vault, the seller's listed remainder).
pub fn build_p2p_take(
    taker: &Keypair,
    vault: &P2pVault,
    vault_utxo: &Utxo,
    units: i64,
    coins: &[Utxo],
    feebox_utxo: &Utxo,
) -> Result<(Transaction, Vec<UtxoEntry>, P2pVault, Option<P2pVault>), String> {
    if vault.ask <= 0 {
        return Err("this vault is not listed for sale".into());
    }
    if units <= 0 || units > vault.units {
        return Err("take between 0 and all of the listing's units".into());
    }
    let to = xonly(taker);
    let amt = vault_utxo.1.amount;
    let share = amt * units as u64 / vault.units as u64;
    let theirs = vault.part(units, to);
    let rest = (units < vault.units).then(|| vault.left_after_take(units));
    let price = p2pv::take_price(vault.ask, units) as u64;
    let fee_u = p2pv::usage_fee(vault, units) as u64;
    let (pay, _) = pick(coins, price + fee_u + 200_000_000)?;
    let (tx, e) = build_p2p_spend(
        taker,
        vault,
        vault_utxo,
        |_| p2pv::take_pushes(&to, units),
        &pay,
        Some(feebox_utxo),
        0,
        |fee, extra| {
            let mut o = vec![TransactionOutput::new(share, p2pv::p2p_spk(&theirs))];
            if let Some(r) = &rest {
                o.push(TransactionOutput::new(amt - share, p2pv::p2p_spk(r)));
            }
            o.push(p2pk_out(&vault.holder_key, price));
            o.extend(change_out(taker, extra, price + fee_u + fee));
            o.push(TransactionOutput::new(
                feebox_utxo.1.amount + fee_u,
                feebox_utxo.1.script_public_key.clone(),
            ));
            o
        },
    )?;
    Ok((tx, e, theirs, rest))
}

#[cfg(test)]
mod p2p_flow_tests {
    use super::*;
    use kaspa_consensus_core::tx::TransactionOutpoint;
    use kaspa_txscript::pay_to_address_script;
    use mwatt_covenant::p2p::{committee_hash, STATE_OPEN};

    fn key(b: u8) -> Keypair {
        Keypair::from_secret_key(
            &Secp256k1::new(),
            &secp256k1::SecretKey::from_slice(&[b; 32]).unwrap(),
        )
    }
    fn coin(k: &Keypair, n: u8, kas: u64) -> Utxo {
        (
            TransactionOutpoint::new(Hash::from_bytes([n; 32]), 0),
            UtxoEntry::new(
                kas * 100_000_000,
                pay_to_address_script(&address_of(k)),
                5,
                false,
                None,
            ),
        )
    }
    fn at(tx: &Transaction, i: u32, cov: Option<Hash>) -> Utxo {
        (
            TransactionOutpoint::new(tx.id(), i),
            UtxoEntry::new(
                tx.outputs[i as usize].value,
                tx.outputs[i as usize].script_public_key.clone(),
                6,
                false,
                cov,
            ),
        )
    }
    fn verify(tx: &Transaction, entries: &[UtxoEntry]) -> Result<(), String> {
        use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
        use kaspa_consensus_core::tx::PopulatedTransaction;
        use kaspa_txscript::{
            caches::Cache, covenants::CovenantsContext, EngineCtx, TxScriptEngine,
        };
        let ptx = PopulatedTransaction::new(tx, entries.to_vec());
        let cov = CovenantsContext::from_tx(&ptx).map_err(|e| e.to_string())?;
        for (i, input) in tx.inputs.iter().enumerate() {
            let cache = Cache::new(10);
            let reused = SigHashReusedValuesUnsync::new();
            let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
                &ptx,
                input,
                i,
                &entries[i],
                EngineCtx::new(&cache)
                    .with_reused(&reused)
                    .with_covenants_ctx(&cov),
                Default::default(),
                input.compute_commit.allowed_script_units(),
            );
            vm.execute().map_err(|e| format!("input {i}: {e}"))?;
        }
        crate::required_fee(tx, entries)?;
        Ok(())
    }

    struct World {
        user: Keypair,
        friend: Keypair,
        miner: Keypair,
        committee: Vec<Keypair>,
        keys: Vec<[u8; 32]>,
        vault: P2pVault,
        vault_utxo: Utxo,
        price: i64,
    }

    /// Mint peer to peer at an agreed price, the way the miner bot would accept it.
    fn minted() -> World {
        let (user, friend, miner) = (key(8), key(9), key(7));
        let committee: Vec<Keypair> = (0..mwatt_covenant::p2p::COMMITTEE)
            .map(|i| key(100 + i as u8))
            .collect();
        let keys: Vec<[u8; 32]> = committee.iter().map(xonly).collect();
        let oracles: Vec<[u8; 32]> = (1..=5).map(|i| xonly(&key(40 + i))).collect();
        let t = offer_template(&miner, &oracles, [9u8; 32]);
        let offer = (
            TransactionOutpoint::new(Hash::from_bytes([3; 32]), 0),
            UtxoEntry::new(
                500 * 100_000_000,
                offer_spk_of(&miner, 2_133, &t),
                5,
                false,
                None,
            ),
        );
        let node_box = (
            TransactionOutpoint::new(Hash::from_bytes([4; 32]), 0),
            UtxoEntry::new(
                2 * 100_000_000,
                mwatt_covenant::regbox::regbox_spk(&committee_hash(&keys)),
                5,
                false,
                None,
            ),
        );
        let price = 4_385_964_912; // KAS $0.0228
        assert!(
            miner_accepts(price, price + price / 200, 10_000),
            "within 1%: the bot signs"
        );
        assert!(
            !miner_accepts(price, price + price / 50, 10_000),
            "2% off: the bot refuses"
        );
        let vault = P2pVault {
            units: 250_000, // 250 M-watt at $0.045 = $11.25, above the $10 minimum
            kwh_micro_usd: 45_000,
            ends_at: 900_000,
            opened_at: 36_000,
            state: STATE_OPEN,
            close_round: 0,
            close_price: 0,
            fee_per_transfer: 5_500_000,
            holder_key: xonly(&user),
            miner_key: xonly(&miner),
            committee_hash: committee_hash(&keys),
            ..Default::default()
        };
        let owed = mwatt_covenant::p2p::owed_at(&vault, price);
        let term_fee = owed / 1000 * 2_133 / 1000;
        let (tx, entries, _) = build_p2p_mint(
            &user,
            &[coin(&user, 1, 1_000)],
            &miner,
            &offer,
            &t,
            2_133,
            &vault,
            price,
            term_fee,
            &node_box,
        )
        .unwrap();
        assert_eq!(verify(&tx, &entries), Ok(()));
        let vault_utxo = at(&tx, 0, None);
        World {
            user,
            friend,
            miner,
            committee,
            keys,
            vault,
            vault_utxo,
            price,
        }
    }

    #[test]
    fn mints_under_10_dollars_are_refused_and_the_user_pays_half_of_settlement() {
        let w = minted();
        // the vault holds the user's half of the settlement fees on top of owed + backing + fee
        let owed = mwatt_covenant::p2p::owed_at(&w.vault, w.price);
        let plan = plan_p2p_mint(&w.vault, w.price, owed / 1000 * 2_133 / 1000);
        assert_eq!(w.vault_utxo.1.amount as i64, plan.vault_kas);
        assert!(plan.vault_kas >= plan.owed + plan.miner_lock + SETTLE_SHARE);
        let small = P2pVault {
            units: 200_000,
            ..w.vault.clone()
        }; // $9
        let t = offer_template(&w.miner, &[[1u8; 32]; 5], [9u8; 32]);
        let offer = (
            TransactionOutpoint::new(Hash::from_bytes([3; 32]), 0),
            UtxoEntry::new(
                100_000_000_000,
                offer_spk_of(&w.miner, 2_133, &t),
                5,
                false,
                None,
            ),
        );
        let nb = (
            TransactionOutpoint::new(Hash::from_bytes([4; 32]), 0),
            UtxoEntry::new(
                200_000_000,
                mwatt_covenant::nodebox::nodebox_spk(&[[1u8; 32]; 5], 3),
                5,
                false,
                None,
            ),
        );
        let e = build_p2p_mint(
            &w.user,
            &[coin(&w.user, 200, 1_000)],
            &w.miner,
            &offer,
            &t,
            2_133,
            &small,
            w.price,
            1,
            &nb,
        );
        assert!(e.unwrap_err().contains("$10"));
    }

    #[test]
    fn mint_send_half_then_both_holders_settle() {
        let w = minted();
        let fb = (
            TransactionOutpoint::new(Hash::from_bytes([5; 32]), 0),
            UtxoEntry::new(
                100_000_000,
                feebox::feebox_spk(&w.vault.miner_key),
                5,
                false,
                None,
            ),
        );
        let (tx, e, theirs, mine) = build_p2p_transfer(
            &w.user,
            &w.vault,
            &w.vault_utxo,
            xonly(&w.friend),
            50_000,
            &[coin(&w.user, 2, 10)],
            &fb,
        )
        .unwrap();
        assert_eq!(verify(&tx, &e), Ok(()));
        let mine = mine.unwrap();
        // term over: nodes sign the end round, prices are collected, each holder settles
        for (i, (v, utxo, who)) in [
            (theirs, at(&tx, 0, None), &w.friend),
            (mine, at(&tx, 1, None), &w.user),
        ]
        .into_iter()
        .enumerate()
        {
            let (v, utxo) = gather(&w, &v, &utxo, v.ends_at, w.price, 40, 30 + 10 * i as u8);
            let (stx, se) = build_p2p_payout(who, &v, &utxo, false).unwrap();
            assert_eq!(verify(&stx, &se), Ok(()));
            assert_eq!(
                stx.outputs[0].script_public_key,
                mwatt_covenant::p2p::p2pk_spk(&xonly(who))
            );
        }
    }

    #[test]
    fn peer_to_peer_trade_is_atomic_and_the_seller_is_protected() {
        let w = minted();
        let fb = (
            TransactionOutpoint::new(Hash::from_bytes([5; 32]), 0),
            UtxoEntry::new(
                100_000_000,
                feebox::feebox_spk(&w.vault.miner_key),
                5,
                false,
                None,
            ),
        );
        let price = 3 * 100_000_000; // 3 KAS for 40 M-watt
        let buyer_coins = [coin(&w.friend, 3, 20)];
        let (tx, e) = trade_propose(
            &w.friend,
            &w.vault,
            &w.vault_utxo,
            40_000,
            price,
            &buyer_coins,
            &fb,
        )
        .unwrap();
        let to = xonly(&w.friend);
        // the proposal survives the file between the two folders
        let blob = borsh::to_vec(&(tx.clone(), e.clone())).unwrap();
        let (tx, e): (Transaction, Vec<UtxoEntry>) = borsh::from_slice(&blob).unwrap();
        let mut proposed = tx.clone();
        proposed.finalize();
        let signed = trade_accept(
            &w.user,
            &w.vault,
            tx.clone(),
            e.clone(),
            to,
            40_000,
            price,
            40_000,
        )
        .unwrap();
        assert_eq!(verify(&signed, &e), Ok(()));
        // same id before and after the seller signs, so the buyer knows where the vault will be
        assert_eq!(proposed.id(), signed.id());
        // the seller refuses: too little KAS, more units than offered, or not their vault
        assert!(trade_accept(
            &w.user,
            &w.vault,
            tx.clone(),
            e.clone(),
            to,
            40_000,
            price + 1,
            40_000
        )
        .is_err());
        assert!(trade_accept(
            &w.user,
            &w.vault,
            tx.clone(),
            e.clone(),
            to,
            40_000,
            price,
            30_000
        )
        .is_err());
        assert!(trade_accept(
            &w.friend,
            &w.vault,
            tx.clone(),
            e.clone(),
            to,
            40_000,
            price,
            40_000
        )
        .is_err());
        // the buyer cannot cut the payment after the seller signs: the signatures break
        let mut cheat = signed.clone();
        let pay_i = cheat.outputs.iter().position(|o| o.value == price).unwrap();
        cheat.outputs[pay_i].value = 1;
        assert!(verify(&cheat, &e).is_err());
    }

    #[test]
    fn mutual_exit_works_and_fits_the_standard_limit() {
        let w = minted();
        let tx = build_p2p_mutual(&w.user, &w.miner, &w.vault, &w.vault_utxo, w.price).unwrap();
        assert_eq!(verify(&tx, &[w.vault_utxo.1.clone()]), Ok(()));
        // compute budget well under 15 signature operations (150)
        assert!(
            tx.inputs[0].compute_commit.allowed_script_units()
                <= kaspa_consensus_core::mass::ScriptUnits(1_500_000)
        );
        assert!(build_p2p_mutual(&w.user, &w.user, &w.vault, &w.vault_utxo, w.price).is_err());
    }

    #[test]
    fn list_then_a_stranger_takes_part_and_the_rest_stays_listed() {
        let w = minted();
        let fb = (
            TransactionOutpoint::new(Hash::from_bytes([5; 32]), 0),
            UtxoEntry::new(
                100_000_000,
                feebox::feebox_spk(&w.vault.miner_key),
                5,
                false,
                None,
            ),
        );
        let ask = 30_000_000; // 0.3 KAS per M-watt
        let (tx, e, listed) = build_p2p_list(
            &w.user,
            &w.vault,
            &w.vault_utxo,
            ask,
            &[coin(&w.user, 140, 10)],
        )
        .unwrap();
        assert_eq!(verify(&tx, &e), Ok(()));
        assert!(build_p2p_list(
            &w.friend,
            &w.vault,
            &w.vault_utxo,
            ask,
            &[coin(&w.friend, 141, 10)]
        )
        .is_err());
        // the friend takes 30 M-watt with no signature from the seller
        let (tx2, e2, theirs, rest) = build_p2p_take(
            &w.friend,
            &listed,
            &at(&tx, 0, None),
            30_000,
            &[coin(&w.friend, 142, 50)],
            &fb,
        )
        .unwrap();
        assert_eq!(verify(&tx2, &e2), Ok(()));
        assert_eq!(theirs.holder_key, xonly(&w.friend));
        assert_eq!(theirs.ask, 0);
        let rest = rest.unwrap();
        assert_eq!(rest.ask, ask);
        assert_eq!(
            tx2.outputs[2].value,
            mwatt_covenant::p2p::take_price(ask, 30_000) as u64
        );
        // both can still settle at term end
        for (i, (v, u, who)) in [
            (theirs, at(&tx2, 0, None), &w.friend),
            (rest, at(&tx2, 1, None), &w.user),
        ]
        .into_iter()
        .enumerate()
        {
            let (v, u) = gather(&w, &v, &u, v.ends_at, w.price, 40, 150 + 10 * i as u8);
            let (stx, se) = build_p2p_payout(who, &v, &u, false).unwrap();
            assert_eq!(verify(&stx, &se), Ok(()));
        }
    }

    #[test]
    fn registry_box_pays_every_node_equally_with_no_keys() {
        let w = minted();
        let rh = w.vault.committee_hash;
        let spk = mwatt_covenant::regbox::regbox_spk(&rh);
        let full = (
            TransactionOutpoint::new(Hash::from_bytes([77; 32]), 0),
            UtxoEntry::new(70_000_000_000, spk.clone(), 5, false, None),
        );
        let (tx, e) = build_regbox_payout(&full, &w.keys, &rh).unwrap();
        assert_eq!(verify(&tx, &e), Ok(()));
        assert_eq!(tx.outputs.len(), 65);
        assert!(required_fee(&tx, &e).unwrap() <= mwatt_covenant::regbox::FEE_MAX as u64);
        // shortchanging one node, paying a stranger, or the wrong registry: refused
        let mut t2 = tx.clone();
        t2.outputs[5] = TransactionOutput::new(
            t2.outputs[5].value - 1,
            t2.outputs[5].script_public_key.clone(),
        );
        assert!(verify(&t2, &e).is_err());
        let mut t3 = tx.clone();
        t3.outputs[9] = TransactionOutput::new(
            t3.outputs[9].value,
            mwatt_covenant::p2p::p2pk_spk(&xonly(&w.friend)),
        );
        assert!(verify(&t3, &e).is_err());
        let mut wrong = w.keys.clone();
        wrong[0] = xonly(&w.friend);
        let (t4, e4) = build_regbox_payout(&full, &wrong, &rh).unwrap();
        assert!(verify(&t4, &e4).is_err());
        // too little in the box for 10 KAS each
        let thin = (full.0, UtxoEntry::new(60_000_000_000, spk, 5, false, None));
        assert!(build_regbox_payout(&thin, &w.keys, &rh).is_err());
    }

    /// Collect `n` node prices for `round` into the vault in batches of 13 (each batch verified).
    fn gather(
        w: &World,
        v: &P2pVault,
        u: &Utxo,
        round: i64,
        price: i64,
        n: usize,
        seed: u8,
    ) -> (P2pVault, Utxo) {
        let reports = committee_reports(&w.committee, round, price, n);
        let (mut v, mut u, mut k) = (v.clone(), u.clone(), seed);
        while v.tally_round != round || v.tally.len() < n {
            let (tx, e, nv) = build_p2p_collect(
                &w.user,
                &v,
                &u,
                &reports,
                &w.keys,
                round,
                &[coin(&w.user, k, 10)],
            )
            .unwrap();
            assert_eq!(verify(&tx, &e), Ok(()));
            u = at(&tx, 0, None);
            v = nv;
            k += 1;
        }
        (v, u)
    }

    #[test]
    fn whole_registry_in_five_batches_then_settle() {
        let w = minted();
        let (v, u) = gather(
            &w,
            &w.vault,
            &w.vault_utxo,
            w.vault.ends_at,
            w.price,
            64,
            40,
        );
        assert_eq!(v.tally.len(), 64);
        let (tx, e) = build_p2p_payout(&w.miner, &v, &u, false).unwrap();
        assert_eq!(verify(&tx, &e), Ok(()));
    }

    #[test]
    fn bots_fall_back_to_late_settle_when_nodes_strike() {
        let w = minted();
        // only 25 of 64 nodes answer: the builder uses the 24-hour path (22+)
        let (v, u) = gather(
            &w,
            &w.vault,
            &w.vault_utxo,
            w.vault.ends_at,
            w.price,
            25,
            50,
        );
        let (tx, e) = build_p2p_payout(&w.user, &v, &u, false).unwrap();
        assert_eq!(
            tx.lock_time,
            (w.vault.ends_at + mwatt_covenant::p2p::FALLBACK_DELAY) as u64
        );
        assert_eq!(verify(&tx, &e), Ok(()));
        // 20 answer: refused with a clear reason, nothing built
        let (v, u) = gather(
            &w,
            &w.vault,
            &w.vault_utxo,
            w.vault.ends_at,
            w.price,
            20,
            60,
        );
        assert!(build_p2p_payout(&w.user, &v, &u, false).is_err());
    }

    #[test]
    fn crash_close_is_challenged_then_closed_for_real_and_paid() {
        let w = minted();
        let dip = w.price * 3; // KAS at a third
        let r1 = w.vault.opened_at + 600;
        let (v, u) = gather(&w, &w.vault, &w.vault_utxo, r1, dip, 33, 70);
        let (tx, e, closing) = build_p2p_close(&w.user, &v, &u, &[coin(&w.user, 80, 10)]).unwrap();
        assert_eq!(verify(&tx, &e), Ok(()));
        // KAS recovers: the miner's bot cancels with a newer round
        let r2 = r1 + 600;
        let (v, u) = gather(&w, &closing, &at(&tx, 0, None), r2, w.price, 33, 90);
        let (tx2, e2, open) =
            build_p2p_challenge(&w.miner, &v, &u, &[coin(&w.miner, 100, 10)]).unwrap();
        assert_eq!(verify(&tx2, &e2), Ok(()));
        // a second, real crash; nobody challenges; after the window it pays out at a fresh tally
        let r3 = r2 + 600;
        let (v, u) = gather(&w, &open, &at(&tx2, 0, None), r3, dip, 33, 110);
        let (tx3, e3, closing2) =
            build_p2p_close(&w.user, &v, &u, &[coin(&w.user, 120, 10)]).unwrap();
        assert_eq!(verify(&tx3, &e3), Ok(()));
        let fin = r3 + mwatt_covenant::p2p::CHALLENGE_WINDOW;
        let (v, u) = gather(&w, &closing2, &at(&tx3, 0, None), fin, dip, 40, 130);
        let (tx4, e4) = build_p2p_payout(&w.miner, &v, &u, true).unwrap();
        assert_eq!(verify(&tx4, &e4), Ok(()));
    }
}
