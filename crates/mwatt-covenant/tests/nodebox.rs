//! The oracle nodes' fee box: anyone deposits, 3 of 5 operators withdraw, a box always stays.
//! And a mint with a term fee must pay the nodes their 8%.

use kaspa_consensus_core::hashing::sighash::{
    calc_schnorr_signature_hash, SigHashReusedValuesUnsync,
};
use kaspa_consensus_core::hashing::sighash_type::SIG_HASH_ALL;
use kaspa_consensus_core::tx::{
    MutableTransaction, PopulatedTransaction, ScriptPublicKey, Transaction, TransactionInput,
    TransactionOutpoint, TransactionOutput, UtxoEntry,
};
use kaspa_hashes::Hash;
use kaspa_txscript::caches::Cache;
use kaspa_txscript::{pay_to_script_hash_signature_script, EngineCtx, TxScriptEngine};
use mwatt_covenant::mint::{build_mint, verify_mint, Allocation, NodeBoxDeposit};
use mwatt_covenant::multi::MultiVaultTerms;
use mwatt_covenant::nodebox::*;
use mwatt_covenant::token::{token_redeem_with, TokenTerms, KIND_KEY};
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const KAS: u64 = 100_000_000;

fn key(b: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
}
fn ops() -> Vec<Keypair> {
    (1..=5).map(|i| key(60 + i)).collect()
}
fn keys() -> Vec<[u8; 32]> {
    ops()
        .iter()
        .map(|k| k.x_only_public_key().0.serialize())
        .collect()
}
fn plain(tag: u8) -> ScriptPublicKey {
    ScriptPublicKey::from_vec(0, vec![0x51, tag])
}
fn boxed(v: u64) -> TransactionOutput {
    TransactionOutput::new(v, nodebox_spk(&keys(), 3))
}

/// Spend a node box holding `held` as the last of 2 inputs. `signers` = Some(list) withdraws.
fn spend(
    held: u64,
    outputs: Vec<TransactionOutput>,
    signers: Option<&[usize]>,
) -> Result<(), String> {
    let utxos = vec![
        UtxoEntry::new(5 * KAS, plain(1), 0, false, None),
        UtxoEntry::new(held, nodebox_spk(&keys(), 3), 0, false, None),
    ];
    let mut inputs: Vec<TransactionInput> = (0..2)
        .map(|i| {
            TransactionInput::new(
                TransactionOutpoint::new(Default::default(), i),
                vec![],
                0,
                1,
            )
        })
        .collect();
    let tx0 = Transaction::new(
        1,
        inputs.clone(),
        outputs.clone(),
        0,
        Default::default(),
        0,
        vec![],
    );
    let pushes = match signers {
        None => deposit_pushes(),
        Some(who) => {
            let mtx = MutableTransaction::with_entries(tx0, utxos.clone());
            let reused = SigHashReusedValuesUnsync::new();
            let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), 1, SIG_HASH_ALL, &reused);
            let o = ops();
            let slots: Vec<Option<Vec<u8>>> = (0..5)
                .map(|i| {
                    who.contains(&i).then(|| {
                        let mut s = Secp256k1::new()
                            .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), &o[i])
                            .serialize()
                            .to_vec();
                        s.push(SIG_HASH_ALL.to_u8());
                        s
                    })
                })
                .collect();
            withdraw_pushes(&slots)
        }
    };
    inputs[1].signature_script =
        pay_to_script_hash_signature_script(nodebox_redeem(&keys(), 3), pushes).unwrap();
    let tx = Transaction::new(1, inputs.clone(), outputs, 0, Default::default(), 0, vec![]);
    let ptx = PopulatedTransaction::new(&tx, utxos.clone());
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    let i = &tx.inputs[1];
    TxScriptEngine::from_transaction_input_with_script_units_limit(
        &ptx,
        i,
        1,
        &utxos[1],
        EngineCtx::new(&cache).with_reused(&reused),
        Default::default(),
        mwatt_covenant::exec::limit(i),
    )
    .execute()
    .map_err(|e| e.to_string())
}

#[test]
fn anyone_deposits_but_cannot_take() {
    assert_eq!(
        spend(
            3 * KAS,
            vec![TransactionOutput::new(KAS, plain(2)), boxed(4 * KAS)],
            None
        ),
        Ok(())
    );
    assert!(spend(
        3 * KAS,
        vec![TransactionOutput::new(KAS, plain(2)), boxed(3 * KAS - 1)],
        None
    )
    .is_err());
}

#[test]
fn three_operators_withdraw_two_cannot() {
    let out = || vec![TransactionOutput::new(9 * KAS, plain(3)), boxed(KAS)];
    assert_eq!(spend(10 * KAS, out(), Some(&[0, 2, 4])), Ok(()));
    assert!(spend(10 * KAS, out(), Some(&[0, 1])).is_err());
    // Even three must leave a box with at least 1 KAS.
    assert!(spend(
        10 * KAS,
        vec![
            TransactionOutput::new(10 * KAS - 1, plain(3)),
            boxed(KAS - 1)
        ],
        Some(&[0, 1, 2])
    )
    .is_err());
}

fn vault_terms(term_fee: i64) -> MultiVaultTerms {
    MultiVaultTerms {
        kwh_micro_usd: 45_000,
        ends_at: 87_400,
        miner_spk: plain(9),
        fee_max: 10_000,
        oracle_keys: keys(),
        oracle_threshold: 3,
        opened_at: 1_000,
        beacon_id: [9u8; 32],
        term_fee,
    }
}

#[test]
fn a_mint_with_a_term_fee_must_pay_the_nodes() {
    let tt = TokenTerms {
        miner_key: [4u8; 32],
        fee_per_transfer: 0,
    };
    let alloc = [Allocation {
        owner: [0xA1; 32],
        units: 100_000,
        kind: KIND_KEY,
    }];
    let redeems = vec![token_redeem_with(&[0xA1; 32], 100_000, KIND_KEY, &tt)];
    let terms = vault_terms(54_000_000); // 0.54 KAS term fee -> nodes 0.0432 KAS
    let funding = || {
        vec![TransactionInput::new(
            TransactionOutpoint::new(Hash::from_bytes([7; 32]), 0),
            vec![],
            0,
            1,
        )]
    };
    let nb = || NodeBoxDeposit {
        input: TransactionInput::new(
            TransactionOutpoint::new(Hash::from_bytes([8; 32]), 0),
            vec![],
            0,
            1,
        ),
        amount: 2 * KAS,
    };
    let (tx, _) = build_mint(
        funding(),
        270 * KAS,
        &terms,
        &alloc,
        &tt,
        vec![],
        Some(nb()),
    );
    assert_eq!(
        verify_mint(&tx, &terms, &redeems, Some(2 * KAS)).map(|p| p.total_units),
        Ok(100_000)
    );
    assert_eq!(tx.outputs.last().unwrap().value, 2 * KAS + 4_320_000);
    // Without the node box deposit, the check refuses.
    let (tx2, _) = build_mint(funding(), 270 * KAS, &terms, &alloc, &tt, vec![], None);
    assert!(verify_mint(&tx2, &terms, &redeems, Some(2 * KAS)).is_err());
    // Short-changing the nodes is caught.
    let mut tx3 = tx.clone();
    let last = tx3.outputs.len() - 1;
    tx3.outputs[last].value -= 1;
    assert!(verify_mint(&tx3, &terms, &redeems, Some(2 * KAS)).is_err());
}
