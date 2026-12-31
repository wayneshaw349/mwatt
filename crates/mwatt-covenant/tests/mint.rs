//! Mint a vault and its M-watt in one transaction; the wallet check proves total supply.

use kaspa_consensus_core::tx::{
    CovenantBinding, GenesisCovenantGroup, ScriptPublicKey, TransactionInput, TransactionOutpoint,
};
use kaspa_hashes::Hash;
use mwatt_covenant::mint::*;
use mwatt_covenant::multi::{vault_spk, MultiVaultTerms};
use mwatt_covenant::token::{redeem_len, token_redeem_with, TokenTerms, KIND_KEY};

fn terms() -> MultiVaultTerms {
    MultiVaultTerms {
        kwh_micro_usd: 45_000,
        ends_at: 87_400,
        miner_spk: ScriptPublicKey::from_vec(0, vec![0x51]),
        fee_max: 10_000,
        oracle_keys: vec![[1u8; 32], [2u8; 32], [3u8; 32]],
        oracle_threshold: 2,
        opened_at: 1_000,
        beacon_id: [9u8; 32],
        term_fee: 0,
    }
}
fn tt() -> TokenTerms {
    TokenTerms {
        miner_key: [4u8; 32],
        fee_per_transfer: 30,
    }
}
fn allocs() -> Vec<Allocation> {
    vec![
        Allocation {
            owner: [0xA1; 32],
            units: 30_000,
            kind: KIND_KEY,
        },
        Allocation {
            owner: [0xB2; 32],
            units: 70_000,
            kind: KIND_KEY,
        },
    ]
}
fn redeems(a: &[Allocation]) -> Vec<Vec<u8>> {
    a.iter()
        .map(|x| token_redeem_with(&x.owner, x.units, x.kind, &tt()))
        .collect()
}
fn funding() -> Vec<TransactionInput> {
    vec![TransactionInput::new(
        TransactionOutpoint::new(Hash::from_bytes([0x77; 32]), 3),
        vec![],
        0,
        1,
    )]
}

#[test]
fn honest_mint_proves_total_supply() {
    let (tx, t) = build_mint(
        funding(),
        30_000_000_000,
        &terms(),
        &allocs(),
        &tt(),
        vec![],
        None,
    );
    let proof = verify_mint(&tx, &terms(), &redeems(&allocs()), None).unwrap();
    assert_eq!(proof.token_id, t);
    assert_eq!(proof.total_units, 100_000);
    // The token outputs really carry T (as the consensus rules computed it).
    assert_eq!(tx.outputs[1].covenant.unwrap().covenant_id.as_bytes(), t);
}

#[test]
fn a_hidden_extra_token_is_caught() {
    let (mut tx, _) = build_mint(
        funding(),
        30_000_000_000,
        &terms(),
        &allocs(),
        &tt(),
        vec![],
        None,
    );
    // Sneak a third token output under the same id.
    let mut extra = tx.outputs[1].clone();
    extra.script_public_key = kaspa_txscript::pay_to_script_hash_script(&token_redeem_with(
        &[0xCC; 32],
        50_000,
        KIND_KEY,
        &tt(),
    ));
    tx.outputs.push(extra);
    let mut r = redeems(&allocs());
    r.push(token_redeem_with(&[0xCC; 32], 50_000, KIND_KEY, &tt()));
    assert!(verify_mint(&tx, &terms(), &r, None).is_err());
}

#[test]
fn vault_claiming_fewer_units_than_minted_is_caught() {
    let (mut tx, t) = build_mint(
        funding(),
        30_000_000_000,
        &terms(),
        &allocs(),
        &tt(),
        vec![],
        None,
    );
    // A consistent-looking vault genesis, but its header says 50,000 while 100,000 were minted.
    tx.outputs[0].script_public_key = vault_spk(&t, 50_000, &terms(), redeem_len());
    tx.outputs[0].covenant = None;
    tx.populate_genesis_covenants(&[GenesisCovenantGroup::new(0, vec![0])])
        .unwrap();
    assert!(verify_mint(&tx, &terms(), &redeems(&allocs()), None).is_err());
}

#[test]
fn shown_scripts_must_match_the_outputs() {
    let (tx, _) = build_mint(
        funding(),
        30_000_000_000,
        &terms(),
        &allocs(),
        &tt(),
        vec![],
        None,
    );
    let mut r = redeems(&allocs());
    r[0] = token_redeem_with(&[0xA1; 32], 3_000, KIND_KEY, &tt());
    assert!(verify_mint(&tx, &terms(), &r, None).is_err());
}

#[test]
fn tokens_that_are_not_a_fresh_genesis_are_refused() {
    let (mut tx, _) = build_mint(
        funding(),
        30_000_000_000,
        &terms(),
        &allocs(),
        &tt(),
        vec![],
        None,
    );
    for i in 1..=2 {
        tx.outputs[i].covenant = Some(CovenantBinding::new(0, Hash::from_bytes([0x55; 32])));
    }
    assert!(verify_mint(&tx, &terms(), &redeems(&allocs()), None).is_err());
}
