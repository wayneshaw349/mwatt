//! Node stake: the node's own bond; exit waits 7 days; lying (two prices for one round) sends half to
//! the penalty address (the oracle nodes' fee box).

use kaspa_consensus_core::hashing::sighash::{
    calc_schnorr_signature_hash, SigHashReusedValuesUnsync,
};
use kaspa_consensus_core::hashing::sighash_type::SIG_HASH_ALL;
use kaspa_consensus_core::tx::{
    MutableTransaction, PopulatedTransaction, ScriptPublicKey, Transaction, TransactionInput,
    TransactionOutpoint, TransactionOutput, UtxoEntry,
};
use kaspa_txscript::caches::Cache;
use kaspa_txscript::{pay_to_script_hash_signature_script, EngineCtx, TxScriptEngine};
use mwatt_covenant::p2p::{node_message, p2pk_spk};
use mwatt_covenant::stake::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const STAKE: u64 = MIN_STAKE;

/// Penalty address: the oracle nodes' fee box (any fixed script works; burn_spk() also does).
fn nodebox() -> ScriptPublicKey {
    p2pk_spk(&[0x7f; 32])
}

fn kp(b: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
}
fn x(k: &Keypair) -> [u8; 32] {
    k.x_only_public_key().0.serialize()
}
fn node() -> Keypair {
    kp(61)
}
fn other() -> Keypair {
    kp(62)
}
fn nsig(k: &Keypair, round: i64, price: i64) -> [u8; 64] {
    Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(node_message(round, price)), k)
        .serialize()
}

enum Push {
    /// Path pushes that need the node's transaction signature (built with the signer).
    Signed(fn(&[u8]) -> Vec<u8>, Keypair),
    Raw(Vec<u8>),
}

fn spend(
    state: i64,
    push: Push,
    outputs: Vec<TransactionOutput>,
    sequence: u64,
) -> Result<(), String> {
    let key = x(&node());
    let utxo = UtxoEntry::new(STAKE, stake_spk(&key, state, &nodebox()), 0, false, None);
    let mut input = TransactionInput::new(
        TransactionOutpoint::new(Default::default(), 0),
        vec![],
        sequence,
        4,
    );
    let pushes = match push {
        Push::Raw(p) => p,
        Push::Signed(f, signer) => {
            let tx0 = Transaction::new(
                1,
                vec![input.clone()],
                outputs.clone(),
                0,
                Default::default(),
                0,
                vec![],
            );
            let mtx = MutableTransaction::with_entries(tx0, vec![utxo.clone()]);
            let reused = SigHashReusedValuesUnsync::new();
            let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), 0, SIG_HASH_ALL, &reused);
            let mut s = Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), &signer)
                .serialize()
                .to_vec();
            s.push(SIG_HASH_ALL.to_u8());
            f(&s)
        }
    };
    input.signature_script =
        pay_to_script_hash_signature_script(stake_redeem(&key, state, &nodebox()), pushes).unwrap();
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
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
        &ptx,
        &input,
        0,
        &utxo,
        EngineCtx::new(&cache).with_reused(&reused),
        Default::default(),
        mwatt_covenant::exec::limit(&input),
    );
    vm.execute().map_err(|e| e.to_string())
}

fn to(spk: ScriptPublicKey, v: u64) -> TransactionOutput {
    TransactionOutput::new(v, spk)
}

#[test]
fn node_starts_to_exit() {
    let out = vec![to(stake_spk(&x(&node()), STATE_EXITING, &nodebox()), STAKE)];
    assert_eq!(
        spend(STATE_ACTIVE, Push::Signed(exit_pushes, node()), out, 0),
        Ok(())
    );
}

#[test]
fn only_the_node_can_start_its_exit() {
    let out = vec![to(stake_spk(&x(&node()), STATE_EXITING, &nodebox()), STAKE)];
    assert!(spend(STATE_ACTIVE, Push::Signed(exit_pushes, other()), out, 0).is_err());
}

#[test]
fn exit_must_keep_the_whole_stake_in_place() {
    let out = vec![
        to(stake_spk(&x(&node()), STATE_EXITING, &nodebox()), STAKE - 1),
        to(p2pk_spk(&x(&node())), 1),
    ];
    assert!(spend(STATE_ACTIVE, Push::Signed(exit_pushes, node()), out, 0).is_err());
    let out = vec![to(p2pk_spk(&x(&node())), STAKE)];
    assert!(spend(STATE_ACTIVE, Push::Signed(exit_pushes, node()), out, 0).is_err());
}

#[test]
fn an_active_stake_cannot_be_withdrawn() {
    let out = vec![to(p2pk_spk(&x(&node())), STAKE)];
    assert!(spend(
        STATE_ACTIVE,
        Push::Signed(withdraw_pushes, node()),
        out,
        EXIT_DELAY as u64
    )
    .is_err());
}

#[test]
fn withdraw_waits_seven_days() {
    let out = vec![to(p2pk_spk(&x(&node())), STAKE)];
    assert!(spend(
        STATE_EXITING,
        Push::Signed(withdraw_pushes, node()),
        out.clone(),
        EXIT_DELAY as u64 - 1
    )
    .is_err());
    assert_eq!(
        spend(
            STATE_EXITING,
            Push::Signed(withdraw_pushes, node()),
            out,
            EXIT_DELAY as u64
        ),
        Ok(())
    );
}

#[test]
fn two_prices_for_one_round_send_half_to_the_honest_nodes() {
    let (r, pa, pb) = (864_000, 4_300_000_000, 4_400_000_000);
    let p = slash_pushes(pa, &nsig(&node(), r, pa), pb, &nsig(&node(), r, pb), r);
    let out = vec![
        to(p2pk_spk(&x(&other())), STAKE / 2),
        to(nodebox(), STAKE / 2),
    ];
    assert_eq!(
        spend(STATE_ACTIVE, Push::Raw(p.clone()), out.clone(), 0),
        Ok(())
    );
    // an exiting node can still be caught
    assert_eq!(spend(STATE_EXITING, Push::Raw(p), out, 0), Ok(()));
}

#[test]
fn slash_needs_two_different_prices_from_this_node() {
    let (r, pa, pb) = (864_000, 4_300_000_000, 4_400_000_000);
    let out = vec![
        to(p2pk_spk(&x(&other())), STAKE / 2),
        to(nodebox(), STAKE / 2),
    ];
    // same price twice: no lie
    let same = slash_pushes(pa, &nsig(&node(), r, pa), pa, &nsig(&node(), r, pa), r);
    assert!(spend(STATE_ACTIVE, Push::Raw(same), out.clone(), 0).is_err());
    // different rounds: no lie
    let rounds = slash_pushes(pa, &nsig(&node(), r, pa), pb, &nsig(&node(), r + 1, pb), r);
    assert!(spend(STATE_ACTIVE, Push::Raw(rounds), out.clone(), 0).is_err());
    // another node's signature
    let forged = slash_pushes(pa, &nsig(&node(), r, pa), pb, &nsig(&other(), r, pb), r);
    assert!(spend(STATE_ACTIVE, Push::Raw(forged), out, 0).is_err());
}

#[test]
fn slash_must_pay_the_nodes_at_least_half() {
    let (r, pa, pb) = (864_000, 4_300_000_000, 4_400_000_000);
    let p = slash_pushes(pa, &nsig(&node(), r, pa), pb, &nsig(&node(), r, pb), r);
    let out = vec![
        to(p2pk_spk(&x(&other())), STAKE / 2 + 1),
        to(nodebox(), STAKE / 2 - 1),
    ];
    assert!(spend(STATE_ACTIVE, Push::Raw(p.clone()), out, 0).is_err());
    let out = vec![
        to(p2pk_spk(&x(&other())), STAKE / 2),
        to(p2pk_spk(&x(&node())), STAKE / 2),
    ];
    assert!(spend(STATE_ACTIVE, Push::Raw(p), out, 0).is_err());
}

#[test]
fn penalty_cannot_be_redirected_to_the_burn_key_or_anyone_else() {
    let (r, pa, pb) = (864_000, 4_300_000_000, 4_400_000_000);
    let p = slash_pushes(pa, &nsig(&node(), r, pa), pb, &nsig(&node(), r, pb), r);
    let out = vec![
        to(p2pk_spk(&x(&other())), STAKE / 2),
        to(burn_spk(), STAKE / 2),
    ];
    assert!(spend(STATE_ACTIVE, Push::Raw(p), out, 0).is_err());
}
