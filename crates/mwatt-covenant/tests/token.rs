//! M-watt token transfers (KIP-20 covenant ids) on rusty-kaspa's script engine.

use kaspa_consensus_core::hashing::sighash::{
    calc_schnorr_signature_hash, SigHashReusedValuesUnsync,
};
use kaspa_consensus_core::hashing::sighash_type::SIG_HASH_ALL;
use kaspa_consensus_core::tx::{
    CovenantBinding, MutableTransaction, PopulatedTransaction, Transaction, TransactionInput,
    TransactionOutpoint, TransactionOutput, UtxoEntry,
};
use kaspa_hashes::Hash;
use kaspa_txscript::caches::Cache;
use kaspa_txscript::covenants::CovenantsContext;
use kaspa_txscript::{
    pay_to_script_hash_script, pay_to_script_hash_signature_script, EngineCtx, TxScriptEngine,
};
use mwatt_covenant::token::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const MWATT_ID: [u8; 32] = [7u8; 32];

fn key(b: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
}
fn xonly(k: &Keypair) -> [u8; 32] {
    k.x_only_public_key().0.serialize()
}

struct Out {
    owner: [u8; 32],
    units: i64,
    id: [u8; 32],
    auth: u16,
}
fn out(owner: [u8; 32], units: i64) -> Out {
    Out {
        owner,
        units,
        id: MWATT_ID,
        auth: 0,
    }
}

/// Spend a token UTXO (owner `from`, `units_in`) into `outs`, signed by `signer`.
fn transfer(
    from: &Keypair,
    units_in: i64,
    signer: &Keypair,
    outs: Vec<Out>,
    claim: (usize, Option<(usize, i64)>),
) -> Result<(), String> {
    let owner_in = xonly(from);
    let redeem = token_redeem(&owner_in, units_in);
    let utxo = UtxoEntry::new(
        1000,
        pay_to_script_hash_script(&redeem),
        0,
        false,
        Some(Hash::from_bytes(MWATT_ID)),
    );
    let outputs: Vec<TransactionOutput> = outs
        .iter()
        .map(|o| {
            let mut t = TransactionOutput::new(400, token_spk(&o.owner, o.units));
            t.covenant = Some(CovenantBinding::new(o.auth, Hash::from_bytes(o.id)));
            t
        })
        .collect();
    // What the signature script claims (which may differ from the real outputs in attack tests).
    let a = &outs[claim.0];
    let b = claim.1.map(|(i, u)| (&outs[i].owner, u));
    let build = |sig: &[u8]| {
        pay_to_script_hash_signature_script(
            redeem.clone(),
            transfer_pushes(sig, (&a.owner, a.units), b),
        )
        .unwrap()
    };

    // Sign: the sighash does not cover signature scripts, so sign with an empty one first.
    let input = TransactionInput::new(
        TransactionOutpoint::new(Default::default(), 0),
        vec![],
        0,
        1,
    );
    let tx = Transaction::new(
        1,
        vec![input],
        outputs.clone(),
        0,
        Default::default(),
        0,
        vec![],
    );
    let reused = SigHashReusedValuesUnsync::new();
    let mtx = MutableTransaction::with_entries(tx.clone(), vec![utxo.clone()]);
    let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), 0, SIG_HASH_ALL, &reused);
    let sig =
        Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), signer);
    let mut sigb = sig.serialize().to_vec();
    sigb.push(SIG_HASH_ALL.to_u8());

    let input = TransactionInput::new(
        TransactionOutpoint::new(Default::default(), 0),
        build(&sigb),
        0,
        1,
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
    let ctx = EngineCtx::new(&cache)
        .with_reused(&reused)
        .with_covenants_ctx(&cov);
    TxScriptEngine::from_transaction_input(&ptx, &input, 0, &utxo, ctx, Default::default())
        .execute()
        .map_err(|e| e.to_string())
}

#[test]
fn send_with_change_conserves_units() {
    let (alice, bob) = (key(1), key(2));
    // Alice holds 100 M-watt, sends 30 to Bob and keeps 70.
    let r = transfer(
        &alice,
        100,
        &alice,
        vec![out(xonly(&bob), 30), out(xonly(&alice), 70)],
        (0, Some((1, 70))),
    );
    assert_eq!(r, Ok(()));
}

#[test]
fn send_everything_to_one_person() {
    let (alice, bob) = (key(1), key(2));
    assert_eq!(
        transfer(&alice, 100, &alice, vec![out(xonly(&bob), 100)], (0, None)),
        Ok(())
    );
}

#[test]
fn cannot_create_units_out_of_thin_air() {
    let (alice, bob) = (key(1), key(2));
    // 100 in, 130 out.
    assert!(transfer(
        &alice,
        100,
        &alice,
        vec![out(xonly(&bob), 60), out(xonly(&alice), 70)],
        (0, Some((1, 70)))
    )
    .is_err());
}

#[test]
fn only_the_owner_can_send() {
    let (alice, bob, mallory) = (key(1), key(2), key(3));
    assert!(transfer(
        &alice,
        100,
        &mallory,
        vec![out(xonly(&bob), 100)],
        (0, None)
    )
    .is_err());
}

#[test]
fn outputs_must_stay_m_watt_with_the_same_rules() {
    let (alice, bob) = (key(1), key(2));
    // Output carries a different covenant id: refused (by covenant-id validation before the script
    // even runs, and by the script's own output-count check).
    let mut o = out(xonly(&bob), 100);
    o.id = [9u8; 32];
    assert!(transfer(&alice, 100, &alice, vec![o], (0, None)).is_err());
    let r = transfer(&alice, 100, &alice, vec![out(xonly(&bob), 100)], (0, None));
    assert_eq!(r, Ok(()));
}

#[test]
fn no_extra_hidden_m_watt_outputs() {
    let (alice, bob, mallory) = (key(1), key(2), key(3));
    // Claims one output of 100, but slips in a second M-watt output for Mallory.
    assert!(transfer(
        &alice,
        100,
        &alice,
        vec![out(xonly(&bob), 100), out(xonly(&mallory), 50)],
        (0, None)
    )
    .is_err());
}

#[test]
fn zero_unit_outputs_are_refused() {
    let (alice, bob) = (key(1), key(2));
    assert!(transfer(
        &alice,
        100,
        &alice,
        vec![out(xonly(&bob), 100), out(xonly(&alice), 0)],
        (0, Some((1, 0)))
    )
    .is_err());
}
