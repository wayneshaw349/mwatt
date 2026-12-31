//! The miner's fee box: anyone may top it up, only the miner may withdraw, and a box always stays.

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
use mwatt_covenant::feebox::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const KAS: u64 = 100_000_000;

fn key(b: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
}
fn xonly(k: &Keypair) -> [u8; 32] {
    k.x_only_public_key().0.serialize()
}
fn plain(tag: u8) -> ScriptPublicKey {
    ScriptPublicKey::from_vec(0, vec![0x51, tag])
}

/// Spend a fee box holding `held` (input `box_at` of 2 inputs) with the given outputs.
/// `signer` = Some(key) withdraws, None deposits.
fn spend(
    held: u64,
    box_at: usize,
    outputs: Vec<TransactionOutput>,
    signer: Option<Keypair>,
) -> Result<(), String> {
    let miner = xonly(&key(9));
    let box_utxo = UtxoEntry::new(held, feebox_spk(&miner), 0, false, None);
    let other = UtxoEntry::new(5 * KAS, plain(1), 0, false, None);
    let entries = if box_at == 0 {
        vec![box_utxo.clone(), other]
    } else {
        vec![other, box_utxo.clone()]
    };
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
    let pushes = match &signer {
        None => deposit_pushes(),
        Some(k) => {
            let mtx = MutableTransaction::with_entries(tx0, entries.clone());
            let reused = SigHashReusedValuesUnsync::new();
            let h =
                calc_schnorr_signature_hash(&mtx.as_verifiable(), box_at, SIG_HASH_ALL, &reused);
            let mut s = Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), k)
                .serialize()
                .to_vec();
            s.push(SIG_HASH_ALL.to_u8());
            withdraw_pushes(&s)
        }
    };
    inputs[box_at].signature_script =
        pay_to_script_hash_signature_script(feebox_redeem(&miner), pushes).unwrap();
    let tx = Transaction::new(1, inputs.clone(), outputs, 0, Default::default(), 0, vec![]);
    let ptx = PopulatedTransaction::new(&tx, entries.clone());
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    let i = &tx.inputs[box_at];
    TxScriptEngine::from_transaction_input_with_script_units_limit(
        &ptx,
        i,
        box_at,
        &entries[box_at],
        EngineCtx::new(&cache).with_reused(&reused),
        Default::default(),
        mwatt_covenant::exec::limit(i),
    )
    .execute()
    .map_err(|e| e.to_string())
}

fn boxed(amount: u64) -> TransactionOutput {
    TransactionOutput::new(amount, feebox_spk(&xonly(&key(9))))
}

#[test]
fn anyone_can_top_it_up() {
    assert_eq!(
        spend(
            3 * KAS,
            1,
            vec![TransactionOutput::new(KAS, plain(2)), boxed(5 * KAS)],
            None
        ),
        Ok(())
    );
}

#[test]
fn a_deposit_cannot_take_kas_out() {
    assert!(spend(
        3 * KAS,
        1,
        vec![TransactionOutput::new(KAS, plain(2)), boxed(3 * KAS - 1)],
        None
    )
    .is_err());
    // Not the last input, or not recreated as the last output.
    assert!(spend(3 * KAS, 0, vec![boxed(5 * KAS)], None).is_err());
    assert!(spend(
        3 * KAS,
        1,
        vec![boxed(5 * KAS), TransactionOutput::new(KAS, plain(2))],
        None
    )
    .is_err());
}

#[test]
fn the_miner_withdraws_but_a_box_stays() {
    let m = key(9);
    // Take 9 KAS out of 10, leaving the 1 KAS minimum in a box.
    assert_eq!(
        spend(
            10 * KAS,
            0,
            vec![TransactionOutput::new(9 * KAS, plain(3)), boxed(KAS)],
            Some(m)
        ),
        Ok(())
    );
    // Emptying the box entirely is refused, so holders can always pay their fee.
    assert!(spend(
        10 * KAS,
        0,
        vec![
            TransactionOutput::new(10 * KAS - 1, plain(3)),
            boxed(KAS - 1)
        ],
        Some(m)
    )
    .is_err());
}

#[test]
fn nobody_else_can_withdraw() {
    assert!(spend(
        10 * KAS,
        0,
        vec![TransactionOutput::new(9 * KAS, plain(3)), boxed(KAS)],
        Some(key(4))
    )
    .is_err());
}
