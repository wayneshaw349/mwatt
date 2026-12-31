//! The usage fee counts only what is transferred: each output owner's gain. Merges and splits
//! cannot hide a transfer.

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
use kaspa_txscript::{pay_to_script_hash_signature_script, EngineCtx, TxScriptEngine};
use mwatt_covenant::feebox::{deposit_pushes, feebox_redeem, feebox_spk};
use mwatt_covenant::token::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const T_ID: [u8; 32] = [7u8; 32];
const BOX: u64 = 300_000_000;

fn key(b: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
}
fn xonly(k: &Keypair) -> [u8; 32] {
    k.x_only_public_key().0.serialize()
}
fn terms() -> TokenTerms {
    TokenTerms {
        miner_key: xonly(&key(9)),
        fee_per_transfer: 216_000_000,
    }
}

/// Inputs: (signer, units). Outputs: (owner, units), 1 or 2. Pays `fee` into the fee box.
fn run(ins: &[(&Keypair, i64)], outs: &[([u8; 32], i64)], fee: u64) -> Result<(), String> {
    let t = terms();
    let mut utxos: Vec<UtxoEntry> = ins
        .iter()
        .map(|(k, u)| {
            UtxoEntry::new(
                1000,
                token_spk_with(&xonly(k), *u, KIND_KEY, &t),
                0,
                false,
                Some(Hash::from_bytes(T_ID)),
            )
        })
        .collect();
    utxos.push(UtxoEntry::new(
        BOX,
        feebox_spk(&t.miner_key),
        0,
        false,
        None,
    ));
    let mut outputs: Vec<TransactionOutput> = outs
        .iter()
        .map(|(o, u)| {
            let mut x = TransactionOutput::new(400, token_spk_with(o, *u, KIND_KEY, &t));
            x.covenant = Some(CovenantBinding::new(0, Hash::from_bytes(T_ID)));
            x
        })
        .collect();
    outputs.push(TransactionOutput::new(BOX + fee, feebox_spk(&t.miner_key)));
    let n = utxos.len();
    let mut inputs: Vec<TransactionInput> = (0..n)
        .map(|i| {
            TransactionInput::new(
                TransactionOutpoint::new(Default::default(), i as u32),
                vec![],
                0,
                1,
            )
        })
        .collect();
    inputs[n - 1].signature_script =
        pay_to_script_hash_signature_script(feebox_redeem(&t.miner_key), deposit_pushes()).unwrap();
    let tx0 = Transaction::new(
        1,
        inputs.clone(),
        outputs.clone(),
        0,
        Default::default(),
        0,
        vec![],
    );
    let mtx = MutableTransaction::with_entries(tx0, utxos.clone());
    let reused = SigHashReusedValuesUnsync::new();
    let a = (&outs[0].0, outs[0].1, KIND_KEY);
    let b = outs.get(1).map(|o| (&o.0, o.1, KIND_KEY));
    for (i, (k, u)) in ins.iter().enumerate() {
        let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), i, SIG_HASH_ALL, &reused);
        let mut s = Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), k)
            .serialize()
            .to_vec();
        s.push(SIG_HASH_ALL.to_u8());
        inputs[i].signature_script = pay_to_script_hash_signature_script(
            token_redeem_with(&xonly(k), *u, KIND_KEY, &t),
            transfer_pushes(&s, a, b),
        )
        .unwrap();
    }
    let tx = Transaction::new(1, inputs.clone(), outputs, 0, Default::default(), 0, vec![]);
    let ptx = PopulatedTransaction::new(&tx, utxos.clone());
    let cov = CovenantsContext::from_tx(&ptx).map_err(|e| e.to_string())?;
    for i in 0..n {
        let cache = Cache::new(10);
        let reused = SigHashReusedValuesUnsync::new();
        let ctx = EngineCtx::new(&cache)
            .with_reused(&reused)
            .with_covenants_ctx(&cov);
        TxScriptEngine::from_transaction_input_with_script_units_limit(
            &ptx,
            &inputs[i],
            i,
            &utxos[i],
            ctx,
            Default::default(),
            mwatt_covenant::exec::limit(&inputs[i]),
        )
        .execute()
        .map_err(|e| format!("input {i}: {e}"))?;
    }
    Ok(())
}

const TENTH: u64 = 21_600_000;

#[test]
fn splitting_your_own_coin_is_free() {
    let a = key(1);
    assert_eq!(
        run(
            &[(&a, 500_000)],
            &[(xonly(&a), 300_000), (xonly(&a), 200_000)],
            0
        ),
        Ok(())
    );
}

#[test]
fn merging_someone_elses_coin_into_yours_is_charged() {
    let (a, b) = (key(1), key(2));
    // Alice (300) and Bob (250) merge everything to Alice: Alice gained Bob's 250 -> three tenths.
    assert!(run(&[(&a, 300_000), (&b, 250_000)], &[(xonly(&a), 550_000)], 0).is_err());
    assert!(run(
        &[(&a, 300_000), (&b, 250_000)],
        &[(xonly(&a), 550_000)],
        2 * TENTH
    )
    .is_err());
    assert_eq!(
        run(
            &[(&a, 300_000), (&b, 250_000)],
            &[(xonly(&a), 550_000)],
            3 * TENTH
        ),
        Ok(())
    );
}

#[test]
fn splitting_a_merge_across_two_outputs_to_yourself_is_still_charged() {
    let (a, b) = (key(1), key(2));
    // Both outputs to Alice, each smaller than her own input: they still count together.
    assert!(run(
        &[(&a, 300_000), (&b, 250_000)],
        &[(xonly(&a), 275_000), (xonly(&a), 275_000)],
        0
    )
    .is_err());
    assert_eq!(
        run(
            &[(&a, 300_000), (&b, 250_000)],
            &[(xonly(&a), 275_000), (xonly(&a), 275_000)],
            3 * TENTH
        ),
        Ok(())
    );
}

#[test]
fn sending_to_a_new_owner_counts_only_what_they_receive() {
    let (a, c) = (key(1), key(3));
    // Alice holds 900, sends 150 to Carol, 750 back: two tenths.
    assert!(run(
        &[(&a, 900_000)],
        &[(xonly(&c), 150_000), (xonly(&a), 750_000)],
        TENTH
    )
    .is_err());
    assert_eq!(
        run(
            &[(&a, 900_000)],
            &[(xonly(&c), 150_000), (xonly(&a), 750_000)],
            2 * TENTH
        ),
        Ok(())
    );
}
