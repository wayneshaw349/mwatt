//! The flat usage fee to the backing miner on every M-watt transfer, paid into its fee box.

use kaspa_consensus_core::hashing::sighash::{
    calc_schnorr_signature_hash, SigHashReusedValuesUnsync,
};
use kaspa_consensus_core::hashing::sighash_type::SIG_HASH_ALL;
use kaspa_consensus_core::tx::{
    CovenantBinding, MutableTransaction, PopulatedTransaction, ScriptPublicKey, Transaction,
    TransactionInput, TransactionOutpoint, TransactionOutput, UtxoEntry,
};
use kaspa_hashes::Hash;
use kaspa_txscript::caches::Cache;
use kaspa_txscript::covenants::CovenantsContext;
use kaspa_txscript::{pay_to_script_hash_signature_script, EngineCtx, TxScriptEngine};
use mwatt_covenant::token::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const T_ID: [u8; 32] = [7u8; 32];

fn key(b: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
}
fn xonly(k: &Keypair) -> [u8; 32] {
    k.x_only_public_key().0.serialize()
}

/// About 1.2 kWh per on-chain transaction at $0.045/kWh and KAS $0.025: ~2.2 KAS per transfer.
fn terms() -> TokenTerms {
    TokenTerms {
        miner_key: xonly(&key(9)),
        fee_per_transfer: 216_000_000,
    }
}

/// KAS already in the miner's fee box.
const BOX: u64 = 300_000_000;

/// Alice (holding `held`) sends `send` to Bob and keeps the change. `fee` = (spk, amount) appended
/// as the last output, if any. `out_terms` lets an output carry different terms.
fn send(
    held: i64,
    send: i64,
    fee: Option<(ScriptPublicKey, u64)>,
    out_terms: Option<TokenTerms>,
    burn: bool,
) -> Result<(), String> {
    let (alice, bob) = (key(1), key(2));
    let t = terms();
    let ot = out_terms.unwrap_or(t);
    let utxo = UtxoEntry::new(
        1000,
        token_spk_with(&xonly(&alice), held, KIND_KEY, &t),
        0,
        false,
        Some(Hash::from_bytes(T_ID)),
    );
    let mut outputs = vec![];
    if !burn {
        outputs.push(TransactionOutput::new(
            400,
            token_spk_with(&xonly(&bob), send, KIND_KEY, &ot),
        ));
        outputs.push(TransactionOutput::new(
            400,
            token_spk_with(&xonly(&alice), held - send, KIND_KEY, &ot),
        ));
        for o in outputs.iter_mut() {
            o.covenant = Some(CovenantBinding::new(0, Hash::from_bytes(T_ID)));
        }
    }
    // The fee box is the last input; it comes back as the last output holding BOX + fee.
    let box_utxo = UtxoEntry::new(
        BOX,
        mwatt_covenant::feebox::feebox_spk(&t.miner_key),
        0,
        false,
        None,
    );
    if let Some((s, a)) = fee.clone() {
        outputs.push(TransactionOutput::new(BOX + a, s));
    }
    let input = TransactionInput::new(
        TransactionOutpoint::new(Default::default(), 0),
        vec![],
        0,
        1,
    );
    let mut box_in = TransactionInput::new(
        TransactionOutpoint::new(Default::default(), 1),
        vec![],
        0,
        1,
    );
    box_in.signature_script = pay_to_script_hash_signature_script(
        mwatt_covenant::feebox::feebox_redeem(&t.miner_key),
        mwatt_covenant::feebox::deposit_pushes(),
    )
    .unwrap();
    let with_box = fee.is_some();
    let ins = |first: TransactionInput| {
        if with_box {
            vec![first, box_in.clone()]
        } else {
            vec![first]
        }
    };
    let entries = if with_box {
        vec![utxo.clone(), box_utxo.clone()]
    } else {
        vec![utxo.clone()]
    };
    let tx0 = Transaction::new(
        1,
        ins(input.clone()),
        outputs.clone(),
        0,
        Default::default(),
        0,
        vec![],
    );
    let mtx = MutableTransaction::with_entries(tx0, entries.clone());
    let reused = SigHashReusedValuesUnsync::new();
    let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), 0, SIG_HASH_ALL, &reused);
    let mut sig = Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), &alice)
        .serialize()
        .to_vec();
    sig.push(SIG_HASH_ALL.to_u8());
    let pushes = if burn {
        burn_pushes(&sig, &xonly(&alice))
    } else {
        transfer_pushes(
            &sig,
            (&xonly(&bob), send, KIND_KEY),
            Some((&xonly(&alice), held - send, KIND_KEY)),
        )
    };
    let mut input = input;
    input.signature_script = pay_to_script_hash_signature_script(
        token_redeem_with(&xonly(&alice), held, KIND_KEY, &t),
        pushes,
    )
    .unwrap();
    let tx = Transaction::new(
        1,
        ins(input.clone()),
        outputs,
        0,
        Default::default(),
        0,
        vec![],
    );
    let ptx = PopulatedTransaction::new(&tx, entries.clone());
    let cov = CovenantsContext::from_tx(&ptx).map_err(|e| e.to_string())?;
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    let ctx = EngineCtx::new(&cache)
        .with_reused(&reused)
        .with_covenants_ctx(&cov);
    {
        let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
            &ptx,
            &input,
            0,
            &utxo,
            ctx,
            Default::default(),
            mwatt_covenant::exec::limit(&input),
        );
        let r = vm.execute();
        mwatt_covenant::exec::record(0, vm.used_script_units().0);
        r
    }
    .map_err(|e| e.to_string())?;
    if with_box {
        let cache = Cache::new(10);
        let reused = SigHashReusedValuesUnsync::new();
        let ctx = EngineCtx::new(&cache)
            .with_reused(&reused)
            .with_covenants_ctx(&cov);
        let bi = &tx.inputs[1];
        TxScriptEngine::from_transaction_input_with_script_units_limit(
            &ptx,
            bi,
            1,
            &box_utxo,
            ctx,
            Default::default(),
            mwatt_covenant::exec::limit(bi),
        )
        .execute()
        .map_err(|e| format!("fee box: {e}"))?;
    }
    Ok(())
}

#[test]
fn transfer_pays_the_miner_its_usage_fee() {
    let t = terms();
    // Alice holds 100 M-watt and sends 30: she moves 100 M-watt (30 + 70 change): one tenth.
    let fee = usage_fee(100_000, &t) as u64;
    assert_eq!(fee, 21_600_000); // up to 100 M-watt: one tenth of the full 2.16 KAS
    assert_eq!(
        send(100_000, 30_000, Some((miner_fee_spk(&t), fee)), None, false),
        Ok(())
    );
}

#[test]
fn no_fee_output_is_refused() {
    assert!(send(100_000, 30_000, None, None, false).is_err());
}

#[test]
fn fee_one_sompi_short_is_refused() {
    let t = terms();
    let fee = usage_fee(100_000, &t) as u64;
    assert!(send(
        100_000,
        30_000,
        Some((miner_fee_spk(&t), fee - 1)),
        None,
        false
    )
    .is_err());
}

#[test]
fn fee_paid_to_someone_else_is_refused() {
    let t = terms();
    let fee = usage_fee(100_000, &t) as u64;
    let wrong = TokenTerms {
        miner_key: xonly(&key(3)),
        ..t
    };
    assert!(send(
        100_000,
        30_000,
        Some((miner_fee_spk(&wrong), fee)),
        None,
        false
    )
    .is_err());
}

#[test]
fn outputs_cannot_drop_or_change_the_fee_terms() {
    let t = terms();
    let fee = usage_fee(100_000, &t) as u64;
    // New tokens with a zero fee rate (an attempt to escape future fees).
    let no_fee = TokenTerms {
        fee_per_transfer: 0,
        ..t
    };
    assert!(send(
        100_000,
        30_000,
        Some((miner_fee_spk(&t), fee)),
        Some(no_fee),
        false
    )
    .is_err());
    // New tokens paying a different miner.
    let other = TokenTerms {
        miner_key: xonly(&key(3)),
        ..t
    };
    assert!(send(
        100_000,
        30_000,
        Some((miner_fee_spk(&t), fee)),
        Some(other),
        false
    )
    .is_err());
}

#[test]
fn redeeming_against_a_vault_pays_no_usage_fee() {
    // A burn needs no fee output (the vault redemption has its own rules).
    assert_eq!(send(100_000, 0, None, None, true), Ok(()));
}

#[test]
fn fee_rises_in_tenths_and_is_capped() {
    let t = terms();
    // 1 M-watt pays one tenth; 250 M-watt pays three tenths.
    let small = usage_fee(1_000, &t) as u64;
    assert_eq!(small, 21_600_000);
    assert_eq!(usage_fee(250_000, &t), 64_800_000);
    assert_eq!(
        send(
            250_000,
            100_000,
            Some((miner_fee_spk(&t), 64_800_000)),
            None,
            false
        ),
        Ok(())
    );
    assert!(send(
        250_000,
        100_000,
        Some((miner_fee_spk(&t), 43_200_000)),
        None,
        false
    )
    .is_err());
    assert_eq!(
        send(1_000, 400, Some((miner_fee_spk(&t), small)), None, false),
        Ok(())
    );
    assert!(send(
        1_000,
        400,
        Some((miner_fee_spk(&t), small - 1)),
        None,
        false
    )
    .is_err());
    // 5,000 M-watt pays the full fee, not five times it.
    let big = usage_fee(5_000_000, &t) as u64;
    assert_eq!(big, 216_000_000);
    assert_eq!(
        send(
            5_000_000,
            1_000_000,
            Some((miner_fee_spk(&t), big)),
            None,
            false
        ),
        Ok(())
    );
}
