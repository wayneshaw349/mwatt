//! Miner offers: only the miner can spend his offer (to back a peer-to-peer mint he signs, to
//! requote, or to withdraw). The old no-signature beacon mint is gone.

use kaspa_consensus_core::hashing::sighash::{
    calc_schnorr_signature_hash, SigHashReusedValuesUnsync,
};
use kaspa_consensus_core::hashing::sighash_type::SIG_HASH_ALL;
use kaspa_consensus_core::tx::{
    MutableTransaction, PopulatedTransaction, ScriptPublicKey, Transaction, TransactionInput,
    TransactionOutpoint, TransactionOutput, UtxoEntry,
};
use kaspa_txscript::caches::Cache;
use kaspa_txscript::covenants::CovenantsContext;
use kaspa_txscript::{pay_to_script_hash_signature_script, EngineCtx, TxScriptEngine};
use mwatt_covenant::multi::*;
use mwatt_covenant::offer::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const B_ID: [u8; 32] = [9u8; 32];
const TLEN: usize = 200;
const KAS: i64 = 100_000_000;
const QUOTE: i64 = 2_000; // 0.2% a term

fn key(b: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
}
fn xonly(k: &Keypair) -> [u8; 32] {
    k.x_only_public_key().0.serialize()
}
fn spk(tag: u8) -> ScriptPublicKey {
    let mut s = vec![0x20];
    s.extend([tag; 32]);
    s.push(0xac);
    ScriptPublicKey::from_vec(0, s)
}
fn miner() -> Keypair {
    key(44)
}
fn oracle_keys() -> Vec<[u8; 32]> {
    vec![xonly(&key(11)), xonly(&key(22))]
}
/// The miner's vault template (per-mint fields filled by `mint`).
fn template() -> MultiVaultTerms {
    MultiVaultTerms {
        kwh_micro_usd: 0,
        ends_at: 0,
        miner_spk: spk(0xBB),
        fee_max: 10_000,
        oracle_keys: oracle_keys(),
        oracle_threshold: 2,
        opened_at: 0,
        beacon_id: B_ID,
        term_fee: 0,
    }
}
fn execute(
    inputs: Vec<TransactionInput>,
    outputs: Vec<TransactionOutput>,
    utxos: Vec<UtxoEntry>,
    check: &[usize],
) -> Result<(), String> {
    let tx = Transaction::new(1, inputs.clone(), outputs, 0, Default::default(), 0, vec![]);
    let ptx = PopulatedTransaction::new(&tx, utxos.clone());
    let cov = CovenantsContext::from_tx(&ptx).map_err(|e| e.to_string())?;
    for &i in check {
        let cache = Cache::new(10);
        let reused = SigHashReusedValuesUnsync::new();
        let ctx = EngineCtx::new(&cache)
            .with_reused(&reused)
            .with_covenants_ctx(&cov);
        let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
            &ptx,
            &inputs[i],
            i,
            &utxos[i],
            ctx,
            Default::default(),
            mwatt_covenant::exec::limit(&inputs[i]),
        );
        let r = vm.execute();
        mwatt_covenant::exec::record(i, vm.used_script_units().0);
        r.map_err(|e| format!("input {i}: {e}"))?;
    }
    Ok(())
}

fn spend(signer: &Keypair, no_sig: bool) -> Result<(), String> {
    let offer = offer_spk(QUOTE, &xonly(&miner()), &template(), TLEN);
    let utxos = vec![
        UtxoEntry::new(KAS as u64, spk(1), 0, false, None),
        UtxoEntry::new(500 * KAS as u64, offer, 0, false, None),
    ];
    // New offer at a lower quote (0.1%).
    let outputs = vec![TransactionOutput::new(
        500 * KAS as u64,
        offer_spk(1_000, &xonly(&miner()), &template(), TLEN),
    )];
    let mut inputs: Vec<TransactionInput> = (0..2)
        .map(|i| {
            TransactionInput::new(
                TransactionOutpoint::new(Default::default(), i),
                vec![],
                0,
                4,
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
    let mtx = MutableTransaction::with_entries(tx0, utxos.clone());
    let reused = SigHashReusedValuesUnsync::new();
    let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), 1, SIG_HASH_ALL, &reused);
    let mut sig = Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), signer)
        .serialize()
        .to_vec();
    sig.push(SIG_HASH_ALL.to_u8());
    inputs[1].signature_script = pay_to_script_hash_signature_script(
        offer_redeem(QUOTE, &xonly(&miner()), &template(), TLEN),
        if no_sig {
            old_mint_pushes()
        } else {
            miner_pushes(&sig)
        },
    )
    .unwrap();
    execute(inputs, outputs, utxos, &[1])
}

#[test]
fn only_the_miner_can_requote_or_withdraw() {
    assert_eq!(spend(&miner(), false), Ok(()));
    assert!(spend(&key(45), false).is_err());
}

/// The old no-signature mint pushed the vault fields, a beacon price and path 0.
fn old_mint_pushes() -> Vec<u8> {
    let mut b = kaspa_txscript::script_builder::ScriptBuilder::new();
    b.add_data(&[7u8; 32]).unwrap();
    for v in [
        100_000i64,
        45_000,
        50_000 + 864_000,
        50_000,
        1_000,
        4_385_964_912,
        50_000,
        1,
        0,
    ] {
        b.add_i64(v).unwrap();
    }
    b.drain()
}

#[test]
fn nobody_can_mint_against_an_offer_without_the_miner() {
    // The old beacon path (reported by goonboycrypto: a second beacon at genesis, or a stale
    // price with an ended term) is gone: path 0 is refused outright.
    assert!(spend(&miner(), true).is_err());
}
