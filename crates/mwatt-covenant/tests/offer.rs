//! Miner offers: anyone mints against a miner's offer at his quote, using the beacon price;
//! the miner can raise, lower or withdraw it; nobody can underpay him or misdirect his backing.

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
use mwatt_covenant::beacon::{beacon_redeem_f, beacon_spk_f, use_pushes};
use mwatt_covenant::multi::*;
use mwatt_covenant::offer::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const T_ID: [u8; 32] = [7u8; 32];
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
const P: i64 = 4_385_964_912; // sompi per USD at KAS $0.0228
const D: i64 = 50_000;

struct Mint {
    o: i64,
    terms: MultiVaultTerms,
    offer_in: i64,
    cont: i64,
    vault: i64,
    vault_spk: ScriptPublicKey,
    p: i64,
    d: i64,
    beacon_id: [u8; 32],
    floor: i64,
}

/// A fair mint of 100 M-watt at 0.045/kWh, 24h term, fee exactly at the quote.
fn fair() -> Mint {
    let o = 100_000;
    let mut t = template();
    t.kwh_micro_usd = 45_000;
    t.opened_at = D;
    t.ends_at = D + MAX_TERM_DAA;
    let owed = owed_for(o, t.kwh_micro_usd, P);
    t.term_fee = owed / 1000 * QUOTE / 1000;
    let l = owed / 2;
    let offer_in = 1_000 * KAS;
    Mint {
        o,
        vault: owed + l + t.term_fee * 92 / 100,
        vault_spk: vault_spk(&T_ID, o, &t, TLEN),
        terms: t,
        offer_in,
        cont: offer_in - l,
        p: P,
        d: D,
        beacon_id: B_ID,
        floor: 750,
    }
}

fn run(m: &Mint) -> Result<(), String> {
    let offer = offer_spk(QUOTE, &xonly(&miner()), &template(), TLEN);
    let k = oracle_keys();
    let utxos = vec![
        UtxoEntry::new(1_000 * KAS as u64, spk(1), 0, false, None),
        UtxoEntry::new(m.offer_in as u64, offer.clone(), 0, false, None),
        UtxoEntry::new(
            1_000,
            beacon_spk_f(&k, 2, m.p, m.d, m.floor),
            0,
            false,
            Some(Hash::from_bytes(m.beacon_id)),
        ),
    ];
    let mut beacon_out = TransactionOutput::new(1_000, beacon_spk_f(&k, 2, m.p, m.d, m.floor));
    beacon_out.covenant = Some(CovenantBinding::new(2, Hash::from_bytes(m.beacon_id)));
    let outputs = vec![
        TransactionOutput::new(m.vault as u64, m.vault_spk.clone()),
        TransactionOutput::new(m.cont as u64, offer),
        beacon_out,
    ];
    let mut inputs: Vec<TransactionInput> = (0..3)
        .map(|i| {
            TransactionInput::new(
                TransactionOutpoint::new(Default::default(), i),
                vec![],
                0,
                4,
            )
        })
        .collect();
    inputs[1].signature_script = pay_to_script_hash_signature_script(
        offer_redeem(QUOTE, &xonly(&miner()), &template(), TLEN),
        back_pushes(&T_ID, m.o, &m.terms, m.p, m.d, 1),
    )
    .unwrap();
    inputs[2].signature_script = pay_to_script_hash_signature_script(
        beacon_redeem_f(&k, 2, m.p, m.d, m.floor),
        use_pushes(2),
    )
    .unwrap();
    execute(inputs, outputs, utxos, &[1, 2])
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

#[test]
fn anyone_can_mint_against_an_offer_at_its_quote() {
    assert_eq!(run(&fair()), Ok(()));
}

#[test]
fn vault_code_is_the_same_whatever_the_price_or_term() {
    let mut a = template();
    let mut b = template();
    a.kwh_micro_usd = 45_000;
    b.kwh_micro_usd = 61_000;
    b.ends_at = 999_999;
    b.term_fee = 12_345;
    assert_eq!(vault_body(&a, TLEN), vault_body(&b, TLEN));
}

#[test]
fn fee_below_the_quote_is_refused() {
    let mut m = fair();
    m.terms.term_fee -= 1;
    m.vault_spk = vault_spk(&T_ID, m.o, &m.terms, TLEN);
    assert!(run(&m).is_err());
}

#[test]
fn miner_cannot_be_made_to_lock_more_than_half() {
    let mut m = fair();
    m.cont -= KAS; // takes 1 KAS more of his backing
    m.vault += KAS;
    assert!(run(&m).is_err());
}

#[test]
fn vault_must_hold_the_holders_kas_and_the_miners_fee() {
    let mut m = fair();
    m.vault -= 1;
    assert!(run(&m).is_err());
}

#[test]
fn backing_cannot_go_to_another_vault() {
    // Same numbers, but a vault whose remainder goes to someone else.
    let mut m = fair();
    let mut other = m.terms.clone();
    other.miner_spk = spk(0xEE);
    m.vault_spk = vault_spk(&T_ID, m.o, &other, TLEN);
    assert!(run(&m).is_err());
}

#[test]
fn needs_the_real_beacon_and_its_price() {
    let mut m = fair();
    m.beacon_id = [8; 32];
    assert!(run(&m).is_err(), "look-alike beacon");
    let mut m = fair();
    m.p = P * 2; // claims KAS at half price: twice the KAS owed... vault built at the true price
    assert!(run(&m).is_err());
}

#[test]
fn term_must_start_at_the_beacon_and_last_at_most_a_day() {
    let mut m = fair();
    m.terms.ends_at += 1;
    m.vault_spk = vault_spk(&T_ID, m.o, &m.terms, TLEN);
    assert!(run(&m).is_err(), "longer than 24h");
    let mut m = fair();
    m.terms.opened_at = D - 1;
    m.vault_spk = vault_spk(&T_ID, m.o, &m.terms, TLEN);
    assert!(run(&m).is_err(), "starts before the price");
}

fn miner_spend(signer: &Keypair) -> Result<(), String> {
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
        miner_pushes(&sig),
    )
    .unwrap();
    execute(inputs, outputs, utxos, &[1])
}

#[test]
fn only_the_miner_can_requote_or_withdraw() {
    assert_eq!(miner_spend(&miner()), Ok(()));
    assert!(miner_spend(&key(45)).is_err());
}

#[test]
fn quote_below_the_oracles_minimum_is_lifted_to_it() {
    // Oracles publish a minimum of 0.5% (a bear market); the 0.2% quote no longer suffices.
    let mut m = fair();
    m.floor = 5_000;
    assert!(run(&m).is_err(), "fee at the quote, under the minimum");
    let owed = owed_for(m.o, m.terms.kwh_micro_usd, P);
    m.terms.term_fee = owed / 1000 * 5_000 / 1000;
    m.vault = owed + owed / 2 + m.terms.term_fee * 92 / 100;
    m.vault_spk = vault_spk(&T_ID, m.o, &m.terms, TLEN);
    assert_eq!(run(&m), Ok(()), "fee at the minimum");
}
