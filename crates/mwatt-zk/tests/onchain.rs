//! A Groth16 proof of the kWh price, checked by rusty-kaspa's script engine with OP_ZKPRECOMPILE.
//!
//! NOTE: kaspa-txscript 2.3.0 deprecates OP_ZKPRECOMPILE for new scripts after the December 2026
//! BN254 security advisory. This test is kept as a research demo only; M-watt uses oracle
//! signatures until a sound (hash-based) proof verifier is available on Kaspa.
#![allow(deprecated)]

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::tx::{
    PopulatedTransaction, Transaction, TransactionInput, TransactionOutpoint, TransactionOutput,
    UtxoEntry,
};
use kaspa_txscript::caches::Cache;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::script_builder::ScriptBuilder;
use kaspa_txscript::{
    pay_to_script_hash_script, pay_to_script_hash_signature_script, EngineCtx, TxScriptEngine,
};
use mwatt_zk::*;
use rand::{rngs::StdRng, SeedableRng};

// Day-ahead hub averages in nano-dollars per kWh.
const NYISO: u64 = 48_000_000; // $0.048
const ERCOT: u64 = 41_000_000; // $0.041
const CAISO: u64 = 45_000_000; // $0.045
const PREV: u64 = 44_000_000;
const DAY: u64 = 20_818;

fn redeem(vk: &[u8]) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_data(vk).unwrap();
    b.add_data(&[GROTH16_TAG]).unwrap();
    b.add_op(OpZkPrecompile).unwrap();
    b.drain()
}

/// Run a transaction spending a P2SH output locked to "a valid kWh-price proof for these inputs".
fn run(vk: &[u8], proof: &[u8], price: u64, prev: u64, day: u64) -> Result<(), String> {
    let redeem = redeem(vk);
    let mut s = ScriptBuilder::new();
    // Public inputs are popped first-input-first, so push them in reverse.
    s.add_data(&input_bytes(day)).unwrap();
    s.add_data(&input_bytes(prev)).unwrap();
    s.add_data(&input_bytes(price)).unwrap();
    s.add_i64(3).unwrap();
    s.add_data(proof).unwrap();
    let sig_script = pay_to_script_hash_signature_script(redeem.clone(), s.drain()).unwrap();
    let input = TransactionInput::new(
        TransactionOutpoint::new(Default::default(), 0),
        sig_script,
        0,
        1,
    );
    let spk = pay_to_script_hash_script(&redeem);
    let tx = Transaction::new(
        1,
        vec![input.clone()],
        vec![TransactionOutput::new(1000, spk.clone())],
        0,
        Default::default(),
        0,
        vec![],
    );
    let utxo = UtxoEntry::new(2000, spk, 0, false, None);
    let ptx = PopulatedTransaction::new(&tx, vec![utxo.clone()]);
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    let mut vm = TxScriptEngine::from_transaction_input(
        &ptx,
        &input,
        0,
        &utxo,
        EngineCtx::new(&cache).with_reused(&reused),
        Default::default(),
    );
    vm.execute().map_err(|e| e.to_string())
}

#[test]
fn kwh_price_proof_verifies_on_kaspa() {
    let mut rng = StdRng::seed_from_u64(7);
    let (pk, vk) = setup(&mut rng);
    let price = median3([NYISO, ERCOT, CAISO]);
    assert_eq!(price, CAISO);
    let proof = prove(&pk, [NYISO, ERCOT, CAISO], price, PREV, DAY, &mut rng).unwrap();
    assert!(verify(&vk, &proof, price, PREV, DAY));
    let (vkb, pb) = (vk_bytes(&vk), proof_bytes(&proof));
    assert_eq!(run(&vkb, &pb, price, PREV, DAY), Ok(()));

    // Same proof with any public input changed is refused by Kaspa.
    assert!(
        run(&vkb, &pb, price + 1, PREV, DAY).is_err(),
        "changed price"
    );
    assert!(
        run(&vkb, &pb, price, PREV + 1, DAY).is_err(),
        "changed previous price"
    );
    assert!(
        run(&vkb, &pb, price, PREV, DAY + 1).is_err(),
        "replayed on another day"
    );
}

#[test]
fn cannot_prove_a_price_that_is_not_the_median() {
    let mut rng = StdRng::seed_from_u64(8);
    let (pk, vk) = setup(&mut rng);
    // Claiming the highest hub (NYISO) instead of the median fails to produce a valid proof.
    let _ = vk;
    assert!(prove(&pk, [NYISO, ERCOT, CAISO], NYISO, PREV, DAY, &mut rng).is_err());
}

#[test]
fn cannot_prove_a_price_outside_the_spike_guard() {
    let mut rng = StdRng::seed_from_u64(9);
    let (pk, vk) = setup(&mut rng);
    // All three hubs spike to $0.090 against yesterday's $0.044 (+104%): no valid proof.
    let spike = [90_000_000, 91_000_000, 92_000_000];
    let _ = vk;
    assert!(prove(&pk, spike, 91_000_000, PREV, DAY, &mut rng).is_err());
    // A +10% move is inside the guard and proves fine.
    let ok = [48_400_000, 48_400_000, 48_400_000];
    assert!(prove(&pk, ok, 48_400_000, PREV, DAY, &mut rng).is_ok());
}
