//! Round collector: nodes submit prices, the covenant computes the trimmed mean. Pure math,
//! no agreement between nodes, no one choosing which prices count.

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::mass::ComputeBudget;
use kaspa_consensus_core::tx::{
    ComputeCommit, CovenantBinding, PopulatedTransaction, Transaction, TransactionInput,
    TransactionOutpoint, TransactionOutput, UtxoEntry,
};
use kaspa_hashes::Hash;
use kaspa_txscript::caches::Cache;
use kaspa_txscript::covenants::CovenantsContext;
use kaspa_txscript::{pay_to_script_hash_signature_script, EngineCtx, TxScriptEngine};
use mwatt_covenant::collector::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const C_ID: [u8; 32] = [5u8; 32];
const INTERVAL: i64 = 6_000; // 10 minutes at 10 blocks a second
const CLOSE: i64 = 100_000;

fn node(i: usize) -> Keypair {
    let mut b = [1u8; 32];
    b[0] = 1 + i as u8;
    b[1] = 7;
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&b).unwrap())
}
fn params(n: usize) -> CollectorParams {
    CollectorParams {
        keys: (0..n)
            .map(|i| node(i).x_only_public_key().0.serialize())
            .collect(),
        interval: INTERVAL,
    }
}
fn sig(i: usize, round: i64, price: i64) -> [u8; 64] {
    Secp256k1::new()
        .sign_schnorr_no_aux_rand(
            &Message::from_digest(report_message(round, price)),
            &node(i),
        )
        .serialize()
}

/// Spend the collector in state `r` with `pushes`, producing `out` as output 0. Returns the
/// script units used, or the error. `budget` is the compute budget the input declares.
fn spend(
    p: &CollectorParams,
    r: &Round,
    pushes: Vec<u8>,
    out: &Round,
    lock_time: u64,
    budget: u16,
) -> Result<u64, String> {
    let input = TransactionInput::new_with_compute_budget(
        TransactionOutpoint::new(Default::default(), 0),
        pay_to_script_hash_signature_script(collector_redeem(p, r), pushes).unwrap(),
        0,
        budget,
    );
    let utxo = UtxoEntry::new(
        1_000_000,
        collector_spk(p, r),
        0,
        false,
        Some(Hash::from_bytes(C_ID)),
    );
    let mut o = TransactionOutput::new(1_000_000, collector_spk(p, out));
    o.covenant = Some(CovenantBinding::new(0, Hash::from_bytes(C_ID)));
    let tx = Transaction::new(
        1,
        vec![input.clone()],
        vec![o],
        lock_time,
        Default::default(),
        0,
        vec![],
    );
    let ptx = PopulatedTransaction::new(&tx, vec![utxo.clone()]);
    let cov = CovenantsContext::from_tx(&ptx).map_err(|e| e.to_string())?;
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    let limit = ComputeCommit::from(ComputeBudget::from(budget)).allowed_script_units();
    let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
        &ptx,
        &input,
        0,
        &utxo,
        EngineCtx::new(&cache)
            .with_reused(&reused)
            .with_covenants_ctx(&cov),
        Default::default(),
        limit,
    );
    let res = vm.execute();
    let used = vm.used_script_units().0;
    if std::env::var("MWATT_MASS").is_ok() {
        use kaspa_consensus_core::{config::params::TESTNET_PARAMS, mass::MassCalculator};
        let mc = MassCalculator::new_with_consensus_params(&TESTNET_PARAMS);
        let nc = mc.calc_non_contextual_masses(&tx);
        eprintln!(
            "MASS compute={} transient={}",
            nc.compute_mass, nc.transient_mass
        );
    }
    res.map(|_| used).map_err(|e| e.to_string())
}

const BIG: u16 = 1_000;

fn submit(p: &CollectorParams, r: &Round, i: usize, price: i64) -> (Result<u64, String>, Round) {
    let (next, j) = after_submit(r, i, price);
    (
        spend(
            p,
            r,
            submit_pushes(&sig(i, r.round, price), i, j, price),
            &next,
            0,
            BIG,
        ),
        next,
    )
}

fn filled(p: &CollectorParams, prices: &[i64]) -> Round {
    let mut r = Round::first(p.keys.len(), 7, CLOSE);
    for (i, &price) in prices.iter().enumerate() {
        let (res, next) = submit(p, &r, i, price);
        assert!(res.is_ok(), "submit {i}: {res:?}");
        r = next;
    }
    r
}

#[test]
fn any_node_submits_its_own_price() {
    let p = params(8);
    let r = Round::first(8, 7, CLOSE);
    assert!(submit(&p, &r, 3, 4_385_964_912).0.is_ok());
}

#[test]
fn the_round_closes_to_the_trimmed_mean() {
    let p = params(8);
    // One node far too high and one far too low: both are dropped (8 / 8 = 1 each side).
    let prices = [44_000, 45_000, 9_999_999, 44_500, 1, 45_500, 44_800, 45_200];
    let r = filled(&p, &prices);
    let next = after_close(&p, &r);
    assert_eq!(
        next.last_price,
        (44_000 + 44_500 + 44_800 + 45_000 + 45_200 + 45_500) / 6
    );
    assert_eq!(
        spend(&p, &r, close_pushes(), &next, CLOSE as u64, BIG).map(|_| ()),
        Ok(())
    );
}

#[test]
fn a_node_cannot_submit_twice_in_a_round() {
    let p = params(8);
    let r = filled(&p, &[45_000]);
    assert!(submit(&p, &r, 0, 46_000).0.is_err());
}

#[test]
fn a_price_out_of_order_is_refused() {
    let p = params(8);
    let r = filled(&p, &[44_000, 46_000]);
    let (mut next, _) = after_submit(&r, 2, 45_000);
    next.prices = vec![44_000, 46_000, 45_000];
    let s = sig(2, r.round, 45_000);
    assert!(spend(&p, &r, submit_pushes(&s, 2, 2, 45_000), &next, 0, BIG).is_err());
}

#[test]
fn only_the_nodes_own_key_works() {
    let p = params(8);
    let r = Round::first(8, 7, CLOSE);
    let (next, j) = after_submit(&r, 3, 45_000);
    let forged = sig(4, r.round, 45_000); // node 4 signing as node 3
    assert!(spend(&p, &r, submit_pushes(&forged, 3, j, 45_000), &next, 0, BIG).is_err());
    let other_round = sig(3, r.round + 1, 45_000);
    assert!(spend(
        &p,
        &r,
        submit_pushes(&other_round, 3, j, 45_000),
        &next,
        0,
        BIG
    )
    .is_err());
}

#[test]
fn a_round_cannot_close_early() {
    let p = params(8);
    let r = filled(&p, &[44_000, 45_000, 46_000]);
    let next = after_close(&p, &r);
    assert!(spend(&p, &r, close_pushes(), &next, CLOSE as u64 - 1, BIG).is_err());
}

#[test]
fn a_round_needs_enough_prices() {
    let p = params(8);
    let r = filled(&p, &[44_000, 45_000]);
    let next = after_close(&p, &r);
    assert!(spend(&p, &r, close_pushes(), &next, CLOSE as u64, BIG).is_err());
}

#[test]
fn nobody_can_write_a_different_price() {
    let p = params(8);
    let r = filled(&p, &[44_000, 45_000, 46_000]);
    let mut next = after_close(&p, &r);
    next.last_price += 1;
    assert!(spend(&p, &r, close_pushes(), &next, CLOSE as u64, BIG).is_err());
}

fn need(units: u64) -> u16 {
    (units.saturating_sub(9_999)).div_ceil(10_000) as u16
}

/// How big can a round be? Run a full round at several sizes, each step under the smallest
/// compute budget it needs, and print the costs (`MWATT_MASS=1` also prints transaction mass).
#[test]
fn round_sizes() {
    for n in [8usize, 16, 32, MAX_PER_ROUND] {
        let p = params(n);
        let prices: Vec<i64> = (0..n as i64)
            .map(|k| 45_000 + (k * 37 % 11) * 100)
            .collect();
        let mut r = Round::first(n, 7, CLOSE);
        let mut worst_submit = 0;
        for (i, &price) in prices.iter().enumerate() {
            let (next, j) = after_submit(&r, i, price);
            let pushes = submit_pushes(&sig(i, r.round, price), i, j, price);
            let used = spend(&p, &r, pushes.clone(), &next, 0, BIG).expect("submit");
            if i + 1 == n {
                // the fullest submit, under its real budget
                spend(&p, &r, pushes, &next, 0, need(used)).expect("submit at real budget");
            }
            worst_submit = worst_submit.max(used);
            r = next;
        }
        let next = after_close(&p, &r);
        let close = spend(&p, &r, close_pushes(), &next, CLOSE as u64, BIG).expect("close");
        spend(&p, &r, close_pushes(), &next, CLOSE as u64, need(close))
            .expect("close at real budget");
        eprintln!(
            "ROUND n={n} redeem={}B submit_units={worst_submit} (budget {}) close_units={close} (budget {})",
            collector_redeem(&p, &r).len(),
            need(worst_submit),
            need(close)
        );
    }
}

#[test]
#[should_panic(expected = "a collector takes")]
fn a_collector_is_capped_at_64_nodes() {
    let p = params(MAX_PER_ROUND + 1);
    collector_redeem(&p, &Round::first(MAX_PER_ROUND + 1, 7, CLOSE));
}
