//! Peer-to-peer vault: settlement priced by the node committee median, holder or miner only.

use kaspa_consensus_core::hashing::sighash::{
    calc_schnorr_signature_hash, SigHashReusedValuesUnsync,
};
use kaspa_consensus_core::hashing::sighash_type::SIG_HASH_ALL;
use kaspa_consensus_core::tx::{
    MutableTransaction, PopulatedTransaction, Transaction, TransactionInput, TransactionOutpoint,
    TransactionOutput, UtxoEntry,
};
use kaspa_txscript::caches::Cache;
use kaspa_txscript::{pay_to_script_hash_signature_script, EngineCtx, TxScriptEngine};
use mwatt_covenant::p2p::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const KAS: i64 = 100_000_000;
const Q: usize = QUORUM as usize;
const ENDS: i64 = 864_000;
const OPENED: i64 = 100_000;

fn kp(a: u8, b: u8) -> Keypair {
    let mut s = [3u8; 32];
    s[0] = a;
    s[1] = b;
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&s).unwrap())
}
fn x(k: &Keypair) -> [u8; 32] {
    k.x_only_public_key().0.serialize()
}
fn node(i: usize) -> Keypair {
    kp(1 + i as u8, 9)
}
fn holder() -> Keypair {
    kp(200, 1)
}
fn miner() -> Keypair {
    kp(201, 1)
}
fn outsider() -> Keypair {
    kp(202, 1)
}
fn keys() -> Vec<[u8; 32]> {
    (0..COMMITTEE).map(|i| x(&node(i))).collect()
}
fn vault() -> P2pVault {
    P2pVault {
        units: 100_000,        // 100 M-watt
        kwh_micro_usd: 45_000, // $0.045 per kWh: $4.50 of kWh value
        ends_at: ENDS,
        opened_at: OPENED,
        state: STATE_OPEN,
        close_round: 0,
        close_price: 0,
        fee_per_transfer: 5_500_000, // 0.055 KAS full usage fee
        holder_key: x(&holder()),
        miner_key: x(&miner()),
        committee_hash: committee_hash(&keys()),
    }
}
fn nsig(i: usize, round: i64, price: i64) -> [u8; 64] {
    Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(node_message(round, price)), &node(i))
        .serialize()
}
/// `m` honest nodes near `p`, slots 0..m, sorted by price.
fn reports(m: usize, p: i64, round: i64) -> Vec<(usize, i64, [u8; 64])> {
    let mut r: Vec<(usize, i64)> = (0..m)
        .map(|i| (i, p + ((i as i64 * 37) % 11 - 5) * 1_000))
        .collect();
    r.sort_by_key(|&(_, pr)| pr);
    r.into_iter()
        .map(|(i, pr)| (i, pr, nsig(i, round, pr)))
        .collect()
}

struct Case {
    reports: Vec<(usize, i64, [u8; 64])>,
    actor: Keypair,
    who: i64,
    lock_time: u64,
    holder_out: i64,
    miner_out: i64,
    holder_spk_key: [u8; 32],
}

const VAULT: i64 = 300 * KAS;

fn fair(m: usize) -> Case {
    let r = reports(m, 4_385_964_912, ENDS);
    let prices: Vec<i64> = r.iter().map(|x| x.1).collect();
    let price = settle_price(&prices);
    let owed = owed_at(&vault(), price);
    Case {
        reports: r,
        actor: holder(),
        who: WHO_HOLDER,
        lock_time: ENDS as u64,
        holder_out: owed,
        miner_out: VAULT - owed - FEE_MAX,
        holder_spk_key: x(&holder()),
    }
}

fn run(c: &Case) -> Result<u64, String> {
    let outputs = vec![
        TransactionOutput::new(c.holder_out as u64, p2pk_spk(&c.holder_spk_key)),
        TransactionOutput::new(c.miner_out as u64, p2pk_spk(&x(&miner()))),
    ];
    spend(
        &vault(),
        &c.reports,
        0,
        &c.actor,
        c.who,
        PATH_SETTLE,
        outputs,
        c.lock_time,
    )
}

#[allow(clippy::too_many_arguments)]
fn spend(
    v: &P2pVault,
    reports: &[(usize, i64, [u8; 64])],
    r: i64,
    actor: &Keypair,
    who: i64,
    path: i64,
    outputs: Vec<TransactionOutput>,
    lock_time: u64,
) -> Result<u64, String> {
    let utxo = UtxoEntry::new(VAULT as u64, p2p_spk(v), 0, false, None);
    // Budget depends only on how many signatures the script carries, so weigh it with a placeholder.
    let placeholder = pay_to_script_hash_signature_script(
        p2p_redeem(v),
        spend_pushes(reports, &keys(), r, &[0u8; 65], who, path),
    )
    .unwrap();
    let budget = settle_budget(&placeholder);
    let mut input = TransactionInput::new_with_compute_budget(
        TransactionOutpoint::new(Default::default(), 0),
        vec![],
        0,
        budget,
    );
    let tx0 = Transaction::new(
        1,
        vec![input.clone()],
        outputs.clone(),
        lock_time,
        Default::default(),
        0,
        vec![],
    );
    let mtx = MutableTransaction::with_entries(tx0, vec![utxo.clone()]);
    let reused = SigHashReusedValuesUnsync::new();
    let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), 0, SIG_HASH_ALL, &reused);
    let mut asig = Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), actor)
        .serialize()
        .to_vec();
    asig.push(SIG_HASH_ALL.to_u8());
    input.signature_script = pay_to_script_hash_signature_script(
        p2p_redeem(v),
        spend_pushes(reports, &keys(), r, &asig, who, path),
    )
    .unwrap();
    let tx = Transaction::new(
        1,
        vec![input.clone()],
        outputs,
        lock_time,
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
        kaspa_consensus_core::tx::ComputeCommit::from(
            kaspa_consensus_core::mass::ComputeBudget::from(budget),
        )
        .allowed_script_units(),
    );
    let res = vm.execute();
    let used = vm.used_script_units().0;
    if std::env::var("MWATT_MASS").is_ok() {
        use kaspa_consensus_core::{config::params::TESTNET_PARAMS, mass::MassCalculator};
        let nc = MassCalculator::new_with_consensus_params(&TESTNET_PARAMS)
            .calc_non_contextual_masses(&tx);
        eprintln!(
            "P2P path={path} m={} units={used} budget={budget} compute_mass={} transient_mass={} sigscript={}B",
            reports.len(),
            nc.compute_mass,
            nc.transient_mass,
            input.signature_script.len()
        );
    }
    res.map(|_| used).map_err(|e| e.to_string())
}

#[test]
fn holder_settles_at_the_committees_median() {
    assert!(run(&fair(Q)).is_ok(), "{:?}", run(&fair(Q)));
}

#[test]
fn miner_can_settle_too() {
    let mut c = fair(Q);
    c.actor = miner();
    c.who = WHO_MINER;
    assert!(run(&c).is_ok());
}

#[test]
fn the_whole_committee_can_be_counted() {
    assert_eq!(run(&fair(COMMITTEE)).map(|_| ()), Ok(()));
}

#[test]
fn nobody_else_can_settle() {
    let mut c = fair(Q);
    c.actor = outsider();
    assert!(run(&c).is_err());
}

#[test]
fn fewer_than_quorum_prices_is_refused() {
    assert!(run(&fair(Q - 1)).is_err());
}

#[test]
fn not_before_the_term_ends() {
    let mut c = fair(Q);
    c.lock_time = ENDS as u64 - 1;
    assert!(run(&c).is_err());
}

#[test]
fn a_price_signed_for_another_round_is_refused() {
    let mut c = fair(Q);
    c.reports = reports(Q, 4_385_964_912, ENDS - 6_000);
    assert!(run(&c).is_err());
}

#[test]
fn one_node_cannot_be_counted_twice() {
    let mut c = fair(Q);
    // node 0 signs a second price and is listed again (replacing node 47's entry)
    let dup_price = c.reports[Q - 1].1;
    c.reports[Q - 1] = (0, dup_price, nsig(0, ENDS, dup_price));
    assert!(run(&c).is_err());
}

#[test]
fn an_unsorted_list_is_refused() {
    let mut c = fair(Q);
    c.reports.swap(2, 8);
    assert!(run(&c).is_err());
}

#[test]
fn holder_cannot_be_underpaid() {
    let mut c = fair(Q);
    c.holder_out -= 1;
    c.miner_out += 1;
    assert!(run(&c).is_err());
}

#[test]
fn payout_cannot_be_redirected() {
    let mut c = fair(Q);
    c.holder_spk_key = x(&outsider());
    assert!(run(&c).is_err());
}

#[test]
fn outliers_are_ignored_by_the_median() {
    // 11 prices: 2 wildly high and 2 wildly low; the median ignores them.
    let base = 4_385_964_912;
    let mut r: Vec<(usize, i64)> = (0..Q).map(|i| (i, base)).collect();
    for i in 0..2 {
        r[i].1 = 1;
        r[Q - 1 - i].1 = base * 10;
    }
    r.sort_by_key(|&(_, p)| p);
    let reps: Vec<(usize, i64, [u8; 64])> = r
        .into_iter()
        .map(|(i, p)| (i, p, nsig(i, ENDS, p)))
        .collect();
    let prices: Vec<i64> = reps.iter().map(|x| x.1).collect();
    assert_eq!(settle_price(&prices), base);
    let mut c = fair(Q);
    c.reports = reps;
    let owed = owed_at(&vault(), base);
    c.holder_out = owed;
    c.miner_out = VAULT - owed - FEE_MAX;
    assert!(run(&c).is_ok());
}

// ---------------- early close with a challenge window ----------------

const DIP: i64 = 4_385_964_912 * 3; // KAS at a third of the price: sompi per USD x3
const R_DIP: i64 = 400_000;

fn closing_out(v: &P2pVault, round: i64, price: i64) -> Vec<TransactionOutput> {
    vec![TransactionOutput::new(
        VAULT as u64,
        p2p_spk(&v.closing(round, price)),
    )]
}

fn dip_reports(round: i64) -> (Vec<(usize, i64, [u8; 64])>, i64) {
    let r = reports(Q, DIP, round);
    let med = settle_price(&r.iter().map(|x| x.1).collect::<Vec<_>>());
    (r, med)
}

#[test]
fn a_dip_starts_an_early_close() {
    let v = vault();
    let (r, med) = dip_reports(R_DIP);
    // the vault (300 KAS) vs owed at a third of the price: backing well under 110%
    assert!(VAULT * 100 <= owed_at(&v, med) * CLOSE_AT_PCT);
    assert_eq!(
        spend(
            &v,
            &r,
            R_DIP,
            &holder(),
            WHO_HOLDER,
            PATH_CLOSE,
            closing_out(&v, R_DIP, med),
            R_DIP as u64
        )
        .map(|_| ()),
        Ok(())
    );
}

#[test]
fn no_early_close_while_backing_is_fine() {
    let v = vault();
    let r = reports(Q, 4_385_964_912, R_DIP);
    let med = settle_price(&r.iter().map(|x| x.1).collect::<Vec<_>>());
    assert!(spend(
        &v,
        &r,
        R_DIP,
        &holder(),
        WHO_HOLDER,
        PATH_CLOSE,
        closing_out(&v, R_DIP, med),
        R_DIP as u64
    )
    .is_err());
}

#[test]
fn a_dip_from_before_the_vault_opened_cannot_close_it() {
    let v = vault();
    let (r, med) = dip_reports(OPENED - 6_000);
    let round = OPENED - 6_000;
    assert!(spend(
        &v,
        &r,
        round,
        &holder(),
        WHO_HOLDER,
        PATH_CLOSE,
        closing_out(&v, round, med),
        round as u64
    )
    .is_err());
}

#[test]
fn a_future_round_cannot_be_used() {
    let v = vault();
    let (r, med) = dip_reports(R_DIP);
    // lock time before the round: the transaction would be claiming a price from the future
    assert!(spend(
        &v,
        &r,
        R_DIP,
        &holder(),
        WHO_HOLDER,
        PATH_CLOSE,
        closing_out(&v, R_DIP, med),
        R_DIP as u64 - 1
    )
    .is_err());
}

#[test]
fn the_close_must_record_the_real_round_and_price() {
    let v = vault();
    let (r, med) = dip_reports(R_DIP);
    assert!(spend(
        &v,
        &r,
        R_DIP,
        &holder(),
        WHO_HOLDER,
        PATH_CLOSE,
        closing_out(&v, R_DIP, med + 1),
        R_DIP as u64
    )
    .is_err());
    assert!(spend(
        &v,
        &r,
        R_DIP,
        &holder(),
        WHO_HOLDER,
        PATH_CLOSE,
        closing_out(&v, R_DIP + 1, med),
        R_DIP as u64
    )
    .is_err());
}

fn payout_outs(v: &P2pVault, price: i64) -> Vec<TransactionOutput> {
    let owed = owed_at(v, price).min(VAULT);
    let mut o = vec![TransactionOutput::new(owed as u64, p2pk_spk(&x(&holder())))];
    if VAULT - owed - FEE_MAX > 0 {
        o.push(TransactionOutput::new(
            (VAULT - owed - FEE_MAX) as u64,
            p2pk_spk(&x(&miner())),
        ));
    }
    o
}

#[test]
fn an_unchallenged_close_pays_out_after_the_window() {
    let (_, med) = dip_reports(R_DIP);
    let v = vault().closing(R_DIP, med);
    let fin = R_DIP + CHALLENGE_WINDOW;
    let t = fin as u64;
    // priced fresh at exactly CR + window (a price where the holder is owed 90% of the vault,
    // so the payout differs from the close price's)
    let p90 = (DIP as i128 * (VAULT as i128 * 9 / 10) / owed_at(&v, DIP) as i128) as i64;
    let (r, later) = dip_reports_at(fin, p90);
    assert!(owed_at(&v, later) < VAULT && owed_at(&v, med) >= VAULT);
    assert_eq!(
        spend(
            &v,
            &r,
            0,
            &miner(),
            WHO_MINER,
            PATH_FINALIZE,
            payout_outs(&v, later),
            t
        )
        .map(|_| ()),
        Ok(())
    );
    // the stale close price is refused now
    assert!(spend(
        &v,
        &r,
        0,
        &miner(),
        WHO_MINER,
        PATH_FINALIZE,
        payout_outs(&v, med),
        t
    )
    .is_err());
    // not before the window ends
    assert!(spend(
        &v,
        &r,
        0,
        &miner(),
        WHO_MINER,
        PATH_FINALIZE,
        payout_outs(&v, later),
        t - 1
    )
    .is_err());
    // reports for any other round (a settler shopping for a price) are refused
    let (r2, p2) = dip_reports_at(fin + 600, DIP * 5 / 4);
    assert!(spend(
        &v,
        &r2,
        0,
        &miner(),
        WHO_MINER,
        PATH_FINALIZE,
        payout_outs(&v, p2),
        t + 600
    )
    .is_err());
    // and no reports at all
    assert!(spend(
        &v,
        &[],
        0,
        &miner(),
        WHO_MINER,
        PATH_FINALIZE,
        payout_outs(&v, med),
        t
    )
    .is_err());
}

fn dip_reports_at(round: i64, price: i64) -> (Vec<(usize, i64, [u8; 64])>, i64) {
    let r = reports(Q, price, round);
    let med = settle_price(&r.iter().map(|x| x.1).collect::<Vec<_>>());
    (r, med)
}

#[test]
fn a_newer_round_above_the_line_cancels_the_close() {
    let (_, med) = dip_reports(R_DIP);
    let v = vault().closing(R_DIP, med);
    let newer = R_DIP + 600;
    let r = reports(Q, 4_385_964_912, newer); // KAS recovered
    let out = vec![TransactionOutput::new(VAULT as u64, p2p_spk(&v.reopened()))];
    assert_eq!(
        spend(
            &v,
            &r,
            newer,
            &miner(),
            WHO_MINER,
            PATH_CHALLENGE,
            out,
            newer as u64
        )
        .map(|_| ()),
        Ok(())
    );
}

#[test]
fn a_challenge_needs_a_newer_round_that_is_really_above_the_line() {
    let (_, med) = dip_reports(R_DIP);
    let v = vault().closing(R_DIP, med);
    let out = vec![TransactionOutput::new(VAULT as u64, p2p_spk(&v.reopened()))];
    // an older round, even above the line
    let older = R_DIP - 600;
    let r = reports(Q, 4_385_964_912, older);
    assert!(spend(
        &v,
        &r,
        older,
        &miner(),
        WHO_MINER,
        PATH_CHALLENGE,
        out.clone(),
        R_DIP as u64
    )
    .is_err());
    // a newer round that is still a dip
    let newer = R_DIP + 600;
    let (r, _) = dip_reports(newer);
    assert!(spend(
        &v,
        &r,
        newer,
        &miner(),
        WHO_MINER,
        PATH_CHALLENGE,
        out,
        newer as u64
    )
    .is_err());
}

#[test]
fn an_outsider_cannot_close_or_challenge() {
    let v = vault();
    let (r, med) = dip_reports(R_DIP);
    assert!(spend(
        &v,
        &r,
        R_DIP,
        &outsider(),
        WHO_HOLDER,
        PATH_CLOSE,
        closing_out(&v, R_DIP, med),
        R_DIP as u64
    )
    .is_err());
}

#[test]
fn settlement_still_works_while_closing() {
    let (_, med) = dip_reports(R_DIP);
    let v = vault().closing(R_DIP, med);
    let c = fair(Q);
    let price = settle_price(&c.reports.iter().map(|x| x.1).collect::<Vec<_>>());
    assert_eq!(
        spend(
            &v,
            &c.reports,
            0,
            &holder(),
            WHO_HOLDER,
            PATH_SETTLE,
            payout_outs(&v, price),
            ENDS as u64
        )
        .map(|_| ()),
        Ok(())
    );
}

// ---------------- transfers with the usage fee ----------------

fn feebox_io(fee: u64) -> (UtxoEntry, TransactionOutput) {
    let spk = mwatt_covenant::feebox::feebox_spk(&x(&miner()));
    (
        UtxoEntry::new(KAS as u64, spk.clone(), 0, false, None),
        TransactionOutput::new(KAS as u64 + fee, spk),
    )
}

/// Spend the vault (input 0) plus the miner's fee box (last input, deposit) with `outputs`.
fn transfer_tx(
    v: &P2pVault,
    to: [u8; 32],
    units: i64,
    signer: &Keypair,
    outputs: Vec<TransactionOutput>,
) -> Result<(), String> {
    let utxo = UtxoEntry::new(VAULT as u64, p2p_spk(v), 0, false, None);
    let (fb_in, _) = feebox_io(0);
    let fb_sig = pay_to_script_hash_signature_script(
        mwatt_covenant::feebox::feebox_redeem(&x(&miner())),
        mwatt_covenant::feebox::deposit_pushes(),
    )
    .unwrap();
    let placeholder =
        pay_to_script_hash_signature_script(p2p_redeem(v), transfer_pushes(&to, units, &[0u8; 65]))
            .unwrap();
    let budget = settle_budget(&placeholder);
    let mut inputs = vec![
        TransactionInput::new_with_compute_budget(
            TransactionOutpoint::new(Default::default(), 0),
            vec![],
            0,
            budget,
        ),
        TransactionInput::new_with_compute_budget(
            TransactionOutpoint::new(Default::default(), 1),
            fb_sig.clone(),
            0,
            mwatt_covenant::exec::budget(&fb_sig),
        ),
    ];
    let entries = vec![utxo.clone(), fb_in.clone()];
    let tx0 = Transaction::new(
        1,
        inputs.clone(),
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
        .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), signer)
        .serialize()
        .to_vec();
    sig.push(SIG_HASH_ALL.to_u8());
    inputs[0].signature_script =
        pay_to_script_hash_signature_script(p2p_redeem(v), transfer_pushes(&to, units, &sig))
            .unwrap();
    let tx = Transaction::new(1, inputs.clone(), outputs, 0, Default::default(), 0, vec![]);
    let ptx = PopulatedTransaction::new(&tx, entries.clone());
    for i in 0..2 {
        let cache = Cache::new(10);
        let reused = SigHashReusedValuesUnsync::new();
        let limit = if i == 0 {
            kaspa_consensus_core::tx::ComputeCommit::from(
                kaspa_consensus_core::mass::ComputeBudget::from(budget),
            )
            .allowed_script_units()
        } else {
            mwatt_covenant::exec::limit(&inputs[1])
        };
        let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
            &ptx,
            &inputs[i],
            i,
            &entries[i],
            EngineCtx::new(&cache).with_reused(&reused),
            Default::default(),
            limit,
        );
        vm.execute().map_err(|e| format!("input {i}: {e}"))?;
    }
    Ok(())
}

fn new_owner() -> Keypair {
    kp(203, 1)
}

#[test]
fn holder_sends_part_of_a_vault_and_pays_the_usage_fee() {
    let v = vault();
    let moved = 40_000; // 40 M-watt -> 1 tenth of the fee
    let share = VAULT * moved / v.units;
    let fee = usage_fee(&v, moved) as u64;
    assert_eq!(fee, 550_000);
    let (_, fb_out) = feebox_io(fee);
    let outs = vec![
        TransactionOutput::new(share as u64, p2p_spk(&v.part(moved, x(&new_owner())))),
        TransactionOutput::new(
            (VAULT - share) as u64,
            p2p_spk(&v.part(v.units - moved, x(&holder()))),
        ),
        fb_out,
    ];
    assert_eq!(
        transfer_tx(&v, x(&new_owner()), moved, &holder(), outs),
        Ok(())
    );
}

#[test]
fn holder_sends_the_whole_vault() {
    let v = vault();
    let fee = usage_fee(&v, v.units) as u64; // 100 M-watt -> 1 tenth
    let (_, fb_out) = feebox_io(fee);
    let outs = vec![
        TransactionOutput::new(VAULT as u64, p2p_spk(&v.part(v.units, x(&new_owner())))),
        fb_out,
    ];
    assert_eq!(
        transfer_tx(&v, x(&new_owner()), v.units, &holder(), outs),
        Ok(())
    );
}

#[test]
fn the_usage_fee_must_be_paid() {
    let v = vault();
    let moved = 40_000;
    let share = VAULT * moved / v.units;
    let (_, fb_out) = feebox_io(usage_fee(&v, moved) as u64 - 1);
    let outs = vec![
        TransactionOutput::new(share as u64, p2p_spk(&v.part(moved, x(&new_owner())))),
        TransactionOutput::new(
            (VAULT - share) as u64,
            p2p_spk(&v.part(v.units - moved, x(&holder()))),
        ),
        fb_out,
    ];
    assert!(transfer_tx(&v, x(&new_owner()), moved, &holder(), outs).is_err());
}

#[test]
fn a_transfer_cannot_skim_the_backing() {
    let v = vault();
    let moved = 40_000;
    let share = VAULT * moved / v.units;
    let (_, fb_out) = feebox_io(usage_fee(&v, moved) as u64);
    let outs = vec![
        TransactionOutput::new(share as u64 - 1, p2p_spk(&v.part(moved, x(&new_owner())))),
        TransactionOutput::new(
            (VAULT - share) as u64,
            p2p_spk(&v.part(v.units - moved, x(&holder()))),
        ),
        fb_out,
    ];
    assert!(transfer_tx(&v, x(&new_owner()), moved, &holder(), outs).is_err());
}

#[test]
fn only_the_holder_can_transfer() {
    let v = vault();
    let fee = usage_fee(&v, v.units) as u64;
    let (_, fb_out) = feebox_io(fee);
    let outs = vec![
        TransactionOutput::new(VAULT as u64, p2p_spk(&v.part(v.units, x(&new_owner())))),
        fb_out,
    ];
    assert!(transfer_tx(&v, x(&new_owner()), v.units, &miner(), outs.clone()).is_err());
    assert!(transfer_tx(&v, x(&new_owner()), v.units, &outsider(), outs).is_err());
}

#[test]
fn the_new_holder_can_settle() {
    let v = vault().part(vault().units, x(&new_owner()));
    let c = fair(Q);
    let price = settle_price(&c.reports.iter().map(|x| x.1).collect::<Vec<_>>());
    let owed = owed_at(&v, price).min(VAULT);
    let outs = vec![
        TransactionOutput::new(owed as u64, p2pk_spk(&x(&new_owner()))),
        TransactionOutput::new((VAULT - owed - FEE_MAX) as u64, p2pk_spk(&x(&miner()))),
    ];
    assert_eq!(
        spend(
            &v,
            &c.reports,
            0,
            &new_owner(),
            WHO_HOLDER,
            PATH_SETTLE,
            outs,
            ENDS as u64
        )
        .map(|_| ()),
        Ok(())
    );
}

// ---------------- attacks and edge cases ----------------

#[test]
fn attack_a_different_committee_cannot_price_the_vault() {
    // 64 other keys (say, nodes the settler runs) sign a friendlier price
    let fake: Vec<Keypair> = (0..COMMITTEE).map(|i| kp(1 + i as u8, 77)).collect();
    let fake_keys: Vec<[u8; 32]> = fake.iter().map(x).collect();
    let mut r: Vec<(usize, i64, [u8; 64])> = (0..Q)
        .map(|i| {
            let p = 4_385_964_912 / 2;
            let s = Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(node_message(ENDS, p)), &fake[i])
                .serialize();
            (i, p, s)
        })
        .collect();
    r.sort_by_key(|e| e.1);
    let c = fair(Q);
    let utxo = UtxoEntry::new(VAULT as u64, p2p_spk(&vault()), 0, false, None);
    let _ = utxo;
    // same pushes as a settlement, but the fake keys blob
    let v = vault();
    let outs = vec![
        TransactionOutput::new(c.holder_out as u64, p2pk_spk(&x(&holder()))),
        TransactionOutput::new(c.miner_out as u64, p2pk_spk(&x(&miner()))),
    ];
    let res = spend_with_keys(&v, &r, &fake_keys, &holder(), outs);
    assert!(res.is_err());
}

fn spend_with_keys(
    v: &P2pVault,
    reports: &[(usize, i64, [u8; 64])],
    ks: &[[u8; 32]],
    actor: &Keypair,
    outputs: Vec<TransactionOutput>,
) -> Result<(), String> {
    let utxo = UtxoEntry::new(VAULT as u64, p2p_spk(v), 0, false, None);
    let placeholder = pay_to_script_hash_signature_script(
        p2p_redeem(v),
        spend_pushes(reports, ks, 0, &[0u8; 65], WHO_HOLDER, PATH_SETTLE),
    )
    .unwrap();
    let budget = settle_budget(&placeholder);
    let mut input = TransactionInput::new_with_compute_budget(
        TransactionOutpoint::new(Default::default(), 0),
        vec![],
        0,
        budget,
    );
    let tx0 = Transaction::new(
        1,
        vec![input.clone()],
        outputs.clone(),
        ENDS as u64,
        Default::default(),
        0,
        vec![],
    );
    let mtx = MutableTransaction::with_entries(tx0, vec![utxo.clone()]);
    let reused = SigHashReusedValuesUnsync::new();
    let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), 0, SIG_HASH_ALL, &reused);
    let mut asig = Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), actor)
        .serialize()
        .to_vec();
    asig.push(SIG_HASH_ALL.to_u8());
    input.signature_script = pay_to_script_hash_signature_script(
        p2p_redeem(v),
        spend_pushes(reports, ks, 0, &asig, WHO_HOLDER, PATH_SETTLE),
    )
    .unwrap();
    let tx = Transaction::new(
        1,
        vec![input.clone()],
        outputs,
        ENDS as u64,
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
        kaspa_consensus_core::tx::ComputeCommit::from(
            kaspa_consensus_core::mass::ComputeBudget::from(budget),
        )
        .allowed_script_units(),
    );
    vm.execute().map_err(|e| e.to_string())
}

#[test]
fn attack_slot_numbers_out_of_range() {
    for bad in [COMMITTEE, usize::MAX >> 1] {
        let mut c = fair(Q);
        let p = c.reports[Q - 1].1;
        c.reports[Q - 1] = (bad, p, nsig(Q - 1, ENDS, p));
        assert!(run(&c).is_err(), "slot {bad}");
    }
}

#[test]
fn attack_claiming_more_prices_than_supplied() {
    // a junk extra signature among real ones is refused
    let c = fair(Q);
    let v = vault();
    let outs = vec![
        TransactionOutput::new(c.holder_out as u64, p2pk_spk(&x(&holder()))),
        TransactionOutput::new(c.miner_out as u64, p2pk_spk(&x(&miner()))),
    ];
    let mut pushes = spend_pushes(&c.reports, &keys(), 0, &[0u8; 65], WHO_HOLDER, PATH_SETTLE);
    let _ = &mut pushes; // the builder always states the true count; a forged count is tested via 47/49
    let mut more = c.reports.clone();
    more.push((Q, c.reports[Q - 1].1, [0u8; 64])); // an extra entry with a junk signature
    assert!(spend(
        &v,
        &more,
        0,
        &holder(),
        WHO_HOLDER,
        PATH_SETTLE,
        outs,
        ENDS as u64
    )
    .is_err());
}

#[test]
fn attack_transfer_zero_or_too_much() {
    let v = vault();
    let (_, fb_out) = feebox_io(usage_fee(&v, v.units) as u64);
    for units in [0, v.units + 1] {
        let outs = vec![
            TransactionOutput::new(VAULT as u64, p2p_spk(&v.part(units, x(&new_owner())))),
            fb_out.clone(),
        ];
        assert!(
            transfer_tx(&v, x(&new_owner()), units, &holder(), outs).is_err(),
            "units {units}"
        );
    }
}

#[test]
fn attack_transfer_while_closing_to_dodge_the_close() {
    let (_, med) = dip_reports(R_DIP);
    let v = vault().closing(R_DIP, med);
    let (_, fb_out) = feebox_io(usage_fee(&v, v.units) as u64);
    let outs = vec![
        TransactionOutput::new(VAULT as u64, p2p_spk(&v.part(v.units, x(&new_owner())))),
        fb_out,
    ];
    assert!(transfer_tx(&v, x(&new_owner()), v.units, &holder(), outs).is_err());
}

#[test]
fn attack_early_close_at_or_after_the_term_end() {
    let v = vault();
    let (r, med) = dip_reports(ENDS);
    assert!(spend(
        &v,
        &r,
        ENDS,
        &holder(),
        WHO_HOLDER,
        PATH_CLOSE,
        closing_out(&v, ENDS, med),
        ENDS as u64
    )
    .is_err());
}

#[test]
fn attack_finalize_an_open_vault() {
    let v = vault();
    assert!(spend(
        &v,
        &[],
        0,
        &holder(),
        WHO_HOLDER,
        PATH_FINALIZE,
        payout_outs(&v, 4_385_964_912),
        ENDS as u64
    )
    .is_err());
}

#[test]
fn attack_challenge_an_open_vault() {
    let v = vault();
    let r = reports(Q, 4_385_964_912, R_DIP);
    let out = vec![TransactionOutput::new(VAULT as u64, p2p_spk(&v.reopened()))];
    assert!(spend(
        &v,
        &r,
        R_DIP,
        &miner(),
        WHO_MINER,
        PATH_CHALLENGE,
        out,
        R_DIP as u64
    )
    .is_err());
}

#[test]
fn attack_holder_claims_to_be_the_miner() {
    let mut c = fair(Q);
    c.who = WHO_MINER; // holder's signature presented as the miner's
    assert!(run(&c).is_err());
}

/// If KAS collapsed so far that owed x price overflows 64 bits, settlement must still be possible
/// (the holder gets the whole vault), never stuck.
#[test]
fn edge_a_huge_price_never_locks_the_vault() {
    let mut v = vault();
    v.units = 1_000_000_000; // a million M-watt
    let p = 900_000_000_000_000; // KAS at ~$0.0000001
    let r: Vec<(usize, i64, [u8; 64])> = (0..Q).map(|i| (i, p, nsig(i, ENDS, p))).collect();
    let outs = vec![TransactionOutput::new(
        VAULT as u64,
        p2pk_spk(&x(&holder())),
    )];
    assert_eq!(
        spend(
            &v,
            &r,
            0,
            &holder(),
            WHO_HOLDER,
            PATH_SETTLE,
            outs,
            ENDS as u64
        )
        .map(|_| ()),
        Ok(())
    );
}

#[test]
fn attack_transfer_cannot_rewrite_the_terms() {
    let v = vault();
    let (_, fb_out) = feebox_io(usage_fee(&v, v.units) as u64);
    // receiver's vault with a later end, a cheaper kWh price, or a different committee
    let mut later = v.part(v.units, x(&new_owner()));
    later.ends_at += 6_000;
    let mut cheaper = v.part(v.units, x(&new_owner()));
    cheaper.kwh_micro_usd = 1;
    let mut other_nodes = v.part(v.units, x(&new_owner()));
    other_nodes.committee_hash = [1u8; 32];
    for bad in [later, cheaper, other_nodes] {
        let outs = vec![
            TransactionOutput::new(VAULT as u64, p2p_spk(&bad)),
            fb_out.clone(),
        ];
        assert!(transfer_tx(&v, x(&new_owner()), v.units, &holder(), outs).is_err());
    }
}

#[test]
fn attack_close_cannot_rewrite_the_terms() {
    let v = vault();
    let (r, med) = dip_reports(R_DIP);
    let mut bad = v.closing(R_DIP, med);
    bad.holder_key = x(&outsider());
    let out = vec![TransactionOutput::new(VAULT as u64, p2p_spk(&bad))];
    assert!(spend(
        &v,
        &r,
        R_DIP,
        &miner(),
        WHO_MINER,
        PATH_CLOSE,
        out,
        R_DIP as u64
    )
    .is_err());
}

// ---------------- fallbacks: late settle with a simple majority, and mutual agreement ----------------

#[test]
fn striking_nodes_cannot_freeze_a_vault_after_24_hours() {
    let v = vault();
    let r = reports(FALLBACK_QUORUM as usize, 4_385_964_912, ENDS); // only 33 of 64 sign
    let price = settle_price(&r.iter().map(|x| x.1).collect::<Vec<_>>());
    let late = (ENDS + FALLBACK_DELAY) as u64;
    assert_eq!(
        spend(
            &v,
            &r,
            0,
            &holder(),
            WHO_HOLDER,
            PATH_SETTLE_LATE,
            payout_outs(&v, price),
            late
        )
        .map(|_| ()),
        Ok(())
    );
    // not before the 24 hours are up
    assert!(spend(
        &v,
        &r,
        0,
        &holder(),
        WHO_HOLDER,
        PATH_SETTLE_LATE,
        payout_outs(&v, price),
        late - 1
    )
    .is_err());
    // and 33 signatures are not enough for a normal settle
    assert!(spend(
        &v,
        &r,
        0,
        &holder(),
        WHO_HOLDER,
        PATH_SETTLE,
        payout_outs(&v, price),
        late
    )
    .is_err());
}

#[test]
fn late_settle_still_needs_a_majority() {
    let v = vault();
    let r = reports(FALLBACK_QUORUM as usize - 1, 4_385_964_912, ENDS);
    let price = settle_price(&r.iter().map(|x| x.1).collect::<Vec<_>>());
    let late = (ENDS + FALLBACK_DELAY) as u64;
    assert!(spend(
        &v,
        &r,
        0,
        &holder(),
        WHO_HOLDER,
        PATH_SETTLE_LATE,
        payout_outs(&v, price),
        late
    )
    .is_err());
}

fn mutual(
    v: &P2pVault,
    first: &Keypair,
    who: i64,
    other: &Keypair,
    outputs: Vec<TransactionOutput>,
) -> Result<(), String> {
    let utxo = UtxoEntry::new(VAULT as u64, p2p_spk(v), 0, false, None);
    let placeholder = pay_to_script_hash_signature_script(
        p2p_redeem(v),
        mutual_pushes(&[0u8; 65], &[0u8; 65], who),
    )
    .unwrap();
    let budget = settle_budget(&placeholder);
    let mut input = TransactionInput::new_with_compute_budget(
        TransactionOutpoint::new(Default::default(), 0),
        vec![],
        0,
        budget,
    );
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
    let sign = |k: &Keypair| {
        let mut s = Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), k)
            .serialize()
            .to_vec();
        s.push(SIG_HASH_ALL.to_u8());
        s
    };
    input.signature_script = pay_to_script_hash_signature_script(
        p2p_redeem(v),
        mutual_pushes(&sign(first), &sign(other), who),
    )
    .unwrap();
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
        kaspa_consensus_core::tx::ComputeCommit::from(
            kaspa_consensus_core::mass::ComputeBudget::from(budget),
        )
        .allowed_script_units(),
    );
    vm.execute().map_err(|e| e.to_string())
}

#[test]
fn holder_and_miner_can_agree_any_split_any_time() {
    let v = vault();
    let outs = vec![
        TransactionOutput::new(200 * KAS as u64, p2pk_spk(&x(&holder()))),
        TransactionOutput::new(99 * KAS as u64, p2pk_spk(&x(&miner()))),
    ];
    assert_eq!(
        mutual(&v, &holder(), WHO_HOLDER, &miner(), outs.clone()),
        Ok(())
    );
    assert_eq!(
        mutual(&v, &miner(), WHO_MINER, &holder(), outs.clone()),
        Ok(())
    );
    // even while closing
    let (_, med) = dip_reports(R_DIP);
    assert_eq!(
        mutual(
            &v.closing(R_DIP, med),
            &holder(),
            WHO_HOLDER,
            &miner(),
            outs
        ),
        Ok(())
    );
}

#[test]
fn mutual_needs_both_parties() {
    let v = vault();
    let outs = vec![TransactionOutput::new(
        299 * KAS as u64,
        p2pk_spk(&x(&holder())),
    )];
    // holder plus an outsider, or the holder twice
    assert!(mutual(&v, &holder(), WHO_HOLDER, &outsider(), outs.clone()).is_err());
    assert!(mutual(&v, &holder(), WHO_HOLDER, &holder(), outs.clone()).is_err());
    assert!(mutual(&v, &miner(), WHO_MINER, &miner(), outs).is_err());
}

#[test]
fn every_path_fits_the_15_signature_check_standard_limit() {
    // Kaspa nodes refuse to relay an input whose redeem script holds more than 15 signature
    // checks (counted statically, including from-stack ones). This caught the 64-node design.
    let v = vault();
    let sig = pay_to_script_hash_signature_script(p2p_redeem(&v), vec![]).unwrap();
    let n = kaspa_txscript::p2sh_sig_scanner(&sig, &p2p_spk(&v));
    assert!(n <= 15, "redeem script has {n} signature checks");
}
