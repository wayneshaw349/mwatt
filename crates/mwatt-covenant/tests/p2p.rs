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
        value_micro_usd: 4_500_000, // $4.50 of kWh value
        ends_at: ENDS,
        opened_at: OPENED,
        state: STATE_OPEN,
        close_round: 0,
        close_price: 0,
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
    let owed = (price / 1000) * vault().value_micro_usd / 1000;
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
    assert!(run(&fair(48)).is_ok(), "{:?}", run(&fair(48)));
}

#[test]
fn miner_can_settle_too() {
    let mut c = fair(48);
    c.actor = miner();
    c.who = WHO_MINER;
    assert!(run(&c).is_ok());
}

#[test]
fn all_64_nodes_can_be_counted() {
    assert_eq!(run(&fair(64)).map(|_| ()), Ok(()));
}

#[test]
fn nobody_else_can_settle() {
    let mut c = fair(48);
    c.actor = outsider();
    assert!(run(&c).is_err());
}

#[test]
fn fewer_than_48_prices_is_refused() {
    assert!(run(&fair(47)).is_err());
}

#[test]
fn not_before_the_term_ends() {
    let mut c = fair(48);
    c.lock_time = ENDS as u64 - 1;
    assert!(run(&c).is_err());
}

#[test]
fn a_price_signed_for_another_round_is_refused() {
    let mut c = fair(48);
    c.reports = reports(48, 4_385_964_912, ENDS - 6_000);
    assert!(run(&c).is_err());
}

#[test]
fn one_node_cannot_be_counted_twice() {
    let mut c = fair(48);
    // node 0 signs a second price and is listed again (replacing node 47's entry)
    let dup_price = c.reports[47].1;
    c.reports[47] = (0, dup_price, nsig(0, ENDS, dup_price));
    assert!(run(&c).is_err());
}

#[test]
fn an_unsorted_list_is_refused() {
    let mut c = fair(48);
    c.reports.swap(10, 30);
    assert!(run(&c).is_err());
}

#[test]
fn holder_cannot_be_underpaid() {
    let mut c = fair(48);
    c.holder_out -= 1;
    c.miner_out += 1;
    assert!(run(&c).is_err());
}

#[test]
fn payout_cannot_be_redirected() {
    let mut c = fair(48);
    c.holder_spk_key = x(&outsider());
    assert!(run(&c).is_err());
}

#[test]
fn outliers_are_ignored_by_the_median() {
    // 48 prices: 6 wildly high and 6 wildly low are all dropped (48 / 8 = 6 each side).
    let base = 4_385_964_912;
    let mut r: Vec<(usize, i64)> = (0..48).map(|i| (i, base)).collect();
    for i in 0..6 {
        r[i].1 = 1;
        r[47 - i].1 = base * 10;
    }
    r.sort_by_key(|&(_, p)| p);
    let reps: Vec<(usize, i64, [u8; 64])> = r
        .into_iter()
        .map(|(i, p)| (i, p, nsig(i, ENDS, p)))
        .collect();
    let prices: Vec<i64> = reps.iter().map(|x| x.1).collect();
    assert_eq!(settle_price(&prices), base);
    let mut c = fair(48);
    c.reports = reps;
    let owed = (base / 1000) * vault().value_micro_usd / 1000;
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
    let r = reports(48, DIP, round);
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
    let r = reports(48, 4_385_964_912, R_DIP);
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
    let t = (R_DIP + CHALLENGE_WINDOW) as u64;
    assert_eq!(
        spend(
            &v,
            &[],
            0,
            &miner(),
            WHO_MINER,
            PATH_FINALIZE,
            payout_outs(&v, med),
            t
        )
        .map(|_| ()),
        Ok(())
    );
    // not before the window ends
    assert!(spend(
        &v,
        &[],
        0,
        &miner(),
        WHO_MINER,
        PATH_FINALIZE,
        payout_outs(&v, med),
        t - 1
    )
    .is_err());
}

#[test]
fn a_newer_round_above_the_line_cancels_the_close() {
    let (_, med) = dip_reports(R_DIP);
    let v = vault().closing(R_DIP, med);
    let newer = R_DIP + 600;
    let r = reports(48, 4_385_964_912, newer); // KAS recovered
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
    let r = reports(48, 4_385_964_912, older);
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
    let c = fair(48);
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
