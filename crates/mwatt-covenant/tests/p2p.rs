//! Peer-to-peer vault: prices collected from the whole node registry in batches of 13, stored
//! in the vault; settled at the tally's median by the holder or the miner.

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
const VAULT: i64 = 300 * KAS;
const P: i64 = 4_385_964_912; // KAS at $0.0228
const DIP: i64 = P * 3; // KAS at a third
const R_DIP: i64 = 400_000;
const SETTLE_AT: u64 = (ENDS + COLLECT_WINDOW) as u64;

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
fn new_owner() -> Keypair {
    kp(203, 1)
}
fn keys() -> Vec<[u8; 32]> {
    (0..COMMITTEE).map(|i| x(&node(i))).collect()
}
fn vault() -> P2pVault {
    P2pVault {
        units: 100_000,        // 100 M-watt
        kwh_micro_usd: 45_000, // $0.045 per kWh
        ends_at: ENDS,
        opened_at: OPENED,
        state: STATE_OPEN,
        fee_per_transfer: 5_500_000,
        holder_key: x(&holder()),
        miner_key: x(&miner()),
        committee_hash: committee_hash(&keys()),
        ..Default::default()
    }
}
fn nsig(i: usize, round: i64, price: i64) -> [u8; 64] {
    Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(node_message(round, price)), &node(i))
        .serialize()
}
/// Nodes `from..from+n` near price `p`.
fn prices(from: usize, n: usize, p: i64) -> Vec<(usize, i64)> {
    (from..from + n)
        .map(|i| (i, p + ((i as i64 * 37) % 11 - 5) * 1_000))
        .collect()
}
/// A vault whose tally for `round` already holds `r` (as if the batches had been collected).
fn tallied(v: &P2pVault, round: i64, r: &[(usize, i64)]) -> P2pVault {
    v.with_batch(round, r).0
}

/// Run input 0 (the vault, holding VAULT) with `pushes(sig)`; signed by `actor` if given.
fn run(
    v: &P2pVault,
    pushes: impl Fn(&[u8]) -> Vec<u8>,
    actor: Option<&Keypair>,
    outputs: Vec<TransactionOutput>,
    lock_time: u64,
) -> Result<u64, String> {
    let utxo = UtxoEntry::new(VAULT as u64, p2p_spk(v), 0, false, None);
    let placeholder =
        pay_to_script_hash_signature_script(p2p_redeem(v), pushes(&[0u8; 65])).unwrap();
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
    let sig = match actor {
        Some(a) => {
            let mut s = Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), a)
                .serialize()
                .to_vec();
            s.push(SIG_HASH_ALL.to_u8());
            s
        }
        None => vec![],
    };
    input.signature_script =
        pay_to_script_hash_signature_script(p2p_redeem(v), pushes(&sig)).unwrap();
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
    if std::env::var("MWATT_UNITS").is_ok() {
        eprintln!(
            "units={used} budget={budget} sigscript={}B",
            input.signature_script.len()
        );
    }
    res.map(|_| used).map_err(|e| e.to_string())
}

/// A priced path (settle, late, close, challenge, finalize) by `actor`.
fn priced(
    v: &P2pVault,
    actor: &Keypair,
    who: i64,
    path: i64,
    outputs: Vec<TransactionOutput>,
    lock: u64,
) -> Result<u64, String> {
    run(
        v,
        |s| spend_pushes(s, who, path),
        Some(actor),
        outputs,
        lock,
    )
}

/// Collect `batch` for `round` (signed by each node): Ok(new vault) if the covenant accepts.
fn collect(
    v: &P2pVault,
    round: i64,
    batch: &[(usize, i64)],
    lock: u64,
) -> Result<P2pVault, String> {
    let (nv, pos) = v.with_batch(round, batch);
    let entries: Vec<_> = batch
        .iter()
        .zip(pos)
        .map(|(&(i, p), j)| (i, p, nsig(i, round, p), j))
        .collect();
    collect_raw(
        v,
        round,
        &entries,
        &keys(),
        vec![TransactionOutput::new(VAULT as u64, p2p_spk(&nv))],
        lock,
    )?;
    Ok(nv)
}
fn collect_raw(
    v: &P2pVault,
    round: i64,
    entries: &[(usize, i64, [u8; 64], usize)],
    ks: &[[u8; 32]],
    outputs: Vec<TransactionOutput>,
    lock: u64,
) -> Result<u64, String> {
    run(
        v,
        |_| collect_pushes(entries, ks, round),
        None,
        outputs,
        lock,
    )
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
fn settled(n: usize) -> P2pVault {
    tallied(&vault(), ENDS, &prices(0, n, P))
}

// ---------------- collecting ----------------

#[test]
fn batches_of_13_fill_the_tally_and_anyone_may_add_them() {
    let mut v = vault();
    for (from, n) in [(0, 13), (13, 13), (26, 13), (39, 13), (52, 12)] {
        v = collect(&v, ENDS, &prices(from, n, P), SETTLE_AT)
            .unwrap_or_else(|e| panic!("batch at {from}: {e}"));
    }
    assert_eq!(v.tally.len(), 64);
    // the whole registry counted; one more can't fit
    assert!(collect(&v, ENDS, &[(0, P)], SETTLE_AT).is_err());
    assert_eq!(
        priced(
            &v,
            &holder(),
            WHO_HOLDER,
            PATH_SETTLE,
            payout_outs(&v, v.tally_price()),
            SETTLE_AT
        )
        .map(|_| ()),
        Ok(())
    );
}

#[test]
fn a_forged_or_misattributed_price_is_refused() {
    let v = vault();
    let (nv, pos) = v.with_batch(ENDS, &[(3, P)]);
    let out = vec![TransactionOutput::new(VAULT as u64, p2p_spk(&nv))];
    // node 4 signs but claims to be node 3
    assert!(collect_raw(
        &v,
        ENDS,
        &[(3, P, nsig(4, ENDS, P), pos[0])],
        &keys(),
        out.clone(),
        SETTLE_AT
    )
    .is_err());
    // signed for another price
    assert!(collect_raw(
        &v,
        ENDS,
        &[(3, P, nsig(3, ENDS, P + 1), pos[0])],
        &keys(),
        out.clone(),
        SETTLE_AT
    )
    .is_err());
    // signed for another round
    assert!(collect_raw(
        &v,
        ENDS,
        &[(3, P, nsig(3, ENDS - 600, P), pos[0])],
        &keys(),
        out.clone(),
        SETTLE_AT
    )
    .is_err());
    // the real one works
    assert!(collect_raw(
        &v,
        ENDS,
        &[(3, P, nsig(3, ENDS, P), pos[0])],
        &keys(),
        out,
        SETTLE_AT
    )
    .is_ok());
}

#[test]
fn a_node_counts_once() {
    let v = collect(&vault(), ENDS, &prices(0, 5, P), SETTLE_AT).unwrap();
    // again in a later batch
    assert!(collect(&v, ENDS, &[(2, P + 7)], SETTLE_AT).is_err());
    // twice in one batch
    assert!(collect(&vault(), ENDS, &[(9, P), (9, P + 1)], SETTLE_AT).is_err());
}

#[test]
fn the_tally_must_stay_sorted_and_exact() {
    let v = collect(&vault(), ENDS, &prices(0, 5, P), SETTLE_AT).unwrap();
    let (nv, pos) = v.with_batch(ENDS, &[(20, P)]);
    let good = (20, P, nsig(20, ENDS, P), pos[0]);
    let out = vec![TransactionOutput::new(VAULT as u64, p2p_spk(&nv))];
    for bad_pos in [pos[0] + 1, pos[0].saturating_sub(2), 6] {
        if bad_pos != pos[0] {
            assert!(
                collect_raw(
                    &v,
                    ENDS,
                    &[(20, P, good.2, bad_pos)],
                    &keys(),
                    out.clone(),
                    SETTLE_AT
                )
                .is_err(),
                "pos {bad_pos}"
            );
        }
    }
    // output must be exactly the new tally, holding all the KAS
    let wrong = vec![TransactionOutput::new(VAULT as u64, p2p_spk(&v))];
    assert!(collect_raw(&v, ENDS, &[good], &keys(), wrong, SETTLE_AT).is_err());
    let less = vec![TransactionOutput::new(VAULT as u64 - 1, p2p_spk(&nv))];
    assert!(collect_raw(&v, ENDS, &[good], &keys(), less, SETTLE_AT).is_err());
    // another registry's keys
    let mut other = keys();
    other[20] = x(&outsider());
    assert!(collect_raw(&v, ENDS, &[good], &other, out.clone(), SETTLE_AT).is_err());
    assert!(collect_raw(&v, ENDS, &[good], &keys(), out, SETTLE_AT).is_ok());
}

#[test]
fn rounds_must_be_real_usable_and_not_older() {
    // future round
    assert!(collect(&vault(), ENDS, &prices(0, 3, P), ENDS as u64 - 1).is_err());
    // an open vault can't collect for a round after its term
    assert!(collect(&vault(), ENDS + 600, &prices(0, 3, P), SETTLE_AT + 600).is_err());
    // nor before it opened
    assert!(collect(&vault(), OPENED - 600, &prices(0, 3, P), SETTLE_AT).is_err());
    // once collecting for ENDS, an older round is refused
    let v = collect(&vault(), ENDS, &prices(0, 3, P), SETTLE_AT).unwrap();
    assert!(collect(&v, R_DIP, &prices(5, 3, DIP), SETTLE_AT).is_err());
}

#[test]
fn a_newer_round_starts_a_fresh_tally() {
    let v = collect(&vault(), R_DIP, &prices(0, 5, DIP), R_DIP as u64).unwrap();
    let v2 = collect(&v, R_DIP + 600, &prices(0, 3, P), R_DIP as u64 + 600).unwrap();
    assert_eq!(v2.tally_round, R_DIP + 600);
    assert_eq!(v2.tally.len(), 3);
}

// ---------------- settling ----------------

#[test]
fn settles_at_the_median_of_everyone_who_signed() {
    let v = settled(40);
    let outs = payout_outs(&v, v.tally_price());
    assert_eq!(
        priced(
            &v,
            &holder(),
            WHO_HOLDER,
            PATH_SETTLE,
            outs.clone(),
            SETTLE_AT
        )
        .map(|_| ()),
        Ok(())
    );
    assert_eq!(
        priced(
            &v,
            &miner(),
            WHO_MINER,
            PATH_SETTLE,
            outs.clone(),
            SETTLE_AT
        )
        .map(|_| ()),
        Ok(())
    );
    assert!(priced(
        &v,
        &outsider(),
        WHO_HOLDER,
        PATH_SETTLE,
        outs.clone(),
        SETTLE_AT
    )
    .is_err());
    assert!(priced(&v, &holder(), WHO_MINER, PATH_SETTLE, outs, SETTLE_AT).is_err());
    // claims to be the miner
}

#[test]
fn settle_waits_for_the_collection_window_and_a_majority() {
    let v = settled(Q);
    let outs = payout_outs(&v, v.tally_price());
    assert!(priced(
        &v,
        &holder(),
        WHO_HOLDER,
        PATH_SETTLE,
        outs.clone(),
        SETTLE_AT - 1
    )
    .is_err());
    assert!(priced(&v, &holder(), WHO_HOLDER, PATH_SETTLE, outs, SETTLE_AT).is_ok());
    let thin = settled(Q - 1);
    assert!(priced(
        &thin,
        &holder(),
        WHO_HOLDER,
        PATH_SETTLE,
        payout_outs(&thin, thin.tally_price()),
        SETTLE_AT
    )
    .is_err());
}

#[test]
fn settle_needs_the_tally_for_the_term_end() {
    let v = tallied(&vault(), R_DIP, &prices(0, 40, P));
    assert!(priced(
        &v,
        &holder(),
        WHO_HOLDER,
        PATH_SETTLE,
        payout_outs(&v, P),
        SETTLE_AT
    )
    .is_err());
}

#[test]
fn the_holder_cannot_be_underpaid_or_redirected() {
    let v = settled(40);
    let mut outs = payout_outs(&v, v.tally_price());
    outs[0] = TransactionOutput::new(outs[0].value - 1, outs[0].script_public_key.clone());
    assert!(priced(&v, &miner(), WHO_MINER, PATH_SETTLE, outs, SETTLE_AT).is_err());
    let mut outs = payout_outs(&v, v.tally_price());
    outs[0] = TransactionOutput::new(outs[0].value, p2pk_spk(&x(&outsider())));
    assert!(priced(&v, &miner(), WHO_MINER, PATH_SETTLE, outs, SETTLE_AT).is_err());
}

#[test]
fn liars_at_the_edges_do_not_move_the_median() {
    let mut r = prices(0, 40, P);
    for (i, p) in r.iter_mut().take(8) {
        let _ = i;
        *p = 1;
    }
    for (_, p) in r.iter_mut().skip(32) {
        *p = P * 10;
    }
    let v = tallied(&vault(), ENDS, &r);
    let med = v.tally_price();
    assert!((med - P).abs() < P / 1000, "median {med}");
    assert!(priced(
        &v,
        &holder(),
        WHO_HOLDER,
        PATH_SETTLE,
        payout_outs(&v, med),
        SETTLE_AT
    )
    .is_ok());
}

#[test]
fn late_settle_after_24_hours_with_fewer_prices() {
    let v = settled(FALLBACK_QUORUM as usize);
    let outs = payout_outs(&v, v.tally_price());
    let late = (ENDS + FALLBACK_DELAY) as u64;
    assert!(priced(
        &v,
        &holder(),
        WHO_HOLDER,
        PATH_SETTLE_LATE,
        outs.clone(),
        late
    )
    .is_ok());
    assert!(priced(
        &v,
        &holder(),
        WHO_HOLDER,
        PATH_SETTLE_LATE,
        outs.clone(),
        late - 1
    )
    .is_err());
    assert!(priced(&v, &holder(), WHO_HOLDER, PATH_SETTLE, outs, late).is_err()); // too few for a normal settle
    let thin = settled(FALLBACK_QUORUM as usize - 1);
    assert!(priced(
        &thin,
        &holder(),
        WHO_HOLDER,
        PATH_SETTLE_LATE,
        payout_outs(&thin, thin.tally_price()),
        late
    )
    .is_err());
}

#[test]
fn a_huge_price_never_locks_the_vault() {
    let v = tallied(&vault(), ENDS, &prices(0, Q, i64::MAX / 4));
    let outs = vec![TransactionOutput::new(
        VAULT as u64,
        p2pk_spk(&x(&holder())),
    )];
    assert!(priced(&v, &holder(), WHO_HOLDER, PATH_SETTLE, outs, SETTLE_AT).is_ok());
}

// ---------------- early close ----------------

fn dipped() -> P2pVault {
    tallied(&vault(), R_DIP, &prices(0, Q, DIP))
}
fn closing_out(v: &P2pVault, round: i64, price: i64) -> Vec<TransactionOutput> {
    vec![TransactionOutput::new(
        VAULT as u64,
        p2p_spk(&v.closing(round, price)),
    )]
}

#[test]
fn a_dip_closes_the_vault_and_clears_the_tally() {
    let v = dipped();
    let med = v.tally_price();
    assert!(VAULT * 100 <= owed_at(&v, med) * CLOSE_AT_PCT);
    assert_eq!(
        priced(
            &v,
            &miner(),
            WHO_MINER,
            PATH_CLOSE,
            closing_out(&v, R_DIP, med),
            R_DIP as u64
        )
        .map(|_| ()),
        Ok(())
    );
    // must record the real round and price
    assert!(priced(
        &v,
        &miner(),
        WHO_MINER,
        PATH_CLOSE,
        closing_out(&v, R_DIP, med + 1),
        R_DIP as u64
    )
    .is_err());
    assert!(priced(
        &v,
        &miner(),
        WHO_MINER,
        PATH_CLOSE,
        closing_out(&v, R_DIP - 600, med),
        R_DIP as u64
    )
    .is_err());
    assert!(priced(
        &v,
        &outsider(),
        WHO_MINER,
        PATH_CLOSE,
        closing_out(&v, R_DIP, med),
        R_DIP as u64
    )
    .is_err());
}

#[test]
fn no_close_while_backing_is_fine_or_at_the_term_end() {
    let v = tallied(&vault(), R_DIP, &prices(0, Q, P));
    assert!(priced(
        &v,
        &miner(),
        WHO_MINER,
        PATH_CLOSE,
        closing_out(&v, R_DIP, v.tally_price()),
        R_DIP as u64
    )
    .is_err());
    let e = tallied(&vault(), ENDS, &prices(0, Q, DIP));
    assert!(priced(
        &e,
        &miner(),
        WHO_MINER,
        PATH_CLOSE,
        closing_out(&e, ENDS, e.tally_price()),
        SETTLE_AT
    )
    .is_err());
    let early = tallied(&vault(), OPENED - 600, &prices(0, Q, DIP));
    assert!(priced(
        &early,
        &miner(),
        WHO_MINER,
        PATH_CLOSE,
        closing_out(&early, OPENED - 600, early.tally_price()),
        R_DIP as u64
    )
    .is_err());
}

#[test]
fn a_newer_recovered_round_cancels_the_close() {
    let c = vault().closing(R_DIP, DIP);
    let newer = R_DIP + 600;
    // the collection for a newer round works on a closing vault
    let mut v = c.clone();
    for (from, n) in [(0, 13), (13, 13), (26, 7)] {
        v = collect(&v, newer, &prices(from, n, P), newer as u64).unwrap();
    }
    let back = vec![TransactionOutput::new(VAULT as u64, p2p_spk(&c.reopened()))];
    assert_eq!(
        priced(
            &v,
            &holder(),
            WHO_HOLDER,
            PATH_CHALLENGE,
            back.clone(),
            newer as u64
        )
        .map(|_| ()),
        Ok(())
    );
    // not if KAS is still down
    let still = tallied(&c, newer, &prices(0, Q, DIP));
    assert!(priced(
        &still,
        &holder(),
        WHO_HOLDER,
        PATH_CHALLENGE,
        back.clone(),
        newer as u64
    )
    .is_err());
    // not on an open vault
    let open = tallied(&vault(), newer, &prices(0, Q, P));
    assert!(priced(
        &open,
        &holder(),
        WHO_HOLDER,
        PATH_CHALLENGE,
        back,
        newer as u64
    )
    .is_err());
}

#[test]
fn finalize_pays_at_a_fresh_full_tally_after_the_window() {
    let c = vault().closing(R_DIP, DIP);
    let fin = R_DIP + CHALLENGE_WINDOW;
    let at = (fin + COLLECT_WINDOW) as u64;
    // a price where the holder is owed 90% of the vault, so it differs from the close price's
    let p90 = (DIP as i128 * (VAULT as i128 * 9 / 10) / owed_at(&c, DIP) as i128) as i64;
    let v = tallied(&c, fin, &prices(0, Q, p90));
    let med = v.tally_price();
    assert!(owed_at(&v, med) < VAULT);
    assert_eq!(
        priced(
            &v,
            &miner(),
            WHO_MINER,
            PATH_FINALIZE,
            payout_outs(&v, med),
            at
        )
        .map(|_| ()),
        Ok(())
    );
    assert!(priced(
        &v,
        &miner(),
        WHO_MINER,
        PATH_FINALIZE,
        payout_outs(&v, DIP),
        at
    )
    .is_err()); // stale price
    assert!(priced(
        &v,
        &miner(),
        WHO_MINER,
        PATH_FINALIZE,
        payout_outs(&v, med),
        at - 1
    )
    .is_err()); // too soon
    let other = tallied(&c, fin + 600, &prices(0, Q, p90));
    assert!(priced(
        &other,
        &miner(),
        WHO_MINER,
        PATH_FINALIZE,
        payout_outs(&other, med),
        at + 600
    )
    .is_err());
    let open = tallied(&vault(), fin, &prices(0, Q, p90));
    assert!(priced(
        &open,
        &miner(),
        WHO_MINER,
        PATH_FINALIZE,
        payout_outs(&open, med),
        at
    )
    .is_err());
}

// ---------------- transfers ----------------

fn feebox_io(fee: u64) -> (UtxoEntry, TransactionOutput) {
    let spk = mwatt_covenant::feebox::feebox_spk(&x(&miner()));
    (
        UtxoEntry::new(KAS as u64, spk.clone(), 0, false, None),
        TransactionOutput::new(KAS as u64 + fee, spk),
    )
}
fn transfer_tx(
    v: &P2pVault,
    to: [u8; 32],
    units: i64,
    signer: &Keypair,
    outputs: Vec<TransactionOutput>,
) -> Result<(), String> {
    fee_tx(
        v,
        |sig| transfer_pushes(&to, units, sig),
        Some(signer),
        outputs,
    )
}
fn take_tx(
    v: &P2pVault,
    to: [u8; 32],
    units: i64,
    outputs: Vec<TransactionOutput>,
) -> Result<(), String> {
    fee_tx(v, |_| take_pushes(&to, units), None, outputs)
}
/// Vault (input 0) + the miner's fee box (last input), with `pushes(sig)` on the vault.
fn fee_tx(
    v: &P2pVault,
    pushes: impl Fn(&[u8]) -> Vec<u8>,
    signer: Option<&Keypair>,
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
        pay_to_script_hash_signature_script(p2p_redeem(v), pushes(&[0u8; 65])).unwrap();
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
    let sig = match signer {
        Some(k) => {
            let mut s = Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), k)
                .serialize()
                .to_vec();
            s.push(SIG_HASH_ALL.to_u8());
            s
        }
        None => vec![],
    };
    inputs[0].signature_script =
        pay_to_script_hash_signature_script(p2p_redeem(v), pushes(&sig)).unwrap();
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
fn split_outs(v: &P2pVault, units: i64, fee: u64) -> Vec<TransactionOutput> {
    let share = VAULT * units / v.units;
    let mut o = vec![TransactionOutput::new(
        share as u64,
        p2p_spk(&v.part(units, x(&new_owner()))),
    )];
    if units < v.units {
        o.push(TransactionOutput::new(
            (VAULT - share) as u64,
            p2p_spk(&v.part(v.units - units, v.holder_key)),
        ));
    }
    o.push(feebox_io(fee).1);
    o
}

#[test]
fn holder_sends_part_or_all_and_pays_the_usage_fee() {
    let v = vault();
    let fee = usage_fee(&v, 40_000) as u64;
    assert_eq!(
        transfer_tx(
            &v,
            x(&new_owner()),
            40_000,
            &holder(),
            split_outs(&v, 40_000, fee)
        ),
        Ok(())
    );
    let all = usage_fee(&v, v.units) as u64;
    assert_eq!(
        transfer_tx(
            &v,
            x(&new_owner()),
            v.units,
            &holder(),
            split_outs(&v, v.units, all)
        ),
        Ok(())
    );
    // the fee must be paid, only the holder sends, and no skimming
    assert!(transfer_tx(
        &v,
        x(&new_owner()),
        40_000,
        &holder(),
        split_outs(&v, 40_000, fee - 1)
    )
    .is_err());
    assert!(transfer_tx(
        &v,
        x(&new_owner()),
        40_000,
        &miner(),
        split_outs(&v, 40_000, fee)
    )
    .is_err());
    let mut skim = split_outs(&v, 40_000, fee);
    skim[1] = TransactionOutput::new(skim[1].value - 1, skim[1].script_public_key.clone());
    assert!(transfer_tx(&v, x(&new_owner()), 40_000, &holder(), skim).is_err());
    assert!(transfer_tx(&v, x(&new_owner()), 0, &holder(), split_outs(&v, 1, fee)).is_err());
}

#[test]
fn no_transfers_while_closing_or_during_a_collection() {
    let c = vault().closing(R_DIP, DIP);
    let fee = usage_fee(&c, 40_000) as u64;
    assert!(transfer_tx(
        &c,
        x(&new_owner()),
        40_000,
        &holder(),
        split_outs(&c, 40_000, fee)
    )
    .is_err());
    let t = tallied(&vault(), R_DIP, &prices(0, 3, P));
    assert!(transfer_tx(
        &t,
        x(&new_owner()),
        40_000,
        &holder(),
        split_outs(&t, 40_000, fee)
    )
    .is_err());
}

// ---------------- order book: list and take ----------------

const ASK: i64 = 30_000_000; // 0.3 KAS per whole M-watt

#[test]
fn the_holder_lists_reprices_and_unlists() {
    let v = vault();
    let listed = vec![TransactionOutput::new(
        VAULT as u64,
        p2p_spk(&v.listed(ASK)),
    )];
    assert_eq!(
        run(
            &v,
            |s| list_pushes(ASK, s),
            Some(&holder()),
            listed.clone(),
            0
        )
        .map(|_| ()),
        Ok(())
    );
    assert!(run(
        &v,
        |s| list_pushes(ASK, s),
        Some(&miner()),
        listed.clone(),
        0
    )
    .is_err());
    assert!(run(&v, |s| list_pushes(ASK, s), Some(&outsider()), listed, 0).is_err());
    let l = v.listed(ASK);
    let off = vec![TransactionOutput::new(VAULT as u64, p2p_spk(&vault()))];
    assert!(run(&l, |s| list_pushes(0, s), Some(&holder()), off, 0).is_ok());
    // not while closing or collecting
    let c = vault().closing(R_DIP, DIP);
    let out = vec![TransactionOutput::new(
        VAULT as u64,
        p2p_spk(&c.listed(ASK)),
    )];
    assert!(run(&c, |s| list_pushes(ASK, s), Some(&holder()), out, 0).is_err());
}

fn take_outs(v: &P2pVault, units: i64, pay: i64, pay_to: [u8; 32]) -> Vec<TransactionOutput> {
    let share = VAULT * units / v.units;
    let mut o = vec![TransactionOutput::new(
        share as u64,
        p2p_spk(&v.part(units, x(&new_owner()))),
    )];
    if units < v.units {
        o.push(TransactionOutput::new(
            (VAULT - share) as u64,
            p2p_spk(&v.left_after_take(units)),
        ));
    }
    o.push(TransactionOutput::new(pay as u64, p2pk_spk(&pay_to)));
    o.push(feebox_io(usage_fee(v, units) as u64).1);
    o
}

#[test]
fn anyone_can_take_a_listing_and_the_seller_is_paid() {
    let v = vault().listed(ASK);
    let part = 40_000;
    let price = take_price(ASK, part);
    assert_eq!(price, 1_200_000_000); // 40 M-watt x 0.3 KAS = 12 KAS
    assert_eq!(
        take_tx(
            &v,
            x(&new_owner()),
            part,
            take_outs(&v, part, price, x(&holder()))
        ),
        Ok(())
    );
    // the whole listing
    let all = take_price(ASK, v.units);
    assert_eq!(
        take_tx(
            &v,
            x(&new_owner()),
            v.units,
            take_outs(&v, v.units, all, x(&holder()))
        ),
        Ok(())
    );
}

#[test]
fn a_take_cannot_underpay_redirect_or_touch_an_unlisted_vault() {
    let v = vault().listed(ASK);
    let part = 40_000;
    let price = take_price(ASK, part);
    assert!(take_tx(
        &v,
        x(&new_owner()),
        part,
        take_outs(&v, part, price - 1, x(&holder()))
    )
    .is_err());
    assert!(take_tx(
        &v,
        x(&new_owner()),
        part,
        take_outs(&v, part, price, x(&outsider()))
    )
    .is_err());
    // the units left must stay listed at the same price, the seller's
    let mut o = take_outs(&v, part, price, x(&holder()));
    o[1] = TransactionOutput::new(o[1].value, p2p_spk(&v.part(v.units - part, v.holder_key)));
    assert!(take_tx(&v, x(&new_owner()), part, o).is_err());
    // unlisted vault, or more units than it holds
    let u = vault();
    assert!(take_tx(
        &u,
        x(&new_owner()),
        part,
        take_outs(&u, part, price, x(&holder()))
    )
    .is_err());
    assert!(take_tx(
        &v,
        x(&new_owner()),
        v.units + 1,
        take_outs(&v, v.units, price, x(&holder()))
    )
    .is_err());
    // the usage fee still goes to the miner
    let mut o = take_outs(&v, part, price, x(&holder()));
    let last = o.len() - 1;
    o[last] = feebox_io(0).1;
    assert!(take_tx(&v, x(&new_owner()), part, o).is_err());
}

// ---------------- mutual ----------------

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
fn holder_and_miner_together_can_agree_any_split() {
    let outs = vec![
        TransactionOutput::new(200 * KAS as u64, p2pk_spk(&x(&holder()))),
        TransactionOutput::new(99 * KAS as u64, p2pk_spk(&x(&miner()))),
    ];
    assert_eq!(
        mutual(&vault(), &holder(), WHO_HOLDER, &miner(), outs.clone()),
        Ok(())
    );
    assert_eq!(
        mutual(
            &vault().closing(R_DIP, DIP),
            &miner(),
            WHO_MINER,
            &holder(),
            outs.clone()
        ),
        Ok(())
    );
    assert!(mutual(&vault(), &holder(), WHO_HOLDER, &outsider(), outs.clone()).is_err());
    assert!(mutual(&vault(), &holder(), WHO_HOLDER, &holder(), outs).is_err());
}

// ---------------- relay limits ----------------

#[test]
fn every_path_fits_the_15_signature_check_standard_limit() {
    let v = vault();
    let sig = pay_to_script_hash_signature_script(p2p_redeem(&v), vec![]).unwrap();
    let n = kaspa_txscript::p2sh_sig_scanner(&sig, &p2p_spk(&v));
    assert!(n <= 15, "redeem script has {n} signature checks");
}
