//! Multi-holder vault: holders burn their M-watt against the vault and get KAS, in any order.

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
use mwatt_covenant::beacon::{beacon_redeem, beacon_spk, use_pushes};
use mwatt_covenant::multi::*;
use mwatt_covenant::oracle_message;
use mwatt_covenant::token::{burn_pushes, redeem_len, token_redeem, token_spk, KIND_KEY};
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const T_ID: [u8; 32] = [7u8; 32];
const V_ID: [u8; 32] = [3u8; 32];
const B_ID: [u8; 32] = [9u8; 32];
const SOMPI: i64 = 100_000_000;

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
fn price(kas_usd: f64) -> i64 {
    (1e8 / kas_usd).round() as i64
}

struct W {
    oracles: [Keypair; 2],
    terms: MultiVaultTerms,
}
fn world() -> W {
    let oracles = [key(11), key(22)];
    let terms = MultiVaultTerms {
        kwh_micro_usd: 45_000, // $0.045 per kWh
        ends_at: 87_400,
        miner_spk: spk(0xBB),
        fee_max: 10_000,
        oracle_keys: vec![xonly(&oracles[0]), xonly(&oracles[1])],
        oracle_threshold: 2,
        opened_at: 1_000,
        beacon_id: B_ID,
        term_fee: 0,
    };
    W { oracles, terms }
}

/// Vault for 100 M-watt (100,000 thousandths) minted at KAS $0.0228, backed 1.5x.
fn vault_amount(w: &W) -> u64 {
    let user = owed_for(100_000, w.terms.kwh_micro_usd, price(0.0228));
    (user + user / 2) as u64
}

enum Second {
    /// Vault continues with this outstanding and amount.
    Vault(i64, u64),
    /// Last redemption: miner gets this amount at this script.
    Miner(ScriptPublicKey, u64),
}

/// Redeem: vault (holding `outstanding`, `amount`) + the given token inputs (owner, units) burned.
#[allow(clippy::too_many_arguments)]
fn redeem(
    w: &W,
    outstanding: i64,
    amount: u64,
    tokens: &[(&Keypair, i64)],
    p: i64,
    d: i64,
    lock_time: u64,
    payout: u64,
    second: Second,
    extra_token_output: bool,
) -> Result<(), String> {
    redeem_x(
        w,
        outstanding,
        amount,
        tokens,
        p,
        d,
        lock_time,
        payout,
        second,
        extra_token_output,
        None,
    )
}

/// As `redeem`; with `beacon = Some((P, D, id))` it is an early close spending that beacon.
#[allow(clippy::too_many_arguments)]
fn redeem_x(
    w: &W,
    outstanding: i64,
    amount: u64,
    tokens: &[(&Keypair, i64)],
    p: i64,
    d: i64,
    lock_time: u64,
    payout: u64,
    second: Second,
    extra_token_output: bool,
    beacon: Option<(i64, i64, [u8; 32])>,
) -> Result<(), String> {
    let tlen = redeem_len();
    let v_redeem = vault_redeem(&T_ID, outstanding, &w.terms, tlen);
    let mut utxos = vec![UtxoEntry::new(
        amount,
        vault_spk(&T_ID, outstanding, &w.terms, tlen),
        0,
        false,
        Some(Hash::from_bytes(V_ID)),
    )];
    for (k, u) in tokens {
        utxos.push(UtxoEntry::new(
            1000,
            token_spk(&xonly(k), *u, KIND_KEY),
            0,
            false,
            Some(Hash::from_bytes(T_ID)),
        ));
    }
    let mut outputs = vec![TransactionOutput::new(payout, spk(0xAA))];
    match second {
        Second::Vault(o, a) => {
            let mut t = TransactionOutput::new(a, vault_spk(&T_ID, o, &w.terms, tlen));
            t.covenant = Some(CovenantBinding::new(0, Hash::from_bytes(V_ID)));
            outputs.push(t);
        }
        Second::Miner(s, a) => outputs.push(TransactionOutput::new(a, s)),
    }
    if extra_token_output {
        let mut t = TransactionOutput::new(500, token_spk(&xonly(tokens[0].0), 1, KIND_KEY));
        t.covenant = Some(CovenantBinding::new(1, Hash::from_bytes(T_ID)));
        outputs.push(t);
    }
    if let Some((bp, bd, bid)) = beacon {
        let k = &w.terms.oracle_keys;
        utxos.push(UtxoEntry::new(
            1_000,
            beacon_spk(k, 2, bp, bd),
            0,
            false,
            Some(Hash::from_bytes(bid)),
        ));
        let mut o = TransactionOutput::new(1_000, beacon_spk(k, 2, bp, bd));
        o.covenant = Some(CovenantBinding::new(
            utxos.len() as u16 - 1,
            Hash::from_bytes(bid),
        ));
        outputs.push(o);
    }
    let n = utxos.len();
    let mut inputs: Vec<TransactionInput> = (0..n)
        .map(|i| {
            TransactionInput::new(
                TransactionOutpoint::new(Default::default(), i as u32),
                vec![],
                0,
                4,
            )
        })
        .collect();
    if let Some((bp, bd, _)) = beacon {
        inputs[n - 1].signature_script = pay_to_script_hash_signature_script(
            beacon_redeem(&w.terms.oracle_keys, 2, bp, bd),
            use_pushes(outputs.len() as i64 - 1),
        )
        .unwrap();
    }
    let tx0 = Transaction::new(
        1,
        inputs.clone(),
        outputs.clone(),
        lock_time,
        Default::default(),
        0,
        vec![],
    );
    let mtx = MutableTransaction::with_entries(tx0, utxos.clone());
    let reused = SigHashReusedValuesUnsync::new();
    // Vault: oracle-signed price.
    let secp = Secp256k1::new();
    let m = Message::from_digest(oracle_message(p, d));
    let sa = secp.sign_schnorr_no_aux_rand(&m, &w.oracles[0]).serialize();
    let sb = secp.sign_schnorr_no_aux_rand(&m, &w.oracles[1]).serialize();
    inputs[0].signature_script = if beacon.is_some() {
        redeem_signature_script(
            v_redeem,
            p,
            d,
            &[None, None],
            mwatt_covenant::PATH_EARLY_CLOSE,
        )
    } else {
        redeem_signature_script(
            v_redeem,
            p,
            d,
            &[Some(sa), Some(sb)],
            mwatt_covenant::PATH_EXPIRY,
        )
    };
    // Tokens: each owner signs the burn.
    for (i, (k, u)) in tokens.iter().enumerate() {
        let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), i + 1, SIG_HASH_ALL, &reused);
        let mut s = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), k)
            .serialize()
            .to_vec();
        s.push(SIG_HASH_ALL.to_u8());
        let redeem = token_redeem(&xonly(k), *u, KIND_KEY);
        inputs[i + 1].signature_script =
            pay_to_script_hash_signature_script(redeem, burn_pushes(&s, &xonly(k))).unwrap();
    }
    let tx = Transaction::new(
        1,
        inputs.clone(),
        outputs,
        lock_time,
        Default::default(),
        0,
        vec![],
    );
    let ptx = PopulatedTransaction::new(&tx, utxos.clone());
    let cov = CovenantsContext::from_tx(&ptx).map_err(|e| e.to_string())?;
    for i in 0..n {
        let cache = Cache::new(10);
        let reused = SigHashReusedValuesUnsync::new();
        let ctx = EngineCtx::new(&cache)
            .with_reused(&reused)
            .with_covenants_ctx(&cov);
        {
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
            r
        }
        .map_err(|e| format!("input {i}: {e}"))?;
    }
    Ok(())
}

#[test]
fn two_holders_redeem_in_turn_then_miner_gets_the_rest() {
    let w = world();
    let (alice, bob) = (key(1), key(2));
    let p = price(0.0221);
    let d = w.terms.ends_at;
    let lt = d as u64;
    let v0 = vault_amount(&w);
    // Alice redeems her 30 M-watt.
    let pay_a = owed_for(30_000, w.terms.kwh_micro_usd, p) as u64;
    assert!(
        pay_a > 61 * SOMPI as u64 && pay_a < 62 * SOMPI as u64,
        "alice gets {}",
        pay_a as f64 / 1e8
    );
    let v1 = v0 - pay_a - 10_000;
    assert_eq!(
        redeem(
            &w,
            100_000,
            v0,
            &[(&alice, 30_000)],
            p,
            d,
            lt,
            pay_a,
            Second::Vault(70_000, v1),
            false
        ),
        Ok(())
    );
    // Bob redeems the last 70 M-watt; the miner gets what is left.
    let pay_b = owed_for(70_000, w.terms.kwh_micro_usd, p) as u64;
    let rest = v1 - pay_b - 10_000;
    assert_eq!(
        redeem(
            &w,
            70_000,
            v1,
            &[(&bob, 70_000)],
            p,
            d,
            lt,
            pay_b,
            Second::Miner(w.terms.miner_spk.clone(), rest),
            false
        ),
        Ok(())
    );
}

#[test]
fn batch_redemption_of_two_holders() {
    let w = world();
    let (alice, bob) = (key(1), key(2));
    let p = price(0.0221);
    let d = w.terms.ends_at;
    let v0 = vault_amount(&w);
    let pay = owed_for(50_000, w.terms.kwh_micro_usd, p) as u64;
    let r = redeem(
        &w,
        100_000,
        v0,
        &[(&alice, 20_000), (&bob, 30_000)],
        p,
        d,
        d as u64,
        pay,
        Second::Vault(50_000, v0 - pay - 10_000),
        false,
    );
    assert_eq!(r, Ok(()));
}

#[test]
fn vault_cannot_underpay_or_misstate_what_is_left() {
    let w = world();
    let alice = key(1);
    let p = price(0.0221);
    let d = w.terms.ends_at;
    let v0 = vault_amount(&w);
    let pay = owed_for(30_000, w.terms.kwh_micro_usd, p) as u64;
    let v1 = v0 - pay - 10_000;
    // One sompi short.
    assert!(redeem(
        &w,
        100_000,
        v0,
        &[(&alice, 30_000)],
        p,
        d,
        d as u64,
        pay - 1,
        Second::Vault(70_000, v1 + 1),
        false
    )
    .is_err());
    // Continuation claims more units outstanding than really remain (or fewer).
    assert!(redeem(
        &w,
        100_000,
        v0,
        &[(&alice, 30_000)],
        p,
        d,
        d as u64,
        pay,
        Second::Vault(80_000, v1),
        false
    )
    .is_err());
    assert!(redeem(
        &w,
        100_000,
        v0,
        &[(&alice, 30_000)],
        p,
        d,
        d as u64,
        pay,
        Second::Vault(60_000, v1),
        false
    )
    .is_err());
    // KAS taken out of the continuing vault.
    assert!(redeem(
        &w,
        100_000,
        v0,
        &[(&alice, 30_000)],
        p,
        d,
        d as u64,
        pay,
        Second::Vault(70_000, v1 - 1),
        false
    )
    .is_err());
}

#[test]
fn last_redemption_must_pay_the_miner() {
    let w = world();
    let bob = key(2);
    let p = price(0.0221);
    let d = w.terms.ends_at;
    let v = vault_amount(&w);
    let pay = owed_for(100_000, w.terms.kwh_micro_usd, p) as u64;
    let rest = v - pay - 10_000;
    assert!(redeem(
        &w,
        100_000,
        v,
        &[(&bob, 100_000)],
        p,
        d,
        d as u64,
        pay,
        Second::Miner(spk(0xCC), rest),
        false
    )
    .is_err());
    assert_eq!(
        redeem(
            &w,
            100_000,
            v,
            &[(&bob, 100_000)],
            p,
            d,
            d as u64,
            pay,
            Second::Miner(w.terms.miner_spk.clone(), rest),
            false
        ),
        Ok(())
    );
}

#[test]
fn units_must_really_be_burned() {
    let w = world();
    let alice = key(1);
    let p = price(0.0221);
    let d = w.terms.ends_at;
    let v0 = vault_amount(&w);
    let pay = owed_for(30_000, w.terms.kwh_micro_usd, p) as u64;
    // An M-watt output is kept back: refused.
    assert!(redeem(
        &w,
        100_000,
        v0,
        &[(&alice, 30_000)],
        p,
        d,
        d as u64,
        pay,
        Second::Vault(70_000, v0 - pay - 10_000),
        true
    )
    .is_err());
}

#[test]
fn not_before_term_end_and_only_with_the_term_end_price() {
    let w = world();
    let alice = key(1);
    let p = price(0.0221);
    let d = w.terms.ends_at;
    let v0 = vault_amount(&w);
    let pay = owed_for(30_000, w.terms.kwh_micro_usd, p) as u64;
    let second = || Second::Vault(70_000, v0 - pay - 10_000);
    assert!(redeem(
        &w,
        100_000,
        v0,
        &[(&alice, 30_000)],
        p,
        d,
        d as u64 - 1,
        pay,
        second(),
        false
    )
    .is_err());
    assert!(redeem(
        &w,
        100_000,
        v0,
        &[(&alice, 30_000)],
        p,
        d + 600,
        (d + 600) as u64,
        pay,
        second(),
        false
    )
    .is_err());
}

#[test]
fn below_100_percent_holders_share_pro_rata() {
    let w = world();
    let alice = key(1);
    let p = price(0.0100); // KAS fell to $0.010: backing about 68%
    let d = w.terms.ends_at;
    let v0 = vault_amount(&w);
    let owed = owed_for(30_000, w.terms.kwh_micro_usd, p) as u64;
    let share = v0 * 30_000 / 100_000;
    assert!(share < owed);
    // Alice gets exactly her 30% share of the vault, not more.
    assert_eq!(
        redeem(
            &w,
            100_000,
            v0,
            &[(&alice, 30_000)],
            p,
            d,
            d as u64,
            share,
            Second::Vault(70_000, v0 - share - 10_000),
            false
        ),
        Ok(())
    );
}

#[test]
fn early_close_when_the_beacon_shows_110_percent_or_less() {
    let w = world();
    let alice = key(1);
    let v0 = vault_amount(&w);
    // KAS fell from $0.0228 to $0.0164: the vault is backed about 108%.
    let p = price(0.0164);
    let d = 30_000;
    let pay = owed_for(30_000, w.terms.kwh_micro_usd, p) as u64;
    let left = v0 - pay - w.terms.fee_max as u64;
    let r = redeem_x(
        &w,
        100_000,
        v0,
        &[(&alice, 30_000)],
        p,
        d,
        d as u64,
        pay,
        Second::Vault(70_000, left),
        false,
        Some((p, d, B_ID)),
    );
    assert_eq!(r, Ok(()));
}

#[test]
fn no_early_close_while_backing_is_healthy() {
    let w = world();
    let alice = key(1);
    let v0 = vault_amount(&w);
    // KAS fell only to $0.0200: backed about 132%, so holders wait for the term end.
    let p = price(0.0200);
    let d = 30_000;
    let pay = owed_for(30_000, w.terms.kwh_micro_usd, p) as u64;
    let left = v0 - pay - w.terms.fee_max as u64;
    let r = redeem_x(
        &w,
        100_000,
        v0,
        &[(&alice, 30_000)],
        p,
        d,
        d as u64,
        pay,
        Second::Vault(70_000, left),
        false,
        Some((p, d, B_ID)),
    );
    assert!(r.is_err());
}

#[test]
fn early_close_cannot_use_an_old_dip_or_a_fake_beacon() {
    let w = world();
    let alice = key(1);
    let v0 = vault_amount(&w);
    let p = price(0.0164);
    let d = 30_000;
    let pay = owed_for(30_000, w.terms.kwh_micro_usd, p) as u64;
    let left = v0 - pay - w.terms.fee_max as u64;
    // The beacon has moved on to the recovery price.
    let recovered = Some((price(0.0228), 66_000, B_ID));
    assert!(redeem_x(
        &w,
        100_000,
        v0,
        &[(&alice, 30_000)],
        p,
        d,
        d as u64,
        pay,
        Second::Vault(70_000, left),
        false,
        recovered
    )
    .is_err());
    // A look-alike beacon with another covenant id.
    let fake = Some((p, d, [8u8; 32]));
    assert!(redeem_x(
        &w,
        100_000,
        v0,
        &[(&alice, 30_000)],
        p,
        d,
        d as u64,
        pay,
        Second::Vault(70_000, left),
        false,
        fake
    )
    .is_err());
}

#[test]
fn early_close_still_pays_holders_fairly() {
    let w = world();
    let alice = key(1);
    let v0 = vault_amount(&w);
    let p = price(0.0164);
    let d = 30_000;
    let pay = owed_for(30_000, w.terms.kwh_micro_usd, p) as u64;
    let left = v0 - pay - w.terms.fee_max as u64;
    // Taking KAS out of the vault for the remaining holders, or not reducing the units
    // outstanding, is refused.
    assert!(redeem_x(
        &w,
        100_000,
        v0,
        &[(&alice, 30_000)],
        p,
        d,
        d as u64,
        pay,
        Second::Vault(70_000, left - 1),
        false,
        Some((p, d, B_ID))
    )
    .is_err());
    assert!(redeem_x(
        &w,
        100_000,
        v0,
        &[(&alice, 30_000)],
        p,
        d,
        d as u64,
        pay,
        Second::Vault(100_000, left),
        false,
        Some((p, d, B_ID))
    )
    .is_err());
}

/// Miner sweep: vault (outstanding, amount) -> output 0 vault again with `keep`, output 1 miner `x`.
fn sweep(
    w: &W,
    outstanding: i64,
    amount: u64,
    p: i64,
    d: i64,
    keep: u64,
    x: u64,
) -> Result<(), String> {
    let tlen = redeem_len();
    let v_spk = vault_spk(&T_ID, outstanding, &w.terms, tlen);
    let utxo = UtxoEntry::new(
        amount,
        v_spk.clone(),
        0,
        false,
        Some(Hash::from_bytes(V_ID)),
    );
    let mut out0 = TransactionOutput::new(keep, v_spk);
    out0.covenant = Some(CovenantBinding::new(0, Hash::from_bytes(V_ID)));
    let outputs = vec![out0, TransactionOutput::new(x, w.terms.miner_spk.clone())];
    let m = Message::from_digest(oracle_message(p, d));
    let secp = Secp256k1::new();
    let sigs = [
        Some(secp.sign_schnorr_no_aux_rand(&m, &w.oracles[0]).serialize()),
        Some(secp.sign_schnorr_no_aux_rand(&m, &w.oracles[1]).serialize()),
    ];
    let input = TransactionInput::new(
        TransactionOutpoint::new(Default::default(), 0),
        redeem_signature_script(
            vault_redeem(&T_ID, outstanding, &w.terms, tlen),
            p,
            d,
            &sigs,
            PATH_SWEEP,
        ),
        0,
        4,
    );
    let tx = Transaction::new(
        1,
        vec![input.clone()],
        outputs,
        d as u64,
        Default::default(),
        0,
        vec![],
    );
    let ptx = PopulatedTransaction::new(&tx, vec![utxo.clone()]);
    let cov = CovenantsContext::from_tx(&ptx).map_err(|e| e.to_string())?;
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    {
        let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
            &ptx,
            &input,
            0,
            &utxo,
            EngineCtx::new(&cache)
                .with_reused(&reused)
                .with_covenants_ctx(&cov),
            Default::default(),
            mwatt_covenant::exec::limit(&input),
        );
        let r = vm.execute();
        mwatt_covenant::exec::record(0, vm.used_script_units().0);
        r
    }
    .map_err(|e| e.to_string())
}

#[test]
fn miner_sweeps_after_the_term_and_late_holders_still_get_paid() {
    let w = world();
    let bob = key(2);
    let p = price(0.0221);
    let d = w.terms.ends_at;
    let v = vault_amount(&w);
    // 70 M-watt still out at term end. The miner takes everything above what they are owed.
    let keep = owed_for(70_000, w.terms.kwh_micro_usd, p) as u64;
    let x = v - keep - w.terms.fee_max as u64;
    assert_eq!(sweep(&w, 70_000, v, p, d, keep, x), Ok(()));
    // Bob redeems his 70 later from the swept vault and is paid in full.
    let r = redeem(
        &w,
        70_000,
        keep,
        &[(&bob, 70_000)],
        p,
        d,
        d as u64,
        keep,
        Second::Miner(w.terms.miner_spk.clone(), 0),
        false,
    );
    assert_eq!(r, Ok(()));
}

#[test]
fn sweep_cannot_take_holders_kas_or_run_early_or_twice() {
    let w = world();
    let p = price(0.0221);
    let d = w.terms.ends_at;
    let v = vault_amount(&w);
    let keep = owed_for(70_000, w.terms.kwh_micro_usd, p) as u64;
    let x = v - keep - w.terms.fee_max as u64;
    // Leaving the holders 1 sompi short.
    assert!(sweep(&w, 70_000, v, p, d, keep - 1, x + 1).is_err());
    // Before the term ends.
    assert!(sweep(&w, 70_000, v, p, d - 1, keep, x).is_err());
    // A second sweep of an already-swept vault has nothing to take.
    assert!(sweep(&w, 70_000, keep, p, d, keep, 1).is_err());
}

#[test]
fn early_close_is_refused_after_the_term() {
    let w = world();
    let alice = key(1);
    let v0 = vault_amount(&w);
    // A dip just after the term ended must not change what holders get.
    let p = price(0.0164);
    let d = w.terms.ends_at + 100;
    let pay = owed_for(30_000, w.terms.kwh_micro_usd, p) as u64;
    let left = v0 - pay - w.terms.fee_max as u64;
    assert!(redeem_x(
        &w,
        100_000,
        v0,
        &[(&alice, 30_000)],
        p,
        d,
        d as u64,
        pay,
        Second::Vault(70_000, left),
        false,
        Some((p, d, B_ID))
    )
    .is_err());
}

#[test]
fn a_kas_collapse_cannot_lock_the_vault() {
    // KAS at a billionth of a cent: owed x price would overflow 64 bits. The script now caps owed
    // at the vault, so holders still take their pro-rata share instead of the spend failing.
    let w = world();
    let alice = key(1);
    let p = i64::MAX / 4;
    let d = w.terms.ends_at;
    let v0 = vault_amount(&w);
    let share = v0 * 30_000 / 100_000;
    assert_eq!(
        redeem(
            &w,
            100_000,
            v0,
            &[(&alice, 30_000)],
            p,
            d,
            d as u64,
            share,
            Second::Vault(70_000, v0 - share - 10_000),
            false
        ),
        Ok(())
    );
}
