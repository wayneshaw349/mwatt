//! The vault covenant run through rusty-kaspa's own script engine (kaspa-txscript 2.3.0).

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::tx::CovenantBinding;
use kaspa_consensus_core::tx::{
    PopulatedTransaction, ScriptPublicKey, Transaction, TransactionInput, TransactionOutpoint,
    TransactionOutput, UtxoEntry,
};
use kaspa_hashes::Hash;
use kaspa_txscript::caches::Cache;
use kaspa_txscript::covenants::CovenantsContext;
use kaspa_txscript::{pay_to_script_hash_signature_script, EngineCtx, TxScriptEngine};
use mwatt_covenant::beacon::*;
use mwatt_covenant::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const SOMPI: i64 = 100_000_000;
const BEACON_ID: [u8; 32] = [9u8; 32];

struct World {
    oracles: [Keypair; 2],
    params: VaultParams,
    vault_amount: u64,
}

fn spk(tag: u8) -> ScriptPublicKey {
    // A simple pay-to-pubkey style script; only its bytes matter here.
    let mut s = vec![0x20];
    s.extend([tag; 32]);
    s.push(0xac);
    ScriptPublicKey::from_vec(0, s)
}

fn price(kas_usd: f64) -> i64 {
    (1e8 / kas_usd).round() as i64 // sompi per dollar
}

/// 100 M-watt at $0.045/kWh = $4.50 of kWh value, minted at KAS $0.0228.
fn world() -> World {
    let secp = Secp256k1::new();
    let oracles = [
        Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[11u8; 32]).unwrap()),
        Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[22u8; 32]).unwrap()),
    ];
    let value_micro_usd = 4_500_000; // $4.50
    let user_lock = owed_sompi(value_micro_usd, price(0.0228));
    let vault_amount = (user_lock + user_lock / 2) as u64; // 1.5x
    let params = VaultParams {
        value_micro_usd,
        opened_at: 1_000,
        ends_at: 87_400, // one day of DAA score later (10 per second)
        holder_spk: spk(0xAA),
        miner_spk: spk(0xBB),
        beacon_id: BEACON_ID,
        fee_max: 10_000,
        oracle_keys: vec![
            oracles[0].x_only_public_key().0.serialize(),
            oracles[1].x_only_public_key().0.serialize(),
        ],
        oracle_threshold: 2,
    };
    World {
        oracles,
        params,
        vault_amount,
    }
}

fn sign(kp: &Keypair, p: i64, d: i64) -> [u8; 64] {
    let secp = Secp256k1::new();
    let msg = Message::from_digest(oracle_message(p, d));
    secp.sign_schnorr_no_aux_rand(&msg, kp).serialize()
}

/// Build and run a settlement. `outputs` = (spk, amount). Early closes spend a beacon holding
/// the same (p, d) unless `settle_b` is given a different one.
fn settle(
    w: &World,
    p: i64,
    d: i64,
    path: i64,
    lock_time: u64,
    outputs: Vec<(ScriptPublicKey, u64)>,
    sigs: Option<[[u8; 64]; 2]>,
) -> Result<(), String> {
    settle_b(w, p, d, path, lock_time, outputs, sigs, (p, d, BEACON_ID))
}

#[allow(clippy::too_many_arguments)]
fn settle_b(
    w: &World,
    p: i64,
    d: i64,
    path: i64,
    lock_time: u64,
    outputs: Vec<(ScriptPublicKey, u64)>,
    sigs: Option<[[u8; 64]; 2]>,
    beacon: (i64, i64, [u8; 32]),
) -> Result<(), String> {
    let slots = if path == PATH_EXPIRY {
        let [sa, sb] = sigs.unwrap_or([sign(&w.oracles[0], p, d), sign(&w.oracles[1], p, d)]);
        vec![Some(sa), Some(sb)]
    } else {
        vec![None, None]
    };
    let sig_script = settle_signature_script(&w.params, p, d, &slots, path);
    let mut inputs = vec![TransactionInput::new(
        TransactionOutpoint::new(Default::default(), 0),
        sig_script,
        0,
        4,
    )];
    let mut utxos = vec![UtxoEntry::new(
        w.vault_amount,
        vault_spk(&w.params),
        0,
        false,
        None,
    )];
    let mut outs: Vec<TransactionOutput> = outputs
        .into_iter()
        .map(|(s, v)| TransactionOutput::new(v, s))
        .collect();
    if path == PATH_EARLY_CLOSE {
        let (bp, bd, bid) = beacon;
        let keys = &w.params.oracle_keys;
        let k = outs.len().max(2) as i64;
        while (outs.len() as i64) < k {
            outs.push(TransactionOutput::new(0, spk(0xEE)));
        }
        inputs.push(TransactionInput::new(
            TransactionOutpoint::new(Default::default(), 1),
            pay_to_script_hash_signature_script(beacon_redeem(keys, 2, bp, bd), use_pushes(k))
                .unwrap(),
            0,
            4,
        ));
        utxos.push(UtxoEntry::new(
            1_000,
            beacon_spk(keys, 2, bp, bd),
            0,
            false,
            Some(Hash::from_bytes(bid)),
        ));
        let mut o = TransactionOutput::new(1_000, beacon_spk(keys, 2, bp, bd));
        o.covenant = Some(CovenantBinding::new(1, Hash::from_bytes(bid)));
        outs.push(o);
    }
    let tx = Transaction::new(
        1,
        inputs.clone(),
        outs,
        lock_time,
        Default::default(),
        0,
        vec![],
    );
    let ptx = PopulatedTransaction::new(&tx, utxos.clone());
    let cov = CovenantsContext::from_tx(&ptx).map_err(|e| e.to_string())?;
    for i in 0..inputs.len() {
        let cache = Cache::new(100);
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
fn settles_into_kas_at_term_end() {
    let w = world();
    let p = price(0.0221); // KAS fell 3%
    let owed = owed_sompi(w.params.value_micro_usd, p);
    assert!(
        owed > 203 * SOMPI && owed < 204 * SOMPI,
        "owed {}",
        owed as f64 / 1e8
    );
    let rest = w.vault_amount as i64 - owed - w.params.fee_max;
    let ok = settle(
        &w,
        p,
        w.params.ends_at,
        PATH_EXPIRY,
        w.params.ends_at as u64,
        vec![
            (w.params.holder_spk.clone(), owed as u64),
            (w.params.miner_spk.clone(), rest as u64),
        ],
        None,
    );
    assert_eq!(ok, Ok(()));
}

#[test]
fn cannot_settle_before_term_end() {
    let w = world();
    let p = price(0.0221);
    let owed = owed_sompi(w.params.value_micro_usd, p) as u64;
    let rest = w.vault_amount - owed - 10_000;
    let outs = vec![
        (w.params.holder_spk.clone(), owed),
        (w.params.miner_spk.clone(), rest),
    ];
    // Lock time one block before the end.
    assert!(settle(
        &w,
        p,
        w.params.ends_at,
        PATH_EXPIRY,
        w.params.ends_at as u64 - 1,
        outs.clone(),
        None
    )
    .is_err());
    // A price signed for another moment is refused on the expiry path.
    let d = w.params.ends_at + 600;
    assert!(settle(&w, p, d, PATH_EXPIRY, d as u64, outs, None).is_err());
}

#[test]
fn holder_cannot_be_underpaid_or_redirected() {
    let w = world();
    let p = price(0.0221);
    let owed = owed_sompi(w.params.value_micro_usd, p) as u64;
    let rest = w.vault_amount - owed - 10_000;
    let lt = w.params.ends_at as u64;
    // One sompi short.
    assert!(settle(
        &w,
        p,
        w.params.ends_at,
        PATH_EXPIRY,
        lt,
        vec![
            (w.params.holder_spk.clone(), owed - 1),
            (w.params.miner_spk.clone(), rest + 1)
        ],
        None
    )
    .is_err());
    // Paid to someone else.
    assert!(settle(
        &w,
        p,
        w.params.ends_at,
        PATH_EXPIRY,
        lt,
        vec![(spk(0xCC), owed), (w.params.miner_spk.clone(), rest)],
        None
    )
    .is_err());
    // Miner's remainder taken.
    assert!(settle(
        &w,
        p,
        w.params.ends_at,
        PATH_EXPIRY,
        lt,
        vec![(w.params.holder_spk.clone(), owed), (spk(0xCC), rest)],
        None
    )
    .is_err());
}

#[test]
fn fake_or_single_oracle_signature_is_refused() {
    let w = world();
    let real = price(0.0221);
    let fake = price(0.0300); // a higher KAS price would shrink the holder's payout
    let owed_fake = owed_sompi(w.params.value_micro_usd, fake) as u64;
    let rest = w.vault_amount - owed_fake - 10_000;
    let outs = vec![
        (w.params.holder_spk.clone(), owed_fake),
        (w.params.miner_spk.clone(), rest),
    ];
    let d = w.params.ends_at;
    // Signatures over the real price, submitted with a fake price.
    let sigs = [sign(&w.oracles[0], real, d), sign(&w.oracles[1], real, d)];
    assert!(settle(&w, fake, d, PATH_EXPIRY, d as u64, outs.clone(), Some(sigs)).is_err());
    // Only one oracle signed (the second signature is from the wrong key).
    let sigs = [sign(&w.oracles[0], fake, d), sign(&w.oracles[0], fake, d)];
    assert!(settle(&w, fake, d, PATH_EXPIRY, d as u64, outs, Some(sigs)).is_err());
}

#[test]
fn early_close_at_or_below_110_percent() {
    let w = world();
    let d = 30_000;
    // 1.5x backing x (0.0228 -> 0.0164) = about 108%: allowed.
    let p = price(0.0164);
    let owed = owed_sompi(w.params.value_micro_usd, p) as u64;
    let rest = w.vault_amount - owed - 10_000;
    assert_eq!(
        settle(
            &w,
            p,
            d,
            PATH_EARLY_CLOSE,
            d as u64,
            vec![
                (w.params.holder_spk.clone(), owed),
                (w.params.miner_spk.clone(), rest)
            ],
            None
        ),
        Ok(())
    );
    // At about 125% backing the early close is refused.
    let p = price(0.019);
    let owed = owed_sompi(w.params.value_micro_usd, p) as u64;
    let rest = w.vault_amount - owed - 10_000;
    assert!(settle(
        &w,
        p,
        d,
        PATH_EARLY_CLOSE,
        d as u64,
        vec![
            (w.params.holder_spk.clone(), owed),
            (w.params.miner_spk.clone(), rest)
        ],
        None
    )
    .is_err());
}

#[test]
fn below_100_percent_holder_gets_whole_vault_miner_nothing() {
    let w = world();
    let d = 30_000;
    let p = price(0.0100); // backing about 66%
    let owed = owed_sompi(w.params.value_micro_usd, p) as u64;
    assert!(owed > w.vault_amount);
    // Whole vault to the holder, no miner output needed.
    assert_eq!(
        settle(
            &w,
            p,
            d,
            PATH_EARLY_CLOSE,
            d as u64,
            vec![(w.params.holder_spk.clone(), w.vault_amount)],
            None
        ),
        Ok(())
    );
    // Anything less than the whole vault is refused.
    assert!(settle(
        &w,
        p,
        d,
        PATH_EARLY_CLOSE,
        d as u64,
        vec![(w.params.holder_spk.clone(), w.vault_amount - 1)],
        None
    )
    .is_err());
}

#[test]
fn prices_from_the_future_are_refused() {
    let w = world();
    let p = price(0.0164);
    let owed = owed_sompi(w.params.value_micro_usd, p) as u64;
    let rest = w.vault_amount - owed - 10_000;
    // Price signed for DAA 30,000 but the transaction's lock time is earlier.
    assert!(settle(
        &w,
        p,
        30_000,
        PATH_EARLY_CLOSE,
        29_999,
        vec![
            (w.params.holder_spk.clone(), owed),
            (w.params.miner_spk.clone(), rest)
        ],
        None
    )
    .is_err());
}

#[test]
fn old_dip_cannot_be_replayed_after_recovery() {
    let w = world();
    let d = 30_000;
    let p = price(0.0164); // a real dip to about 108% backing at DAA 30,000
    let owed = owed_sompi(w.params.value_micro_usd, p) as u64;
    let rest = w.vault_amount - owed - 10_000;
    let outs = vec![
        (w.params.holder_spk.clone(), owed),
        (w.params.miner_spk.clone(), rest),
    ];
    // While the beacon holds the dip: allowed, whatever the lock time.
    assert_eq!(
        settle(
            &w,
            p,
            d,
            PATH_EARLY_CLOSE,
            (d + 600) as u64,
            outs.clone(),
            None
        ),
        Ok(())
    );
    // After the oracles post the recovery (beacon now $0.0228 at DAA 66,000), the old dip is
    // refused even with an old lock time.
    let recovered = (price(0.0228), 66_000, BEACON_ID);
    assert!(settle_b(
        &w,
        p,
        d,
        PATH_EARLY_CLOSE,
        (d + 600) as u64,
        outs.clone(),
        None,
        recovered
    )
    .is_err());
    // A look-alike beacon with a different covenant id is refused.
    assert!(settle_b(
        &w,
        p,
        d,
        PATH_EARLY_CLOSE,
        (d + 600) as u64,
        outs,
        None,
        (p, d, [8u8; 32])
    )
    .is_err());
}
